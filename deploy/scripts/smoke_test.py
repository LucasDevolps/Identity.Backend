#!/usr/bin/env python3
import argparse
import base64
import hashlib
import hmac
import json
import re
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

PASSWORD_ADMIN = "Admin smoke passphrase 2026"
PASSWORD_USER = "User smoke passphrase 2026"
PASSWORD_RESET = "Reset smoke passphrase 2026"


class Client:
    def __init__(self, base, context):
        self.base = base.rstrip("/")
        self.context = context
        self.cookies = {}
        self.access_token = None

    def request(self, method, path, body=None, csrf=False, bearer=True, headers=None):
        url = path if path.startswith("http") else self.base + path
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method)
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if csrf:
            token = self.csrf()
            request.add_header("X-CSRF-TOKEN", token)
        if self.cookies:
            request.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
        if bearer and self.access_token:
            request.add_header("Authorization", f"Bearer {self.access_token}")
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            response = urllib.request.urlopen(request, context=self.context if url.startswith("https") else None, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        raw = response.read()
        for header in response.headers.get_all("Set-Cookie") or []:
            name, _, rest = header.partition("=")
            value = rest.split(";", 1)[0]
            if "expires=Thu, 01 Jan 1970" in header or value == "":
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        payload = json.loads(raw) if raw and response.headers.get("Content-Type", "").startswith(("application/json", "application/problem+json")) else None
        if isinstance(payload, dict) and payload.get("accessToken"):
            self.access_token = payload["accessToken"]
        return response.status, payload, response.headers

    def csrf(self):
        status, payload, _ = self.request("GET", "/api/auth/csrf", bearer=False)
        if status != 200:
            expect(False, "csrf endpoint")
        return payload["csrfToken"]


def expect(condition, message):
    if not condition:
        print(f"FAIL: {message}")
        sys.exit(1)
    print(f"ok   {message}")


def totp(secret, offset=0):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int(time.time()) // 30 + offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    start = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[start:start + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def wait_for_next_step():
    time.sleep(31 - (int(time.time()) % 30))


def mail_token(mailpit, address, subject_fragment, seen):
    for _ in range(60):
        listing = json.load(urllib.request.urlopen(f"{mailpit}/api/v1/search?query={urllib.parse.quote('to:' + address)}", timeout=10))
        for message in listing.get("messages", []):
            if message["ID"] in seen or subject_fragment not in message["Subject"]:
                continue
            seen.add(message["ID"])
            body = json.load(urllib.request.urlopen(f"{mailpit}/api/v1/message/{message['ID']}", timeout=10))["Text"]
            match = re.search(r"#token=([A-Za-z0-9%_\-]+)", body)
            return urllib.parse.unquote(match.group(1)) if match else body
        time.sleep(1)
    expect(False, f"e-mail '{subject_fragment}' delivered to {address}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="https://localhost:8443")
    parser.add_argument("--mailpit", default="http://127.0.0.1:8025")
    parser.add_argument("--consumer", default="http://127.0.0.1:8090")
    parser.add_argument("--cafile", required=True)
    parser.add_argument("--admin-email", default=f"admin-{int(time.time())}@cliente-exemplo.invalid")
    args = parser.parse_args()
    context = ssl.create_default_context(cafile=args.cafile)
    seen = set()

    anonymous = Client(args.base, context)
    status, payload, headers = anonymous.request("GET", "/health/live")
    expect(status == 200, "liveness over HTTPS through the proxy")
    expect(headers.get("X-Content-Type-Options") == "nosniff" and "default-src 'none'" in headers.get("Content-Security-Policy", ""), "security headers on the public HTTPS endpoint")
    status, payload, _ = anonymous.request("GET", "/.well-known/jwks.json")
    expect(status == 200 and payload["keys"][0]["alg"] == "ES256" and "d" not in payload["keys"][0], "JWKS publishes only the public ES256 key")

    bootstrap = subprocess.run(["docker", "compose", "run", "--rm", "--no-deps", "identity-api", "bootstrap-admin", "--email", args.admin_email, "--display-name", "Smoke Admin"], text=True, capture_output=True)
    expect(bootstrap.returncode != 3, "database is empty (the smoke test needs a fresh stack: docker compose down -v)")
    expect(bootstrap.returncode == 0 and "sent to the administrator" in bootstrap.stdout, "bootstrap-admin created the first administrator and sent the activation e-mail")
    second = subprocess.run(["docker", "compose", "run", "--rm", "--no-deps", "identity-api", "bootstrap-admin", "--email", "other@cliente-exemplo.invalid"], text=True, capture_output=True)
    expect(second.returncode == 3, "bootstrap-admin refuses to run when an administrator exists")
    activation = mail_token(args.mailpit, args.admin_email, "ative", seen)
    status, _, _ = anonymous.request("POST", "/api/auth/password/reset", {"token": activation, "newPassword": PASSWORD_ADMIN})
    expect(status == 204, "administrator defined the password through the activation link")

    admin = Client(args.base, context)
    status, payload, _ = admin.request("POST", "/api/auth/login", {"email": args.admin_email, "password": PASSWORD_ADMIN}, csrf=True)
    expect(status == 200 and payload["status"] == "mfa_enrollment_required", "administrator login requires MFA enrollment")
    mfa_token = payload["mfaToken"]
    status, enrollment, _ = admin.request("POST", "/api/auth/login/mfa/enrollment", {"mfaToken": mfa_token}, csrf=True)
    expect(status == 200 and enrollment["otpauthUri"].startswith("otpauth://totp/"), "TOTP enrollment secret issued")
    secret = enrollment["secret"]
    status, payload, _ = admin.request("POST", "/api/auth/login/mfa/enrollment/confirm", {"mfaToken": mfa_token, "code": totp(secret)}, csrf=True)
    expect(status == 200 and len(payload["recoveryCodes"]) == 10, "MFA enrollment completed with 10 recovery codes")
    expect("__Host-identity-refresh" in admin.cookies, "refresh cookie stored for the browser session")

    user_email = f"user-{int(time.time())}@cliente-exemplo.invalid"
    status, payload, _ = admin.request("POST", "/api/admin/users", {"email": user_email, "displayName": "Smoke User", "isAdministrator": False})
    expect(status == 201, "administrator created a user")
    status, _, _ = anonymous.request("POST", "/api/auth/password/reset", {"token": mail_token(args.mailpit, user_email, "ative", seen), "newPassword": PASSWORD_USER})
    expect(status == 204, "user activated the account by e-mail")

    user = Client(args.base, context)
    status, payload, _ = user.request("POST", "/api/auth/login", {"email": user_email, "password": PASSWORD_USER}, csrf=True)
    expect(status == 200 and payload["status"] == "authenticated", "user login issued an access token")
    status, me, _ = user.request("GET", "/api/auth/me")
    expect(status == 200 and me["email"] == user_email, "/api/auth/me returns the current identity")
    old_refresh = user.cookies["__Host-identity-refresh"]
    status, _, _ = user.request("POST", "/api/auth/refresh", csrf=True, bearer=False)
    expect(status == 200 and user.cookies["__Host-identity-refresh"] != old_refresh, "refresh rotated the refresh token")

    status, wrong, _ = anonymous.request("POST", "/api/auth/login", {"email": user_email, "password": "wrong password value"}, csrf=True)
    status_unknown, unknown, _ = anonymous.request("POST", "/api/auth/login", {"email": "nobody@cliente-exemplo.invalid", "password": "wrong password value"}, csrf=True)
    expect(status == status_unknown == 401 and wrong["title"] == unknown["title"], "wrong password and unknown account are indistinguishable")

    if args.consumer:
        consumer = Client(args.consumer, None)
        consumer.access_token = user.access_token
        status, payload, _ = consumer.request("GET", "/api/orders")
        expect(status == 200 and payload["subject"] == me["id"], "sample consumer validated the JWT locally")
        status, _, _ = consumer.request("POST", "/api/payments", {})
        expect(status == 200, "sample consumer confirmed the session for a sensitive operation")

    revoked_token = user.access_token
    status, _, _ = user.request("POST", "/api/auth/logout-all", {})
    expect(status == 204, "logout-all revoked every session")
    status, _, _ = user.request("GET", "/api/auth/me")
    expect(status == 401, "identity service rejects the revoked access token immediately")
    if args.consumer:
        consumer.access_token = revoked_token
        status_local, _, _ = consumer.request("GET", "/api/orders")
        status_sensitive, _, _ = consumer.request("POST", "/api/payments", {})
        expect(status_local == 200 and status_sensitive == 401, "consumer keeps local validation until expiry but refuses the sensitive operation")

    status, payload, _ = anonymous.request("POST", "/api/auth/password/forgot", {"email": user_email})
    expect(status == 202, "forgot-password accepted with a generic answer")
    status, _, _ = anonymous.request("POST", "/api/auth/password/reset", {"token": mail_token(args.mailpit, user_email, "redefinição", seen), "newPassword": PASSWORD_RESET})
    expect(status == 204, "password reset by e-mail link")
    status, payload, _ = Client(args.base, context).request("POST", "/api/auth/login", {"email": user_email, "password": PASSWORD_RESET}, csrf=True)
    expect(status == 200, "login with the new password")

    wait_for_next_step()
    admin_again = Client(args.base, context)
    status, payload, _ = admin_again.request("POST", "/api/auth/login", {"email": args.admin_email, "password": PASSWORD_ADMIN}, csrf=True)
    expect(payload["status"] == "mfa_required", "administrator login now asks for the TOTP code")
    status, _, _ = admin_again.request("POST", "/api/auth/login/mfa", {"mfaToken": payload["mfaToken"], "code": totp(secret)}, csrf=True)
    expect(status == 200, "administrator signed in with TOTP")
    print("SMOKE TEST PASSED")


if __name__ == "__main__":
    main()
