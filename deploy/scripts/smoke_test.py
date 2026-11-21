#!/usr/bin/env python3
import argparse
import base64
import hashlib
import hmac
import json
import os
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
PASSWORD_RESET_EN = "English reset passphrase 2026"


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


def login(client, email, password, token, headers=None):
    return client.request("POST", "/api/auth/login", {"email": email, "password": password, "turnstileToken": token}, csrf=True, headers=headers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="https://localhost:8443")
    parser.add_argument("--mailpit", default="http://127.0.0.1:8025")
    parser.add_argument("--consumer", default="http://127.0.0.1:8090")
    parser.add_argument("--cafile", required=True)
    parser.add_argument("--admin-email", default=f"admin-{int(time.time())}@cliente-exemplo.invalid")
    parser.add_argument("--turnstile-token", default="XXXX.DUMMY.TOKEN.XXXX")
    parser.add_argument("--state-file")
    args = parser.parse_args()
    token = args.turnstile_token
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
    expect(bootstrap.returncode == 0 and "foi enviado" in bootstrap.stdout, "bootstrap-admin created the first administrator and sent the activation e-mail")
    second = subprocess.run(["docker", "compose", "run", "--rm", "--no-deps", "identity-api", "bootstrap-admin", "--email", "other@cliente-exemplo.invalid"], text=True, capture_output=True)
    expect(second.returncode == 3, "bootstrap-admin refuses to run when an administrator exists")
    activation = mail_token(args.mailpit, args.admin_email, "ative", seen)
    status, _, _ = anonymous.request("POST", "/api/auth/password/reset", {"token": activation, "newPassword": PASSWORD_ADMIN})
    expect(status == 204, "administrator defined the password through the activation link")

    admin = Client(args.base, context)
    status, problem, _ = admin.request("POST", "/api/auth/login", {"email": args.admin_email, "password": PASSWORD_ADMIN}, csrf=True)
    expect(status == 400 and problem["code"] == "invalid_request" and problem["fieldErrors"][0]["field"] == "turnstileToken", "login without a Turnstile token is a validation error")
    status, payload, _ = login(admin, args.admin_email, PASSWORD_ADMIN, token)
    expect(status == 200 and payload["status"] == "mfa_enrollment_required", "administrator login with a valid Turnstile token requires MFA enrollment")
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
    status, payload, _ = login(user, user_email, PASSWORD_USER, token)
    expect(status == 200 and payload["status"] == "authenticated", "user login issued an access token")
    status, me, _ = user.request("GET", "/api/auth/me")
    expect(status == 200 and me["email"] == user_email, "/api/auth/me returns the current identity")
    old_refresh = user.cookies["__Host-identity-refresh"]
    status, _, _ = user.request("POST", "/api/auth/refresh", csrf=True, bearer=False)
    expect(status == 200 and user.cookies["__Host-identity-refresh"] != old_refresh, "refresh rotated the refresh token")

    status, wrong, _ = login(anonymous, user_email, "wrong password value", token)
    status_unknown, unknown, _ = login(anonymous, "nobody@cliente-exemplo.invalid", "wrong password value", token)
    expect(status == status_unknown == 401 and wrong["title"] == unknown["title"], "wrong password and unknown account are indistinguishable")

    status_pt, problem_pt, headers_pt = anonymous.request("POST", "/api/auth/password/forgot", {"email": ""})
    status_en, problem_en, headers_en = anonymous.request("POST", "/api/auth/password/forgot", {"email": ""}, headers={"Accept-Language": "en-US,en;q=0.9"})
    status_fr, problem_fr, headers_fr = anonymous.request("POST", "/api/auth/password/forgot", {"email": ""}, headers={"Accept-Language": "fr-FR"})
    expect(status_pt == status_en == 400 and problem_pt["code"] == problem_en["code"] == "invalid_request", "invalid request keeps the same status and code in both languages")
    expect(problem_pt["title"] != problem_en["title"] and problem_pt["fieldErrors"][0]["message"] != problem_en["fieldErrors"][0]["message"],
           f"messages differ: pt-BR '{problem_pt['title']}' / '{problem_pt['fieldErrors'][0]['message']}', en '{problem_en['title']}' / '{problem_en['fieldErrors'][0]['message']}'")
    expect(headers_pt.get("Content-Language") == "pt-BR" and headers_en.get("Content-Language") == "en", "default culture is pt-BR and Accept-Language selects en")
    expect(problem_fr["title"] == problem_pt["title"] and headers_fr.get("Content-Language") == "pt-BR", "unsupported language (fr-FR) falls back to pt-BR")

    if args.consumer:
        consumer = Client(args.consumer, None)
        consumer.access_token = user.access_token
        status, payload, _ = consumer.request("GET", "/api/orders")
        expect(status == 200 and payload["subject"] == me["id"], "sample consumer validated the JWT locally")
        status, _, _ = consumer.request("POST", "/api/payments", {})
        expect(status == 200, "sample consumer confirmed the session for a sensitive operation")
        page = urllib.request.urlopen(urllib.request.Request(args.base + "/sample/"), context=context, timeout=30)
        html = page.read().decode()
        expect(page.status == 200 and "turnstile/v0/api.js?render=explicit" in html and "frame-src https://challenges.cloudflare.com" in page.headers.get("Content-Security-Policy", ""), "sample login page with the Turnstile widget is served over HTTPS")
        status, demo, _ = Client(args.base, context).request("GET", "/sample/demo-config", bearer=False)
        expect(status == 200 and demo["turnstileSiteKey"] and demo["turnstileAction"] == "login", "sample page reads the public sitekey and action")
        via_proxy = Client(args.base, context)
        via_proxy.access_token = user.access_token
        status, payload, _ = via_proxy.request("GET", "/sample/api/orders")
        expect(status == 200 and payload["subject"] == me["id"], "sample consumer answers through the same HTTPS origin as the login page")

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
    reset_session = Client(args.base, context)
    status, payload, _ = login(reset_session, user_email, PASSWORD_RESET, token)
    expect(status == 200, "login with the new password")
    revoked_refresh = reset_session.cookies["__Host-identity-refresh"]
    status, _, _ = reset_session.request("POST", "/api/auth/logout", csrf=True, bearer=False)
    expect(status == 204 and "__Host-identity-refresh" not in reset_session.cookies, "logout cleared the refresh cookie")
    reset_session.cookies["__Host-identity-refresh"] = revoked_refresh
    status, _, _ = reset_session.request("POST", "/api/auth/refresh", csrf=True, bearer=False)
    expect(status == 401, "the refresh token of the logged-out session is refused")

    status, _, _ = anonymous.request("POST", "/api/auth/password/forgot", {"email": user_email}, headers={"Accept-Language": "en"})
    expect(status == 202, "forgot-password requested in English")
    english_token = mail_token(args.mailpit, user_email, "password reset", seen)
    status, _, _ = anonymous.request("POST", "/api/auth/password/reset", {"token": english_token, "newPassword": PASSWORD_RESET_EN})
    expect(status == 204, "the English reset e-mail (subject 'password reset') carried a working link")

    wait_for_next_step()
    admin_again = Client(args.base, context)
    status, payload, _ = login(admin_again, args.admin_email, PASSWORD_ADMIN, token)
    expect(payload["status"] == "mfa_required", "administrator login now asks for the TOTP code")
    status, _, _ = admin_again.request("POST", "/api/auth/login/mfa", {"mfaToken": payload["mfaToken"], "code": totp(secret)}, csrf=True)
    expect(status == 200, "administrator signed in with TOTP")
    if args.state_file:
        descriptor = os.open(args.state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump({"admin_email": args.admin_email, "admin_password": PASSWORD_ADMIN, "totp_secret": secret, "user_email": user_email, "user_password": PASSWORD_RESET_EN}, handle)
    print("SMOKE TEST PASSED")


if __name__ == "__main__":
    main()
