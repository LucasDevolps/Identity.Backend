#!/usr/bin/env python3
import argparse
import concurrent.futures
import json
import os
import ssl
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from smoke_test import Client, expect, login  # noqa: E402

DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX"
UNKNOWN_EMAIL = "nobody@cliente-exemplo.invalid"
WRONG_PASSWORD = "wrong password value"
ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))


def compose(*args, env=None, check=True):
    result = subprocess.run(["docker", "compose", *args], cwd=ROOT, text=True, capture_output=True, env={**os.environ, **(env or {})})
    if check and result.returncode != 0:
        print(result.stdout + result.stderr)
        expect(False, f"docker compose {' '.join(args)}")
    return result


def wait_healthy(service):
    result = subprocess.run(["bash", "deploy/scripts/wait-healthy.sh", service, "240"], cwd=ROOT, text=True, capture_output=True)
    expect(result.returncode == 0, f"{service} is healthy")


def recreate_api(env):
    compose("up", "-d", "--no-deps", "--force-recreate", "identity-api", env=env)
    wait_healthy("identity-api")


def wait_for_fresh_window(seconds):
    print(f"...  waiting {seconds}s for a fresh login window")
    time.sleep(seconds)


def logs_since(since, *services):
    return compose("logs", "--no-color", "--since", since, *services).stdout


def write_secret(name, value):
    path = os.path.join(ROOT, "secrets", name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(value)
    os.chmod(path, 0o644)
    return f"./secrets/{name}"


def replicas_share_the_limit(args, context, limit, window):
    wait_for_fresh_window(window + 1)
    statuses = [login(Client(args.replica1 if i % 2 == 0 else args.replica2, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN)[0] for i in range(limit)]
    expect(statuses == [401] * limit, f"{limit} logins alternating between replica 1 ({args.replica1}) and replica 2 ({args.replica2}) reached the credential check")
    status, problem, headers = login(Client(args.replica1, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN)
    retry_after = int(headers.get("Retry-After", "0"))
    expect(status == 429 and problem["code"] == "rate_limited" and 1 <= retry_after <= window, f"request {limit + 1} on replica 1 got 429 rate_limited with Retry-After: {retry_after}")
    status, _, headers = login(Client(args.replica2, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN)
    expect(status == 429 and headers.get("Retry-After"), "replica 2 enforces the same counter (429 with Retry-After)")
    for spoof in ({"X-Forwarded-For": "203.0.113.77"}, {"X-Forwarded-For": "203.0.113.78, 198.51.100.9", "X-Real-IP": "203.0.113.79", "Forwarded": "for=203.0.113.80"}):
        status, _, _ = login(Client(args.replica2, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN, headers=spoof)
        expect(status == 429, f"spoofed client address headers do not open a new partition ({', '.join(spoof)})")
    _, _, headers = login(Client(args.replica1, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN)
    wait = int(headers.get("Retry-After", "1")) + 1
    print(f"...  waiting {wait}s (Retry-After + 1)")
    time.sleep(wait)
    status, _, _ = login(Client(args.replica2, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN)
    expect(status == 401, "the partition is released after the window")


def concurrent_requests_respect_the_limit(args, context, limit, window, total):
    wait_for_fresh_window(window + 1)

    def attempt(index):
        return login(Client(args.replica1 if index % 2 == 0 else args.replica2, context), UNKNOWN_EMAIL, WRONG_PASSWORD, DUMMY_TOKEN)[0]

    with concurrent.futures.ThreadPoolExecutor(max_workers=total) as pool:
        statuses = list(pool.map(attempt, range(total)))
    expect(statuses.count(401) == limit and statuses.count(429) == total - limit, f"{total} concurrent logins over both replicas: {statuses.count(401)} allowed, {statuses.count(429)} limited")


def redis_outage(args, context, state, window):
    wait_for_fresh_window(window + 1)
    user = Client(args.base, context)
    status, _, _ = login(user, state["user_email"], state["user_password"], DUMMY_TOKEN)
    expect(status == 200, "user signed in before stopping Redis")
    compose("stop", "redis")
    try:
        status, problem, headers = login(Client(args.base, context), state["user_email"], state["user_password"], DUMMY_TOKEN)
        expect(status == 503 and problem["code"] == "rate_limit_unavailable" and headers.get("Retry-After") == "30", f"login answers 503 rate_limit_unavailable with Retry-After: 30 ('{problem['title']}')")
        status, problem_en, _ = login(Client(args.base, context), state["user_email"], state["user_password"], DUMMY_TOKEN, headers={"Accept-Language": "en"})
        expect(status == 503 and problem_en["title"] != problem["title"], f"the 503 message is localized ('{problem_en['title']}')")
        status, _, _ = user.request("POST", "/api/auth/refresh", csrf=True, bearer=False)
        expect(status == 200, "refresh keeps working (refresh policy fails open)")
        status, _, _ = user.request("GET", "/api/auth/me")
        expect(status == 200, "/api/auth/me keeps working (no rate limit)")
        status, problem, _ = Client(args.base, context).request("POST", "/api/auth/password/forgot", {"email": state["user_email"]})
        expect(status == 503 and problem["code"] == "rate_limit_unavailable", "forgot-password fails closed while Redis is down")
        ready = Client(args.base, context)
        ready_status, _, _ = ready.request("GET", "/health/ready", bearer=False)
        expect(ready_status == 200, "readiness stays 200 (Degraded) so the API keeps serving the routes that do not depend on Redis")
    finally:
        compose("start", "redis")
    wait_healthy("redis")
    deadline = time.time() + 60
    status = None
    while time.time() < deadline:
        status, _, _ = login(Client(args.base, context), state["user_email"], state["user_password"], DUMMY_TOKEN)
        if status == 200:
            break
        time.sleep(2)
    expect(status == 200, "login recovers after Redis comes back")


def turnstile_with_real_siteverify(args, context, state):
    for name, secret, reason in (
        ("turnstile-test-always-fails", "2x0000000000000000000000000000000AA", "invalid-input-response"),
        ("turnstile-test-already-spent", "3x0000000000000000000000000000000AA", "timeout-or-duplicate"),
    ):
        since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        recreate_api({"TURNSTILE_SECRET_KEY_FILE": write_secret(name, secret)})
        status, problem, _ = login(Client(args.replica1, context), state["user_email"], state["user_password"], DUMMY_TOKEN)
        expect(status == 400 and problem["code"] == "turnstile_failed", f"real Siteverify with test secret {secret[:2]}... rejects the challenge (400 turnstile_failed)")
        expect(f"({reason})" in logs_since(since, "identity-api"), f"the log records the Siteverify reason {reason}")

    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    recreate_api({"TURNSTILE_SITEVERIFY_URL": "https://10.255.255.1/turnstile/v0/siteverify", "TURNSTILE_TIMEOUT_SECONDS": "2"})
    started = time.time()
    status, problem, _ = login(Client(args.replica1, context), state["user_email"], state["user_password"], DUMMY_TOKEN)
    elapsed = time.time() - started
    expect(status == 503 and problem["code"] == "turnstile_unavailable" and elapsed < 8, f"unreachable Siteverify keeps the login blocked with 503 turnstile_unavailable after {elapsed:.1f}s")
    expect("(timeout)" in logs_since(since, "identity-api"), "the log records the provider timeout")

    recreate_api({})
    status, _, _ = login(Client(args.replica1, context), state["user_email"], state["user_password"], DUMMY_TOKEN)
    expect(status == 200, "login works again with the regular configuration")


def no_secrets_in_logs(state):
    logs = compose("logs", "--no-color", "identity-api", "identity-api-2", check=False).stdout
    secret = open(os.path.join(ROOT, "secrets", "turnstile-secret-key"), encoding="utf-8").read().strip()
    leaked = [value for value in (secret, DUMMY_TOKEN, state["user_password"], state["admin_password"], "2x0000000000000000000000000000000AA", "3x0000000000000000000000000000000AA") if value in logs]
    expect(not leaked and len(logs) > 0, "API logs contain neither the Turnstile secrets, the token nor passwords")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="https://localhost:8443")
    parser.add_argument("--replica1", default="https://localhost:8444")
    parser.add_argument("--replica2", default="https://localhost:8445")
    parser.add_argument("--cafile", required=True)
    parser.add_argument("--state-file", required=True)
    parser.add_argument("--login-limit", type=int, default=10)
    parser.add_argument("--login-window", type=int, default=60)
    parser.add_argument("--concurrent", type=int, default=30)
    args = parser.parse_args()
    context = ssl.create_default_context(cafile=args.cafile)
    state = json.load(open(args.state_file, encoding="utf-8"))

    replicas_share_the_limit(args, context, args.login_limit, args.login_window)
    concurrent_requests_respect_the_limit(args, context, args.login_limit, args.login_window, args.concurrent)
    redis_outage(args, context, state, args.login_window)
    turnstile_with_real_siteverify(args, context, state)
    no_secrets_in_logs(state)
    print("RESILIENCE TEST PASSED")


if __name__ == "__main__":
    main()
