import subprocess
import sys
import time
import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

BASE = "https://localhost:8443"
CA = str(Path.home() / "serverroamer-demo-ca.crt")
PYTHON = sys.executable

passed = 0
failed = 0


def heading(title):
    print("\n" + "=" * 70, flush=True)
    print(title, flush=True)
    print("=" * 70, flush=True)


def run(cmd):
    return subprocess.run(cmd).returncode


def result(success):
    global passed, failed

    if success:
        passed += 1
        print("RESULT: PASS", flush=True)
    else:
        failed += 1
        print("RESULT: FAIL", flush=True)


def request(method, path, body=None, content_type="application/json"):
    cmd = [
        "curl",
        "--cacert", CA,
        "--max-time", "10",
        "-sS",
        "-o", "/dev/null",
        "-w", "%{http_code}",
        "-X", method,
        BASE + path
    ]

    if body is not None:
        cmd += [
            "-H", f"Content-Type: {content_type}",
            "--data-binary", body
        ]

    response = subprocess.run(
        cmd,
        capture_output=True,
        text=True
    )

    if response.returncode != 0:
        print(response.stderr)
        return 0

    return int(response.stdout.strip())


def http_test(title, method, path, expected, body=None,
              content_type="application/json"):

    heading(title)

    print("Method:", method)
    print("Path:", path)
    print("Expected HTTP status:", expected)

    actual = request(method, path, body, content_type)

    print("Actual HTTP status:", actual)
    result(actual == expected)

    time.sleep(2)


heading("TEST 1: SERVERROAMER SERVICE STATUS")

run([
    "systemctl", "list-units",
    "serverroamer*", "--all", "--no-pager"
])


http_test(
    "TEST 2: Legitimate Health Request",
    "GET", "/health", 200
)


http_test(
    "TEST 3: Legitimate Application Request",
    "POST", "/api/echo", 200,
    '{"test":"Hello ServerRoamer"}'
)


http_test(
    "TEST 4: Unauthorized Route",
    "GET", "/not-a-route", 403
)


http_test(
    "TEST 5: Disallowed HTTP Method",
    "POST", "/health", 405
)


http_test(
    "TEST 6: Invalid Data Type",
    "POST", "/api/echo", 400,
    '{"test":123}'
)


http_test(
    "TEST 7: Missing Required Field",
    "POST", "/api/echo", 400,
    '{}'
)


http_test(
    "TEST 8: Unexpected JSON Field",
    "POST", "/api/echo", 400,
    '{"test":"hello","extra":"value"}'
)


http_test(
    "TEST 9: Malformed JSON",
    "POST", "/api/echo", 400,
    '{"test":'
)


http_test(
    "TEST 10: Duplicate JSON Fields",
    "POST", "/api/echo", 400,
    '{"test":"first","test":"second"}'
)


http_test(
    "TEST 11: Unsupported Content Type",
    "POST", "/api/echo", 415,
    "hello",
    "text/plain"
)


http_test(
    "TEST 12: Valid PATCH Request",
    "PATCH", "/api/echo", 200,
    '{"test":"updated"}'
)


http_test(
    "TEST 13: Oversized Request",
    "POST", "/api/echo", 413,
    json.dumps({"test": "A" * 70000})
)


heading("TEST 14: HTTP Rate Limiting")

with ThreadPoolExecutor(max_workers=20) as executor:
    statuses = list(
        executor.map(
            lambda _: request("GET", "/health"),
            range(20)
        )
    )

print("HTTP responses:", statuses)
print("Accepted requests:", statuses.count(200))
print("Rate-limited requests:", statuses.count(429))

result(429 in statuses)


heading("TEST 15: Automatic Rate Limit Recovery")

time.sleep(5)

status = request("GET", "/health")

print("HTTP response after recovery:", status)

result(status == 200)


heading("TEST 16: New Listening Port Detection")

server = subprocess.Popen([
    PYTHON, "-m", "http.server", "9090",
    "--bind", "127.0.0.1",
    "--directory", "/tmp"
])

try:
    print("Temporary local server started.")
    print("Observe the ServerRoamer monitoring terminal.")
    print("Waiting 30 seconds...", flush=True)

    time.sleep(30)

finally:
    server.terminate()
    server.wait()

print("Temporary server stopped.")
print("Review the observer logs to confirm detection.")


heading("TEST 17: Recent Security Monitoring Events")

run([
    "sudo", "journalctl",
    "-u", "serverroamer.service",
    "-n", "15",
    "--no-pager",
    "-o", "cat"
])


heading("TEST 18: Recent Gateway Security Events")

run([
    "sudo", "tail", "-n", "25",
    "/var/log/serverroamer-gateway/access.jsonl"
])


heading("TEST 19: Audit Integrity Verification")

audit = subprocess.run([
    "sudo", "-u", "serverroamer",
    "env", "PYTHONPATH=/opt/serverroamer/src",
    "python3", "-m", "serverroamer.cli",
    "--config", "/etc/serverroamer/config.json",
    "--verify-audit"
], capture_output=True, text=True)

print(audit.stdout)
print(audit.stderr)

try:
    result(
        audit.returncode == 0
        and json.loads(audit.stdout).get("valid") is True
    )
except ValueError:
    result(False)


heading("TEST 20: Unique Security Audit")

run([
    "sudo", "tail", "-n", "10",
    "/var/lib/serverroamer/audit_unique.jsonl"
])


heading("TEST 21: Resource Consumption")

run([
    "systemctl", "show",
    "serverroamer.service",
    "serverroamer-gateway.service",
    "serverroamer-local-backend.service",
    "-p", "MemoryCurrent",
    "-p", "MemoryPeak",
    "-p", "CPUUsageNSec"
])


heading("TEST 22: Isolated Docker Firewall Enforcement")

result(
    run([
        PYTHON, "-m",
        "serverroamer.blocking_docker_lab"
    ]) == 0
)


heading("TEST 23: Temporary Firewall Blocking and Recovery")

result(
    run([
        PYTHON, "-m",
        "serverroamer.blocking_lab"
    ]) == 0
)


heading("TEST 24: Automated Regression Tests")

if Path("tests").is_dir():
    result(
        run([
            PYTHON, "-m", "unittest",
            "discover", "-s", "tests", "-v"
        ]) == 0
    )
else:
    print("SKIPPED: Tests directory unavailable.")


heading("FINAL SERVERROAMER DEMONSTRATION RESULTS")

print("Automatically evaluated checks:", passed + failed)
print("Passed:", passed)
print("Failed:", failed)

if passed + failed:
    print(
        "Pass rate:",
        round(passed / (passed + failed) * 100, 2),
        "%"
    )

print("Review informational monitoring outputs separately.")
print("Demonstration completed.")