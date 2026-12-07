"""Independent live HTTP policy validation on owned disposable loopback servers."""
from __future__ import annotations

import argparse
import http.client
import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import NamedTemporaryFile
import os

from .http_prevention import Gate, Gateway, Policy


@contextmanager
def running(server):
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    worker.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        worker.join(3)


def request(port, method, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        started = time.monotonic()
        conn.request(method, path)
        response = conn.getresponse()
        response.read()
        return response.status, round((time.monotonic() - started) * 1000, 3)
    finally:
        conn.close()


def evaluate():
    visits = []
    decisions = []
    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            visits.append((self.command, self.path))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"OK")
        do_POST = do_GET

    policy = Policy(("/", "/health"), 2, 1)
    cases = [("normal_home", "GET", "/", False),
             ("normal_health", "GET", "/health", False),
             ("budget_exceeded", "GET", "/", True),
             ("unapproved_route", "GET", "/other", True),
             ("unapproved_query", "GET", "/?view=summary", True),
             ("unapproved_method", "POST", "/", True)]
    rows = []
    with running(HTTPServer(("127.0.0.1", 0), Fixture)) as backend:
        observer = Gate(policy)
        with running(Gateway(0, backend.server_port, policy, emit=decisions.append)) as gateway:
            for name, method, path, denied in cases:
                decision, _ = observer.decide(method, path, ["0"] if method == "POST" else [], False)
                baseline_status, baseline_ms = request(backend.server_port, method, path)
                before = len(visits)
                status, latency = request(gateway.server_port, method, path)
                reached = len(visits) > before
                observed = json.loads(decisions[-1])
                rows.append({"case": name, "expected_denial": denied,
                             "observer_detected": decision != 200, "observer_only_http_status": baseline_status,
                             "enforced_http_status": status, "backend_reached_under_enforcement": reached,
                             "policy_decision": observed["reason"], "baseline_ms": baseline_ms, "gateway_ms": latency,
                             "pass": baseline_status == 200 and (decision != 200) == denied and ((status == 200 and reached) if not denied else (status in (403, 405, 429) and not reached))})
            time.sleep(1.05)
            before = len(visits)
            status, latency = request(gateway.server_port, "GET", "/")
            recovery = status == 200 and len(visits) == before + 1
    positives = [r for r in rows if r["expected_denial"]]
    negatives = [r for r in rows if not r["expected_denial"]]
    return {"scope": "live_benign_policy_violation_validation_only", "live_exploits_executed": 0,
            "model_generated_commands_executed": 0, "cases": rows,
            "policy_violation_detection_rate": sum(r["observer_detected"] for r in positives)/len(positives),
            "policy_violation_prevention_rate": sum(not r["backend_reached_under_enforcement"] and r["enforced_http_status"] in (403,405,429) for r in positives)/len(positives),
            "benign_control_false_denial_rate": sum(r["enforced_http_status"] != 200 for r in negatives)/len(negatives),
            "request_budget_recovery": recovery, "attack_prevention_rate": None,
            "passed": all(r["pass"] for r in rows) and recovery}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()
    report = evaluate()
    output = Path(args.report)
    output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile("w", dir=output.parent, delete=False) as stream:
        tmp = Path(stream.name)
        json.dump(report, stream, indent=2)
        stream.write("\n")
    try:
        os.replace(tmp, output)
    finally:
        tmp.unlink(missing_ok=True)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
