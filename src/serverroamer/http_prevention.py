"""Opt-in, loopback-only, read-only HTTP policy gateway.

Not a general reverse proxy or WAF. Never forwards client headers or bodies.
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable

_ROUTE = re.compile(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]*\Z")
MAX_RESPONSE = 1024 * 1024


@dataclass(frozen=True)
class Policy:
    routes: tuple[str, ...] = ("/",)
    requests_per_window: int = 60
    window_seconds: int = 60

    def __post_init__(self):
        if not 1 <= len(self.routes) <= 64 or any(
            not _ROUTE.fullmatch(r) or any(p in (".", "..") for p in r.split("/"))
            for r in self.routes
        ):
            raise ValueError("Explicit simple routes required")
        if not 1 <= self.requests_per_window <= 10000 or not 1 <= self.window_seconds <= 3600:
            raise ValueError("Invalid request budget")


class Gate:
    def __init__(self, policy: Policy, clock: Callable[[], float] = time.monotonic):
        self.policy = policy
        self.clock = clock
        self.start = clock()
        self.used = 0

    def decide(self, method: str, target: str, lengths: list[str], transfer: bool):
        if transfer or len(lengths) > 1 or (lengths and lengths[0] != "0"):
            return 400, "request_body_not_supported"
        if method != "GET":
            return 405, "method_not_allowed"
        if target not in self.policy.routes:
            return 403, "route_not_allowed"
        now = self.clock()
        if now - self.start >= self.policy.window_seconds:
            self.start, self.used = now, 0
        if self.used >= self.policy.requests_per_window:
            return 429, "request_budget_exhausted"
        self.used += 1
        return 200, "allowed"


class Gateway(HTTPServer):
    def __init__(self, port: int, upstream_port: int, policy: Policy, emit=print):
        if not 0 <= port <= 65535 or not 1 <= upstream_port <= 65535 or port == upstream_port:
            raise ValueError("Invalid or overlapping ports")
        self.upstream_port = upstream_port
        self.gate = Gate(policy)
        self.emit = emit
        super().__init__(("127.0.0.1", port), Handler)
        if self.server_port == upstream_port:
            self.server_close()
            raise ValueError("Overlapping ports")

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(2)
        return sock, addr


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *_args):
        pass

    def handle_expect_100(self):
        self.send_error(417)
        return False

    def _reply(self, code, body, content_type="text/plain; charset=utf-8"):
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self):
        # Use original target because BaseHTTPRequestHandler normalizes //.
        parts = self.requestline.split()
        target = parts[1] if len(parts) == 3 else ""
        code, reason = self.server.gate.decide(
            self.command, target, self.headers.get_all("Content-Length", []),
            bool(self.headers.get_all("Transfer-Encoding", [])),
        )
        if self.headers.get_all("Expect", []):
            code, reason = 417, "expectation_not_supported"
        self.server.emit(json.dumps({"event": "http_policy_decision", "decision": "allow" if code == 200 else "deny", "reason": reason, "policy_status": code}))
        if code != 200:
            self._reply(code, b"Request denied by policy\n")
            return
        upstream = http.client.HTTPConnection("127.0.0.1", self.server.upstream_port, timeout=2)
        try:
            upstream.request("GET", target, headers={"Connection": "close", "Accept-Encoding": "identity"})
            result = upstream.getresponse()
            body = result.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE or result.status != 200:
                raise ValueError("Unsupported backend response")
            # Read-only plain-text representation; no upstream cookies,
            # redirects, content encoding or executable HTML forwarded.
        except (OSError, http.client.HTTPException, ValueError):
            self._reply(502, b"Backend unavailable\n")
        else:
            self._reply(200, body)
        finally:
            upstream.close()

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_CONNECT = do_TRACE = _handle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8088)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--route", action="append", default=[])
    parser.add_argument("--requests-per-minute", type=int, default=60)
    args = parser.parse_args()
    policy = Policy(tuple(args.route or ["/"]), args.requests_per_minute)
    with Gateway(args.port, args.upstream_port, policy, emit=lambda line: print(line, flush=True)) as gateway:
        print(f"Loopback policy gateway listening on 127.0.0.1:{gateway.server_port}", flush=True)
        try:
            gateway.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
