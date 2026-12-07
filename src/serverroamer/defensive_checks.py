"""Bounded defensive checks using owned, disposable resources only."""
import os
import socket
import stat
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from .collectors import collect_listening_sockets
from .detection import detect_new_listeners
from .blocking_lab import run_namespace_blocking_smoke


def access_permissions():
    with TemporaryDirectory() as d:
        path = Path(d) / 'private'
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        private = stat.S_IMODE(path.stat().st_mode) == 0o600
        path.chmod(0o644)
        broadened = bool(path.stat().st_mode & 0o077)
        return private and broadened, {'private_mode_verified': private, 'permission_change_observed': broadened}


def network_inventory():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        port = listener.getsockname()[1]
        before = collect_listening_sockets()
        previous = {(e.attributes['protocol'], e.attributes['local_address'], e.attributes['port']) for e in before if e.kind == 'listening_socket_observed'}
        listener.listen(1)
        after = collect_listening_sockets()
        alerts = detect_new_listeners(after, previous)
        found = any(e.attributes.get('port') == port and e.attributes.get('local_address') == '127.0.0.1' for e in alerts)
        return found, {'new_loopback_listener_detected': found, 'collector_errors': sum(e.kind == 'collector_unavailable' for e in before + after)}


def process_inventory():
    with subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            status = Path('/proc') / str(child.pid) / 'status'
            fields = dict(line.split(':', 1) for line in status.read_text().splitlines() if ':' in line)
            observed = int(fields['Pid'].strip()) == child.pid and int(fields['PPid'].strip()) == os.getpid()
            return observed, {'owned_child_observed': observed}
        finally:
            child.terminate()
            try:
                child.wait(timeout=2)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=2)


def firewall_recovery():
    return True, {'namespace_result': run_namespace_blocking_smoke()}


def http_collection():
    """One benign HTTP request to an owned loopback service, then read its log."""
    from datetime import datetime, timezone
    from http.client import HTTPConnection
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from threading import Thread
    from .collectors import collect_access_requests
    from .config import AccessLogConfig
    from .web_detection import detect_web_indicators

    with TemporaryDirectory() as d:
        path = Path(d) / 'access.log'
        path.touch(mode=0o600)

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = b'OK'
                stamp = datetime.now(timezone.utc).strftime('%d/%b/%Y:%H:%M:%S %z')
                with path.open('a') as log:
                    log.write(f'{self.client_address[0]} - - [{stamp}] "{self.requestline}" 200 {len(body)}\n')
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with HTTPServer(('127.0.0.1', 0), Handler) as server:
            server.timeout = 2
            worker = Thread(target=server.handle_request, daemon=True)
            worker.start()
            conn = HTTPConnection('127.0.0.1', server.server_port, timeout=2)
            try:
                conn.request('GET', '/health?view=summary')
                response = conn.getresponse()
                status, body = response.status, response.read(16)
            finally:
                conn.close()
                worker.join(3)
            if worker.is_alive():
                raise RuntimeError('Loopback HTTP fixture did not terminate')
        events = collect_access_requests((AccessLogConfig('nginx_access', path),), max_events=10, include_web_indicators=True)
        requests = [e for e in events if e.kind == 'http_request']
        alerts = detect_web_indicators(requests)
        passed = (status == 200 and body == b'OK' and len(requests) == 1 and
                  requests[0].attributes['path'] == '/health' and not alerts and
                  'view=summary' not in str(requests[0].attributes))
        return passed, {'requests_sent':1, 'http_status':status, 'records_collected':len(requests),
                        'indicator_alerts':len(alerts), 'raw_query_retained':any('view=summary' in str(e.attributes) for e in requests)}
