from __future__ import annotations

import os
import stat
from pathlib import Path

MAX_LOG_BYTES = 2 * 1024 * 1024
TRUSTED_AUTH_LOG = Path("/var/log/auth.log")


def read_trusted_auth_log():
    fd = os.open(
        TRUSTED_AUTH_LOG,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )

    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise PermissionError("Invalid authentication log")

        if info.st_mode & 0o022:
            raise PermissionError("Writable authentication log")

        if info.st_nlink != 1:
            raise PermissionError("Unexpected log hard links")

        import pwd

        trusted_owners = {0, pwd.getpwnam("syslog").pw_uid}

        if info.st_uid not in trusted_owners:
            raise PermissionError("Untrusted log owner")

        offset = max(0, info.st_size - MAX_LOG_BYTES)
        handle.seek(offset)
        data = handle.read(MAX_LOG_BYTES)

        if offset:
            data = data.partition(b"\n")[2]

        if not data.endswith(b"\n"):
            data = data.rpartition(b"\n")[0]

        return data.decode("utf-8", errors="strict").splitlines()


def journal_fingerprints(rows, address, *, now, window_seconds):
    """Accept only kernel-attributed root OpenSSH records in the current window."""
    import hashlib
    import ipaddress
    import re

    target = ipaddress.ip_address(address)
    found = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get('_UID') != '0' or row.get('_EXE') not in (
            '/usr/sbin/sshd', '/usr/lib/openssh/sshd-session',
        ) or row.get('_SYSTEMD_UNIT') != 'ssh.service':
            continue
        message = row.get('MESSAGE')
        cursor = row.get('__CURSOR')
        stamp = row.get('__REALTIME_TIMESTAMP')
        if not all(isinstance(x, str) for x in (message, cursor, stamp)):
            continue
        match = re.fullmatch(r'Failed (?:password|publickey) for (?:invalid user )?[^\s]+ from ([0-9a-fA-F:.]+) port [0-9]+ ssh2(?:[: ].*)?', message)
        if not match or not cursor or not stamp.isdecimal():
            continue
        try:
            peer = ipaddress.ip_address(match.group(1))
            age = now - int(stamp) / 1_000_000
        except (ValueError, OverflowError):
            continue
        if peer == target and 0 <= age <= window_seconds:
            found.add(hashlib.sha256(cursor.encode()).hexdigest())
    return sorted(found)


def verify_and_reserve(plan, config):
    import json
    import subprocess
    import time
    from .response_ledger import ResponseLedger

    window = config.auth_failures.window_seconds
    result = subprocess.run([
        '/usr/bin/journalctl', '--no-pager', '--output=json', '--quiet',
        '--since', f'-{window} seconds', '-n', '10001',
        '_SYSTEMD_UNIT=ssh.service', '_UID=0',
    ], capture_output=True, text=True, timeout=5, check=False)
    if result.returncode or len(result.stdout) > 16 * 1024 * 1024:
        raise PermissionError('Trusted journal unavailable')
    rows = [json.loads(line) for line in result.stdout.splitlines()]
    if len(rows) > 10000:
        raise PermissionError('Trusted journal coverage limit reached')
    now = time.time()
    minimum = max(config.auth_failures.count, config.response.minimum_auth_failures)
    fingerprints = []
    for item in plan:
        verified = journal_fingerprints(rows, item.address, now=now, window_seconds=window)
        if len(verified) < max(minimum, item.evidence_count):
            raise PermissionError('Independent SSH evidence insufficient')
        fingerprints.extend(verified)
    if not ResponseLedger().reserve(fingerprints):
        raise PermissionError('Previously consumed SSH evidence')
