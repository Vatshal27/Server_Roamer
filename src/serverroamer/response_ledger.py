from __future__ import annotations

import os
import stat
from contextlib import closing
import re
import sqlite3
import time

from pathlib import Path

LEDGER_PATH = Path(
    "/var/lib/serverroamer-response/ledger.sqlite3"
)

MAX_RECORDS = 100000


class ResponseLedger:

    def __init__(self, path=LEDGER_PATH):
        self.path = Path(path)

    def reserve(self, fingerprints, *, retention_seconds=86400):
        fingerprints = tuple(fingerprints)

        if not 1 <= len(fingerprints) <= 10000:
            raise ValueError("Invalid evidence count")

        if len(set(fingerprints)) != len(fingerprints):
            raise ValueError("Duplicate evidence")

        if any(
            not isinstance(item, str)
            or not re.fullmatch(r"[a-f0-9]{64}", item)
            for item in fingerprints
        ):
            raise ValueError("Invalid evidence fingerprint")

        if not 86400 <= retention_seconds <= 604800:
            raise ValueError("Invalid retention period")

        parent = self.path.parent.lstat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid() or parent.st_mode & 0o077:
            raise PermissionError("Ledger directory must be private and owned by the broker")
        for path in (self.path, Path(str(self.path) + "-journal"), Path(str(self.path) + "-wal"), Path(str(self.path) + "-shm")):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise PermissionError("Unsafe ledger file")
        now = int(time.time())

        with closing(sqlite3.connect(self.path, timeout=2)) as db:
            os.chmod(self.path, 0o600)
            db.execute("""
                CREATE TABLE IF NOT EXISTS consumed (
                    fingerprint TEXT PRIMARY KEY,
                    expires INTEGER NOT NULL
                )
            """)

            db.execute("BEGIN IMMEDIATE")

            db.execute(
                "DELETE FROM consumed WHERE expires <= ?",
                (now,),
            )

            for fingerprint in fingerprints:
                existing = db.execute(
                    "SELECT 1 FROM consumed WHERE fingerprint = ?",
                    (fingerprint,),
                ).fetchone()

                if existing:
                    db.rollback()
                    return False

            count = db.execute(
                "SELECT COUNT(*) FROM consumed"
            ).fetchone()[0]

            if count + len(fingerprints) > MAX_RECORDS:
                raise RuntimeError("Response ledger capacity reached")

            db.executemany(
                "INSERT INTO consumed VALUES (?, ?)",
                [
                    (fingerprint, now + retention_seconds)
                    for fingerprint in fingerprints
                ],
            )

            db.commit()
            return True


def append_response_audit(plan):
    import json
    from datetime import datetime, timezone
    directory = LEDGER_PATH.parent
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise PermissionError('Unsafe broker audit directory')
    fd = os.open(directory / 'actions.jsonl', os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, 'a') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise PermissionError('Unsafe broker audit file')
        handle.write(json.dumps({'timestamp': datetime.now(timezone.utc).isoformat(), 'plan': plan}, allow_nan=False) + '\n')
        handle.flush()
        os.fsync(handle.fileno())
