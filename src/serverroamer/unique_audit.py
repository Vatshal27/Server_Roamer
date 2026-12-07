from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat

from pathlib import Path


GENESIS = "0" * 64


def canonical(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def digest(data):
    return hashlib.sha256(
        canonical(data).encode("utf-8")
    ).hexdigest()


def event_key(event):
    attributes = event.get("attributes", {})
    fingerprint = attributes.get("fingerprint")

    if isinstance(fingerprint, str) and fingerprint:
        identity = {
            "source": event["source"],
            "kind": event["kind"],
            "fingerprint": fingerprint,
        }
    else:
        identity = {
            "source": event["source"],
            "kind": event["kind"],
            "severity": event["severity"],
            "message": event["message"],
            "attributes": attributes,
        }

    return digest(identity)


class UniqueAudit:

    def __init__(self, path):
        self.path = Path(path)

    def append(self, events):
        fd = os.open(
            self.path,
            os.O_RDWR
            | os.O_CREAT
            | os.O_NOFOLLOW
            | os.O_NONBLOCK,
            0o600,
        )

        with os.fdopen(fd, "r+", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())

            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or info.st_nlink != 1
            ):
                raise PermissionError("Unsafe unique audit file")

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)

            seen = set()
            previous = GENESIS
            sequence = 0

            for line in handle:
                record = json.loads(line)
                integrity = record.pop("integrity")
                sequence += 1

                expected = digest({
                    "sequence": sequence,
                    "previous": previous,
                    "record": record,
                })

                if integrity != {
                    "sequence": sequence,
                    "previous": previous,
                    "hash": expected,
                }:
                    raise RuntimeError(
                        "Unique audit integrity verification failed"
                    )

                key = event_key(record)

                if key in seen:
                    raise RuntimeError(
                        "Duplicate found in unique audit"
                    )

                seen.add(key)
                previous = expected

            handle.seek(0, os.SEEK_END)

            added = 0
            skipped = 0

            for event in events:
                record = (
                    event.to_dict()
                    if hasattr(event, "to_dict")
                    else dict(event)
                )

                record.pop("integrity", None)
                key = event_key(record)

                if key in seen:
                    skipped += 1
                    continue

                sequence += 1

                current = digest({
                    "sequence": sequence,
                    "previous": previous,
                    "record": record,
                })

                record["integrity"] = {
                    "sequence": sequence,
                    "previous": previous,
                    "hash": current,
                }

                handle.write(canonical(record) + "\n")

                seen.add(key)
                previous = current
                added += 1

            handle.flush()
            os.fsync(handle.fileno())

            return {
                "added": added,
                "duplicates_skipped": skipped,
                "total_unique": len(seen),
            }
