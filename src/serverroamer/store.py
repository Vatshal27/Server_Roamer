"""Minimal local state and audit persistence with restrictive permissions."""
from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import stat
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import SecurityEvent

_PROCESS_LOCKS: dict[str, threading.Lock] = {}
_PROCESS_LOCKS_GUARD = threading.Lock()
_AUDIT_GENESIS = "0" * 64


def _process_lock(path: Path) -> threading.Lock:
    key = str(path.absolute())
    with _PROCESS_LOCKS_GUARD:
        return _PROCESS_LOCKS.setdefault(key, threading.Lock())


class Store:
    def __init__(self, state_path: Path, audit_path: Path, max_audit_bytes: int = 2_000_000, audit_retention_policy: str = "sealed_archive_cap", *, acknowledge_audit_data_loss: bool = False):
        if isinstance(max_audit_bytes, bool) or not isinstance(max_audit_bytes, int) or not 1 <= max_audit_bytes <= 100_000_000:
            raise ValueError("max_audit_bytes must be an integer from 1 through 100,000,000.")
        if audit_retention_policy not in {"sealed_archive_cap", "rolling_delete_oldest"}:
            raise ValueError("Unsupported audit retention policy.")
        if not isinstance(acknowledge_audit_data_loss, bool):
            raise ValueError("acknowledge_audit_data_loss must be boolean.")
        if audit_retention_policy == "rolling_delete_oldest" and not acknowledge_audit_data_loss:
            raise ValueError("rolling_delete_oldest requires explicit audit data-loss acknowledgement.")
        self.state_path = state_path
        self.audit_path = audit_path
        self.max_audit_bytes = max_audit_bytes
        self.audit_retention_policy = audit_retention_policy
        self.acknowledge_audit_data_loss = acknowledge_audit_data_loss

    def _append_with_rolling_retention_locked(self, *, events: list[SecurityEvent], current_hash: str, current_sequence: int, max_bytes: int) -> int:
        """Retain newest records and explicitly mark the chain break caused by eviction."""
        # The active file can predate a cap increase. Re-verify it against its checkpoint
        # using its actual size before any prune; otherwise a valid larger chain is rejected.
        try:
            fd = os.open(self.audit_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            old_records: list[dict[str, Any]] = []
            if current_hash != _AUDIT_GENESIS or current_sequence != 0:
                raise OSError("Audit file is missing but its checkpoint is not empty; refusing rolling rewrite.") from None
        else:
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise OSError("Existing audit is unsafe; refusing rolling rewrite.")
                existing = handle.read(max_bytes + 1)
            if len(existing) > max_bytes:
                raise OSError("Existing audit exceeds size cap; refusing rolling rewrite.")
            if existing and not existing.endswith(b"\n"):
                raise OSError("Existing audit ends with a partial record; refusing rolling rewrite.")
            old_records = []
            try:
                prior_hash = _AUDIT_GENESIS
                prior_sequence = 0
                for raw_line in existing.splitlines():
                    if not raw_line or len(raw_line) > 65_536:
                        raise OSError("Existing audit record is malformed; refusing rolling rewrite.")
                    record = json.loads(raw_line)
                    if not isinstance(record, dict):
                        raise OSError("Existing audit record is malformed; refusing rolling rewrite.")
                    integrity = record.get("integrity")
                    if not isinstance(integrity, dict) or integrity.get("previous") != prior_hash or integrity.get("sequence") != prior_sequence + 1:
                        raise OSError("Existing audit chain is invalid; refusing rolling rewrite.")
                    digest = integrity.get("hash")
                    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                        raise OSError("Existing audit chain is invalid; refusing rolling rewrite.")
                    canonical_record = dict(record)
                    canonical_record["integrity"] = {"sequence": prior_sequence + 1, "previous": prior_hash}
                    expected = hashlib.sha256(json.dumps(canonical_record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()
                    if digest != expected:
                        raise OSError("Existing audit chain is invalid; refusing rolling rewrite.")
                    prior_hash = digest
                    prior_sequence += 1
                    record.pop("integrity", None)
                    old_records.append(record)
                if existing and (prior_hash != current_hash or prior_sequence != current_sequence):
                    raise OSError("Existing audit checkpoint does not match; refusing rolling rewrite.")
            except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
                raise OSError("Existing audit record is malformed; refusing rolling rewrite.") from exc
        prior_marker = next((record for record in reversed(old_records) if record.get("kind") == "audit_history_truncated" and record.get("source") == "audit.retention"), None)
        combined = [record for record in old_records if record is not prior_marker] + [event.to_dict() for event in events]
        prior_evicted = 0
        if prior_marker is not None:
            marker_attributes = prior_marker.get("attributes")
            if isinstance(marker_attributes, dict) and isinstance(marker_attributes.get("records_evicted"), int):
                prior_evicted = marker_attributes["records_evicted"]
        marker_base: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source": "audit.retention",
            "kind": "audit_history_truncated",
            "severity": "warning",
            "message": "Older local audit records were evicted by the explicitly configured rolling retention policy; historical chain continuity is lost.",
            "attributes": {"policy": "rolling_delete_oldest", "records_evicted": 0, "previous_head": current_hash, "previous_sequence": current_sequence, "off_host_copy_verified": False},
        }

        def encode_chain(records: list[dict[str, Any]]) -> bytes:
            previous_hash = _AUDIT_GENESIS
            serialized_lines: list[str] = []
            for sequence, source_record in enumerate(records, start=1):
                record = dict(source_record)
                record["integrity"] = {"sequence": sequence, "previous": previous_hash}
                canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
                digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                record["integrity"]["hash"] = digest
                line = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
                if len(line.encode("utf-8")) > 65_536:
                    raise OSError("Audit record exceeds the 65,536-byte record limit.")
                serialized_lines.append(line)
                previous_hash = digest
            return ("\n".join(serialized_lines) + "\n").encode("utf-8") if serialized_lines else b""

        chosen_payload: bytes | None = None
        for evicted in range(len(combined)):
            retained = combined[evicted:]
            marker = dict(prior_marker) if prior_marker is not None else dict(marker_base)
            marker["attributes"] = {"policy": "rolling_delete_oldest", "records_evicted": prior_evicted + evicted, "previous_head": current_hash, "previous_sequence": current_sequence, "off_host_copy_verified": False}
            retained = [marker, *retained]
            candidate = encode_chain(retained)
            if len(candidate) <= max_bytes:
                chosen_payload = candidate
                break
        if chosen_payload is None or not chosen_payload:
            raise OSError("Rolling audit could not fit the explicit truncation marker within the configured cap.")
        temporary = self.audit_path.with_name(self.audit_path.name + ".rolling.tmp")
        if temporary.exists() or temporary.is_symlink():
            raise OSError("Rolling audit temporary path already exists.")
        temp_write_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(temp_write_fd, "wb") as writer:
                writer.write(chosen_payload)
                writer.flush()
                os.fsync(writer.fileno())
            os.replace(temporary, self.audit_path)
            os.chmod(self.audit_path, 0o600)
            final_records = chosen_payload.count(b"\n")
            try:
                self._write_anchor(self.audit_path.with_name(self.audit_path.name + ".anchor.tmp"), self.audit_path.with_name(self.audit_path.name + ".anchor"), self._chain_head(chosen_payload), final_records)
            except OSError as exc:
                raise OSError("Rolling audit rewrite landed but checkpoint update failed; do not append until repaired.") from exc
            directory_fd = os.open(self.audit_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        return len(events)

    @staticmethod
    def _chain_head(payload: bytes) -> str:
        if not payload:
            return _AUDIT_GENESIS
        try:
            record = json.loads(payload.splitlines()[-1])
            return str(record["integrity"]["hash"])
        except (json.JSONDecodeError, KeyError, TypeError, IndexError) as exc:
            raise OSError("Unable to recover rolling audit head.") from exc

    @staticmethod
    def _ensure_private_parent(path: Path) -> None:
        parent = path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise OSError("State and audit parent paths must be real directories.")
        if info.st_uid != os.geteuid():
            raise OSError("State and audit parent directories must be owned by the service user.")
        if info.st_mode & 0o077:
            raise OSError("State and audit parent directories must not be accessible by group or other users.")

    def load_state(self) -> dict[str, Any]:
        try:
            with _process_lock(self.state_path.with_name(self.state_path.name + ".lock")):
                fd = os.open(self.state_path, os.O_RDONLY | os.O_NOFOLLOW)
                state_stat = os.fstat(fd)
                if not stat.S_ISREG(state_stat.st_mode):
                    os.close(fd)
                    return {}
                with os.fdopen(fd, "rb") as handle:
                    raw_bytes = handle.read(1_000_001)
            if len(raw_bytes) > 1_000_000:
                return {}
            raw = json.loads(raw_bytes.decode("utf-8"))
            if not isinstance(raw, dict):
                return {}
            listeners = raw.get("listeners", [])
            if not isinstance(listeners, list) or len(listeners) > 10000:
                return {}
            cooldowns = raw.get("alert_cooldowns", {})
            if not isinstance(cooldowns, dict) or len(cooldowns) > 10000:
                return {}
            for key, timestamp in cooldowns.items():
                if not isinstance(key, str) or len(key) > 256 or not isinstance(timestamp, str) or len(timestamp) > 64:
                    return {}
            for key in ("request_history", "auth_history"):
                history = raw.get(key, [])
                if not isinstance(history, list) or len(history) > 100000:
                    return {}
            return raw
        except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError, OverflowError):
            return {}

    def save_state(self, state: dict[str, Any]) -> None:
        try:
            serialized = json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError, RecursionError, OverflowError) as exc:
            raise OSError("State payload is not valid bounded JSON.") from exc
        if len(serialized.encode("utf-8")) > 1_000_000:
            raise OSError("State payload exceeds the 1,000,000-byte limit.")
        self._ensure_private_parent(self.state_path)
        temporary = self.state_path.with_name(self.state_path.name + ".tmp")
        lock_path = self.state_path.with_name(self.state_path.name + ".lock")
        thread_lock = _process_lock(lock_path)
        lock_fd = None
        with thread_lock:
            try:
                lock_stat = lock_path.lstat()
                if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_nlink != 1 or lock_stat.st_uid != os.geteuid() or lock_stat.st_mode & 0o077:
                    raise OSError("State lock path ownership or permissions are unsafe.")
            except FileNotFoundError:
                pass
            try:
                lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                os.fchmod(lock_fd, 0o600)
                try:
                    destination_stat = self.state_path.lstat()
                    if not stat.S_ISREG(destination_stat.st_mode) or destination_stat.st_nlink != 1 or destination_stat.st_uid != os.geteuid() or destination_stat.st_mode & 0o077:
                        raise OSError("State path ownership or permissions are unsafe.")
                except FileNotFoundError:
                    pass
                payload = serialized
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink > 1:
                        raise OSError("State temporary path must be a private regular file.")
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(payload)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(temporary, self.state_path)
                    os.chmod(self.state_path, 0o600)
                    directory_fd = os.open(self.state_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                finally:
                    try:
                        temporary.unlink()
                    except FileNotFoundError:
                        pass
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)

    def append_audit(self, events: list[SecurityEvent]) -> int:
        if not events:
            return 0
        if len(events) > 10_000:
            raise OSError("Audit batch exceeds the 10,000-event limit.")

        self._ensure_private_parent(self.audit_path)
        lock_path = self.audit_path.with_name(self.audit_path.name + ".lock")
        thread_lock = _process_lock(lock_path)
        lock_fd = None
        success = False
        appended = 0
        with thread_lock:
            try:
                lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                lock_info = os.fstat(lock_fd)
                if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_nlink != 1 or lock_info.st_uid != os.geteuid():
                    raise OSError("Audit lock path is not a private regular file.")
                os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                try:
                    current_stat = self.audit_path.lstat()
                except FileNotFoundError:
                    current_stat = None
                if current_stat is not None and (not stat.S_ISREG(current_stat.st_mode) or current_stat.st_uid != os.geteuid() or current_stat.st_mode & 0o077):
                    raise OSError("Audit path must be a regular file.")
                current_size = current_stat.st_size if current_stat is not None else 0
                if current_stat is not None and current_stat.st_nlink != 1:
                    raise OSError("Audit path must not have additional hard links.")
                anchor_path = self.audit_path.with_name(self.audit_path.name + ".anchor")
                try:
                    anchor_info = anchor_path.lstat()
                except FileNotFoundError:
                    anchor_info = None
                if anchor_info is not None and (not stat.S_ISREG(anchor_info.st_mode) or anchor_info.st_nlink != 1 or anchor_info.st_uid != os.geteuid() or anchor_info.st_mode & 0o077):
                    raise OSError("Audit checkpoint ownership or type is unsafe.")
                current_hash, current_sequence = self._read_anchor(anchor_path)
                previous_hash, last_index, existing_size = self._verify_audit_locked(current_hash, current_sequence, max_bytes=max(self.max_audit_bytes, current_size))
                if current_size != existing_size:
                    raise OSError("Audit log differs from its protected checkpoint; refusing to append.")
                try:
                    lines = []
                    for offset, event in enumerate(events, start=1):
                        record = event.to_dict()
                        record["integrity"] = {"sequence": last_index + offset, "previous": previous_hash}
                        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
                        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                        record["integrity"]["hash"] = digest
                        line = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
                        if len(line.encode("utf-8")) > 65_536:
                            raise OSError("Audit record exceeds the 65,536-byte record limit.")
                        lines.append(line)
                        previous_hash = digest
                except (TypeError, ValueError, RecursionError, OverflowError) as exc:
                    raise OSError("Audit batch contains invalid JSON data.") from exc
                payload = ("\n".join(lines) + "\n").encode("utf-8")
                payload = ("\n".join(lines) + "\n").encode("utf-8")
                if self.audit_retention_policy == "rolling_delete_oldest":
                    return self._append_with_rolling_retention_locked(events=events, current_hash=current_hash, current_sequence=current_sequence, max_bytes=self.max_audit_bytes)

                if current_size + len(payload) > self.max_audit_bytes:
                    if self.audit_retention_policy != "rolling_delete_oldest":
                        raise OSError("Audit log size limit reached; rotate/archive it before continuing.")
                    return self._append_with_rolling_retention_locked(events=events, current_hash=current_hash, current_sequence=current_sequence, max_bytes=self.max_audit_bytes)
                fd = os.open(self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
                try:
                    audit_info = os.fstat(fd)
                    if not stat.S_ISREG(audit_info.st_mode) or audit_info.st_nlink != 1 or audit_info.st_uid != os.geteuid():
                        raise OSError("Audit path must be a private regular file.")
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "ab") as handle:
                        handle.write(payload)
                        handle.flush()
                        os.fsync(handle.fileno())
                except Exception:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
                os.chmod(self.audit_path, 0o600)
                anchor_tmp = anchor_path.with_name(anchor_path.name + ".tmp")
                self._write_anchor(anchor_tmp, anchor_path, previous_hash, last_index + len(events))
                anchor_directory_fd = os.open(anchor_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(anchor_directory_fd)
                finally:
                    os.close(anchor_directory_fd)
                success = True
                appended = len(events)
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)
        if success:
            try:
                directory_fd = os.open(self.audit_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                pass
        return appended

    def _read_anchor(self, anchor_path: Path) -> tuple[str, int]:
        try:
            fd = os.open(anchor_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                    raise OSError("Audit anchor must be a small regular file.")
                with os.fdopen(fd, "rb") as handle:
                    raw = handle.read(4097)
            except Exception:
                os.close(fd)
                raise
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise OSError("Audit anchor is invalid.")
            if payload.get("version") != 1 or not isinstance(payload.get("hash"), str) or len(payload["hash"]) != 64 or isinstance(payload.get("sequence"), bool) or not isinstance(payload.get("sequence"), int) or payload["sequence"] < 0:
                raise OSError("Audit anchor is invalid.")
            if info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise OSError("Audit anchor ownership or permissions are unsafe.")
            return payload["hash"], payload["sequence"]
        except FileNotFoundError:
            return _AUDIT_GENESIS, 0
        except (json.JSONDecodeError, UnicodeDecodeError, AttributeError, TypeError, RecursionError) as exc:
            raise OSError("Audit anchor is invalid.") from exc

    def _write_anchor(self, temporary: Path, destination: Path, digest: str, sequence: int) -> None:
        payload = json.dumps({"version": 1, "hash": digest, "sequence": sequence}, sort_keys=True, separators=(",", ":")).encode()
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, destination)
            os.chmod(destination, 0o600)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    def _verify_audit_locked(self, expected_head: str, expected_sequence: int, *, max_bytes: int) -> tuple[str, int, int]:
        try:
            fd = os.open(self.audit_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if expected_head != _AUDIT_GENESIS or expected_sequence != 0:
                raise OSError("Audit log is missing but its protected checkpoint exists.") from None
            return _AUDIT_GENESIS, 0, 0
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise OSError("Audit log is not a bounded regular file.")
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise OSError("Audit log exceeds its configured size limit.")
        if data and not data.endswith(b"\n"):
            raise OSError("Audit log ends with an incomplete JSONL record.")
        previous = _AUDIT_GENESIS
        sequence = 0
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        for line in lines:
            if not line or len(line) > 65_536:
                raise OSError("Audit log contains an empty or oversized JSONL record.")
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise OSError("Audit record must be a JSON object.")
                integrity = record.pop("integrity")
                if not isinstance(integrity, dict):
                    raise OSError("Audit record integrity metadata is invalid.")
                record_sequence = integrity.get("sequence")
                if isinstance(record_sequence, bool) or not isinstance(record_sequence, int) or record_sequence != sequence + 1:
                    raise OSError("Audit sequence is invalid or non-contiguous.")
                if integrity.get("previous") != previous:
                    raise OSError("Audit chain is broken or reordered.")
                digest = integrity.get("hash")
                canonical = json.dumps(record | {"integrity": {"sequence": sequence + 1, "previous": previous}}, sort_keys=True, separators=(",", ":"), allow_nan=False)
                calculated = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if not isinstance(digest, str) or not hmac.compare_digest(digest, calculated):
                    raise OSError("Audit record integrity check failed.")
                previous = digest
                sequence += 1
            except (json.JSONDecodeError, UnicodeDecodeError, KeyError, AttributeError, TypeError, ValueError) as exc:
                raise OSError("Audit record is malformed.") from exc
        if previous != expected_head or sequence != expected_sequence:
            raise OSError("Audit log head differs from its protected checkpoint.")
        return previous, sequence, len(data)

    def verify_audit(self) -> dict[str, Any]:
        """Verify JSONL chain against the separately protected local checkpoint."""
        try:
            self._ensure_private_parent(self.audit_path)
        except OSError as exc:
            return {"valid": False, "error": exc.__class__.__name__}
        lock_path = self.audit_path.with_name(self.audit_path.name + ".lock")
        anchor_path = self.audit_path.with_name(self.audit_path.name + ".anchor")
        with _process_lock(lock_path):
            lock_fd = None
            try:
                lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                lock_info = os.fstat(lock_fd)
                if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_nlink != 1 or lock_info.st_uid != os.geteuid():
                    raise OSError("Audit lock ownership or type is unsafe.")
                os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                head, expected_sequence = self._read_anchor(anchor_path)
                last_hash, sequence, size = self._verify_audit_locked(head, expected_sequence, max_bytes=self.max_audit_bytes)
                return {"valid": True, "records": sequence, "bytes": size, "head": last_hash}
            except OSError as exc:
                return {"valid": False, "error": str(exc.__class__.__name__)}
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)

    def rotate_audit(self, *, retain: int = 3) -> Path:
        """Verify and archive the complete chain before starting a new chain."""
        if isinstance(retain, bool) or not isinstance(retain, int) or not 1 <= retain <= 20:
            raise ValueError("retain must be from 1 through 20.")
        self._ensure_private_parent(self.audit_path)
        lock_path = self.audit_path.with_name(self.audit_path.name + ".lock")
        with _process_lock(lock_path):
            lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                lock_info = os.fstat(lock_fd)
                if not stat.S_ISREG(lock_info.st_mode) or lock_info.st_nlink != 1 or lock_info.st_uid != os.geteuid():
                    raise OSError("Audit lock ownership or type is unsafe.")
                os.fchmod(lock_fd, 0o600)
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
                anchor = self.audit_path.with_name(self.audit_path.name + ".anchor")
                head, sequence = self._read_anchor(anchor)
                self._verify_audit_locked(head, sequence, max_bytes=self.max_audit_bytes)
                if sequence == 0:
                    raise OSError("Refusing to rotate an empty audit log.")
                if self._read_anchor(anchor) != (head, sequence):
                    raise OSError("Audit archive verify failed; checkpoint is inconsistent.")
                archives = []
                for candidate in self.audit_path.parent.glob(f"{self.audit_path.name}.*.sealed"):
                    try:
                        candidate_info = candidate.lstat()
                    except OSError:
                        continue
                    if stat.S_ISREG(candidate_info.st_mode) and candidate_info.st_nlink == 1 and candidate_info.st_uid == os.geteuid() and candidate_info.st_mode & 0o077 == 0:
                        archives.append(candidate)
                if len(archives) >= retain:
                    raise OSError("Audit archive retention limit reached; export and verify remote WORM receipts before requesting a retention increase.")
                audit_fd = os.open(self.audit_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(audit_fd, "rb") as audit_handle:
                    sealed_digest = hashlib.sha256(audit_handle.read(self.max_audit_bytes + 1)).hexdigest()
                archive = self.audit_path.with_name(f"{self.audit_path.name}.{sequence}.{sealed_digest[:12]}.sealed")
                try:
                    archive.lstat()
                except FileNotFoundError:
                    pass
                else:
                    raise OSError("Audit archive path already exists.")
                archive_tmp = archive.with_name(archive.name + ".tmp")
                if archive_tmp.exists() or archive_tmp.is_symlink():
                    raise OSError("Audit temporary archive path already exists.")
                source_fd = os.open(self.audit_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                archive_fd = os.open(archive_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(source_fd, "rb") as source, os.fdopen(archive_fd, "wb") as destination:
                    while chunk := source.read(65536):
                        destination.write(chunk)
                    destination.flush()
                    os.fsync(destination.fileno())
                archive_tmp.replace(archive)
                os.chmod(archive, 0o400)
                self._write_anchor(anchor.with_name(anchor.name + ".tmp"), anchor, _AUDIT_GENESIS, 0)
                anchor_dir_fd = os.open(anchor.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(anchor_dir_fd)
                finally:
                    os.close(anchor_dir_fd)
                log_fd = os.open(self.audit_path, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
                try:
                    os.fsync(log_fd)
                finally:
                    os.close(log_fd)
                log_dir_fd = os.open(self.audit_path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(log_dir_fd)
                finally:
                    os.close(log_dir_fd)
                return archive
            finally:
                os.close(lock_fd)

    def audit_retention_status(self) -> dict[str, Any]:
        """Read-only audit/retention summary. Does not export, rotate, or delete evidence."""
        verification = self.verify_audit()
        archives: list[tuple[int, str, int]] = []
        for candidate in self.audit_path.parent.glob(f"{self.audit_path.name}.*.sealed"):
            try:
                info = candidate.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                continue
            sequence_match = re.search(r"\.(\d+)\.[0-9a-f]{12}\.sealed\Z", candidate.name)
            if sequence_match is None:
                continue
            archives.append((int(sequence_match.group(1)), candidate.name, info.st_size))
        archives.sort()
        active_bytes = verification.get("bytes", 0) if verification.get("valid") else None
        return {
            "audit_valid": bool(verification.get("valid")),
            "audit_retention_policy": self.audit_retention_policy,
            "rolling_loss_acknowledged": self.acknowledge_audit_data_loss,
            "audit_bytes": active_bytes,
            "audit_limit_bytes": self.max_audit_bytes,
            "audit_usage_percent": round(active_bytes / self.max_audit_bytes * 100, 1) if isinstance(active_bytes, int) else None,
            "sealed_archive_count": len(archives),
            "sealed_archives": [{"sequence": sequence, "name": name, "bytes": size} for sequence, name, size in archives],
            "minimum_safe_retention_cap": len(archives) + 1,
            "evidence_deleted": False,
            "note": "Read-only local status only. It does not prove any archive has a verified remote WORM receipt.",
        }

    def export_sealed_audits(self, *, max_bytes: int) -> bytes:
        """Concatenate sealed local chain segments under a strict size limit."""
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")
        chunks: list[bytes] = []
        size = 0
        for path in sorted(self.audit_path.parent.glob(f"{self.audit_path.name}.*.sealed")):
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    raise OSError("Sealed audit archive ownership or permissions are unsafe.")
                if info.st_mode & 0o222:
                    raise OSError("Sealed audit archive is writable; refusing remote export.")
                if size + info.st_size > max_bytes:
                    raise OSError("Sealed audit export exceeds configured size limit.")
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as handle:
                    chunk = handle.read(info.st_size + 1)
                if len(chunk) != info.st_size:
                    raise OSError("Sealed audit archive changed while reading.")
                sequence_match = re.search(r"\.(\d+)\.[0-9a-f]{12}\.sealed\Z", path.name)
                if not sequence_match:
                    raise OSError("Sealed audit archive name is invalid.")
                archive_sequence = int(sequence_match.group(1))
                expected_head = _AUDIT_GENESIS
                expected_sequence = 0
                for record_line in chunk.splitlines():
                    record = json.loads(record_line)
                    integrity = record.pop("integrity")
                    if integrity.get("sequence") != expected_sequence + 1 or integrity.get("previous") != expected_head:
                        raise OSError("Sealed audit archive chain is broken.")
                    digest = integrity.get("hash")
                    canonical = json.dumps(record | {"integrity": {"sequence": expected_sequence + 1, "previous": expected_head}}, sort_keys=True, separators=(",", ":"), allow_nan=False)
                    if hashlib.sha256(canonical.encode()).hexdigest() != digest:
                        raise OSError("Sealed audit archive integrity verification failed.")
                    expected_head = digest
                    expected_sequence += 1
                if expected_sequence != archive_sequence or hashlib.sha256(chunk).hexdigest()[:12] != path.name.split(".")[-2]:
                    raise OSError("Sealed audit archive identity does not match its contents.")
                size += len(chunk)
                chunks.append(chunk)
            except FileNotFoundError:
                continue
        if size > max_bytes:
            raise OSError("Sealed audit export exceeds configured size limit.")
        return b"".join(chunks)

    def read_remote_delivery_state(self, path: Path) -> dict[str, Any]:
        """Load only a bounded private cursor for WORM segment delivery."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as handle:
                info = os.fstat(handle.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > 4096 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                    return {"segment_keys": []}
                raw = handle.read(4097)
            payload = json.loads(raw.decode("utf-8"))
            keys = payload.get("segment_keys", []) if isinstance(payload, dict) else []
            if not isinstance(keys, list) or len(keys) > 100000 or any(not isinstance(key, str) or len(key) > 1024 for key in keys):
                return {"segment_keys": []}
            return {"segment_keys": keys}
        except (OSError, json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            return {"segment_keys": []}

    def save_remote_delivery_state(self, path: Path, keys: list[str]) -> None:
        if len(keys) > 100000 or any(not isinstance(key, str) or len(key) > 1024 for key in keys):
            raise OSError("Remote delivery cursor exceeds bounds.")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent_info = path.parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != os.geteuid() or parent_info.st_mode & 0o077:
            raise OSError("Remote delivery cursor directory must be private and service-owned.")
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise OSError("Remote delivery cursor ownership or type is unsafe.")
        except FileNotFoundError:
            pass
        temporary = path.with_name(path.name + ".tmp")
        if temporary.exists() or temporary.is_symlink():
            raise OSError("Remote delivery cursor temporary path already exists.")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"segment_keys": keys}, handle, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)

    def sync_sealed_audits(self, worm: Any, delivery_state_path: Path, *, max_bytes: int) -> list[dict[str, Any]]:
        """Push each sealed chain segment to WORM one by one, advancing only after confirmation."""
        state = self.read_remote_delivery_state(delivery_state_path)
        uploaded = set(state["segment_keys"])
        worm.verify_checkpoint()
        results = []
        remote_checkpoint = worm.get_checkpoint_state()
        known_archives: set[str] = set()
        remote_history: list[dict[str, Any]] = []
        if remote_checkpoint is not None:
            if remote_checkpoint["segments"] > 100_000:
                raise OSError("Remote checkpoint history exceeds recovery limit.")
            for number in range(1, remote_checkpoint["segments"] + 1):
                try:
                    record = worm._get_checkpoint_record(number)
                    if record["sequence"] != number:
                        raise OSError("Remote WORM history sequence mismatch")
                    worm._verify_segment_retention(record)
                    remote_segment = worm._get_segment(record)
                    segment_sequence, segment_head = worm._validate_segment(remote_segment, max_bytes=min(max_bytes, self.max_audit_bytes))
                    if segment_sequence != record["local_sequence"] or segment_head != record["local_head"]:
                        raise OSError("Remote segment does not match its immutable checkpoint history")
                except Exception as exc:
                    raise OSError("Unable to recover immutable remote delivery history") from exc
                remote_history.append(record)
                known_archives.add(record["source_archive"])

        if remote_checkpoint is not None:
            previous_head = "0" * 64
            if not remote_history or len(remote_history) != remote_checkpoint["segments"]:
                raise OSError("Remote WORM history is incomplete or exceeds configured segment count.")
            for number, record in enumerate(remote_history, start=1):
                if record["segments"] != number or record["sequence"] != number or record["previous_head"] != previous_head:
                    raise OSError("Remote WORM history sequence or chain is inconsistent.")
                previous_head = record["head"]
                if number > 1 and record["local_sequence"] < remote_history[number - 2]["local_sequence"]:
                    raise OSError("Remote WORM local audit sequence rolled backward")
                if number > 1:
                    prior = remote_history[number - 2]
                    current_segment = worm._get_segment(record)
                    current_lines = current_segment.splitlines()
                    current_hashes = {json.loads(line)["integrity"]["hash"] for line in current_lines}
                    current_starts = json.loads(current_lines[0])["integrity"] if current_lines else {}
                    continues_prior = current_starts.get("sequence") == prior["local_sequence"] + 1 and current_starts.get("previous") == prior["local_head"]
                    if prior["local_head"] not in current_hashes and not continues_prior and record["local_sequence"] <= prior["local_sequence"]:
                        raise OSError("Remote WORM local audit chain does not continue from prior segment.")
            if remote_history[-1]["head"] != remote_checkpoint["head"] or remote_history[-1]["segments"] != remote_checkpoint["segments"]:
                raise OSError("Remote WORM history does not terminate at the current remote checkpoint.")
        remote_history_by_archive = {record["source_archive"]: record for record in remote_history}
        if len(remote_history_by_archive) != len(remote_history):
            raise OSError("Remote checkpoint history contains duplicate source archive names.")
        if uploaded != uploaded.intersection(known_archives):
            raise OSError("Local delivery cursor is not covered by immutable remote history; manual reconciliation required.")
        for path in sorted(self.audit_path.parent.glob(f"{self.audit_path.name}.*.sealed")):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if not re.fullmatch(re.escape(self.audit_path.name) + r"\.\d+\.[0-9a-f]{12}\.sealed", path.name):
                continue
            remote_record = remote_history_by_archive.get(path.name)
            if remote_record is not None:
                if info.st_mode & 0o222:
                    raise OSError("Sealed audit archive is writable; refusing remote upload.")
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(fd, "rb") as handle:
                    segment = handle.read(min(max_bytes, self.max_audit_bytes) + 1)
                if len(segment) != info.st_size or hashlib.sha256(segment).hexdigest()[:12] != path.name.split(".")[-2]:
                    raise OSError("Previously synced local archive does not match its name; investigate for tampering.")
                _sequence, local_head = worm._validate_segment(segment, max_bytes=min(max_bytes, self.max_audit_bytes))
                _remote_sequence, remote_head = worm._validate_segment(worm._get_segment(remote_record), max_bytes=min(max_bytes, self.max_audit_bytes))
                if local_head != remote_record["local_head"] or remote_head != local_head or segment != worm._get_segment(remote_record):
                    raise OSError("Local sealed archive is not equal to its remote immutable record.")
                continue
            if path.name in uploaded:
                raise OSError("Local delivery cursor claims an archive absent from remote WORM checkpoint history.")
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise OSError("Sealed local audit archive ownership or permissions are unsafe.")
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as handle:
                segment = handle.read(min(max_bytes, self.max_audit_bytes) + 1)
            if len(segment) != info.st_size:
                raise OSError("Sealed local audit archive changed or exceeded limit.")
            first = json.loads(segment.splitlines()[0])
            first_integrity = first.get("integrity", {})
            expected_start = 1
            expected_previous = _AUDIT_GENESIS
            if first_integrity.get("sequence") != expected_start or first_integrity.get("previous") != expected_previous:
                raise OSError("Remote WORM checkpoint does not match the next sealed local segment.")
            if info.st_mode & 0o222:
                raise OSError("Sealed audit archive is writable; refusing remote upload.")
            result = worm.sync_audit(segment, max_bytes=min(max_bytes, self.max_audit_bytes), source_archive=path.name)
            uploaded.add(path.name)
            state["segment_keys"] = sorted(uploaded)
            self.save_remote_delivery_state(delivery_state_path, state["segment_keys"])
            results.append({"archive": path.name, **result})
        return results
