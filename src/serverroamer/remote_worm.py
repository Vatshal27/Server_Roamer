"""Fail-closed S3 Object Lock WORM checkpoint adapter.

The bucket must be created with versioning and Object Lock enabled before
retention locks can be applied. Credentials are deliberately supplied by an
injected AWS client/provider, never read from project config or logged here.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any


class S3ObjectLockWorm:
    """Publish verified audit segments to S3-compatible Object Lock WORM storage."""

    def __init__(self, *, client: Any, bucket: str, region: str, prefix: str, retention_days: int = 3650) -> None:
        if not isinstance(bucket, str) or not 3 <= len(bucket) <= 63 or not re.fullmatch(r"[a-z0-9][a-z0-9.-]*[a-z0-9]", bucket) or ".." in bucket or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", bucket):
            raise ValueError("bucket must be a valid non-empty S3 bucket name")
        if not isinstance(region, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}", region):
            raise ValueError("region must be a valid provider region token")
        if not isinstance(prefix, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,254}", prefix) or ".." in prefix.split("/"):
            raise ValueError("prefix must be a safe object-key prefix")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not 1 <= retention_days <= 36500:
            raise ValueError("retention_days must be from 1 through 36,500")
        self.client = client
        self.bucket = bucket
        self.region = region
        self.prefix = prefix.rstrip("/")
        self.retention_days = retention_days
        self._checkpoint_etag: str | None = None
        self._history_cache: list[dict[str, Any]] = []

    def _validate_bucket(self) -> None:
        try:
            versioning = self.client.get_bucket_versioning(Bucket=self.bucket)
            lock = self.client.get_object_lock_configuration(Bucket=self.bucket)
        except Exception as exc:
            raise OSError("Unable to verify remote WORM bucket configuration") from exc
        if versioning.get("Status") != "Enabled":
            raise OSError("Remote audit bucket must have versioning enabled")
        lock_config = lock.get("ObjectLockConfiguration", {})
        if lock_config.get("ObjectLockEnabled") != "Enabled":
            raise OSError("Remote audit bucket must have Object Lock enabled")
        rule = lock_config.get("Rule", {}).get("DefaultRetention", {})
        days, years = rule.get("Days", 0), rule.get("Years", 0)
        if not isinstance(days, int) or isinstance(days, bool) or not isinstance(years, int) or isinstance(years, bool):
            raise OSError("Remote audit bucket retention configuration is malformed")
        if rule.get("Mode") != "COMPLIANCE" or max(days, years * 365) < self.retention_days:
            raise OSError("Remote audit bucket default retention must be COMPLIANCE and at least configured duration")

    def verify_checkpoint(self) -> dict[str, Any]:
        """Verify remote checkpoint and its exact immutable segment version."""
        self._validate_bucket()
        checkpoint = self._get_checkpoint()
        if checkpoint is None:
            self._history_cache = []
            if self._history_exists():
                raise OSError("Remote checkpoint pointer is missing while immutable history exists; refusing reset")
            return {"valid": True, "sequence": 0, "head": "0" * 64}
        if checkpoint["segments"] > 100_000:
            raise OSError("Remote checkpoint history exceeds verification limit")
        try:
            if self._count_objects(f"{self.prefix}/segments/", maximum=checkpoint["segments"]) != checkpoint["segments"]:
                raise OSError("Remote segment object count does not match checkpoint")
            if self._count_objects(f"{self.prefix}/checkpoints/", maximum=checkpoint["segments"]) != checkpoint["segments"]:
                raise OSError("Remote checkpoint history count does not match current checkpoint")
            previous_head = "0" * 64
            verified_history = []
            for remote_index in range(1, checkpoint["segments"] + 1):
                record = self._get_checkpoint_record(remote_index)
                if record["segments"] != remote_index or record["sequence"] != remote_index or record["previous_head"] != previous_head:
                    raise OSError("Remote WORM checkpoint history has a gap or fork")
                self._verify_segment_retention(record)
                body = self._get_segment(record)
                local_sequence, local_head = self._validate_segment(body, max_bytes=100_000_000)
                if local_sequence != record["local_sequence"] or local_head != record["local_head"]:
                    raise OSError("Remote checkpoint disagrees with retained segment chain")
                remote_head = self._remote_head(previous_head, record["remote_key"], hashlib.sha256(body).hexdigest(), remote_index, record["local_sequence"])
                if remote_head != record["head"]:
                    raise OSError("Remote checkpoint attestation is broken")
                previous_head = remote_head
                verified_history.append(record)
            if previous_head != checkpoint["head"] or checkpoint["sequence"] != checkpoint["segments"] or (verified_history and any(checkpoint.get(field) != verified_history[-1].get(field) for field in ("remote_key", "segment_version", "local_sequence", "local_head", "previous_head", "source_archive"))):
                raise OSError("Current remote checkpoint does not match immutable checkpoint history")
            self._history_cache = verified_history
            return {"valid": True, "sequence": checkpoint["sequence"], "head": checkpoint["head"], "segment_version": checkpoint.get("segment_version")}
        except Exception as exc:
            if isinstance(exc, OSError):
                raise
            raise OSError("Unable to verify immutable remote audit segment") from exc

    @staticmethod
    def _decode_checkpoint(raw: bytes) -> dict[str, Any]:
        try:
            checkpoint = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise OSError("Remote WORM checkpoint is invalid") from exc
        if not isinstance(checkpoint, dict):
            raise OSError("Remote WORM checkpoint is invalid")
        sequence = checkpoint.get("sequence")
        head = checkpoint.get("head")
        remote_key = checkpoint.get("remote_key")
        source_archive = checkpoint.get("source_archive")
        local_sequence = checkpoint.get("local_sequence")
        local_head = checkpoint.get("local_head")
        previous_head = checkpoint.get("previous_head")
        segments = checkpoint.get("segments")
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0 or sequence > 100_000:
            raise OSError("Remote WORM checkpoint is invalid")
        if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{64}", head):
            raise OSError("Remote WORM checkpoint is invalid")
        if not isinstance(remote_key, str) or len(remote_key) > 1024:
            raise OSError("Remote WORM checkpoint is invalid")
        if not isinstance(source_archive, str) or len(source_archive) > 1024:
            raise OSError("Remote WORM checkpoint is invalid")
        if source_archive and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,1023}", source_archive):
            raise OSError("Remote WORM checkpoint is invalid")
        if isinstance(local_sequence, bool) or not isinstance(local_sequence, int) or not 1 <= local_sequence <= 10_000_000 or isinstance(segments, bool) or not isinstance(segments, int) or not 1 <= segments <= 100_000:
            raise OSError("Remote WORM checkpoint is invalid")
        if not isinstance(local_head, str) or not re.fullmatch(r"[0-9a-f]{64}", local_head) or not isinstance(previous_head, str) or not re.fullmatch(r"[0-9a-f]{64}", previous_head):
            raise OSError("Remote WORM checkpoint is invalid")
        return checkpoint

    def _get_checkpoint_record(self, number: int) -> dict[str, Any]:
        if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= 100_000:
            raise OSError("Remote checkpoint history sequence is invalid")
        key = f"{self.prefix}/checkpoints/{number:020d}.json"
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
            body: bytes = response["Body"].read(8193)
            if len(body) > 8192:
                raise OSError("Remote checkpoint history record exceeds size limit")
            record = self._decode_checkpoint(body)
            head = self.client.head_object(Bucket=self.bucket, Key=key, VersionId=response.get("VersionId"))
        except OSError:
            raise
        except Exception as exc:
            raise OSError("Remote checkpoint history is incomplete") from exc
        until = head.get("ObjectLockRetainUntilDate")
        if head.get("ObjectLockMode") != "COMPLIANCE" or until is None or until <= datetime.now(timezone.utc):
            raise OSError("Remote checkpoint history is not compliance-retained")
        if record["segments"] != number:
            raise OSError("Remote checkpoint history sequence mismatch")
        return record

    def _verify_segment_retention(self, checkpoint: dict[str, Any]) -> None:
        try:
            response = self.client.head_object(Bucket=self.bucket, Key=checkpoint["remote_key"], VersionId=checkpoint.get("segment_version"))
        except Exception as exc:
            raise OSError("Unable to verify remote audit segment retention") from exc
        until = response.get("ObjectLockRetainUntilDate")
        if response.get("ObjectLockMode") != "COMPLIANCE" or until is None or until <= datetime.now(timezone.utc):
            raise OSError("Remote audit segment is not compliance-retained")

    def _get_segment(self, checkpoint: dict[str, Any]) -> bytes:
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=checkpoint["remote_key"], VersionId=checkpoint.get("segment_version"))
            body: bytes = response["Body"].read(100_000_001)
            if len(body) > 100_000_000:
                raise OSError("Remote audit segment exceeds verification size bound")
            digest = hashlib.sha256(body).hexdigest()
            if checkpoint["remote_key"] != self._segment_object_key(segment_hash=digest, remote_segment_number=checkpoint["segments"]) or checkpoint.get("segment_version") is None or response.get("VersionId") != checkpoint["segment_version"]:
                raise OSError("Remote checkpoint segment key fails content-address validation")
            self._validate_segment(body, max_bytes=100_000_000)
            return body
        except OSError:
            raise
        except Exception as exc:
            raise OSError("Unable to verify immutable remote audit segment") from exc

    def _segment_object_key(self, *, segment_hash: str, remote_segment_number: int) -> str:
        return f"{self.prefix}/segments/{remote_segment_number:020d}-{segment_hash}.jsonl"

    @staticmethod
    def _remote_head(previous_head: str, remote_key: str, segment_hash: str, segments: int, total_sequence: int) -> str:
        material = json.dumps({"previous_head": previous_head, "remote_key": remote_key, "segment_sha256": segment_hash, "segments": segments, "sequence": total_sequence}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _get_checkpoint(self) -> dict[str, Any] | None:
        key = f"{self.prefix}/checkpoint.json"
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if code in {"NoSuchKey", "404", "NotFound"} or exc.__class__.__name__ == "KeyError":
                return None
            raise OSError("Unable to read remote WORM checkpoint") from exc
        checkpoint_result: dict[str, Any] | None = None
        try:
            body: bytes = response["Body"].read(8193)
            if len(body) > 8192:
                raise OSError("Remote WORM checkpoint exceeds size limit")
            checkpoint = self._decode_checkpoint(body)
            checkpoint["version_id"] = response.get("VersionId")
            checkpoint["etag"] = response.get("ETag")
            try:
                head = self.client.head_object(Bucket=self.bucket, Key=key, VersionId=response.get("VersionId"))
            except Exception as exc:
                raise OSError("Unable to verify remote checkpoint retention") from exc
            until = head.get("ObjectLockRetainUntilDate")
            if head.get("ObjectLockMode") != "COMPLIANCE" or until is None or until <= datetime.now(timezone.utc):
                raise OSError("Remote WORM checkpoint is not compliance-retained")
            checkpoint_result = dict(checkpoint)
        except Exception as exc:
            raise OSError("Remote WORM checkpoint response is malformed") from exc
        return checkpoint_result

    def get_checkpoint_state(self) -> dict[str, Any] | None:
        self._validate_bucket()
        checkpoint = self._get_checkpoint()
        if checkpoint is None:
            if self._history_exists():
                raise OSError("Remote checkpoint pointer is missing while immutable history exists; refusing reset")
        return checkpoint

    @staticmethod
    def _validate_segment(segment: bytes, *, max_bytes: int) -> tuple[int, str]:
        if not isinstance(segment, bytes) or len(segment) > max_bytes:
            raise OSError("Audit segment exceeds configured size limit")
        if not segment or not segment.endswith(b"\n"):
            raise OSError("Audit segment must contain complete newline-terminated records")
        expected_sequence: int | None = None
        expected_previous: str | None = None
        last_hash = None
        lines = segment.splitlines()
        if len(lines) > 100_000:
            raise OSError("Audit segment contains too many records")
        for raw_line in lines:
            if not raw_line or len(raw_line) > 65536:
                raise OSError("Audit segment has an empty or oversized record")
            try:
                record = json.loads(raw_line)
                if not isinstance(record, dict):
                    raise OSError("Audit record must be an object")
                integrity = record.pop("integrity")
                if not isinstance(integrity, dict):
                    raise OSError("Audit record has invalid integrity metadata")
                sequence = integrity.get("sequence")
                previous = integrity.get("previous")
                digest = integrity.get("hash")
                if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
                    raise OSError("Audit sequence is invalid")
                if not isinstance(previous, str) or not re.fullmatch(r"[0-9a-f]{64}", previous):
                    raise OSError("Audit previous hash is invalid")
                if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                    raise OSError("Audit hash is invalid")
                if not isinstance(record.get("timestamp"), str) or len(record["timestamp"]) > 64:
                    raise OSError("Audit timestamp is invalid")
                if not isinstance(record.get("source"), str) or len(record["source"]) > 64 or not isinstance(record.get("kind"), str) or len(record["kind"]) > 64:
                    raise OSError("Audit event type metadata is invalid")
                if not isinstance(record.get("message"), str) or len(record["message"]) > 512:
                    raise OSError("Audit message is invalid")
                canonical = json.dumps(record | {"integrity": {"sequence": sequence, "previous": previous}}, sort_keys=True, separators=(",", ":"), allow_nan=False)
                calculated = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if calculated != digest:
                    raise OSError("Audit record hash does not match")
                if expected_sequence is not None and sequence != expected_sequence + 1:
                    raise OSError("Audit sequence is not contiguous")
                if expected_previous is not None and previous != expected_previous:
                    raise OSError("Audit hash chain is broken")
                expected_sequence = sequence
                expected_previous = digest
                last_hash = digest
            except (json.JSONDecodeError, UnicodeDecodeError, KeyError, AttributeError, TypeError, ValueError) as exc:
                raise OSError("Audit segment is malformed or has failed integrity verification") from exc
        if expected_sequence is None or last_hash is None:
            raise OSError("Audit segment has no records")
        return expected_sequence, last_hash

    def _put_locked(self, *, key: str, body: bytes, retain_until: datetime, metadata: dict[str, str] | None = None) -> str:
        try:
            kwargs = {
                "Bucket": self.bucket,
                "Key": key,
                "Body": body,
                "ContentType": "application/jsonl" if key.endswith(".jsonl") else "application/json",
                "ObjectLockMode": "COMPLIANCE",
                "ObjectLockRetainUntilDate": retain_until,
                "Metadata": metadata or {},
            }
            if key.endswith("/checkpoint.json"):
                kwargs["IfMatch"] = self._checkpoint_etag
                if self._checkpoint_etag is None:
                    kwargs.pop("IfMatch")
                    kwargs["IfNoneMatch"] = "*"
            response = self.client.put_object(**kwargs)
        except Exception as exc:
            raise OSError("Remote WORM object write failed") from exc
        version_id = response.get("VersionId")
        if not isinstance(version_id, str) or not version_id:
            raise OSError("Remote WORM write did not return a version id")
        try:
            head = self.client.head_object(Bucket=self.bucket, Key=key, VersionId=version_id)
        except Exception as exc:
            raise OSError("Unable to confirm remote WORM retention") from exc
        actual_until = head.get("ObjectLockRetainUntilDate")
        if head.get("ObjectLockMode") != "COMPLIANCE" or actual_until is None or actual_until < retain_until - timedelta(seconds=1):
            raise OSError("Remote WORM retention does not match requested compliance policy")
        return version_id

    def _head_if_exists(self, key: str) -> dict[str, Any] | None:
        try:
            response: dict[str, Any] = self.client.head_object(Bucket=self.bucket, Key=key)
            return response
        except Exception as exc:
            response = getattr(exc, "response", {})
            error = response.get("Error", {}) if isinstance(response, dict) else {}
            status = response.get("ResponseMetadata", {}).get("HTTPStatusCode") if isinstance(response, dict) else None
            if error.get("Code") in {"404", "NoSuchKey", "NotFound"} or status == 404:
                return None
            raise OSError("Unable to check for existing immutable remote object") from exc

    def _history_exists(self) -> bool:
        try:
            response = self.client.list_objects_v2(Bucket=self.bucket, Prefix=f"{self.prefix}/checkpoints/", MaxKeys=1)
        except Exception as exc:
            raise OSError("Unable to confirm remote WORM history state") from exc
        if response.get("IsTruncated"):
            raise OSError("Unable to bound remote WORM history lookup")
        return bool(response.get("Contents"))

    def _count_objects(self, prefix: str, *, maximum: int) -> int:
        count = 0
        token = None
        seen_tokens: set[str] = set()
        while True:
            params = {"Bucket": self.bucket, "Prefix": prefix, "MaxKeys": min(1000, maximum - count + 1)}
            if token is not None:
                params["ContinuationToken"] = token
            try:
                page = self.client.list_objects_v2(**params)
            except Exception as exc:
                raise OSError("Unable to count remote WORM objects") from exc
            contents = page.get("Contents", [])
            if not isinstance(contents, list):
                raise OSError("Remote object listing is malformed")
            count += len(contents)
            if count > maximum:
                raise OSError("Remote object count exceeds checkpoint sequence")
            if not page.get("IsTruncated"):
                return count
            token = page.get("NextContinuationToken")
            if not isinstance(token, str) or not token or token in seen_tokens:
                raise OSError("Remote object listing pagination is invalid")
            seen_tokens.add(token)

    def sync_audit(self, segment: bytes, *, max_bytes: int, source_archive: str = "") -> dict[str, Any]:
        """Append a complete chained segment then advance remote compliance checkpoint.

        Checkpoint advancement happens only after the immutable segment is written
        and retention is confirmed. A failure after segment upload is safe to retry
        only with the exact same starting checkpoint; otherwise operator review is
        required, avoiding silent forks or overwrite-style recovery.
        """
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")
        if max_bytes > 100_000_000:
            raise ValueError("max_bytes must not exceed 100,000,000")
        if not isinstance(source_archive, str) or len(source_archive) > 1024 or "/" in source_archive or "\\" in source_archive:
            raise ValueError("source_archive must be a simple bounded filename")
        sequence, local_head = self._validate_segment(segment, max_bytes=max_bytes)
        self._validate_bucket()
        checkpoint = self._get_checkpoint()
        if checkpoint is None and self._history_exists():
            raise OSError("Remote checkpoint pointer is missing while immutable history exists; refusing reset")
        self._checkpoint_etag = checkpoint.get("etag") if checkpoint else None
        previous_remote_head = checkpoint["head"] if checkpoint else "0" * 64
        previous_local_sequence = checkpoint["local_sequence"] if checkpoint else 0
        previous_segment_count = checkpoint["segments"] if checkpoint else 0
        if checkpoint is not None:
            self.verify_checkpoint()
            matching_archive = None
            if source_archive:
                for record in self._history_cache:
                    if record["source_archive"] == source_archive:
                        matching_archive = record
                        break
            if source_archive == checkpoint["source_archive"]:
                if matching_archive is None or matching_archive["segments"] != checkpoint["segments"]:
                    raise OSError("Remote checkpoint history repeats an archive identity")
                if matching_archive["local_sequence"] != sequence or matching_archive["local_head"] != local_head or matching_archive["remote_key"] != self._segment_object_key(segment_hash=hashlib.sha256(segment).hexdigest(), remote_segment_number=matching_archive["segments"]):
                    raise OSError("Retry archive does not match its immutable remote history")
                return {"sequence": matching_archive["segments"], "local_sequence": sequence, "head": matching_archive["head"], "local_head": local_head, "segment_key": matching_archive["remote_key"], "segment_version": matching_archive["segment_version"], "checkpoint_version": checkpoint["version_id"], "source_archive": source_archive, "retained_until": "already-retained"}
            if matching_archive is not None:
                if matching_archive["local_sequence"] != sequence or matching_archive["local_head"] != local_head or matching_archive["remote_key"] != self._segment_object_key(segment_hash=hashlib.sha256(segment).hexdigest(), remote_segment_number=matching_archive["segments"]):
                    raise OSError("Retry archive does not match its immutable remote history")
                return {"sequence": matching_archive["segments"], "local_sequence": sequence, "head": matching_archive["head"], "local_head": local_head, "segment_key": matching_archive["remote_key"], "segment_version": matching_archive["segment_version"], "checkpoint_version": checkpoint["version_id"], "source_archive": source_archive, "retained_until": "already-retained"}
        if checkpoint is not None and source_archive == checkpoint["source_archive"]:
            if sequence != previous_local_sequence or local_head != checkpoint["local_head"] or hashlib.sha256(segment).hexdigest() != checkpoint["remote_key"].rsplit("-", 1)[-1].removesuffix(".jsonl"):
                raise OSError("Retry for recorded archive does not match stored content")
            return {"sequence": checkpoint["segments"], "local_sequence": sequence, "head": checkpoint["head"], "local_head": local_head, "segment_key": checkpoint["remote_key"], "segment_version": checkpoint["segment_version"], "checkpoint_version": checkpoint["version_id"], "source_archive": source_archive, "retained_until": "already-retained"}

        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retention_days)
        segment_hash = hashlib.sha256(segment).hexdigest()
        remote_segment_number = previous_segment_count + 1
        segment_key = self._segment_object_key(segment_hash=segment_hash, remote_segment_number=remote_segment_number)
        existing_segment = self._head_if_exists(segment_key)
        if existing_segment is not None:
            raise OSError("Uncheckpointed immutable segment already exists; refusing possible fork or partial-write recovery")
        segment_version = self._put_locked(key=segment_key, body=segment, retain_until=retain_until, metadata={"head-sha256": local_head, "local-sequence": str(sequence), "remote-segment": str(remote_segment_number)})
        remote_head = self._remote_head(previous_remote_head, segment_key, segment_hash, remote_segment_number, sequence)
        checkpoint_record = {"version": 1, "sequence": remote_segment_number, "head": remote_head, "remote_key": segment_key, "segment_version": segment_version, "local_sequence": sequence, "local_head": local_head, "previous_head": previous_remote_head, "segments": remote_segment_number, "source_archive": source_archive}
        checkpoint_payload = json.dumps(checkpoint_record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        history_payload = checkpoint_payload
        history_key = f"{self.prefix}/checkpoints/{remote_segment_number:020d}.json"
        if self._head_if_exists(history_key) is not None:
            raise OSError("Uncheckpointed immutable history record already exists; refusing possible fork or partial-write recovery")
        self._put_locked(key=history_key, body=history_payload, retain_until=retain_until, metadata={"head-sha256": remote_head, "sequence": str(sequence)})
        checkpoint_key = f"{self.prefix}/checkpoint.json"
        checkpoint_version = self._put_locked(key=checkpoint_key, body=checkpoint_payload, retain_until=retain_until, metadata={"head-sha256": remote_head, "sequence": str(sequence)})
        return {"sequence": remote_segment_number, "local_sequence": sequence, "head": remote_head, "local_head": local_head, "segment_key": segment_key, "segment_version": segment_version, "checkpoint_version": checkpoint_version, "source_archive": source_archive, "retained_until": retain_until.isoformat()}
