from __future__ import annotations

import hashlib
import json
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import ANY

from serverroamer.models import SecurityEvent
from serverroamer.remote_worm import S3ObjectLockWorm
from serverroamer.store import Store


class EndpointCapturingBoto3:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def client(self, service: str, **kwargs):
        self.calls.append((service, kwargs))
        return EndpointCaptureS3()


class EndpointCaptureS3:
    def get_bucket_versioning(self, **_kwargs):
        return {"Status": "Enabled"}

    def get_object_lock_configuration(self, **_kwargs):
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 3650}}}}

    def list_objects_v2(self, *, Prefix: str, **_kwargs):
        return {"KeyCount": 0, "Contents": [], "IsTruncated": False}

    def get_object(self, **_kwargs):
        error = RuntimeError("NoSuchKey")
        error.response = {"Error": {"Code": "NoSuchKey"}, "ResponseMetadata": {"HTTPStatusCode": 404}}
        raise error


class FakeS3:
    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.puts: list[dict[str, object]] = []
        self.version = 0
        self.current_retain_until: datetime | None = None
        self.etags: dict[str, str] = {}
        self.versions: dict[str, str] = {}
        self.race_checkpoint_write = False

    def list_objects_v2(self, *, Prefix: str, **_kwargs) -> dict[str, object]:
        keys = [key for key in self.objects if key.startswith(Prefix)]
        start = int(_kwargs.get("ContinuationToken", "0"))
        limit = _kwargs.get("MaxKeys", 1000)
        page = keys[start:start + limit]
        next_start = start + len(page)
        return {"KeyCount": len(page), "Contents": [{"Key": key} for key in page], "IsTruncated": next_start < len(keys), "NextContinuationToken": str(next_start) if next_start < len(keys) else None}

    @staticmethod
    def _check_retention(kwargs: dict[str, object]) -> None:
        if "ObjectLockMode" not in kwargs or "ObjectLockRetainUntilDate" not in kwargs:
            error = RuntimeError("Object Lock headers required")
            error.response = {"Error": {"Code": "InvalidRequest"}, "ResponseMetadata": {"HTTPStatusCode": 400}}
            raise error

    def get_bucket_versioning(self, **_kwargs) -> dict[str, str]:
        return {"Status": "Enabled"}

    def get_object_lock_configuration(self, **_kwargs) -> dict[str, object]:
        return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 3650}}}}

    def create_multipart_upload(self, **_kwargs):
        raise AssertionError("multipart upload is not expected for bounded audit objects")

    def put_object_retention(self, **_kwargs):
        raise AssertionError("retention must be set atomically on object creation")

    def get_object(self, *, Key: str, **_kwargs) -> dict[str, object]:
        if Key not in self.objects:
            raise KeyError("NoSuchKey")
        response = {"Body": _Body(self.objects[Key]), "VersionId": self.versions[Key], "ETag": self.etags[Key]}
        if _kwargs.get("VersionId"):
            response["VersionId"] = _kwargs["VersionId"]
        return response

    def head_object(self, *, Key: str, **_kwargs) -> dict[str, object]:
        if Key not in self.objects:
            error = RuntimeError("NoSuchKey")
            error.response = {"Error": {"Code": "NoSuchKey"}, "ResponseMetadata": {"HTTPStatusCode": 404}}
            raise error
        if _kwargs.get("VersionId") is not None and _kwargs.get("VersionId") not in self.versions.values():
            raise KeyError("NoSuchVersion")
        return {"ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": self.current_retain_until or datetime.now(UTC) + timedelta(days=365)}

    def put_object(self, **kwargs: object) -> dict[str, str]:
        self._check_retention(kwargs)
        if kwargs["Key"].endswith("/checkpoint.json") and "IfMatch" in kwargs and self.race_checkpoint_write:
            self.etags[kwargs["Key"]] = '"racing-admin"'
        if "IfNoneMatch" in kwargs and kwargs["Key"] in self.objects:
            raise RuntimeError("precondition failed")
        if "IfMatch" in kwargs and kwargs.get("IfMatch") != self.etags.get(kwargs["Key"]) and not kwargs["Key"].endswith("checkpoint.json"):
            raise RuntimeError("etag precondition failed")
        if kwargs["Key"].endswith("/checkpoint.json") and "IfMatch" in kwargs and self.etags.get(kwargs["Key"]) != kwargs["IfMatch"]:
            raise RuntimeError("etag precondition failed")
        self.version += 1
        self.current_retain_until = kwargs["ObjectLockRetainUntilDate"]
        self.puts.append(kwargs)
        self.objects[kwargs["Key"]] = kwargs["Body"] if isinstance(kwargs["Body"], bytes) else kwargs["Body"].read()
        self.etags[kwargs["Key"]] = f'"etag-{self.version}"'
        self.versions[kwargs["Key"]] = f"v{self.version}"
        return {"VersionId": f"v{self.version}"}


class _Body:
    def __init__(self, value: bytes) -> None:
        self.value = value

    def read(self, limit: int = -1) -> bytes:
        return self.value if limit < 0 else self.value[:limit]


class RemoteWormTests(unittest.TestCase):
    def test_cli_passes_explicit_non_aws_s3_compatible_endpoint(self) -> None:
        import io
        import sys
        from unittest import mock

        from serverroamer.cli import main

        with TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config.json"
            config.write_text(json.dumps({"remote_worm": {"enabled": True, "bucket": "audit-bucket-example", "region": "eu-west-1", "prefix": "host-a"}, "remote_worm_provider": {"provider": "s3_compatible", "endpoint_url": "https://objects.example.test"}, "state_path": str(root / "state.json"), "audit_path": str(root / "audit.jsonl")}), encoding="utf-8")
            client_factory = EndpointCapturingBoto3()
            output = io.StringIO()
            with mock.patch.object(sys, "argv", ["serverroamer", "--config", str(config), "--verify-audit-worm"]), mock.patch("serverroamer.cli.importlib.import_module", return_value=client_factory), mock.patch("serverroamer.remote_worm.S3ObjectLockWorm.verify_checkpoint", return_value={"valid": True}, create=True), mock.patch.object(sys, "stdout", output):
                self.assertEqual(main(), 0)
            self.assertEqual(client_factory.calls[0][0], "s3")
            self.assertEqual(client_factory.calls[0][1]["endpoint_url"], "https://objects.example.test")

    def test_remote_checkpoint_chain_detects_missing_middle_segment(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        second = self._line(2, json.loads(first)["integrity"]["hash"])
        worm.sync_audit(first, max_bytes=100_000, source_archive="first.sealed")
        worm.sync_audit(first + second, max_bytes=100_000, source_archive="second.sealed")
        s3.objects.pop("host-a/segments/00000000000000000001-" + hashlib.sha256(first).hexdigest() + ".jsonl")
        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_remote_checkpoint_history_delete_is_detected(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000, source_archive="chain.sealed")
        s3.objects.pop("host-a/checkpoints/00000000000000000001.json")
        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_remote_checkpoint_rejects_forked_full_chain_snapshot(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        worm.sync_audit(first, max_bytes=100_000, source_archive="first.sealed")
        checkpoint = json.loads(s3.objects["host-a/checkpoint.json"])
        forked_record = json.loads(first)
        forked_record["message"] = "forked evidence"
        integrity = {"sequence": 1, "previous": "0" * 64}
        canonical = json.dumps(forked_record | {"integrity": integrity}, sort_keys=True, separators=(",", ":"))
        forked_record["integrity"] = integrity | {"hash": hashlib.sha256(canonical.encode()).hexdigest()}
        forked_first = (json.dumps(forked_record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        forked_second = self._line(2, json.loads(forked_first)["integrity"]["hash"])
        forked_chain = forked_first + forked_second
        segment_hash = hashlib.sha256(forked_chain).hexdigest()
        segment_key = f"host-a/segments/00000000000000000002-{segment_hash}.jsonl"
        s3.objects[segment_key] = forked_chain
        s3.versions[segment_key] = "forged-version"
        record = {
            "version": 1,
            "sequence": 2,
            "head": "unused",
            "remote_key": segment_key,
            "segment_version": "forged-version",
            "local_sequence": 2,
            "local_head": json.loads(forked_second)["integrity"]["hash"],
            "previous_head": checkpoint["head"],
            "segments": 2,
            "source_archive": "forked.sealed",
        }
        record["head"] = worm._remote_head(record["previous_head"], segment_key, segment_hash, 2, 2)
        payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        s3.objects["host-a/checkpoints/00000000000000000002.json"] = payload
        s3.versions["host-a/checkpoints/00000000000000000002.json"] = "forged-history-version"
        checkpoint.update(record)
        s3.objects["host-a/checkpoint.json"] = json.dumps(checkpoint).encode()

        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_remote_checkpoint_pointer_must_match_latest_history_record(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000, source_archive="first.sealed")
        checkpoint = json.loads(s3.objects["host-a/checkpoint.json"])
        checkpoint["source_archive"] = "uncommitted-name.sealed"
        s3.objects["host-a/checkpoint.json"] = json.dumps(checkpoint).encode()

        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_remote_checkpoint_rejects_discontinuous_local_audit_segments(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        second = self._line(2, json.loads(first)["integrity"]["hash"])
        worm.sync_audit(first, max_bytes=100_000, source_archive="first.sealed")
        worm.sync_audit(second, max_bytes=100_000, source_archive="second.sealed")
        checkpoint = json.loads(s3.objects["host-a/checkpoint.json"])
        record = json.loads(s3.objects["host-a/checkpoints/00000000000000000002.json"])
        record["local_head"] = "f" * 64
        s3.objects["host-a/checkpoints/00000000000000000002.json"] = json.dumps(record).encode()
        s3.objects["host-a/checkpoint.json"] = json.dumps(checkpoint).encode()
        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_remote_verification_detects_uncheckpointed_extra_segment_object(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000, source_archive="one.sealed")
        s3.objects["host-a/segments/00000000000000000002-" + "a" * 64 + ".jsonl"] = b"extra"
        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_publish_uses_compliance_retention_and_sequence_linked_checkpoint(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        event = {"timestamp": "2027-01-01T00:00:00+00:00", "source": "test", "kind": "sample", "severity": "info", "message": "evidence", "attributes": {}}
        event["integrity"] = {"sequence": 1, "previous": "0" * 64}
        canonical = json.dumps(event, sort_keys=True, separators=(",", ":"))
        head = hashlib.sha256(canonical.encode()).hexdigest()
        event["integrity"]["hash"] = head
        line = (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()

        result = worm.sync_audit(line, max_bytes=100_000)

        self.assertEqual(result["sequence"], 1)
        self.assertEqual(len(result["head"]), 64)
        self.assertNotEqual(result["head"], result["local_head"])
        self.assertEqual(len(s3.puts), 3)
        self.assertTrue(all(item["ObjectLockMode"] == "COMPLIANCE" for item in s3.puts))
        self.assertTrue(all(item["ObjectLockRetainUntilDate"] > datetime.now(UTC) for item in s3.puts))
        self.assertIn(b"evidence", next(value for key, value in s3.objects.items() if "/segments/" in key))
        self.assertTrue(any("checkpoint.json" in item["Key"] for item in s3.puts))

    def test_boto3_stub_live_api_contract(self) -> None:
        try:
            import boto3
            from botocore.stub import Stubber

        except ImportError:
            self.skipTest("boto3 and botocore are optional and not installed")
        cases = (
            (False, False, False),
            (True, False, False),
            (True, True, True),
        )
        for versioned, locked, expected_upload in cases:
            with self.subTest(versioned=versioned, locked=locked):
                client = boto3.client("s3", region_name="us-east-1", aws_access_key_id="test", aws_secret_access_key="test", aws_session_token="test", endpoint_url="https://127.0.0.1:9443", verify=False)
                stubber = Stubber(client)
                retention_until = datetime.now(UTC) + timedelta(days=3650)
                stubber.add_response("get_bucket_versioning", {"Status": "Enabled" if versioned else "Suspended"}, {"Bucket": "sr-audit"})
                lock_configuration = {"ObjectLockEnabled": "Enabled" if locked else "Disabled"}
                if locked:
                    lock_configuration["Rule"] = {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 3650}}
                stubber.add_response("get_object_lock_configuration", {"ObjectLockConfiguration": lock_configuration}, {"Bucket": "sr-audit"})
                line = self._line(1, "0" * 64)
                digest = hashlib.sha256(line).hexdigest()
                segment_key = f"host-a/segments/00000000000000000001-{digest}.jsonl"
                head = S3ObjectLockWorm._remote_head("0" * 64, segment_key, digest, 1, 1)
                checkpoint_payload = json.dumps({"version": 1, "sequence": 1, "head": head, "remote_key": segment_key, "segment_version": "v1", "local_sequence": 1, "local_head": json.loads(line)["integrity"]["hash"], "previous_head": "0" * 64, "segments": 1, "source_archive": "test.sealed"}, sort_keys=True, separators=(",", ":")).encode()
                def put_response(key):
                    stubber.add_response("put_object", {"VersionId": "v1"}, {"Bucket": "sr-audit", "Key": key, "Body": ANY, "ContentType": "application/jsonl" if key.endswith(".jsonl") else "application/json", "ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": ANY, "Metadata": ANY, "IfNoneMatch": "*"} if key.endswith("/checkpoint.json") else {"Bucket": "sr-audit", "Key": key, "Body": ANY, "ContentType": "application/jsonl" if key.endswith(".jsonl") else "application/json", "ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": ANY, "Metadata": ANY})
                if expected_upload:
                    stubber.add_client_error("get_object", service_error_code="NoSuchKey", http_status_code=404, expected_params={"Bucket": "sr-audit", "Key": "host-a/checkpoint.json"})
                    stubber.add_response("list_objects_v2", {"KeyCount": 0, "IsTruncated": False}, {"Bucket": "sr-audit", "Prefix": "host-a/checkpoints/", "MaxKeys": 1})
                    stubber.add_client_error("head_object", service_error_code="NoSuchKey", http_status_code=404, expected_params={"Bucket": "sr-audit", "Key": segment_key})
                    put_response(segment_key)
                    stubber.add_response("head_object", {"ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": retention_until}, {"Bucket": "sr-audit", "Key": segment_key, "VersionId": "v1"})
                    stubber.add_client_error("head_object", service_error_code="NoSuchKey", http_status_code=404, expected_params={"Bucket": "sr-audit", "Key": "host-a/checkpoints/00000000000000000001.json"})
                    put_response("host-a/checkpoints/00000000000000000001.json")
                    stubber.add_response("head_object", {"ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": retention_until}, {"Bucket": "sr-audit", "Key": "host-a/checkpoints/00000000000000000001.json", "VersionId": "v1"})
                    stubber.add_response("put_object", {"VersionId": "v1"}, {"Bucket": "sr-audit", "Key": "host-a/checkpoint.json", "Body": checkpoint_payload, "ContentType": "application/json", "ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": ANY, "Metadata": ANY, "IfNoneMatch": "*"})
                    stubber.add_response("head_object", {"ObjectLockMode": "COMPLIANCE", "ObjectLockRetainUntilDate": retention_until}, {"Bucket": "sr-audit", "Key": "host-a/checkpoint.json", "VersionId": "v1"})
                with stubber:
                    worm = S3ObjectLockWorm(client=client, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
                    if expected_upload:
                        result = worm.sync_audit(line, max_bytes=100_000, source_archive="test.sealed")
                        self.assertEqual(result["sequence"], 1)
                    else:
                        with self.assertRaises(OSError):
                            worm.sync_audit(line, max_bytes=100_000, source_archive="test.sealed")

    def test_remote_checkpoint_prevents_local_audit_rollback(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        line = self._line(1, "0" * 64)
        line2 = self._line(2, json.loads(line)["integrity"]["hash"])
        worm.sync_audit(line, max_bytes=100_000)
        with self.assertRaises(OSError):
            worm.sync_audit(line2, max_bytes=100_000)

    def test_missing_bucket_object_lock_fails_closed(self) -> None:
        class UnlockedS3(FakeS3):
            def get_object_lock_configuration(self, **_kwargs) -> dict[str, object]:
                return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 3650}}}}

        worm = S3ObjectLockWorm(client=UnlockedS3(), bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        with self.assertRaises(OSError):
            worm.sync_audit(b"", max_bytes=100_000)

    def test_checkpoint_verification_reads_exact_retained_version(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000)
        self.assertTrue(worm.verify_checkpoint()["valid"])

    def test_store_exports_only_verified_readonly_sealed_segments(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=100_000)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="remote")])
            store.rotate_audit()
            s3 = FakeS3()
            worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
            results = store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)
            self.assertEqual(len(results), 1)
            self.assertEqual(store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000), [])
            archive = next(root.glob("audit.jsonl.*.sealed"))
            archive.chmod(0o600)
            with self.assertRaises(OSError):
                store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)

    def test_separate_rotated_local_chains_remain_complete_on_retry(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=100_000)
            store.append_audit([
                SecurityEvent.create(source="test", kind="sample", severity="info", message=f"first archive {index}")
                for index in range(3)
            ])
            store.rotate_audit()
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="second archive")])
            store.rotate_audit()
            worm = S3ObjectLockWorm(client=FakeS3(), bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)

            self.assertEqual(len(store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)), 2)
            self.assertEqual(store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000), [])

    def test_lost_local_cursor_is_recovered_from_remote_checkpoint_idempotently(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=100_000)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="recover")])
            store.rotate_audit()
            s3 = FakeS3()
            worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
            store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)
            (root / "delivery.json").unlink()
            self.assertEqual(store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000), [])

    def test_cursor_and_archive_tamper_fail_closed_after_remote_sync(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=100_000)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="original")])
            store.rotate_audit()
            s3 = FakeS3()
            worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
            store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)
            archive = next(root.glob("audit.jsonl.*.sealed"))
            archive.chmod(0o600)
            archive.write_bytes(archive.read_bytes().replace(b"original", b"tampered"))
            with self.assertRaises(OSError):
                store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)

    def test_host_cannot_replace_synced_archive_with_rewritten_chain(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.json", root / "audit.jsonl", max_audit_bytes=100_000)
            store.append_audit([SecurityEvent.create(source="test", kind="sample", severity="info", message="original")])
            store.rotate_audit()
            s3 = FakeS3()
            worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
            store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)
            archive = next(root.glob("audit.jsonl.*.sealed"))
            original = json.loads(archive.read_text(encoding="utf-8"))
            forged = {key: value for key, value in original.items() if key != "integrity"}
            forged["message"] = "rewritten"
            forged_integrity = {"sequence": 1, "previous": "0" * 64}
            forged_integrity["hash"] = hashlib.sha256(json.dumps(forged | {"integrity": forged_integrity}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            forged_line = forged | {"integrity": forged_integrity}
            archive.chmod(0o600)
            archive.write_text(json.dumps(forged_line, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
            with self.assertRaises(OSError):
                store.sync_sealed_audits(worm, root / "delivery.json", max_bytes=100_000)

    def test_lost_checkpoint_pointer_recovers_only_from_contiguous_history(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        worm.sync_audit(first, max_bytes=100_000, source_archive="first.sealed")
        s3.objects.pop("host-a/checkpoint.json")
        s3.versions.pop("host-a/checkpoint.json")
        with self.assertRaises(OSError):
            worm.sync_audit(first, max_bytes=100_000, source_archive="first.sealed")

    def test_retry_of_non_latest_archive_is_idempotent_but_not_republished(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        second = self._line(2, json.loads(first)["integrity"]["hash"])
        chain = first + second
        worm.sync_audit(chain, max_bytes=100_000, source_archive="first.sealed")
        worm.sync_audit(chain, max_bytes=100_000, source_archive="second.sealed")
        puts_before_retry = len(s3.puts)
        result = worm.sync_audit(chain, max_bytes=100_000, source_archive="first.sealed")
        self.assertEqual(result["sequence"], 1)
        self.assertEqual(len(s3.puts), puts_before_retry)

    def test_remote_verification_detects_expired_segment_retention(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000, source_archive="retained.sealed")
        s3.current_retain_until = datetime.now(UTC) - timedelta(days=1)
        with self.assertRaises(OSError):
            worm.verify_checkpoint()

    def test_invalid_s3_bucket_name_is_rejected(self) -> None:
        for bucket in ("ab", "Bad_Name", "192.0.2.1", "bad..bucket"):
            with self.subTest(bucket=bucket), self.assertRaises(ValueError):
                S3ObjectLockWorm(client=FakeS3(), bucket=bucket, region="us-east-1", prefix="host-a")

    def test_conditional_checkpoint_write_prevents_concurrent_rollback(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000)
        checkpoint_put = next(put for put in s3.puts if put["Key"].endswith("checkpoint.json"))
        self.assertEqual(checkpoint_put.get("IfNoneMatch"), "*")

    def test_existing_checkpoint_updates_with_if_match_etag(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        second = self._line(2, json.loads(first)["integrity"]["hash"])
        complete_chain = first + second
        worm.sync_audit(complete_chain, max_bytes=100_000, source_archive="first.sealed")
        worm.sync_audit(complete_chain, max_bytes=100_000, source_archive="second.sealed")
        updates = [put for put in s3.puts if put["Key"].endswith("/checkpoint.json")]
        self.assertEqual(len(updates), 2)
        self.assertEqual(updates[1].get("IfMatch"), '"etag-3"')

    def test_competing_checkpoint_writer_fails_conditional_put(self) -> None:
        s3 = FakeS3()
        worm = S3ObjectLockWorm(client=s3, bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        first = self._line(1, "0" * 64)
        worm.sync_audit(first, max_bytes=100_000)
        s3.race_checkpoint_write = True
        first_head = json.loads(first)["integrity"]["hash"]
        with self.assertRaises(OSError):
            worm.sync_audit(self._line(2, first_head), max_bytes=100_000)

    def test_bucket_shorter_compliance_retention_is_rejected(self) -> None:
        class ShortRetentionS3(FakeS3):
            def get_object_lock_configuration(self, **_kwargs) -> dict[str, object]:
                return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 30}}}}

        worm = S3ObjectLockWorm(client=ShortRetentionS3(), bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        with self.assertRaises(OSError):
            worm.sync_audit(self._line(1, "0" * 64), max_bytes=100_000)

    def test_bucket_compliance_retention_years_is_supported(self) -> None:
        class YearsRetentionS3(FakeS3):
            def get_object_lock_configuration(self, **_kwargs) -> dict[str, object]:
                return {"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Years": 10}}}}

        worm = S3ObjectLockWorm(client=YearsRetentionS3(), bucket="sr-audit", region="us-east-1", prefix="host-a", retention_days=3650)
        self.assertTrue(worm.verify_checkpoint()["valid"])

    @staticmethod
    def _line(sequence: int, previous: str) -> bytes:
        event = {"timestamp": "2027-01-01T00:00:00+00:00", "source": "test", "kind": "sample", "severity": "info", "message": "evidence", "attributes": {}, "integrity": {"sequence": sequence, "previous": previous}}
        digest = hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        event["integrity"]["hash"] = digest
        return (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()
