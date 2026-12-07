import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from serverroamer.rollback_watchdog import rollback_if_armed

from serverroamer.automatic_response import (
    apply_request_in_privileged_worker,
)


class Phase4Tests(unittest.TestCase):

    def test_rollback_inspection_failure(self):

        with tempfile.TemporaryDirectory() as directory:

            marker = Path(directory) / "rollback"
            marker.write_text("armed")

            result = subprocess.CompletedProcess(
                args=[],
                returncode=1,
                stdout="",
                stderr="Operation not permitted",
            )

            with patch(
                "serverroamer.rollback_watchdog.Path.is_file",
                return_value=True,
            ), patch(
                "serverroamer.rollback_watchdog.subprocess.run",
                return_value=result,
            ):
                with self.assertRaises(RuntimeError):
                    rollback_if_armed(marker)

            self.assertTrue(marker.exists())

    def test_rollback_absent_table(self):

        with tempfile.TemporaryDirectory() as directory:

            marker = Path(directory) / "rollback"
            marker.write_text("armed")

            result = subprocess.CompletedProcess(
                args=[],
                returncode=1,
                stdout="",
                stderr="No such file or directory",
            )

            with patch(
                "serverroamer.rollback_watchdog.Path.is_file",
                return_value=True,
            ), patch(
                "serverroamer.rollback_watchdog.subprocess.run",
                return_value=result,
            ):
                self.assertTrue(rollback_if_armed(marker))

            self.assertFalse(marker.exists())

    def test_rollback_without_marker(self):

        with tempfile.TemporaryDirectory() as directory:

            marker = Path(directory) / "missing"

            with patch(
                "serverroamer.rollback_watchdog.subprocess.run"
            ) as command:

                self.assertFalse(rollback_if_armed(marker))
                command.assert_not_called()

    def test_invalid_broker_schema(self):

        for version in (True, False, 1.0, "1", 0, 2):

            with self.subTest(version=version):

                request = {
                    "schema": version,
                    "request_id": "0" * 64,
                    "collection_status": "ok",
                    "auth_evidence": [],
                    "alerts": [],
                }

                with self.assertRaisesRegex(
                    ValueError,
                    "unsupported or degraded",
                ):
                    apply_request_in_privileged_worker(
                        request,
                        Path("unused.json"),
                    )

    def test_degraded_broker_request(self):

        request = {
            "schema": 1,
            "request_id": "0" * 64,
            "collection_status": "degraded",
            "auth_evidence": [],
            "alerts": [],
        }

        with self.assertRaises(ValueError):
            apply_request_in_privileged_worker(
                request,
                Path("unused.json"),
            )


if __name__ == "__main__":
    unittest.main()
