import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from serverroamer import cli


class MonitorContinuityTests(unittest.TestCase):

    def test_monitor_continues_after_block(self):
        cycles = []

        def snapshot(*args, **kwargs):
            cycles.append(1)

            if len(cycles) >= 2:
                cli._request_stop(0, None)

            return {
                "firewall_changes": 1,
                "collection_status": "ok",
                "audit_status": "ok",
                "source_errors": 0,
                "alerts": [],
            }

        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            config.write_text("{}")

            with patch.object(
                cli, "run_once", side_effect=snapshot
            ), patch.object(
                cli, "load_config"
            ) as load, patch.object(
                cli.subprocess, "run"
            ) as subprocess_run:

                load.return_value.interval_seconds = 0
                cli.run_forever(config)

                self.assertEqual(len(cycles), 2)
                subprocess_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
