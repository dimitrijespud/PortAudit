"""Unit tests for baseline persistence and drift diffing."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from portaudit.baseline import diff_baselines, list_baselines, save_baseline


class TestBaseline(unittest.TestCase):
    def test_save_and_list_baselines(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pau_base_") as tmpdir:
            data_dir = pathlib.Path(tmpdir)
            fw = {"backend": "ufw", "status": "active", "default_incoming": "deny", "rules": []}
            socks = [{"proto": "tcp", "port": 22, "scope": "any", "exposure": "exposed", "process": "sshd"}]
            s1 = save_baseline(socks, fw, label="first", data_dir=data_dir)
            self.assertTrue(pathlib.Path(s1["baseline_path"]).exists())
            save_baseline(socks, fw, label="second", data_dir=data_dir)

            listed = list_baselines(data_dir=data_dir)
            self.assertEqual(len(listed), 2)
            self.assertEqual(listed[0]["label"], "second")
            self.assertEqual(listed[1]["label"], "first")

    def test_diff_baselines_detects_all_changes(self) -> None:
        baseline = {
            "timestamp": "2026-12-28T10:00:00+00:00",
            "label": "initial",
            "firewall": {"backend": "ufw", "status": "active", "default_incoming": "deny"},
            "sockets": [
                {"proto": "tcp", "port": 22, "scope": "any", "exposure": "exposed", "process": "sshd"},
                {"proto": "tcp", "port": 8080, "scope": "loopback", "exposure": "local-only", "process": "python3"},
                {"proto": "tcp", "port": 9000, "scope": "any", "exposure": "blocked", "process": "oldsvc"},
            ],
        }
        current = [
            {"proto": "tcp", "port": 22, "scope": "any", "exposure": "exposed", "process": "dropbear"},
            {"proto": "tcp", "port": 8080, "scope": "any", "exposure": "exposed", "process": "python3"},
            {"proto": "tcp", "port": 6379, "scope": "any", "exposure": "exposed", "process": "redis", "risk_label": "Redis"},
        ]
        curr_fw = {"backend": "ufw", "status": "inactive", "default_incoming": "allow"}

        diff = diff_baselines(baseline, current, curr_fw)
        self.assertEqual([a["port"] for a in diff["added"]], [6379])
        self.assertEqual([r["port"] for r in diff["removed"]], [9000])
        self.assertEqual(diff["exposure_changed"][0]["port"], 8080)
        self.assertTrue(diff["exposure_changed"][0]["escalated"])
        self.assertEqual(diff["process_changed"][0]["port"], 22)
        self.assertTrue(diff["firewall_changed"])


if __name__ == "__main__":
    unittest.main()
