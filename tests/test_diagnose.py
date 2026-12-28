"""Unit tests for PortAudit diagnosis engine."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from portaudit.diagnose import diagnose_diff, diagnose_scan


class TestDiagnose(unittest.TestCase):
    def test_scan_high_risk_exposed(self) -> None:
        diags = diagnose_scan(
            [
                {
                    "proto": "tcp",
                    "port": 6379,
                    "scope": "any",
                    "exposure": "exposed",
                    "risk_label": "Redis (often unauthenticated)",
                }
            ],
            {"status": "inactive"},
        )
        codes = {d.code for d in diags}
        self.assertIn("HIGH_RISK_PORT_EXPOSED", codes)
        self.assertIn("FIREWALL_INACTIVE", codes)

    def test_scan_healthy(self) -> None:
        diags = diagnose_scan(
            [
                {"proto": "tcp", "port": 5432, "scope": "loopback", "exposure": "local-only", "risk_label": "PostgreSQL"},
                {"proto": "tcp", "port": 631, "scope": "any", "exposure": "blocked", "risk_label": None},
            ],
            {"status": "active"},
        )
        self.assertEqual(len(diags), 1)
        self.assertEqual(diags[0].code, "HEALTHY")

    def test_diff_new_exposed_escalated_and_fw_drift(self) -> None:
        diags = diagnose_diff(
            {
                "added": [{"proto": "tcp", "port": 6379, "exposure": "exposed"}],
                "removed": [],
                "exposure_changed": [{"proto": "tcp", "port": 8080, "before_exposure": "local-only", "after_exposure": "exposed", "escalated": True}],
                "process_changed": [],
                "firewall_changed": True,
                "firewall_changes": ["status: active -> inactive"],
            }
        )
        codes = {d.code for d in diags}
        self.assertIn("BASELINE_NEW_EXPOSED_PORT", codes)
        self.assertIn("BASELINE_EXPOSURE_ESCALATED", codes)
        self.assertIn("BASELINE_FIREWALL_DRIFT", codes)

    def test_diff_match(self) -> None:
        diags = diagnose_diff(
            {"added": [], "removed": [], "exposure_changed": [], "process_changed": [], "firewall_changed": False}
        )
        self.assertEqual(diags[0].code, "BASELINE_MATCH")


if __name__ == "__main__":
    unittest.main()
