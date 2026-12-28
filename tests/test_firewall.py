"""Unit tests for ufw, firewalld, nftables parsers and exposure correlation."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from portaudit.firewall import (
    evaluate_port_exposure,
    parse_firewalld_output,
    parse_nft_ruleset,
    parse_ufw_status,
)

SAMPLE_UFW_ACTIVE = """\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
80,443/tcp                 ALLOW IN    Anywhere
5432/tcp                   ALLOW IN    192.168.1.0/24
8000:8010/tcp              DENY IN     Anywhere
OpenSSH (v6)               ALLOW IN    Anywhere (v6)
"""

SAMPLE_FIREWALLD = """\
public (active)
  services: ssh dhcpv6-client https
  ports: 8080/tcp 9000-9010/udp
"""

SAMPLE_NFT = """\
table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        tcp dport { 22, 80, 443 } accept
        tcp dport 5432 ip saddr 10.0.0.0/8 accept
        udp dport 6000-6010 drop
    }
}
"""


class TestFirewallParsers(unittest.TestCase):
    def test_parse_ufw_inactive(self) -> None:
        fw = parse_ufw_status("Status: inactive\n")
        self.assertEqual(fw["backend"], "ufw")
        self.assertEqual(fw["status"], "inactive")

    def test_parse_ufw_active_and_exposure_truth_table(self) -> None:
        fw = parse_ufw_status(SAMPLE_UFW_ACTIVE)
        self.assertEqual(fw["status"], "active")
        self.assertEqual(fw["default_incoming"], "deny")

        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 22, "scope": "any"}, fw)["exposure"],
            "exposed",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 443, "scope": "any"}, fw)["exposure"],
            "exposed",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 5432, "scope": "any"}, fw)["exposure"],
            "restricted",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 8005, "scope": "any"}, fw)["exposure"],
            "blocked",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 9999, "scope": "any"}, fw)["exposure"],
            "blocked",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 8005, "scope": "loopback"}, fw)["exposure"],
            "local-only",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "udp", "port": 5353, "scope": "multicast"}, fw)["exposure"],
            "multicast",
        )

    def test_parse_firewalld(self) -> None:
        fw = parse_firewalld_output(SAMPLE_FIREWALLD)
        self.assertEqual(fw["backend"], "firewalld")
        self.assertEqual(fw["default_incoming"], "reject")
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 22, "scope": "any"}, fw)["exposure"],
            "exposed",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 8080, "scope": "any"}, fw)["exposure"],
            "exposed",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "udp", "port": 9005, "scope": "any"}, fw)["exposure"],
            "exposed",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 3306, "scope": "any"}, fw)["exposure"],
            "blocked",
        )

    def test_parse_nft_ruleset(self) -> None:
        fw = parse_nft_ruleset(SAMPLE_NFT)
        self.assertEqual(fw["backend"], "nftables")
        self.assertEqual(fw["default_incoming"], "drop")
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 80, "scope": "any"}, fw)["exposure"],
            "exposed",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 5432, "scope": "any"}, fw)["exposure"],
            "restricted",
        )
        self.assertEqual(
            evaluate_port_exposure({"proto": "udp", "port": 6005, "scope": "any"}, fw)["exposure"],
            "blocked",
        )

    def test_exposure_when_permission_denied_or_inactive(self) -> None:
        fw_perm = {"status": "permission_denied", "default_incoming": "unknown", "rules": []}
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 80, "scope": "any"}, fw_perm)["exposure"],
            "unknown-fw",
        )
        fw_off = {"status": "inactive", "default_incoming": "allow", "rules": []}
        self.assertEqual(
            evaluate_port_exposure({"proto": "tcp", "port": 80, "scope": "any"}, fw_off)["exposure"],
            "exposed",
        )


if __name__ == "__main__":
    unittest.main()
