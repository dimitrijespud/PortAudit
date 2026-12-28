"""Unit tests for listening socket parsing and bind-scope classification."""

from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from portaudit.sockets import classify_bind_scope, parse_local_endpoint, parse_ss_output

SAMPLE_SS = """\
tcp LISTEN 0 511 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=1001,fd=6))
tcp LISTEN 0 511 127.0.0.53%lo:53 0.0.0.0:*
tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=900,fd=3))
udp UNCONN 0 0 224.0.0.251:5353 0.0.0.0:* users:(("avahi",pid=500,fd=12))
udp UNCONN 0 0 [fe80::2727:e7e8:7317:a36d]%wlp2s0:546 [::]:*
udp UNCONN 0 0 *:27036 *:* users:(("steam",pid=312,fd=128))
udp UNCONN 0 0 0.0.0.0%virbr0:67 0.0.0.0:*
"""


class TestSockets(unittest.TestCase):
    def test_parse_local_endpoint_variants(self) -> None:
        self.assertEqual(parse_local_endpoint("0.0.0.0:80"), ("0.0.0.0", None, 80))
        self.assertEqual(parse_local_endpoint("127.0.0.53%lo:53"), ("127.0.0.53", "lo", 53))
        self.assertEqual(parse_local_endpoint("[::]:22"), ("::", None, 22))
        self.assertEqual(parse_local_endpoint("[fe80::1]%wlp2s0:546"), ("fe80::1", "wlp2s0", 546))
        self.assertEqual(parse_local_endpoint("*:27036"), ("*", None, 27036))

    def test_classify_bind_scope(self) -> None:
        self.assertEqual(classify_bind_scope("127.0.0.1"), "loopback")
        self.assertEqual(classify_bind_scope("::1"), "loopback")
        self.assertEqual(classify_bind_scope("0.0.0.0", "lo"), "loopback")
        self.assertEqual(classify_bind_scope("224.0.0.251"), "multicast")
        self.assertEqual(classify_bind_scope("0.0.0.0"), "any")
        self.assertEqual(classify_bind_scope("*"), "any")
        self.assertEqual(classify_bind_scope("::"), "any")
        self.assertEqual(classify_bind_scope("0.0.0.0", "virbr0"), "lan")
        self.assertEqual(classify_bind_scope("192.168.1.10"), "lan")

    def test_parse_ss_output(self) -> None:
        recs = parse_ss_output(SAMPLE_SS, enrich=False)
        self.assertEqual(len(recs), 7)
        by_port = {(r["proto"], r["port"]): r for r in recs}

        redis = by_port[("tcp", 6379)]
        self.assertEqual(redis["scope"], "any")
        self.assertEqual(redis["process"], "redis-server")
        self.assertIn("Redis", redis["risk_label"])

        dns = by_port[("tcp", 53)]
        self.assertEqual(dns["scope"], "loopback")

        mdns = by_port[("udp", 5353)]
        self.assertEqual(mdns["scope"], "multicast")

        dhcp = by_port[("udp", 67)]
        self.assertEqual(dhcp["scope"], "lan")
        self.assertEqual(dhcp["iface"], "virbr0")


if __name__ == "__main__":
    unittest.main()
