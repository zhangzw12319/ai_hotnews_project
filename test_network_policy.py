"""Synthetic only: never query the test runner's network or contact a peer."""
import subprocess
import unittest
from unittest.mock import patch

import network_policy as policy


class HomeNetworkTests(unittest.TestCase):
    def setUp(self):
        self.host = "10.203.37.12"
        self.clients = ["10.203.37.30", "10.203.37.31"]
        self.card = dict(address=self.host, prefix=24, gateway="10.203.37.254",
                         index=7, digest="A" * 64)
        self.state = {"local": [self.host, "10.203.37.13"], "lan": [self.card]}
        snapshot = patch.object(policy, "_snapshot", return_value=self.state)
        self.snapshot = snapshot.start()
        self.addCleanup(snapshot.stop)
        route = patch.object(policy, "_route", return_value=self.card["index"])
        self.route = route.start()
        self.addCleanup(route.stop)

    def test_only_explicit_clients_enrolled(self):
        self.assertEqual(policy.suggested_address(), self.host)
        fingerprint = policy.enroll(self.host, self.clients)
        self.assertRegex(fingerprint, "^[a-f0-9]{64}$")
        self.assertTrue(policy.matches(self.host, self.clients[::-1], fingerprint))
        self.assertFalse(policy.matches(self.host, self.clients + ["10.203.37.32"], fingerprint))
        self.assertFalse(policy.matches(self.host, self.clients, None))

    def test_reject_non_addresses_or_wrong_network(self):
        for invalid in (None, [], "*", "0.0.0.0", "127.0.0.1", "::1", "100.100.100.100",
                        "169.254.1.1", "10.203.37.0/24", "10.203.37.*", "10.203.37.0",
                        "10.203.37.255", "10.203.37.13", "10.203.38.30", self.host,
                        self.card["gateway"], "172.32.1.1", "192.0.2.2"):
            with self.subTest(client=invalid), self.assertRaises(ValueError):
                policy.enroll(self.host, self.clients + [invalid])
        for clients in (None, [], "10.203.37.31"):
            with self.assertRaises(ValueError):
                policy.enroll(self.host, clients)
        for wrong in ("0.0.0.0", "10.203.37.13", "100.100.100.100", None):
            with self.assertRaises(ValueError):
                policy.enroll(wrong, self.clients)

    def test_same_addresses_but_different_network(self):
        fingerprint = policy.enroll(self.host, self.clients)
        # The probe digests the network profile, adapter and gateway identity.
        self.card["digest"] = "B" * 64
        self.assertFalse(policy.matches(self.host, self.clients, fingerprint))
        self.card["digest"] = "A" * 64
        self.card["prefix"] = 23
        self.assertFalse(policy.matches(self.host, self.clients, fingerprint))

    def test_ambiguous_or_partially_observed_network(self):
        self.state["lan"].append(dict(self.card, index=8))
        self.assertEqual(policy.suggested_address(), "")
        with self.assertRaises(ValueError):
            policy.enroll(self.host, self.clients)
        self.state["lan"].pop()
        for change in ({"digest": ""}, {"prefix": 0}, {"gateway": "10.203.38.254"}):
            with patch.dict(self.card, change):
                self.assertEqual(policy.suggested_address(), "")
        self.state["lan"].clear()
        self.assertEqual(policy.suggested_address(), "")

    def test_route_changes_to_another_interface(self):
        fingerprint = policy.enroll(self.host, self.clients)
        self.route.side_effect = lambda ip: 8 if str(ip) == self.clients[0] else 7
        self.assertFalse(policy.matches(self.host, self.clients, fingerprint))
        self.route.side_effect = OSError()
        self.assertEqual(policy.suggested_address(), "")

    def test_probe_unavailable_fails_closed(self):
        fingerprint = policy.enroll(self.host, self.clients)
        for error in (OSError(), ValueError(), subprocess.TimeoutExpired("probe", 1)):
            self.snapshot.side_effect = error
            self.assertEqual(policy.suggested_address(), "")
            self.assertFalse(policy.matches(self.host, self.clients, fingerprint))
            with self.assertRaisesRegex(ValueError, "无法确认家庭网络"):
                policy.enroll(self.host, self.clients)
