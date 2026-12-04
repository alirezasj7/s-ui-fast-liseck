import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "kernel_gateway", Path(__file__).with_name("kernel-fast-liseck.py")
)
gateway = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gateway)


class InboundSelectionTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("create table inbounds (id integer primary key, type text, enable int, options blob)")
        self.args = argparse.Namespace(auto=True, inbound=None, gateway_port=19092)

    def insert(self, id, port, enabled=True, kind="fast-liseck", **options):
        options["listen_port"] = port
        self.db.execute("insert into inbounds values (?, ?, ?, ?)", (id, kind, enabled, json.dumps(options)))

    def test_waits_until_eligible_inbound_exists(self):
        self.insert(1, 9090, kind="hysteria2")
        self.insert(2, 9091, enabled=False)
        self.insert(3, 9092, kernel_routing=False)
        self.insert(4, 19094)
        self.assertIsNone(gateway.selected_inbound(self.db, self.args))
        self.insert(5, 9093)
        self.assertEqual(gateway.selected_inbound(self.db, self.args), (5, 9093))

    def test_reselects_when_an_inbound_is_disabled_or_its_port_changes(self):
        self.insert(1, 9091)
        self.insert(2, 9092)
        self.assertEqual(gateway.selected_inbound(self.db, self.args), (1, 9091))
        self.db.execute("update inbounds set enable=0 where id=1")
        self.assertEqual(gateway.selected_inbound(self.db, self.args), (2, 9092))
        self.db.execute("update inbounds set options=? where id=2", (json.dumps({"listen_port": 9093}),))
        self.assertEqual(gateway.selected_inbound(self.db, self.args), (2, 9093))


class PanelRoutingReadinessTest(unittest.TestCase):
    def test_waits_for_both_loopback_listeners_without_sending_traffic(self):
        tcp = "tcp LISTEN 0 4096 127.0.0.1:19094 0.0.0.0:*\n"
        udp = "udp UNCONN 0 0 127.0.0.1:19094 0.0.0.0:*\n"
        with patch.object(gateway, "command", side_effect=[tcp, tcp + udp]) as command:
            self.assertFalse(gateway.panel_routing_ready())
            self.assertTrue(gateway.panel_routing_ready())
        command.assert_called_with("ss", "-H", "-lntu", "src", "127.0.0.1:19094")


class WireGuardDatagramTest(unittest.TestCase):
    def test_decodes_standard_and_framed_handshakes(self):
        handshake = b"\x01" + bytes(147)
        self.assertEqual(gateway.wireguard_payload(handshake), (handshake, 0))
        for size in (1360, 1510):
            frame = bytes(3) + len(handshake).to_bytes(2, "big") + bytes(1) + handshake
            self.assertEqual(gateway.wireguard_payload(frame.ljust(size, b"\x00")), (handshake, size))
        self.assertEqual(gateway.wireguard_payload(handshake[:-1]), (b"", 0))


class DevicePeerTest(unittest.TestCase):
    def test_device_slots_have_separate_keys_and_addresses(self):
        key = bytes(range(32))
        identities = [gateway.device_identity(key, 1, slot) for slot in range(1, 5)]
        self.assertEqual([str(address) for _, address in identities], [
            "10.64.0.2", "10.128.0.2", "10.192.0.2", "100.64.0.2",
        ])
        self.assertEqual(len({secret for secret, _ in identities}), 4)
        self.assertEqual(hashlib.sha256(identities[1][0]).hexdigest(),
                         "23f00d6913c004aaf0ca663315b32aec8bd27bc1dca4a75c94d1da31007b5b9b")


if __name__ == "__main__":
    unittest.main()
