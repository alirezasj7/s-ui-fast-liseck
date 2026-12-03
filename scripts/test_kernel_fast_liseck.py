import argparse
import importlib.util
import json
from pathlib import Path
import sqlite3
import unittest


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


if __name__ == "__main__":
    unittest.main()
