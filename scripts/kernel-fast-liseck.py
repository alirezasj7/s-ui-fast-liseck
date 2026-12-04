#!/usr/bin/env python3
"""Use Linux WireGuard for one Fast Liseck inbound managed by S-UI."""

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
from collections import Counter


DEVICE = "wg-sui-fl"
TABLE = "sui_fast_liseck_kernel"
STATE = Path("/run/sui-fast-liseck-kernel/state")
PORT = 51824
POLICY_TABLE = 20994
POLICY_MARK = "0x46534c"
POLICY_PRIORITY = 10994
PANEL_PORT = 19094
COMPACT_FRAME = 1360
LEGACY_FRAME = 1510
WIREGUARD_HANDSHAKE_SIZES = {1: 148, 2: 92, 3: 64}
# Keep the per-device identities in sync with core/protocol/fastliseck/options.go.
DEVICE_POOLS = tuple(ipaddress.IPv4Network(cidr) for cidr in (
    "10.64.0.0/10", "10.128.0.0/10", "10.192.0.0/10", "100.64.0.0/10",
))
CLIENT_SOURCES = "{ " + ", ".join(map(str, DEVICE_POOLS)) + " }"


class InboundChanged(Exception):
    """Release the listeners when the selected inbound changes."""


def command(*args, data=None, check=True):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=check, timeout=7).stdout


def cleanup():
    if not STATE.exists():
        return
    prior, _, panel = STATE.read_text().strip().partition(" ")
    command("nft", "delete", "table", "inet", TABLE, check=False)
    if panel == "panel":
        command("ip", "-4", "rule", "del", "priority", str(POLICY_PRIORITY),
                "fwmark", POLICY_MARK, "lookup", str(POLICY_TABLE), check=False)
        command("ip", "-4", "route", "del", "local", "default", "dev", "lo",
                "table", str(POLICY_TABLE), check=False)
    command("ip", "link", "del", DEVICE, check=False)
    if prior == "0" and panel != "panel":
        command("sysctl", "-qw", "net.ipv4.ip_forward=0")
    STATE.unlink(missing_ok=True)


def profile(db, inbound):
    row = db.execute(
        "select options from inbounds where id=? and type='fast-liseck' and enable=1", (inbound,)
    ).fetchone()
    if not row:
        raise RuntimeError("Fast Liseck inbound is disabled or missing")
    options = json.loads(row[0])
    key = base64.b64decode(options["private_key"], validate=True)
    if len(key) != 32:
        raise RuntimeError("Invalid Fast Liseck server key")
    peers = []
    for client, count in db.execute("""
        select distinct c.id, c.fast_liseck_devices from clients c, json_each(cast(c.inbounds as text)) b
        where b.value=? and c.enable=1 and (c.expiry<=0 or c.expiry>unixepoch())
        and (c.volume<=0 or c.up+c.down<c.volume)
        order by c.id
    """, (inbound,)):
        if not 0 < client < (1 << 22) - 2:
            raise RuntimeError("Client ID exceeds the Fast Liseck IPv4 pool")
        count = count or 1
        if not 1 <= count <= len(DEVICE_POOLS):
            raise RuntimeError("Invalid Fast Liseck device count")
        peers.extend((client, slot) for slot in range(1, count + 1))
    return options, key, peers


def device_identity(key, client, slot):
    identity = client.to_bytes(8, "big")
    if slot > 1:
        identity += bytes((slot,))
    secret = hmac.new(key, b"s-ui-fast-liseck/peer-key/v1:" + identity, hashlib.sha256).digest()
    return secret, DEVICE_POOLS[slot - 1][client + 1]


class Peers:
    def __init__(self, db, inbound):
        self.db = db
        self.inbound = inbound
        self.snapshot = None
        self.clients = {}
        self.stats = {}
        self.device_routes = set()

    def account(self):
        current = {}
        deltas = []
        for line in command("wg", "show", DEVICE, "transfer").splitlines():
            peer, rx, tx = line.split()
            client = self.clients.get(peer)
            if client is None:
                continue
            rx, tx = int(rx), int(tx)
            old_rx, old_tx = self.stats.get(peer, (0, 0))
            up = rx - old_rx if rx >= old_rx else rx
            down = tx - old_tx if tx >= old_tx else tx
            current[peer] = (rx, tx)
            if up or down:
                deltas.append((up, down, client))
        if deltas:
            with self.db:
                self.db.executemany(
                    "update clients set up=up+?, down=down+?, online_at=unixepoch() where id=?", deltas
                )
        self.stats = current

    def sync(self, public_port):
        self.account()
        options, key, peers = profile(self.db, self.inbound)
        if options["listen_port"] != public_port:
            raise RuntimeError("Fast Liseck port changed; restart its kernel service")
        identity = key, tuple(peers)
        if self.snapshot == identity:
            return bool(options.get("redundant_send"))
        clients = {}
        config = f"[Interface]\nPrivateKey = {options['private_key']}\nListenPort = {PORT}\n"
        device_routes = set()
        for client, slot in peers:
            secret, addr = device_identity(key, client, slot)
            public = command("wg", "pubkey", data=base64.b64encode(secret).decode() + "\n").strip()
            config += f"\n[Peer]\nPublicKey = {public}\nAllowedIPs = {addr}/32\n"
            clients[public] = client
            if slot > 1:
                device_routes.add(addr)
        for addr in sorted(device_routes - self.device_routes):
            command("ip", "-4", "route", "add", f"{addr}/32", "dev", DEVICE)
        with tempfile.NamedTemporaryFile(mode="w", dir=STATE.parent) as file:
            file.write(config)
            file.flush()
            command("wg", "syncconf", DEVICE, file.name)
        for addr in sorted(self.device_routes - device_routes):
            command("ip", "-4", "route", "del", f"{addr}/32", "dev", DEVICE)
        self.device_routes = device_routes
        self.clients = clients
        self.snapshot = identity
        return bool(options.get("redundant_send"))


def setup_firewall(args, port, forward):
    direct = f"ip daddr {args.address} udp dport {port}"
    if args.relay:
        direct = f"ip saddr != {args.relay} " + direct
    deny = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }"
    guard = "drop" if forward == "0" else ""
    intercept = ""
    accept_panel = ""
    forward_direct = f"""
        iifname "{DEVICE}" oifname "{args.wan}" ip saddr {CLIENT_SOURCES} accept
        iifname "{args.wan}" oifname "{DEVICE}" ct state established,related accept
    """
    masquerade = f'iifname "{DEVICE}" oifname "{args.wan}" ip saddr {CLIENT_SOURCES} masquerade'
    if args.panel_routing:
        accept_panel = f'iifname "{DEVICE}" meta mark {POLICY_MARK} accept'
        forward_direct = masquerade = guard = ""
        intercept = f"""
    chain panel_routing {{
        type filter hook prerouting priority mangle; policy accept;
        iifname "{DEVICE}" ip daddr {deny} drop
        iifname "{DEVICE}" ip daddr 168.63.129.16 drop
        iifname "{DEVICE}" ip saddr {CLIENT_SOURCES} meta l4proto {{ tcp, udp }} \
            tproxy ip to 127.0.0.1:{PANEL_PORT} meta mark set {POLICY_MARK} accept
        iifname "{DEVICE}" drop
    }}
"""
    command("nft", "-f", "-", data=f"""
table inet {TABLE} {{
    {intercept}
    chain prerouting {{
        type nat hook prerouting priority dstnat; policy accept;
        {direct} redirect to :{args.gateway_port}
    }}
    chain input {{
        type filter hook input priority -5; policy accept;
        {accept_panel}
        iifname "{DEVICE}" drop
        iifname != "lo" udp dport {PORT} drop
        udp dport {args.gateway_port} ct original proto-dst != {port} drop
    }}
    chain forward {{
        type filter hook forward priority 0; policy accept;
        iifname "{DEVICE}" ip daddr {deny} drop
        iifname "{DEVICE}" ip daddr 168.63.129.16 drop
        {forward_direct}
        iifname "{DEVICE}" drop
        oifname "{DEVICE}" drop
        {guard}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        {masquerade}
    }}
}}
""")


def wireguard_payload(data):
    if len(data) < 4:
        return b"", 0
    if data[1:4] == bytes(3):
        valid_handshake = len(data) == WIREGUARD_HANDSHAKE_SIZES.get(data[0])
        if valid_handshake or (data[0] == 4 and len(data) >= 32):
            return data, 0
    if len(data) in (COMPACT_FRAME, LEGACY_FRAME) and data[:3] == bytes(3) and data[5] == 0:
        length = int.from_bytes(data[3:5], "big")
        if 4 <= length <= len(data) - 6:
            return data[6:6 + length], len(data)
    return b"", 0


def gateway(front, peers, public_port, redundant, state, selection):
    sessions = {}
    per_ip = Counter()
    with selectors.DefaultSelector() as selector:
        selector.register(front, selectors.EVENT_READ, None)

        def drop(address, backend):
            selector.unregister(backend)
            backend.close()
            del sessions[address]
            per_ip[address[0]] -= 1
            if not per_ip[address[0]]:
                del per_ip[address[0]]

        next_sync = time.monotonic() + 1
        try:
            while not state["stop"]:
                now = time.monotonic()
                if now >= next_sync:
                    if selection() != (peers.inbound, public_port):
                        raise InboundChanged()
                    redundant = peers.sync(public_port)
                    for address, (backend, stamp, _) in list(sessions.items()):
                        if now - stamp > 180:
                            drop(address, backend)
                    next_sync = now + 1
                for event, _ in selector.select(max(0, next_sync - time.monotonic())):
                    try:
                        if event.data is None:
                            data, address = front.recvfrom(LEGACY_FRAME + 1)
                            payload, size = wireguard_payload(data)
                            if not payload:
                                continue
                            if address not in sessions:
                                if payload[0] != 1 or len(sessions) >= 1024 or per_ip[address[0]] >= 64:
                                    continue
                                backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                                try:
                                    backend.connect(("127.0.0.1", PORT))
                                    backend.setblocking(False)
                                    selector.register(backend, selectors.EVENT_READ, address)
                                except OSError:
                                    backend.close()
                                    continue
                                per_ip[address[0]] += 1
                            else:
                                backend, _, _ = sessions[address]
                            sessions[address] = (backend, now, size)
                            backend.send(payload)
                        else:
                            address = event.data
                            _, _, size = sessions[address]
                            data = event.fileobj.recv(LEGACY_FRAME + 1)
                            if size == 0:
                                front.sendto(data, address)
                            elif 4 <= len(data) <= size - 6:
                                frame = bytes(3) + len(data).to_bytes(2, "big") + bytes(1) + data
                                frame = frame.ljust(size, b"\0")
                                front.sendto(frame, address)
                                if redundant and size == COMPACT_FRAME:
                                    front.sendto(frame, address)
                    except (BlockingIOError, ConnectionRefusedError, ConnectionResetError):
                        continue
        finally:
            for address, (backend, _, _) in list(sessions.items()):
                drop(address, backend)


def selected_inbound(db, args):
    if args.auto:
        rows = db.execute("select id, options from inbounds where type='fast-liseck' and enable=1 order by id")
    else:
        rows = db.execute("select id, options from inbounds where id=? and type='fast-liseck' and enable=1", (args.inbound,))
    for inbound, raw in rows:
        options = json.loads(raw)
        if args.auto and not options.get("kernel_routing", True):
            continue
        port = options.get("listen_port")
        if isinstance(port, int) and 1 <= port <= 65535 and port not in (PORT, PANEL_PORT, args.gateway_port):
            return inbound, port
    return None


def panel_routing_ready():
    listeners = command("ss", "-H", "-lntu", "src", f"127.0.0.1:{PANEL_PORT}")
    transports = {row.split()[0] for row in listeners.splitlines() if row.strip()}
    return {"tcp", "udp"} <= transports


def serve(args, db, inbound, port, state):
    forward = command("sysctl", "-n", "net.ipv4.ip_forward").strip()
    if args.panel_routing:
        if command("ip", "-4", "rule", "show", "priority", str(POLICY_PRIORITY)).strip():
            raise RuntimeError("The Fast Liseck policy rule priority is already in use")
        if command("ip", "-4", "route", "show", "table", str(POLICY_TABLE), check=False).strip():
            raise RuntimeError("The Fast Liseck policy routing table is already in use")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front:
        front.bind((str(args.address), args.gateway_port))
        front.setblocking(False)
        command("ip", "link", "add", DEVICE, "type", "wireguard")
        try:
            STATE.write_text(forward + (" panel" if args.panel_routing else ""))
            command("ip", "addr", "add", "10.64.0.1/10", "dev", DEVICE)
            command("ip", "link", "set", DEVICE, "mtu", "1280", "up")
            peers = Peers(db, inbound)
            redundant = peers.sync(port)
            if args.panel_routing:
                command("ip", "-4", "route", "add", "local", "default", "dev", "lo", "table", str(POLICY_TABLE))
                command("ip", "-4", "rule", "add", "priority", str(POLICY_PRIORITY),
                        "fwmark", POLICY_MARK, "lookup", str(POLICY_TABLE))
            setup_firewall(args, port, forward)
            if forward == "0" and not args.panel_routing:
                command("sysctl", "-qw", "net.ipv4.ip_forward=1")
            print(f"Fast Liseck inbound {inbound} uses kernel WireGuard on UDP {port}", flush=True)
            try:
                gateway(front, peers, port, redundant, state, lambda: selected_inbound(db, args))
            except InboundChanged:
                pass
            peers.account()
        finally:
            cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default="/usr/local/s-ui/db/s-ui.db")
    parser.add_argument("--inbound", type=int)
    parser.add_argument("--auto", action="store_true")
    parser.add_argument("--wan")
    parser.add_argument("--address", type=ipaddress.IPv4Address)
    parser.add_argument("--relay", type=ipaddress.IPv4Address)
    parser.add_argument("--panel-routing", action="store_true")
    parser.add_argument("--gateway-port", type=int, default=19092)
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()
    if args.cleanup:
        cleanup()
        return
    if args.auto == bool(args.inbound):
        parser.error("Specify --auto or --inbound")
    if args.auto and (not args.address or not args.wan):
        route = json.loads(command("ip", "-j", "-4", "route", "get", "1.1.1.1"))[0]
        args.address = args.address or ipaddress.IPv4Address(route["prefsrc"])
        args.wan = args.wan or route["dev"]
    if not args.address or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", args.wan or ""):
        parser.error("--address and --wan are required if they cannot be detected")
    if not 1 <= args.gateway_port <= 65535 or args.gateway_port in (PORT, PANEL_PORT):
        parser.error("Invalid internal gateway port")
    state = {"stop": False}
    signal.signal(signal.SIGTERM, lambda *_: state.update(stop=True))
    db = sqlite3.connect(f"file:{args.db}?mode=rw", uri=True, timeout=3)
    try:
        while not state["stop"]:
            choice = selected_inbound(db, args)
            if choice is None:
                time.sleep(1)
                continue
            if args.panel_routing and not panel_routing_ready():
                time.sleep(1)
                continue
            serve(args, db, *choice, state)
    finally:
        db.close()


if __name__ == "__main__":
    main()
