#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 || $# -lt 3 || $# -gt 4 ]]; then
    echo "Usage (root): $0 INBOUND_ID PUBLIC_IPV4 WAN_INTERFACE [RELAY_IPV4]" >&2
    exit 2
fi
if [[ ! $1 =~ ^[1-9][0-9]*$ || ! $2 =~ ^[0-9.]+$ || ! $3 =~ ^[a-zA-Z0-9_.-]{1,15}$ || ! ${4:-} =~ ^[0-9.]*$ ]]; then
    echo 'Invalid inbound ID, interface, or IPv4 address' >&2
    exit 2
fi
for dependency in python3 wg ip nft systemctl sysctl; do
    command -v "$dependency" >/dev/null
done
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
unit=s-ui-fast-liseck-kernel
if systemctl is-active --quiet "$unit"; then
    echo 'An existing kernel gateway is active. Stop it before changing its configuration.' >&2
    exit 1
fi
if ip link show wg-sui-fl >/dev/null 2>&1 || nft list table inet sui_fast_liseck_kernel >/dev/null 2>&1; then
    echo 'The gateway interface or firewall table already exists.' >&2
    exit 1
fi
install -d -m 755 /usr/local/lib/s-ui
install -m 644 "$script_dir/kernel-fast-liseck.py" /usr/local/lib/s-ui/kernel-fast-liseck.py
install -m 644 "$script_dir/$unit.service" "/etc/systemd/system/$unit.service"
args="--inbound $1 --address $2 --wan $3"
if [[ $# -eq 4 ]]; then
    args+=" --relay $4"
fi
umask 077
printf 'FAST_LISECK_KERNEL_ARGS=%s\n' "$args" > "/etc/default/$unit"
systemctl daemon-reload
systemctl start "$unit"
for _ in $(seq 1 10); do
    if systemctl is-active --quiet "$unit" && nft list table inet sui_fast_liseck_kernel >/dev/null 2>&1; then
        systemctl enable "$unit"
        exit 0
    fi
    sleep 1
done
journalctl -u "$unit" -n 15 --no-pager
systemctl stop "$unit"
exit 1
