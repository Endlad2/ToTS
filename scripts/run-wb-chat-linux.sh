#!/usr/bin/env bash
# Run the desktop client and own only the IPv4 policy routes created for this run.
set -euo pipefail

if [[ $# -lt 3 || $# -gt 5 || $EUID != 0 ]]; then
    echo "Usage: sudo $0 SESSION CONFIG EXPECTED_PUBLIC_IPV4 [WORKERS] [--no-ip-check]" >&2
    exit 2
fi
session=$1
config=$2
expected=$3
client="$(dirname "$(realpath "$0")")/../target/release/tots-client"
tun=tots0
workers=${4:-10}
ip_check=true
if [[ ! $workers =~ ^[1-9][0-9]{0,2}$ ]] || ((workers > 256)); then
    echo "Worker count must be between 1 and 256." >&2
    exit 2
fi
if [[ $# == 5 ]]; then
    if [[ $5 != --no-ip-check ]]; then
        echo "Unknown option: $5" >&2
        exit 2
    fi
    ip_check=false
fi
[[ -r $session && -r $config && -x $client ]]
python3 -c 'from ipaddress import IPv4Address; import sys; IPv4Address(sys.argv[1])' "$expected"
if ip link show dev "$tun" >/dev/null 2>&1; then
    echo "Interface $tun already exists. Stop the previous ToTS client before starting this one." >&2
    exit 1
fi

underlay=$(ip -j -4 route get "$expected" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["dev"])')
[[ $underlay != "$tun" ]]
table=$((50000 + $$ % 15000))
if [[ -n $(ip -4 route show table "$table" 2>/dev/null || true) ]] ||
   ip -4 rule show | grep -Eq "[[:space:]]lookup $table([[:space:]]|$)"; then
    echo "IPv4 routing table $table is already in use." >&2
    exit 1
fi
priority=10000
rules=$(ip -4 rule show)
while grep -Eq "^($priority|$((priority + 1))|$((priority + 2))|$((priority + 3))):" <<<"$rules"; do
    ((priority += 4))
done
if ((priority + 3 >= 32766)); then
    echo "No free IPv4 policy-rule priorities found before the main table." >&2
    exit 1
fi

runtime=$(mktemp -d)
status="$runtime/status.json"
pid=
protected=false
direct=false
local_routes=false
redirect=false
route=false
cleanup() {
    if $redirect; then ip -4 rule del priority "$((priority + 3))" lookup "$table" || true; fi
    if $local_routes; then ip -4 rule del priority "$((priority + 2))" lookup main suppress_prefixlength 0 || true; fi
    if $direct; then ip -4 rule del priority "$((priority + 1))" oif "$tun" lookup "$table" || true; fi
    if $protected; then ip -4 rule del priority "$priority" oif "$underlay" lookup main || true; fi
    if $route && ip link show dev "$tun" >/dev/null 2>&1; then
        ip -4 route del table "$table" default dev "$tun" || true
    fi
    if [[ -n $pid ]]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$runtime"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

TOTS_WB_CHAT_SESSION_FILE="$session" "$client" --config-file "$config" --relay-only \
    --n "$workers" --tun-name "$tun" --egress-interface "$underlay" --status-file "$status" &
pid=$!

ready() {
    [[ -s $status ]] && python3 -c '
import json, sys
with open(sys.argv[1]) as file:
    state = json.load(file)
sys.exit(not (state["connected"] and state["workersHealthy"] == int(sys.argv[2])))
' "$status" "$workers"
}

startup_seconds=$((45 + workers * 5))
if ((startup_seconds > 300)); then startup_seconds=300; fi
deadline=$((SECONDS + startup_seconds))
until ready; do
    if ! kill -0 "$pid" 2>/dev/null; then
        wait "$pid"
        exit 1
    fi
    if ((SECONDS >= deadline)); then
        echo "ToTS did not report all $workers workers healthy." >&2
        exit 1
    fi
    sleep 1
done

source_ip=$(ip -j -4 addr show dev "$tun" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["addr_info"][0]["local"])')
ip -4 route add table "$table" default dev "$tun" src "$source_ip"
route=true
# Provider sockets use SO_BINDTODEVICE. Keep their IPv4 default on the underlay.
ip -4 rule add priority "$priority" oif "$underlay" lookup main
protected=true
ip -4 rule add priority "$((priority + 1))" oif "$tun" lookup "$table"
direct=true

check_ip() {
    curl -4 --noproxy '*' --fail --silent --show-error --max-time 12 "$@" https://api.ipify.org
}
if $ip_check && [[ $(check_ip --interface "$tun") != "$expected" ]]; then
    echo "TUN did not reach the expected public IPv4 $expected." >&2
    exit 1
fi

# Honour connected networks and specific routes in main before using the VPN default.
ip -4 rule add priority "$((priority + 2))" lookup main suppress_prefixlength 0
local_routes=true
ip -4 rule add priority "$((priority + 3))" lookup "$table"
redirect=true
if $ip_check; then
    actual=$(check_ip)
    if [[ $actual != "$expected" ]]; then
        echo "Default IPv4 traffic did not reach the VPS. Removing ToTS routes." >&2
        exit 1
    fi
    printf '\nToTS WB Chat: %s workers, TUN %s, public IPv4 %s\n\n' "$workers" "$tun" "$actual"
else
    printf '\nToTS WB Chat: %s workers, TUN %s, IPv4 routing active\n\n' "$workers" "$tun"
fi
wait "$pid"
