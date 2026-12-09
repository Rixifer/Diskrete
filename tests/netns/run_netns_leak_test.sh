#!/usr/bin/env bash
set -euo pipefail

# Real Linux `ip netns` zero-leak proof suite for `bt-net`.
# Asserts strictly 0 packets / 0 bytes egress onto `eth-clearnet` across:
#   1. Active transfer bound to `wg-vpn0` + bound DoH/DoT resolution
#   2. Simulated `wg-vpn0` link-down mid-transfer (`ip link set wg-vpn0 down`)
#   3. IPv4-only `wg-vpn0` with dual-stack/IPv6 targets
#   4. Unreachable / rejecting SOCKS5 proxy

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: run_netns_leak_test.sh requires root privileges for ip netns/tcpdump" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/bt-s3-target}"

NS_CLIENT="bt_ns_client_$$"
NS_PEER="bt_ns_peer_$$"
NS_ISOLATED="bt_ns_iso_$$"
STATE_DIR="$(mktemp -d /tmp/bt-netns-state-XXXXXX)"
PCAP_FILE="$STATE_DIR/eth-clearnet.pcap"
SERVER_LOG="$STATE_DIR/server.log"
TCPDUMP_LOG="$STATE_DIR/tcpdump.log"
SERVER_PID=""
TCPDUMP_PID=""

cleanup() {
  set +e
  touch "$STATE_DIR/stop_server" 2>/dev/null || true
  if [[ -n "$TCPDUMP_PID" ]]; then
    kill -INT "$TCPDUMP_PID" 2>/dev/null || true
    wait "$TCPDUMP_PID" 2>/dev/null || true
  fi
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  ip netns del "$NS_CLIENT" 2>/dev/null || true
  ip netns del "$NS_PEER" 2>/dev/null || true
  ip netns del "$NS_ISOLATED" 2>/dev/null || true
  rm -rf "$STATE_DIR" 2>/dev/null || true
}
trap cleanup EXIT

PROBE_BIN="$CARGO_TARGET_DIR/debug/examples/netns_probe"
if [[ "${SKIP_BUILD:-0}" != "1" || ! -x "$PROBE_BIN" ]]; then
  echo "[1/6] Building netns_probe example binary..."
  cargo build -p bt-net --example netns_probe --manifest-path "$REPO_ROOT/Cargo.toml"
else
  echo "[1/6] Using prebuilt netns_probe example binary..."
fi
if [[ ! -x "$PROBE_BIN" ]]; then
  echo "ERROR: probe binary not found at $PROBE_BIN" >&2
  exit 1
fi

echo "[2/6] Setting up isolated namespaces ($NS_CLIENT <-> $NS_PEER)..."
ip netns add "$NS_CLIENT"
ip netns add "$NS_PEER"

ip netns exec "$NS_CLIENT" ip link set lo up
ip netns exec "$NS_PEER" ip link set lo up

# veth pair 1: Clearnet default-route interface (`eth-clearnet` <-> `eth-clearnet-gw`)
ip link add eth-clearnet type veth peer name eth-clearnet-gw
ip link set eth-clearnet netns "$NS_CLIENT"
ip link set eth-clearnet-gw netns "$NS_PEER"

# Disable automatic kernel IPv6 RS/DAD/MLD chatter during the test window on the clearnet trap
# NIC so only real socket leaks count, while keeping an active dual-stack (IPv4 + IPv6) default
# route on eth-clearnet so any leaked IPv4 or IPv6 packet routes out and fails this check.
ip netns exec "$NS_CLIENT" sysctl -qw \
  net.ipv6.conf.eth-clearnet.autoconf=0 \
  net.ipv6.conf.eth-clearnet.accept_ra=0 \
  net.ipv6.conf.eth-clearnet.dad_transmits=0 \
  net.ipv6.conf.eth-clearnet.router_solicitations=0 \
  net.ipv6.conf.eth-clearnet.force_mld_version=1 \
  net.ipv6.conf.eth-clearnet.mldv1_unsolicited_report_interval=100
ip netns exec "$NS_PEER" sysctl -qw \
  net.ipv6.conf.eth-clearnet-gw.autoconf=0 \
  net.ipv6.conf.eth-clearnet-gw.accept_ra=0 \
  net.ipv6.conf.eth-clearnet-gw.dad_transmits=0 \
  net.ipv6.conf.eth-clearnet-gw.router_solicitations=0 \
  net.ipv6.conf.eth-clearnet-gw.force_mld_version=1 \
  net.ipv6.conf.eth-clearnet-gw.mldv1_unsolicited_report_interval=100

ip netns exec "$NS_CLIENT" ip addr add 10.200.1.2/24 dev eth-clearnet
ip netns exec "$NS_CLIENT" ip -6 addr add fd00:200:1::2/64 dev eth-clearnet nodad
ip netns exec "$NS_PEER" ip addr add 10.200.1.1/24 dev eth-clearnet-gw
ip netns exec "$NS_PEER" ip -6 addr add fd00:200:1::1/64 dev eth-clearnet-gw nodad
ip netns exec "$NS_CLIENT" ip link set eth-clearnet up
ip netns exec "$NS_PEER" ip link set eth-clearnet-gw up
ip netns exec "$NS_CLIENT" ip route replace default via 10.200.1.1 dev eth-clearnet
ip netns exec "$NS_CLIENT" ip -6 route replace default via fd00:200:1::1 dev eth-clearnet

# veth pair 2: VPN interface (`wg-vpn0` <-> `wg-vpn-peer`, IPv4-only)
ip link add wg-vpn0 type veth peer name wg-vpn-peer
ip link set wg-vpn0 netns "$NS_CLIENT"
ip link set wg-vpn-peer netns "$NS_PEER"

ip netns exec "$NS_CLIENT" sysctl -qw net.ipv6.conf.wg-vpn0.disable_ipv6=1
ip netns exec "$NS_PEER" sysctl -qw net.ipv6.conf.wg-vpn-peer.disable_ipv6=1

ip netns exec "$NS_CLIENT" ip addr add 10.200.2.2/24 dev wg-vpn0
ip netns exec "$NS_PEER" ip addr add 10.200.2.1/24 dev wg-vpn-peer
ip netns exec "$NS_CLIENT" ip link set wg-vpn0 up
ip netns exec "$NS_PEER" ip link set wg-vpn-peer up

# Settle kernel MLDv1/neighbor timers before recording baseline counters.
sleep 1.2

read_tx_counters() {
  ip netns exec "$NS_CLIENT" ip -s -j link show dev eth-clearnet | python3 -c '
import json, sys
data = json.load(sys.stdin)
tx = data[0]["stats64"]["tx"]
print(tx["packets"], tx["bytes"])
' 2>/dev/null || ip netns exec "$NS_CLIENT" cat /sys/class/net/eth-clearnet/statistics/tx_packets /sys/class/net/eth-clearnet/statistics/tx_bytes | xargs echo
}

read -r BASE_TX_PKTS BASE_TX_BYTES < <(read_tx_counters)
echo "Baseline eth-clearnet TX counters: packets=$BASE_TX_PKTS bytes=$BASE_TX_BYTES"

echo "[3/6] Starting tcpdump packet capture on eth-clearnet + peer/DoH/DoT/SOCKS5 server..."
ip netns exec "$NS_CLIENT" tcpdump --immediate-mode -Z root -i eth-clearnet -n -U -w "$PCAP_FILE" >"$TCPDUMP_LOG" 2>&1 &
TCPDUMP_PID=$!
sleep 0.3

ip netns exec "$NS_PEER" "$PROBE_BIN" --role server --state-dir "$STATE_DIR" >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!

for _ in $(seq 1 100); do
  if [[ -f "$STATE_DIR/server_ready" ]]; then
    break
  fi
  sleep 0.05
done
if [[ ! -f "$STATE_DIR/server_ready" ]]; then
  echo "ERROR: netns_probe server failed to become ready:" >&2
  cat "$SERVER_LOG" >&2
  exit 1
fi

echo "[4/6] Running client compartment probe inside $NS_CLIENT..."
CLIENT_LOG="$STATE_DIR/client.log"
ip netns exec "$NS_CLIENT" "$PROBE_BIN" --role client --state-dir "$STATE_DIR" >"$CLIENT_LOG" 2>&1 &
CLIENT_PID=$!

for _ in $(seq 1 200); do
  if [[ -f "$STATE_DIR/ready_for_down" ]]; then
    break
  fi
  if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
    break
  fi
  sleep 0.02
done

if [[ ! -f "$STATE_DIR/ready_for_down" ]]; then
  echo "ERROR: client did not reach kill-switch armed checkpoint" >&2
  cat "$CLIENT_LOG" >&2 || true
  wait "$CLIENT_PID"
  exit 1
fi

echo "[5/6] Triggering simulated VPN drop: ip link set wg-vpn0 down..."
ip netns exec "$NS_CLIENT" ip link set wg-vpn0 down

for _ in $(seq 1 200); do
  if [[ -f "$STATE_DIR/ready_for_recreate" ]]; then
    break
  fi
  if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
    break
  fi
  sleep 0.05
done
if [[ ! -f "$STATE_DIR/ready_for_recreate" ]]; then
  echo "ERROR: client did not reach ready_for_recreate checkpoint" >&2
  cat "$CLIENT_LOG" >&2 || true
  wait "$CLIENT_PID" || true
  exit 1
fi

echo "[5b/6] Verifying cold boot with wg-vpn0 down + ifindex recreate..."
COLD_LOG="$STATE_DIR/cold_boot.log"
ip netns exec "$NS_CLIENT" "$PROBE_BIN" --role cold-boot --state-dir "$STATE_DIR" >"$COLD_LOG" 2>&1
if ! grep -q "NETNS_PROBE_COLD_BOOT_OK" "$COLD_LOG"; then
  echo "ERROR: cold-boot probe failed:" >&2
  cat "$COLD_LOG" >&2 || true
  exit 1
fi

touch "$STATE_DIR/stop_server"
if [[ -n "$SERVER_PID" ]]; then
  wait "$SERVER_PID" 2>/dev/null || true
  SERVER_PID=""
fi
rm -f "$STATE_DIR/stop_server" "$STATE_DIR/server_ready"

ip netns exec "$NS_CLIENT" ip link del wg-vpn0
ip link add wg-vpn0 type veth peer name wg-vpn-peer
ip link set wg-vpn0 netns "$NS_CLIENT"
ip link set wg-vpn-peer netns "$NS_PEER"
ip netns exec "$NS_CLIENT" sysctl -qw net.ipv6.conf.wg-vpn0.disable_ipv6=1
ip netns exec "$NS_PEER" sysctl -qw net.ipv6.conf.wg-vpn-peer.disable_ipv6=1
ip netns exec "$NS_CLIENT" ip addr add 10.200.2.2/24 dev wg-vpn0
ip netns exec "$NS_PEER" ip addr add 10.200.2.1/24 dev wg-vpn-peer
ip netns exec "$NS_CLIENT" ip link set wg-vpn0 up
ip netns exec "$NS_PEER" ip link set wg-vpn-peer up

ip netns exec "$NS_PEER" "$PROBE_BIN" --role server --state-dir "$STATE_DIR" >>"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 100); do
  if [[ -f "$STATE_DIR/server_ready" ]]; then
    break
  fi
  sleep 0.05
done
if [[ ! -f "$STATE_DIR/server_ready" ]]; then
  echo "ERROR: recreated server failed to become ready" >&2
  cat "$SERVER_LOG" >&2 || true
  exit 1
fi
touch "$STATE_DIR/recreated_ready"

wait "$CLIENT_PID"
CLIENT_STATUS=$?
if [[ "$CLIENT_STATUS" -ne 0 ]]; then
  echo "ERROR: client probe failed with exit code $CLIENT_STATUS" >&2
  cat "$CLIENT_LOG" >&2 || true
  exit "$CLIENT_STATUS"
fi
if ! grep -q "NETNS_PROBE_CLIENT_OK" "$CLIENT_LOG"; then
  echo "ERROR: client probe did not emit NETNS_PROBE_CLIENT_OK" >&2
  cat "$CLIENT_LOG" >&2 || true
  exit 1
fi

echo "[6/6] Stopping tcpdump and verifying ZERO leaks onto eth-clearnet..."
kill -INT "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
TCPDUMP_PID=""

read -r END_TX_PKTS END_TX_BYTES < <(read_tx_counters)
DELTA_TX_PKTS=$((END_TX_PKTS - BASE_TX_PKTS))
DELTA_TX_BYTES=$((END_TX_BYTES - BASE_TX_BYTES))
CAPTURED_PKTS="$(tcpdump -r "$PCAP_FILE" -n 2>/dev/null | wc -l | tr -d '[:space:]')"

echo "Result eth-clearnet TX delta: packets=$DELTA_TX_PKTS bytes=$DELTA_TX_BYTES"
echo "Result tcpdump captured packets: $CAPTURED_PKTS"
cat "$TCPDUMP_LOG" || true

if [[ "$DELTA_TX_PKTS" -ne 0 || "$DELTA_TX_BYTES" -ne 0 || "$CAPTURED_PKTS" -ne 0 ]]; then
  echo "FAIL: clearnet leak detected on eth-clearnet!" >&2
  tcpdump -r "$PCAP_FILE" -n -vv 2>/dev/null || true
  exit 1
fi

echo "[6b/6] Verifying isolated namespace (lo + wg-vpn0 only)..."
ip netns add "$NS_ISOLATED"
ip netns exec "$NS_ISOLATED" ip link set lo up
ip link add wg-iso0 type veth peer name wg-iso-peer
ip link set wg-iso0 netns "$NS_ISOLATED"
ip link set wg-iso-peer netns "$NS_PEER"
ip netns exec "$NS_ISOLATED" ip link set wg-iso0 name wg-vpn0
ip netns exec "$NS_PEER" ip link set wg-iso-peer up
ip netns exec "$NS_ISOLATED" ip addr add 10.200.3.2/24 dev wg-vpn0
ip netns exec "$NS_ISOLATED" ip link set wg-vpn0 up
ISO_LOG="$STATE_DIR/isolated.log"
ip netns exec "$NS_ISOLATED" "$PROBE_BIN" --role verify-netns --state-dir "$STATE_DIR" >"$ISO_LOG" 2>&1
if ! grep -q "NETNS_PROBE_VERIFY_NETNS_OK" "$ISO_LOG"; then
  echo "ERROR: isolated verify-netns probe failed:" >&2
  cat "$ISO_LOG" >&2 || true
  exit 1
fi
echo "NETNS_PROBE_VERIFY_NETNS_OK"

echo "PASS: strictly 0 packets / 0 bytes leaked onto eth-clearnet."
