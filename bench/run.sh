#!/usr/bin/env bash
# Compares the cost of dropping (and of not dropping) packets with
# xdpguard, nftables, iptables+ipset and plain iptables rules.
#
# A flood generator sends UDP packets to the measured interface xgb0, the
# end of a veth pair. In the default MODE=frames, frames first pass a veth
# whose XDP program redirects them to xgb1, so they reach xgb0 as XDP frames,
# as from a NIC driver: XDP sees them before any sk_buff exists, and without
# XDP the kernel builds one. MODE=skb sends straight into the veth pair:
# packets are sk_buffs already, like XDP's generic mode, and XDP cannot win.
#
# All work runs on one core, so packets per second measure the whole cost per
# packet. The generator's share is the same in every row: differences in
# ns/packet between rows are differences in filter cost.
#
# Usage: sudo bench/run.sh [sizes...]     (default: 1 1000 10000 100000)
# Needs: root, Go, clang, libbpf-dev, gcc, ethtool, ipset, nft, iptables.
set -euo pipefail
cd "$(dirname "$0")/.."

SIZES=(${@:-1 1000 10000 100000})
MODE=${MODE:-frames}
MAX_IPTABLES=${MAX_IPTABLES:-10000} # linear rules beyond this take minutes to load
COUNT=${COUNT:-3000000} # packets per run
REPS=${REPS:-3}         # runs per case; the median is reported
CPU=${CPU:-2}           # core the generator is pinned to
BANNED=10.99.0.2        # last entry of every blocklist
CLEAN=10.99.0.3         # never in a blocklist
WORK=$(mktemp -d)
PIN=/sys/fs/bpf/xdpguard-bench
XDP_PID=

gcc -O2 -o "$WORK/pktflood" bench/pktflood.c
GEN_IF=xgb1
go build -o "$WORK/xdpguard" ./cmd/xdpguard

setup_net() {
	ip netns add xgbench
	ip link add xgb0 type veth peer name xgb1
	ip link set xgb1 netns xgbench
	ip addr add 10.99.0.1/24 dev xgb0
	ip link set xgb0 up
	ip netns exec xgbench ip link set xgb1 up
	for k in all default xgb0; do sysctl -qw net.ipv4.conf.$k.rp_filter=0; done
	MAC=$(cat /sys/class/net/xgb0/address)
	if [ "$MODE" = frames ]; then
		ip netns exec xgbench ip link add gen0 type veth peer name gen1
		ip netns exec xgbench ip link set gen0 up
		ip netns exec xgbench ip link set gen1 up
		local target
		target=$(ip netns exec xgbench cat /sys/class/net/xgb1/ifindex)
		clang -O2 -target bpf -DTARGET="$target" -I/usr/include/"$(uname -m)"-linux-gnu \
			-c bench/redirect.c -o "$WORK/redirect.o"
		ip netns exec xgbench ip link set dev gen1 xdpdrv obj "$WORK/redirect.o" sec xdp
		# veth accepts XDP frames only with NAPI on, which GRO enables.
		ip netns exec xgbench ethtool -K xgb1 gro on >/dev/null
		ethtool -K xgb0 gro on >/dev/null
		GEN_IF=gen0
	fi
}

clear_filters() {
	[ -n "$XDP_PID" ] && kill "$XDP_PID" 2>/dev/null && wait "$XDP_PID" 2>/dev/null || true
	XDP_PID=
	rm -rf "$PIN"
	iptables -t raw -F PREROUTING 2>/dev/null || true
	ipset destroy xgbench 2>/dev/null || true
	nft delete table netdev xgbench 2>/dev/null || true
}

cleanup() {
	clear_filters
	ip netns del xgbench 2>/dev/null || true
	ip link del xgb0 2>/dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT

# N distinct /32s from 100.64.0.0/10, with BANNED last: the worst case for
# a linear rule list, and no different for the others.
make_list() {
	python3 - "$1" "$BANNED" <<'EOF' >"$WORK/list"
import random, sys, ipaddress
n, banned = int(sys.argv[1]), sys.argv[2]
random.seed(n)
base = int(ipaddress.ip_address("100.64.0.0"))
for a in random.sample(range(1, 1 << 22), n - 1):
    print(ipaddress.ip_address(base + a))
print(banned)
EOF
}

load() { # backend
	case $1 in
	none) ;;
	iptables)
		{
			echo "*raw"
			sed 's/.*/-A PREROUTING -s & -j DROP/' "$WORK/list"
			echo COMMIT
		} | iptables-restore --noflush
		;;
	ipset)
		{
			echo "create xgbench hash:net family inet maxelem 2000000"
			sed 's/^/add xgbench /' "$WORK/list"
		} | ipset restore
		iptables -t raw -A PREROUTING -m set --match-set xgbench src -j DROP
		;;
	nft)
		{
			echo "table netdev xgbench {"
			echo "  set bl { type ipv4_addr; flags interval; elements = { $(paste -sd, "$WORK/list") } }"
			echo "  chain ingress { type filter hook ingress device xgb0 priority -500; ip saddr @bl drop; }"
			echo "}"
		} | nft -f -
		;;
	xdpguard)
		"$WORK/xdpguard" --pin "$PIN" run --iface xgb0 --mode native >"$WORK/xdp.log" 2>&1 &
		XDP_PID=$!
		for _ in $(seq 50); do [ -e "$PIN/blocklist_v4" ] && grep -q attached "$WORK/xdp.log" && break; sleep 0.1; done
		"$WORK/xdpguard" --pin "$PIN" ban -f "$WORK/list" >/dev/null
		;;
	esac
}

noports() { awk '/^Udp: [0-9]/{print $3}' /proc/net/snmp; }

# Median packets per second of REPS runs from SRC. Also checks the verdict:
# dropped packets never reach UDP, passed ones all do.
measure() { # src want(drop|pass)
	local rates=() before after got
	for _ in $(seq "$REPS"); do
		before=$(noports)
		rates+=("$(ip netns exec xgbench taskset -c "$CPU" "$WORK/pktflood" "$GEN_IF" "$1" 10.99.0.1 "$MAC" "$COUNT" | awk '{print $3}')")
		after=$(noports)
		got=$((after - before))
		if [ "$2" = drop ] && [ "$got" -gt $((COUNT / 100)) ]; then echo "ERROR: $got packets from $1 passed" >&2; exit 1; fi
		if [ "$2" = pass ] && [ "$got" -lt $((COUNT * 99 / 100)) ]; then echo "ERROR: only $got packets from $1 passed" >&2; exit 1; fi
	done
	printf '%s\n' "${rates[@]}" | sort -n | sed -n "$(((REPS + 1) / 2))p"
}

# "1626 kpps (615 ns)"
fmt() { awk -v r="$1" 'BEGIN { printf "%.0f kpps (%.0f ns)", r / 1000, 1e9 / r }'; }

setup_net
echo "# MODE=$MODE, $(uname -r), $(nproc) CPUs, $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
echo "# $COUNT packets per run, median of $REPS, one core; ns = time per packet, generator included"
echo
echo "| Backend | Blocklist | Load time | Banned source: dropped | Clean source: passed |"
echo "| --- | ---: | ---: | ---: | ---: |"
make_list 1
clear_filters
echo "| no filter | 0 | - | - | $(fmt "$(measure $CLEAN pass)") |"
for n in "${SIZES[@]}"; do
	make_list "$n"
	for b in xdpguard nft ipset iptables; do
		clear_filters
		if [ "$b" = iptables ] && [ "$n" -gt "$MAX_IPTABLES" ]; then
			echo "| $b | $n | skipped (> MAX_IPTABLES) | | |"
			continue
		fi
		start=$(date +%s.%N)
		if ! load "$b" 2>"$WORK/err"; then
			echo "| $b | $n | failed: $(head -c 80 "$WORK/err") | | |"
			continue
		fi
		took=$(awk -v s="$start" -v e="$(date +%s.%N)" 'BEGIN { printf "%.1fs", e - s }')
		full=$COUNT mark=
		# Linear rule lists are so slow that full runs would take hours.
		if [ "$b" = iptables ] && [ "$n" -ge 1000 ]; then COUNT=$((COUNT / 10)) mark=" ¹" FOOTNOTE=1; fi
		echo "| $b$mark | $n | $took | $(fmt "$(measure $BANNED drop)") | $(fmt "$(measure $CLEAN pass)") |"
		COUNT=$full
	done
done
clear_filters
if [ -n "${FOOTNOTE:-}" ]; then
	echo
	echo "¹ $((COUNT / 10)) packets per run."
fi
