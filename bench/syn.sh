#!/usr/bin/env bash
# Compares per-source SYN rate limiters under a SYN flood: xdpguard,
# iptables hashlimit and an nftables dynamic set with a limit.
#
# Every limiter allows 5 new connections per second per source, with a
# burst of 20, and tracks up to 262144 sources (xdpguard's table size). A
# flood of COUNT SYNs to a closed port comes from NSRC sources in turn; 15 of
# them, spread evenly, come from a legitimate client instead.
#
# Reported: time per flood SYN on one core (generator included, as in
# run.sh), how much of the flood reaches TCP, and how many of the client's
# SYNs get through.
#
# Usage: sudo bench/syn.sh [source counts...]   (default: 1 1000 100000 1000000)
set -euo pipefail
cd "$(dirname "$0")/.."

SOURCES=(${@:-1 1000 100000 1000000})
MODE=frames
COUNT=${COUNT:-3000000}
REPS=${REPS:-3}
CPU=${CPU:-2}        # flood generator
PORT=2222
RATE=5 BURST=20 TABLE=262144
FLOOD_SRC=100.64.0.1 # first of NSRC consecutive addresses
LEGIT=10.99.0.3
WORK=$(mktemp -d)
PIN=/sys/fs/bpf/xdpguard-syn
XDP_PID=

gcc -O2 -o "$WORK/pktflood" bench/pktflood.c
go build -o "$WORK/xdpguard" ./cmd/xdpguard
. bench/lib.sh

clear_limiter() {
	if [ -n "$XDP_PID" ]; then kill "$XDP_PID" 2>/dev/null; wait "$XDP_PID" 2>/dev/null || true; fi
	XDP_PID=
	rm -rf "$PIN"
	iptables -t raw -F PREROUTING 2>/dev/null || true
	nft delete table ip xgsyn 2>/dev/null || true
}

cleanup() {
	clear_limiter
	nft delete table ip xgcount 2>/dev/null || true
	ip netns del xgbench 2>/dev/null || true
	ip link del xgb0 2>/dev/null || true
	rm -rf "$WORK"
}
trap cleanup EXIT

load() {
	case $1 in
	none) ;;
	xdpguard)
		"$WORK/xdpguard" --pin "$PIN" run --iface xgb0 --mode native --port $PORT \
			--syn-rate $RATE --syn-burst $BURST --cleanup >"$WORK/xdp.log" 2>&1 &
		XDP_PID=$!
		for _ in $(seq 50); do grep -q attached "$WORK/xdp.log" && break; sleep 0.1; done
		;;
	hashlimit)
		iptables -t raw -A PREROUTING -p tcp --dport $PORT --syn -m hashlimit \
			--hashlimit-name xgsyn --hashlimit-mode srcip --hashlimit-above $RATE/sec \
			--hashlimit-burst $BURST --hashlimit-htable-max $TABLE --hashlimit-htable-size 65536 -j DROP
		;;
	nft)
		nft -f - <<-EOF
			table ip xgsyn {
			  set synrate { type ipv4_addr; size $TABLE; flags dynamic,timeout; timeout 60s; }
			  chain pre {
			    type filter hook prerouting priority -300;
			    tcp dport $PORT tcp flags & (syn|ack) == syn update @synrate { ip saddr limit rate over $RATE/second burst $BURST packets } drop
			  }
			}
		EOF
		;;
	esac
}

# Counts the legitimate client's SYNs after every limiter: the input hook
# comes after prerouting and XDP.
nft -f - <<EOF
table ip xgcount {
  counter legit {}
  chain input { type filter hook input priority 0; ip saddr $LEGIT tcp flags syn counter name legit; }
}
EOF
legit_count() { nft -j list counter ip xgcount legit | python3 -c 'import json,sys; print([o for o in json.load(sys.stdin)["nftables"] if "counter" in o][0]["counter"]["packets"])'; }
in_segs() { awk '/^Tcp: [0-9]/{print $11}' /proc/net/snmp; }

# One flood with a fresh limiter. Sets RESULT to "pps passed legit". Not
# called in a subshell: the limiter's process must stay known to the next
# clear_limiter.
flood() { # backend nsrc
	clear_limiter
	load "$1"
	local segs0 legit0 rate legit
	segs0=$(in_segs)
	legit0=$(legit_count)
	rate=$(ip netns exec xgbench taskset -c "$CPU" "$WORK/pktflood" "$GEN_IF" $FLOOD_SRC 10.99.0.1 "$MAC" \
		"$COUNT" syn $PORT "$2" $LEGIT 15 | awk '{print $3}')
	legit=$(($(legit_count) - legit0))
	# The client's SYNs are TCP segments too.
	RESULT="$rate $(($(in_segs) - segs0 - legit)) $legit"
}

setup_net
echo "# $(uname -r), $(nproc) CPUs; $COUNT flood SYNs per run, median of $REPS; limit $RATE/s per source, burst $BURST, table $TABLE"
echo
echo "| Limiter | Flood sources | SYNs each | Cost per flood SYN | Flood reaching TCP | Client SYNs delivered |"
echo "| --- | ---: | ---: | ---: | ---: | ---: |"
for n in "${SOURCES[@]}"; do
	for b in none xdpguard hashlimit nft; do
		results=()
		for _ in $(seq "$REPS"); do
			flood "$b" "$n"
			results+=("$RESULT")
		done
		# The run with the median rate.
		mid=$(printf '%s\n' "${results[@]}" | sort -n | sed -n "$(((REPS + 1) / 2))p")
		read -r rate passed legit <<<"$mid"
		awk -v b="$b" -v n="$n" -v c="$COUNT" -v r="$rate" -v p="$passed" -v l="$legit" 'BEGIN {
			printf "| %s | %d | %d | %.0f ns (%.0f kpps) | %.2f%% | %d/15 |\n", b, n, c / n, 1e9 / r, r / 1000, 100 * p / c, l }'
	done
done
