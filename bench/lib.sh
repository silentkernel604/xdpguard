# Shared by the benchmarks. Needs WORK (a scratch directory) and MODE.
#
# setup_net creates the measured interface xgb0 (10.99.0.1) and the
# namespace xgbench where generators run on GEN_IF. With MODE=frames,
# packets reach xgb0 as XDP frames, as from a NIC driver; see run.sh.
GEN_IF=xgb1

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
