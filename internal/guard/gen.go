// Package guard loads the xdpguard eBPF program and manages its maps.
package guard

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -target bpfel -type lpm_v4_key -type lpm_v6_key -type ban -type guard_config -type counter -type syn_bucket xdpguard ../../bpf/xdpguard.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu
