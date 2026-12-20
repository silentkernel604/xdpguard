// SPDX-License-Identifier: GPL-2.0
// Benchmark helper: forwards every frame to interface TARGET as an XDP
// frame, so it reaches the measured veth like a frame from a NIC driver,
// without an sk_buff.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

SEC("xdp")
int redirect(struct xdp_md *ctx)
{
	return bpf_redirect(TARGET, 0);
}
