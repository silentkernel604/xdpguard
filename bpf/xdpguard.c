// SPDX-License-Identifier: GPL-2.0
// xdpguard: drop packets from blocked networks and rate-limit new TCP
// connections per source, in the NIC driver before the kernel network stack.
//
// Verdicts, in order:
//   1. Not IPv4/IPv6, or too short to parse        -> pass
//   2. Source in a blocklist and the ban is active   -> drop
//   3. TCP SYN to a protected port over the rate     -> drop
//   4. Everything else                               -> pass

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define MAX_BLOCKED (1 << 20)
#define MAX_SOURCES (1 << 18)
#define IP_MF 0x2000
#define IP_OFFSET 0x1fff
#define ETH_P_8021Q_ 0x8100
#define ETH_P_8021AD_ 0x88A8

struct lpm_v4_key {
	__u32 prefixlen;
	__u32 addr; // network byte order
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u8 addr[16];
};

// A ban. expires is CLOCK_BOOTTIME in nanoseconds; 0 means permanent. The
// kernel checks it on every packet, so bans end on time even if the
// control plane is gone.
struct ban {
	__u64 expires;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_BLOCKED);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v4_key);
	__type(value, struct ban);
} blocklist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, MAX_BLOCKED);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct lpm_v6_key);
	__type(value, struct ban);
} blocklist_v6 SEC(".maps");

// Rate limit for TCP SYNs, per source address. 0 disables it.
struct guard_config {
	__u64 syn_interval_ns; // 1e9 / allowed SYNs per second
	__u64 syn_burst_ns;    // interval * extra SYNs allowed in a burst
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_config);
} config SEC(".maps");

// Destination ports whose SYNs are rate limited (host byte order).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);
	__type(value, __u8);
} protected_ports SEC(".maps");

// Source addresses as IPv6; IPv4 is stored IPv4-mapped (::ffff:a.b.c.d).
struct src_key {
	__u8 addr[16];
};

// GCRA state: the time at which the source's next SYN is "due". LRU
// eviction forgets the quietest sources first.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_SOURCES);
	__type(key, struct src_key);
	__type(value, __u64);
} syn_state SEC(".maps");

enum stat {
	STAT_PASS = 0,
	STAT_DROP_BLOCKED = 1,
	STAT_DROP_RATE = 2,
	STAT_PASS_UNPARSED = 3,
	STAT_MAX = 4,
};

struct counter {
	__u64 packets;
	__u64 bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, STAT_MAX);
	__type(key, __u32);
	__type(value, struct counter);
} stats SEC(".maps");

static __always_inline int count(struct xdp_md *ctx, __u32 stat, int action)
{
	struct counter *c = bpf_map_lookup_elem(&stats, &stat);
	if (c) {
		c->packets++;
		c->bytes += ctx->data_end - ctx->data;
	}
	return action;
}

static __always_inline int ban_active(struct ban *b, __u64 now)
{
	return b && (b->expires == 0 || b->expires > now);
}

// Generic cell rate algorithm: allows one SYN per interval on average and
// a burst of burst/interval extra SYNs. Racing CPUs may let a few extra
// SYNs through; that is acceptable for flood protection.
static __always_inline int syn_allowed(struct src_key *src, __u64 now)
{
	__u32 zero = 0;
	struct guard_config *cfg = bpf_map_lookup_elem(&config, &zero);
	if (!cfg || cfg->syn_interval_ns == 0)
		return 1;

	__u64 *tat = bpf_map_lookup_elem(&syn_state, src);
	if (!tat) {
		__u64 next = now + cfg->syn_interval_ns;
		bpf_map_update_elem(&syn_state, src, &next, BPF_ANY);
		return 1;
	}
	__u64 t = *tat > now ? *tat : now;
	if (t - now > cfg->syn_burst_ns)
		return 0;
	*tat = t + cfg->syn_interval_ns;
	return 1;
}

// Returns 1 for a TCP SYN (not SYN-ACK) to a protected port.
static __always_inline int is_protected_syn(void *l4, void *data_end)
{
	struct tcphdr *tcp = l4;
	if ((void *)(tcp + 1) > data_end)
		return 0;
	if (!tcp->syn || tcp->ack)
		return 0;
	__u16 port = bpf_ntohs(tcp->dest);
	return bpf_map_lookup_elem(&protected_ports, &port) != NULL;
}

SEC("xdp")
int xdpguard(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u64 now = bpf_ktime_get_boot_ns();

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return count(ctx, STAT_PASS_UNPARSED, XDP_PASS);
	__u16 proto = eth->h_proto;
	void *l3 = eth + 1;

	// Up to two VLAN tags (802.1Q, QinQ).
#pragma unroll
	for (int i = 0; i < 2; i++) {
		if (proto != bpf_htons(ETH_P_8021Q_) && proto != bpf_htons(ETH_P_8021AD_))
			break;
		struct vlan { __u16 tci; __u16 proto; } *v = l3;
		if ((void *)(v + 1) > data_end)
			return count(ctx, STAT_PASS_UNPARSED, XDP_PASS);
		proto = v->proto;
		l3 = v + 1;
	}

	struct src_key src = {};
	void *l4 = NULL;

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > data_end || ip->ihl < 5)
			return count(ctx, STAT_PASS_UNPARSED, XDP_PASS);

		struct lpm_v4_key key = { .prefixlen = 32, .addr = ip->saddr };
		if (ban_active(bpf_map_lookup_elem(&blocklist_v4, &key), now))
			return count(ctx, STAT_DROP_BLOCKED, XDP_DROP);

		// Only the first fragment carries the TCP header.
		if (ip->protocol == IPPROTO_TCP && !(ip->frag_off & bpf_htons(IP_OFFSET)))
			l4 = (void *)ip + ip->ihl * 4;
		src.addr[10] = 0xff;
		src.addr[11] = 0xff;
		__builtin_memcpy(&src.addr[12], &ip->saddr, 4);
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > data_end)
			return count(ctx, STAT_PASS_UNPARSED, XDP_PASS);

		struct lpm_v6_key key = { .prefixlen = 128 };
		__builtin_memcpy(key.addr, &ip6->saddr, 16);
		if (ban_active(bpf_map_lookup_elem(&blocklist_v6, &key), now))
			return count(ctx, STAT_DROP_BLOCKED, XDP_DROP);

		// TCP directly after the fixed header; extension headers are not
		// walked, so such packets are never rate limited.
		if (ip6->nexthdr == IPPROTO_TCP)
			l4 = ip6 + 1;
		__builtin_memcpy(src.addr, &ip6->saddr, 16);
	} else {
		return count(ctx, STAT_PASS_UNPARSED, XDP_PASS);
	}

	if (l4 && is_protected_syn(l4, data_end) && !syn_allowed(&src, now))
		return count(ctx, STAT_DROP_RATE, XDP_DROP);
	return count(ctx, STAT_PASS, XDP_PASS);
}
