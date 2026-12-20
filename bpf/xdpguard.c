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
#define MAX_SOURCES (1 << 18) // SYN rate-limit table entries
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

// GCRA state per source, in a fixed table of buckets. A bucket is one
// cache line of SYN_WAYS entries, so a SYN touches one line: no locks, no
// lists and no allocation, even when every SYN comes from a new source.
// An entry holds a 64-bit hash of the source (seeded at load, so sources
// can't be chosen to collide) and the time its next SYN is "due". A full
// bucket replaces the entry due earliest: an entry already due carries no
// state, and a limited source is due in the future, so floods of new
// sources replace each other before they replace a limited source.
#define SYN_WAYS 4
#define SYN_BUCKETS (MAX_SOURCES / SYN_WAYS)
#define SYN_BUCKET_BITS 16 // log2(SYN_BUCKETS)

_Static_assert(SYN_BUCKETS == 1 << SYN_BUCKET_BITS, "SYN_BUCKET_BITS");
_Static_assert(sizeof(struct src_key) == 16, "src_key");

struct syn_entry {
	__u64 tag; // hash of the source, never 0; 0 = empty
	__u64 tat; // CLOCK_BOOTTIME ns
};

struct syn_bucket {
	struct syn_entry e[SYN_WAYS];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, SYN_BUCKETS);
	__type(key, __u32);
	__type(value, struct syn_bucket);
} syn_state SEC(".maps");

// Set by the loader to a random value.
volatile const __u64 hash_seed = 0;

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

static __always_inline __u64 mix(__u64 h)
{
	h ^= h >> 33;
	h *= 0xff51afd7ed558ccdULL;
	h ^= h >> 33;
	h *= 0xc4ceb9fe1a85ec53ULL;
	h ^= h >> 33;
	return h;
}

// Generic cell rate algorithm: allows one SYN per interval on average and
// a burst of burst/interval extra SYNs. Racing CPUs may let a few extra
// SYNs through, or rarely judge one SYN against another source's entry
// while it is being replaced; both are acceptable for flood protection.
static __always_inline int syn_allowed(struct src_key *src, __u64 now)
{
	__u32 zero = 0;
	struct guard_config *cfg = bpf_map_lookup_elem(&config, &zero);
	if (!cfg || cfg->syn_interval_ns == 0)
		return 1;

	__u64 a, b;
	__builtin_memcpy(&a, &src->addr[0], 8);
	__builtin_memcpy(&b, &src->addr[8], 8);
	__u64 h = mix(mix(a ^ hash_seed) ^ b);
	__u32 idx = h >> (64 - SYN_BUCKET_BITS);
	__u64 tag = h | 1;

	struct syn_bucket *bkt = bpf_map_lookup_elem(&syn_state, &idx);
	if (!bkt)
		return 1;

	struct syn_entry *e = NULL, *victim = &bkt->e[0];
#pragma unroll
	for (int i = 0; i < SYN_WAYS; i++) {
		if (bkt->e[i].tag == tag) {
			e = &bkt->e[i];
			break;
		}
		if (bkt->e[i].tat < victim->tat)
			victim = &bkt->e[i];
	}
	if (!e) {
		victim->tag = tag;
		victim->tat = now + cfg->syn_interval_ns;
		return 1;
	}
	__u64 t = e->tat > now ? e->tat : now;
	if (t - now > cfg->syn_burst_ns)
		return 0;
	e->tat = t + cfg->syn_interval_ns;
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
