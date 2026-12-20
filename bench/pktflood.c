// pktflood: send COUNT UDP/IPv4 frames on an interface as fast as one core
// can, through an AF_PACKET socket that bypasses the qdisc.
// Usage: pktflood IFACE SRC_IP DST_IP DST_MAC COUNT [syn DPORT NSRC [CLIENT_IP CLIENT_N]]
// With "syn", sends TCP SYNs to DPORT instead, from NSRC sources starting at
// SRC_IP (SRC_IP, SRC_IP+1, ...) in turn. With CLIENT_IP, CLIENT_N of the
// COUNT SYNs, spread evenly, come from CLIENT_IP: a client connecting during
// the flood, sent from the same core so that the two never compete.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define BATCH 256

static unsigned char frames[256][60];
static long next_src, nsrc, pkt, every, client_n;
static uint32_t client;
static uint32_t src0;
static int dport;
static uint16_t tcp_csum(const struct iphdr *ip, const void *seg, int len);
static uint16_t csum(const void *data, int len);

// Rewrites the first n frames for the next sources, in turn.
static void fill(int n)
{
	for (int i = 0; i < n; i++) {
		struct iphdr *fip = (void *)(frames[i] + sizeof(struct ether_header));
		struct tcphdr *t = (void *)(fip + 1);
		if (every && pkt % every == every / 2 && pkt / every < client_n) {
			fip->saddr = client;
		} else {
			fip->saddr = htonl(src0 + (uint32_t)next_src);
			next_src = (next_src + 1) % nsrc;
		}
		pkt++;
		fip->check = 0;
		fip->check = csum(fip, sizeof(*fip));
		memset(t, 0, sizeof(*t));
		t->source = htons(40000);
		t->dest = htons(dport);
		t->seq = htonl(1);
		t->doff = 5;
		t->syn = 1;
		t->window = htons(64240);
		t->check = tcp_csum(fip, t, sizeof(*t));
	}
}

static uint16_t csum(const void *data, int len)
{
	const uint16_t *p = data;
	uint32_t sum = 0;
	for (; len > 1; len -= 2)
		sum += *p++;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

// TCP checksum over the IPv4 pseudo header and the segment.
static uint16_t tcp_csum(const struct iphdr *ip, const void *seg, int len)
{
	uint16_t ph[6];
	uint16_t proto = htons(IPPROTO_TCP), l = htons(len);
	memcpy(&ph[0], &ip->saddr, 4);
	memcpy(&ph[2], &ip->daddr, 4);
	memcpy(&ph[4], &proto, 2);
	memcpy(&ph[5], &l, 2);
	uint32_t sum = 0;
	for (int i = 0; i < 6; i++)
		sum += ph[i];
	const uint16_t *p = seg;
	for (; len > 1; len -= 2)
		sum += *p++;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

int main(int argc, char **argv)
{
	if (argc != 6 && argc != 9 && argc != 11) {
		fprintf(stderr, "usage: %s IFACE SRC_IP DST_IP DST_MAC COUNT [syn DPORT NSRC [CLIENT_IP CLIENT_N]]\n", argv[0]);
		return 2;
	}
	long count = atol(argv[5]);
	int syn = argc >= 9;
	if (argc == 11) {
		inet_pton(AF_INET, argv[9], &client);
		client_n = atol(argv[10]);
		every = client_n > 0 ? count / client_n : 0;
	}
	dport = syn ? atoi(argv[7]) : 0;
	nsrc = syn ? atol(argv[8]) : 1;
	int fd = socket(AF_PACKET, SOCK_RAW, 0);
	if (fd < 0) { perror("socket"); return 1; }
	int one = 1;
	setsockopt(fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));

	unsigned char frame[60] = {0};
	struct ether_header *eth = (void *)frame;
	if (sscanf(argv[4], "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &eth->ether_dhost[0], &eth->ether_dhost[1],
		   &eth->ether_dhost[2], &eth->ether_dhost[3], &eth->ether_dhost[4], &eth->ether_dhost[5]) != 6) {
		fprintf(stderr, "bad MAC\n");
		return 2;
	}
	memcpy(eth->ether_shost, "\x02\x00\x00\x00\x00\x01", 6);
	eth->ether_type = htons(ETHERTYPE_IP);
	struct iphdr *ip = (void *)(eth + 1);
	ip->version = 4;
	ip->ihl = 5;
	ip->ttl = 64;
	ip->protocol = IPPROTO_UDP;
	ip->tot_len = htons(sizeof(*ip) + sizeof(struct udphdr) + 18);
	inet_pton(AF_INET, argv[2], &ip->saddr);
	inet_pton(AF_INET, argv[3], &ip->daddr);
	ip->check = csum(ip, sizeof(*ip)); // the stack drops bad checksums first
	struct udphdr *udp = (void *)(ip + 1);
	udp->source = htons(40000);
	udp->dest = htons(9);
	udp->len = htons(sizeof(*udp) + 18);

	struct sockaddr_ll addr = { .sll_family = AF_PACKET, .sll_ifindex = if_nametoindex(argv[1]), .sll_halen = 6 };
	memcpy(addr.sll_addr, eth->ether_dhost, 6);
	struct iovec iov[BATCH];
	struct mmsghdr msgs[BATCH];
	src0 = ntohl(ip->saddr);
	if (syn) {
		ip->protocol = IPPROTO_TCP;
		ip->tot_len = htons(sizeof(*ip) + sizeof(struct tcphdr));
	}
	for (int i = 0; i < BATCH; i++) {
		memcpy(frames[i], frame, sizeof(frame));
		iov[i] = (struct iovec){ frames[i], sizeof(frame) };
		msgs[i].msg_hdr = (struct msghdr){ .msg_name = &addr, .msg_namelen = sizeof(addr), .msg_iov = &iov[i], .msg_iovlen = 1 };
	}
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	long sent = 0;
	while (sent < count) {
		int want = count - sent < BATCH ? count - sent : BATCH;
		if (syn)
			fill(want);
		int n = sendmmsg(fd, msgs, want, 0);
		if (n < 0 && errno == ENOBUFS)
			continue; // queue full: retry the batch (rewritten, same order)
		if (n < 0) { perror("sendmmsg"); return 1; }
		sent += n;
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	double secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
	printf("%ld %.3f %.0f\n", sent, secs, sent / secs);
	return 0;
}
