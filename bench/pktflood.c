// pktflood: send COUNT identical UDP/IPv4 frames on an interface as fast as
// one core can, through an AF_PACKET socket that bypasses the qdisc.
// Usage: pktflood IFACE SRC_IP DST_IP DST_MAC COUNT
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#define BATCH 256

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

int main(int argc, char **argv)
{
	if (argc != 6) {
		fprintf(stderr, "usage: %s IFACE SRC_IP DST_IP DST_MAC COUNT\n", argv[0]);
		return 2;
	}
	long count = atol(argv[5]);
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
	struct iovec iov = { frame, sizeof(frame) };
	struct mmsghdr msgs[BATCH];
	for (int i = 0; i < BATCH; i++)
		msgs[i].msg_hdr = (struct msghdr){ .msg_name = &addr, .msg_namelen = sizeof(addr), .msg_iov = &iov, .msg_iovlen = 1 };

	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	long sent = 0;
	while (sent < count) {
		int n = sendmmsg(fd, msgs, count - sent < BATCH ? count - sent : BATCH, 0);
		if (n < 0) { perror("sendmmsg"); return 1; }
		sent += n;
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	double secs = (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9;
	printf("%ld %.3f %.0f\n", sent, secs, sent / secs);
	return 0;
}
