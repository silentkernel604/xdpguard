# Benchmark: xdpguard vs nftables, ipset and iptables

How much CPU does each tool spend per packet, for packets it drops (attack traffic) and packets it lets through (legitimate traffic), as the blocklist grows?

```sh
sudo bench/run.sh                  # 1, 1k, 10k, 100k entries; MODE=frames
sudo bench/run.sh 1 1000 1000000   # other sizes
sudo MODE=skb bench/run.sh 1 100000
```

## Setup

| Backend | Hook | Lookup |
| --- | --- | --- |
| xdpguard | XDP, native mode | LPM trie |
| nft | nftables `netdev` ingress, priority -500 (the earliest hook outside XDP) | interval set |
| ipset | iptables `raw` PREROUTING + `-m set` (the usual way to scale iptables) | `hash:net` |
| iptables | iptables `raw` PREROUTING, one `-s IP -j DROP` rule per address | linear rule list |

- **Generator:** `pktflood.c` floods 60-byte UDP packets from one core over an AF_PACKET socket.
- **Interface:** the measured interface is one end of a veth pair. Sending and receiving run on the same core, so packets per second show the total cost of each packet. Every row pays the same generator cost, so **differences in ns per packet between rows are differences in filter cost.**
- **Blocklists:** random /32 addresses, with the banned source as the last entry. That's the worst case for a linear list and makes no difference to the others.
- **Correctness:** each run checks the UDP layer's counters. Dropped traffic must never reach UDP, and passed traffic must all arrive. A run that breaks either rule fails.

### Two modes

On a real NIC, XDP runs before the kernel allocates an `sk_buff` (its packet buffer). That's the source of its speed. A veth normally carries packets that are already `sk_buff`s, which hides that advantage. So:

- **`MODE=frames` (default, NIC-like):** frames pass through a first veth whose XDP program (`redirect.c`) forwards them to the measured veth as XDP frames. As with a NIC driver, the measured interface either runs XDP on the bare frame or builds an `sk_buff` for the kernel stack.
- **`MODE=skb`:** packets arrive as `sk_buff`s, as in XDP's generic mode, or when XDP is attached to a veth with normal traffic.

## Results

4-vCPU Firecracker VM (Intel Xeon), kernel 6.18. 3M packets per run, median of 3. Raw output: [`results-frames.md`](results-frames.md), [`results-skb.md`](results-skb.md).

### NIC-like path (`MODE=frames`)

ns per packet (lower is better), generator included:

| Blocklist | xdpguard drop | nft drop | ipset drop | iptables drop | | xdpguard pass | nft pass | ipset pass | iptables pass |
| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 1 | **612** | 740 | 783 | 767 | | 1125 | 1177 | 1139 | 1118 |
| 1,000 | **623** | 799 | 776 | 5,203 | | 1121 | 1236 | 1140 | 5,522 |
| 10,000 | **613** | 838 | 778 | 44,393 | | 1140 | 1231 | 1146 | 44,677 |
| 100,000 | **617** | 861 | 786 | — | | 1133 | 1276 | 1134 | — |
| 1,000,000 | **616** | 885 | 791 | — | | 1138 | 1305 | 1132 | — |

With no filter at all, a passed packet costs 1107 ns.

What it shows:

- **Dropping:** xdpguard spends 125–270 ns less per dropped packet than nftables and 150–175 ns less than ipset. On this core that's 1.62 Mpps dropped against 1.13–1.35 Mpps for nftables and 1.27–1.29 Mpps for ipset. Its cost stays flat from 1 to 1M entries.
- **Legitimate traffic:** xdpguard adds 14–33 ns per packet, about the same as ipset (25–39 ns). nftables adds 70–200 ns, growing with the set size.
- **Plain iptables:** a rule list costs about 4.4 ns per rule for *every* packet, attack or legitimate. At 10,000 rules a core forwards only 22k packets per second, 40 times fewer than with no filter. This is why ssh-ips moves to sets or xdpguard as ban lists grow. Loading 100k+ rules was skipped.
- **Load time** for 1M entries: xdpguard 1.7 s, ipset 1.8 s, nftables 6.8 s.

### `sk_buff` path (`MODE=skb`)

| Blocklist | xdpguard drop | nft drop | ipset drop | iptables drop | | xdpguard pass | nft pass | ipset pass | iptables pass |
| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| 1 | 487 | 414 | 426 | **402** | | 911 | 774 | 744 | **725** |
| 100,000 | 484 | 511 | **433** | — | | 923 | 881 | **749** | — |

With no filter at all, a passed packet costs 719 ns.

**When packets are already `sk_buff`s, xdpguard is the slowest.** It costs 50–60 ns more per drop than ipset and adds 190–200 ns to legitimate traffic. veth has to copy each packet into an XDP buffer, and nothing is saved, because the `sk_buff` already exists. On interfaces without native XDP support, use ipset or nftables instead.

## Limits of this benchmark

- **Virtual machine, no physical NIC:** frames mode emulates a driver with veth, and the generator shares the core with the receiver. On real hardware, with the generator on another machine, the gap between "drop before `sk_buff`" and "drop in netfilter" is usually wider. Measure on your NIC before relying on numbers.
- **Single flow:** one source, one core, 60-byte packets. It doesn't test multi-queue scaling, cache pressure from many sources, or the SYN rate limiter.
- **One run set:** in repeated runs, rows varied by a few percent, so treat differences under about 30 ns as noise.
