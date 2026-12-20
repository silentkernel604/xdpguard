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
- **Single flow:** the blocklist runs use one source, one core and 60-byte packets. They don't test multi-queue scaling. The SYN limiter has its own benchmark, below.
- **One run set:** in repeated runs, rows varied by a few percent, so treat differences under about 30 ns as noise.

# Benchmark: SYN rate limiter

How does xdpguard's per-source SYN limit compare with iptables `hashlimit` and an nftables dynamic set, as a SYN flood spreads over more source addresses? And does a legitimate client still get through?

```sh
sudo bench/syn.sh                     # 1, 1k, 100k, 1M flood sources; frames mode
sudo SOURCES="1000 100000" bench/syn.sh
```

## Setup

All three limit SYNs to port 2222 at **5 per second per source, burst 20**, with a table of **262,144 sources**:

| Limiter | Hook | Rule |
| --- | --- | --- |
| xdpguard | XDP, native mode | `run --port 2222 --syn-rate 5 --syn-burst 20` (GCRA, bucket array) |
| hashlimit | iptables `raw` PREROUTING | `-m hashlimit --hashlimit-mode srcip --hashlimit-above 5/sec --hashlimit-burst 20 --hashlimit-htable-max 262144 -j DROP` |
| nft | nftables `ip` prerouting, priority -300 | `update @synrate { ip saddr limit rate over 5/second burst 20 packets } drop`, set `size 262144`, `timeout 60s` |
| none | | no limiter (baseline) |

- **Flood:** `pktflood.c` sends 3M SYNs (valid IP and TCP checksums) from one core, cycling through N source addresses in 100.64.0.0/10. With 1M sources, each source sends 3 SYNs.
- **Client:** the same generator mixes in 15 SYNs from 10.99.0.3, spread evenly through the flood, at roughly 1 per second per run. That is under the limit, so all 15 should arrive. An nftables counter in the `input` hook counts them.
- **Measured:** ns per flood SYN (generator, limiter and kernel TCP included), and the share of flood SYNs that reach TCP (`Tcp InSegs`).
- Packets arrive as XDP frames, as in `MODE=frames` above.

## Results

Same VM, kernel 6.18, median of 3 runs. Raw output: [`results-syn.md`](results-syn.md).

ns per flood SYN (lower is better), and share of the flood that reached TCP:

| Flood sources | SYNs each | none | xdpguard | hashlimit | nft |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 3,000,000 | 1,405 (100%) | **632** (0%) | 830 (0%) | 842 (0%) |
| 1,000 | 3,000 | 1,428 (100%) | **687** (1.0%) | 840 (1.1%) | 911 (1.1%) |
| 100,000 | 30 | 1,494 (100%) | **1,562** (100%) | 1,719 (100%) | 4,561 (100%) |
| 1,000,000 | 3 | 1,457 (100%) | **1,640** (100%) | 6,567 (75%) | 4,271 (100%) |

The client got 15 of 15 SYNs through in every run.

What it shows:

- **Few, busy sources (brute force, a small botnet):** all three limiters cut the flood to the same 0–1.1%, and xdpguard is the cheapest: 150–220 ns less per SYN than hashlimit and nftables, or 1.46–1.58 Mpps per core against 1.10–1.21 Mpps. The limited SYNs never reach TCP, so every limiter costs less than no limiter.
- **Many sources with few SYNs each (spoofed or very wide floods):** no source goes over 20 SYNs, so a per-source limit passes everything, as it should. What matters is what tracking a million sources costs. xdpguard adds 5% to the baseline at 100k sources and 13% at 1M. hashlimit adds 15% at 100k but costs 4.5 times the baseline at 1M; nftables costs about 3 times the baseline at both.
- **When the table is full:** at 1M sources, hashlimit couldn't add new entries and dropped a quarter of the flood. It fails closed, so new legitimate clients can be dropped too. xdpguard replaces entries and nftables evicts by timeout, so both fail open.
- **Run-to-run variation:** in an earlier run of this script, hashlimit and nftables differed by up to 2× in the many-source rows (for example hashlimit 3,142 ns at 100k, and nftables 3,495 ns at 100k and 5,204 ns at 1M). xdpguard's rows varied by under 10%.

### Why xdpguard uses its own table

xdpguard first kept the per-source state in a `BPF_MAP_TYPE_LRU_HASH`. It was the cheapest limiter with few sources and the most expensive with many: 5,587 ns per SYN at 100k sources and 10,653 ns at 1M, up to 7.7 times the baseline. Each SYN from a new source missed the cache, then inserted into the LRU and evicted another entry, which goes through the kernel's shared LRU lists. A per-CPU LRU (`BPF_F_NO_COMMON_LRU`) was no better: it splits the table between CPUs, so 100k sources overflowed it too (5,101 ns at 100k, 5,305 ns at 1M).

The state now lives in a plain array of 65,536 buckets. Each bucket is one 64-byte cache line holding 4 entries of {seeded 64-bit hash of the source, time the next SYN is due}. A SYN reads one cache line and writes one entry, with no locks, lists or allocation. When a bucket is full, the entry due earliest is replaced. An entry that is already due carries no state, so nothing is lost while there is room. A limited source is due in the future, so a flood of new sources replaces its own entries before it replaces a limited source. A unit test checks that a limited source stays limited through 600k new sources.

Measured with the same flood (3M SYNs, median of 3); where two numbers are given, the second is from the full benchmark run:

| Flood sources | none | LRU hash | per-CPU LRU | bucket array |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 1,337 | 651 | 659 | 641 |
| 100,000 | 1,406 | 1,866–5,587 | 5,101 | 1,560 |
| 1,000,000 | 1,421 | 7,698–10,653 | 5,305 | 1,558 |

The trade-off: two sources whose hashes fall in the same full bucket can push each other out, and a source that is pushed out gets a fresh burst. With 4 ways and up to 262,144 tracked sources, that needs a flood far wider than the table to matter, and it only ever lets SYNs through, never drops extra.

### What this means

- The SYN limiter costs less than no limiter while it is dropping, and 5–13% more than no limiter when a flood is too wide to limit per source. It can stay on during wide floods.
- A per-source limit still can't stop floods with random sources. For those, rely on SYN cookies (`net.ipv4.tcp_syncookies=1`, the default).

## Limits of this benchmark

- The same VM caveats apply: no physical NIC, and the generator shares the core.
- One core: with RSS on a real NIC, several CPUs would update the same tables at once, which this doesn't test.
- `none` includes the kernel answering each SYN with a RST, since nothing listens on port 2222. With a listener and SYN cookies the baseline would be higher.
