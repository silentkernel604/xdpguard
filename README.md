# xdpguard

Drops traffic from blocked networks and rate-limits new TCP connections per source, using an **XDP** eBPF program. Packets are dropped in the NIC driver, before the kernel allocates anything for them.

```text
packet ─► XDP program (in the driver)
            ├─ not IPv4/IPv6 or truncated ─────────────► pass
            ├─ source in blocklist, ban active ────────► DROP   (LPM trie, IPv4 + IPv6, CIDRs)
            ├─ TCP SYN to protected port, over rate ───► DROP   (per-source GCRA, hash table)
            └─ otherwise ──────────────────────────────► pass
Go control plane: load, attach, ban/unban, sweep expired bans, Prometheus metrics
```

## Why

iptables and nftables handle a few thousand rules well. They struggle with blocklist feeds of millions of networks, and with floods where per-packet cost matters. An XDP program looks up the source in a longest-prefix-match trie and drops the packet before an `sk_buff` exists.

## Quick start

Needs Linux 5.8+, root, and Go. clang and libbpf-dev are needed only to change the C code: the compiled program is committed.

```sh
make build
sudo ./xdpguard run --iface eth0 --port 22 --syn-rate 5 --syn-burst 20 --metrics :9435
```

In another terminal:

```sh
sudo ./xdpguard ban 203.0.113.7 --for 30m
sudo ./xdpguard ban 198.51.100.0/24 2001:db8:bad::/48
sudo ./xdpguard ban -f feeds/drop.txt        # one address or CIDR per line, # comments
sudo ./xdpguard list
sudo ./xdpguard unban 198.51.100.0/24
sudo ./xdpguard stats
```

`run` attaches in native (driver) mode when the driver supports it, and falls back to generic mode otherwise (`--mode` forces one). Maps are pinned in `/sys/fs/bpf/xdpguard`, which lets the other commands change bans while `run` is active. Bans also survive a restart of `run`; use `--cleanup` to remove them on exit.

## Run as a service

Edit the interface in `xdpguard.service`, then:

```sh
sudo install -m 0755 xdpguard /usr/local/bin/
sudo install -m 0644 xdpguard.service /etc/systemd/system/
sudo systemctl enable --now xdpguard
```

## Use with ssh-ips

[ssh-ips](https://github.com/silentkernel604/ssh-ips) bans addresses after repeated failed SSH logins. With `BACKEND=xdpguard` in `/etc/ssh-ips.conf`, it sends its bans here (`xdpguard ban IP --for 1800s`) instead of to iptables. It still restores them after a restart and releases them early when an address becomes trusted. Expiry stays in the kernel, so bans end on time even if both services stop.

## Performance

`bench/` compares xdpguard with nftables, ipset and plain iptables. It floods packets on a single core of a 4-vCPU VM, in a veth setup that emulates a NIC driver; see [bench/README.md](bench/README.md) for method and caveats.

| | Drop, 1 entry | Drop, 1M entries | Added to legitimate traffic, 1M entries |
| --- | ---: | ---: | ---: |
| **xdpguard** (XDP) | **612 ns** | **616 ns** | +31 ns |
| ipset (iptables raw) | 783 ns | 791 ns | +25 ns |
| nftables set (ingress) | 740 ns | 885 ns | +198 ns |
| iptables rules (raw), 10k rules | 767 ns (1 rule) | 44,393 ns (10k) | +43,570 ns (10k) |

Times include the generator's share, which is the same in every row. xdpguard drops about 28% more packets per core than ipset, and its cost doesn't grow with the list. When packets arrive as `sk_buff`s (generic mode, veth), it is the **slowest** option, so prefer ipset or nftables there.

The SYN limiter was compared with iptables `hashlimit` and an nftables dynamic set. It was the cheapest in every case: 632–687 ns per SYN against 830–911 ns when limiting up to 1,000 sources, and within 5–13% of no filter when the flood came from 100k–1M sources, where hashlimit and nftables cost up to 4.5 times more.

## Design

- **Blocklist:** two `LPM_TRIE` maps (IPv4 and IPv6) of up to 1M networks each. IPv4-mapped IPv6 bans become IPv4 bans.
- **Expiry in the kernel:** each ban stores its expiry in `CLOCK_BOOTTIME`, which wall-clock changes don't affect. The program checks it on every packet, so a ban ends on time even if xdpguard has stopped. `run` also deletes expired entries every 10 seconds to free space.
- **Rate limit:** GCRA (generic cell rate algorithm) on TCP SYNs without ACK, per source, for the ports given with `--port`. The state is a 64-bit timestamp per source, kept in a fixed array of 65,536 four-way buckets (262,144 sources), one cache line each. A source is found by a 64-bit hash seeded at load. A full bucket replaces the entry due earliest, so floods of new sources replace each other before they replace a limited source. This keeps the cost per SYN flat as a flood spreads over millions of sources; see [bench/README.md](bench/README.md#why-xdpguard-uses-its-own-table). CPUs updating the same source at once can let a few extra SYNs through. That's acceptable for flood control, and it avoids locks.
- **Parsing:** handles up to two VLAN tags. IPv4 fragments other than the first are never rate limited, because only the first carries the TCP header. IPv6 extension headers aren't walked, so such packets are never rate limited.
- **Counters:** packets and bytes per verdict in a per-CPU array, exposed by `stats` and as `xdpguard_packets_total`, `xdpguard_bytes_total` and `xdpguard_bans` on `--metrics`.

## Tested

`make test-kernel` (run in CI with `sudo`) loads the program and runs it inside the kernel on crafted packets with `BPF_PROG_TEST_RUN`. It covers:

- IPv4 and IPv6 CIDR bans, expired bans, and unban
- the SYN burst limit, and that ACK packets and unprotected ports are never limited
- a limited source staying limited through a flood of 600k new sources
- loading with pinned maps: bans survive a reload, and a rate table pinned by an older version is replaced
- VLAN tags, ARP, truncated packets, and the counters

Checked end-to-end on a veth pair with a network namespace as the attacker, in native mode:

| Check | Result |
| --- | --- |
| Ping from a banned address / CIDR | dropped, other sources unaffected |
| `unban` | traffic passes again immediately |
| 10 rapid connections, limit 2/s burst 3 | 6 accepted (4 at once + 2 refilled while the rest waited), 4 dropped |
| Pause of 2 s | accepted again |
| Restart of `run` | bans kept |
| Stop | program detached |

## Limits

- **Spoofed or very wide SYN floods:** a per-source limit doesn't stop floods with random source addresses, because each source sends only a few SYNs. The limiter stays cheap under them (5–13% over no filter in the benchmark), but they get through. Rely on SYN cookies (`net.ipv4.tcp_syncookies`) for those. xdpguard targets real sources: brute force, scanners, botnets and known-bad feeds.
- **Ingress only:** XDP only sees packets arriving on the attached interface. Attach to each interface that needs protection.
- **NAT and shared addresses:** clients behind one NAT address share a rate limit and share bans.
- **Generic mode, or traffic already in `sk_buff`s (veth):** xdpguard works there, but in the benchmark it was slower than ipset and nftables, and it added 190–200 ns to legitimate packets. Use native mode on a NIC whose driver supports XDP.

## Layout

```text
bpf/xdpguard.c          the XDP program
bench/                  benchmarks against nftables, ipset, iptables and hashlimit
internal/guard/         loader, map management (generated bindings: xdpguard_bpfel.*)
cmd/xdpguard/           CLI and metrics
```

## Roadmap

- Benchmark on a physical NIC with an external generator, and with RSS over several CPUs
- Blocklist feed refresh (download, diff, apply)
