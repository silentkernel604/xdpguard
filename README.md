# xdpguard

Drops traffic from blocked networks and rate-limits new TCP connections per source, using an **XDP** eBPF program. Packets are dropped in the NIC driver, before the kernel allocates anything for them.

```text
packet ─► XDP program (in the driver)
            ├─ not IPv4/IPv6 or truncated ─────────────► pass
            ├─ source in blocklist, ban active ────────► DROP   (LPM trie, IPv4 + IPv6, CIDRs)
            ├─ TCP SYN to protected port, over rate ───► DROP   (per-source GCRA, LRU map)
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

The SYN limiter was compared with iptables `hashlimit` and an nftables dynamic set. Against up to 1,000 sources it limits the same and costs the least (644–676 ns per SYN against 819–925 ns). Against floods from 100k or more sources, every per-source limiter costs more than no filter, and xdpguard the most; see [Limits](#limits).

## Design

- **Blocklist:** two `LPM_TRIE` maps (IPv4 and IPv6) of up to 1M networks each. IPv4-mapped IPv6 bans become IPv4 bans.
- **Expiry in the kernel:** each ban stores its expiry in `CLOCK_BOOTTIME`, which wall-clock changes don't affect. The program checks it on every packet, so a ban ends on time even if xdpguard has stopped. `run` also deletes expired entries every 10 seconds to free space.
- **Rate limit:** GCRA (generic cell rate algorithm) on TCP SYNs without ACK, per source, for the ports given with `--port`. It keeps one 64-bit timestamp per source, in an `LRU_HASH` of 256k sources. CPUs updating the same source at once can let a few extra SYNs through. That's acceptable for flood control, and it avoids locks.
- **Parsing:** handles up to two VLAN tags. IPv4 fragments other than the first are never rate limited, because only the first carries the TCP header. IPv6 extension headers aren't walked, so such packets are never rate limited.
- **Counters:** packets and bytes per verdict in a per-CPU array, exposed by `stats` and as `xdpguard_packets_total`, `xdpguard_bytes_total` and `xdpguard_bans` on `--metrics`.

## Tested

`make test-kernel` (run in CI with `sudo`) loads the program and runs it inside the kernel on crafted packets with `BPF_PROG_TEST_RUN`. It covers:

- IPv4 and IPv6 CIDR bans, expired bans, and unban
- the SYN burst limit, and that ACK packets and unprotected ports are never limited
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

- **Spoofed or very wide SYN floods:** a per-source limit doesn't stop floods with random source addresses. Each source looks new, and the LRU map churns. In the [SYN benchmark](bench/README.md#benchmark-syn-rate-limiter), a flood from 100k sources cost 3.3 times more per SYN with the limiter on than with no filter, and 7.7 times more from 1M sources; hashlimit and nftables also cost more, but less. For those floods, rely on SYN cookies (`net.ipv4.tcp_syncookies`) and leave `--port` off. xdpguard targets real sources: brute force, scanners, botnets and known-bad feeds. Against up to 1,000 sources it was the cheapest of the three limiters (644–676 ns per SYN against 819–925 ns).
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
- Cheaper SYN state under many sources: per-CPU LRU (`BPF_F_NO_COMMON_LRU`), smaller entries, or a global SYN-rate check before tracking sources
- Blocklist feed refresh (download, diff, apply)
