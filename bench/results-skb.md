# MODE=skb, 6.18.44-fc-v3140, 4 CPUs, Intel(R) Xeon(R) Processor
# 3000000 packets per run, median of 3, one core; ns = time per packet, generator included

| Backend | Blocklist | Load time | Banned source: dropped | Clean source: passed |
| --- | ---: | ---: | ---: | ---: |
| no filter | 0 | - | - | 1390 kpps (719 ns) |
| xdpguard | 1 | 0.1s | 2055 kpps (487 ns) | 1098 kpps (911 ns) |
| nft | 1 | 0.0s | 2418 kpps (414 ns) | 1291 kpps (774 ns) |
| ipset | 1 | 0.0s | 2347 kpps (426 ns) | 1343 kpps (744 ns) |
| iptables | 1 | 0.0s | 2485 kpps (402 ns) | 1379 kpps (725 ns) |
| xdpguard | 100000 | 0.2s | 2065 kpps (484 ns) | 1084 kpps (923 ns) |
| nft | 100000 | 0.5s | 1956 kpps (511 ns) | 1135 kpps (881 ns) |
| ipset | 100000 | 0.2s | 2307 kpps (433 ns) | 1335 kpps (749 ns) |
| iptables | 100000 | skipped (> MAX_IPTABLES) | | |
