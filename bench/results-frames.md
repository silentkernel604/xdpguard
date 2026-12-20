# MODE=frames, 6.18.44-fc-v3140, 4 CPUs, Intel(R) Xeon(R) Processor
# 3000000 packets per run, median of 3, one core; ns = time per packet, generator included

| Backend | Blocklist | Load time | Banned source: dropped | Clean source: passed |
| --- | ---: | ---: | ---: | ---: |
| no filter | 0 | - | - | 903 kpps (1107 ns) |
| xdpguard | 1 | 0.1s | 1633 kpps (612 ns) | 889 kpps (1125 ns) |
| nft | 1 | 0.0s | 1351 kpps (740 ns) | 850 kpps (1177 ns) |
| ipset | 1 | 0.0s | 1276 kpps (783 ns) | 878 kpps (1139 ns) |
| iptables | 1 | 0.0s | 1304 kpps (767 ns) | 894 kpps (1118 ns) |
| xdpguard | 1000 | 0.1s | 1605 kpps (623 ns) | 892 kpps (1121 ns) |
| nft | 1000 | 0.0s | 1252 kpps (799 ns) | 809 kpps (1236 ns) |
| ipset | 1000 | 0.0s | 1288 kpps (776 ns) | 877 kpps (1140 ns) |
| iptables ¹ | 1000 | 0.0s | 192 kpps (5203 ns) | 181 kpps (5522 ns) |
| xdpguard | 10000 | 0.1s | 1631 kpps (613 ns) | 877 kpps (1140 ns) |
| nft | 10000 | 0.0s | 1193 kpps (838 ns) | 812 kpps (1231 ns) |
| ipset | 10000 | 0.1s | 1286 kpps (778 ns) | 873 kpps (1146 ns) |
| iptables ¹ | 10000 | 0.1s | 23 kpps (44393 ns) | 22 kpps (44677 ns) |
| xdpguard | 100000 | 0.2s | 1620 kpps (617 ns) | 882 kpps (1133 ns) |
| nft | 100000 | 0.5s | 1161 kpps (861 ns) | 784 kpps (1276 ns) |
| ipset | 100000 | 0.2s | 1272 kpps (786 ns) | 882 kpps (1134 ns) |
| iptables | 100000 | skipped (> MAX_IPTABLES) | | |
| xdpguard | 1000000 | 1.7s | 1625 kpps (616 ns) | 879 kpps (1138 ns) |
| nft | 1000000 | 6.8s | 1130 kpps (885 ns) | 767 kpps (1305 ns) |
| ipset | 1000000 | 1.8s | 1264 kpps (791 ns) | 883 kpps (1132 ns) |
| iptables | 1000000 | skipped (> MAX_IPTABLES) | | |

¹ 300000 packets per run.
