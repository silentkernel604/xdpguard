# 6.18.44-fc-v3140, 4 CPUs; 3000000 flood SYNs per run, median of 3; limit 5/s per source, burst 20, table 262144

| Limiter | Flood sources | SYNs each | Cost per flood SYN | Flood reaching TCP | Client SYNs delivered |
| --- | ---: | ---: | ---: | ---: | ---: |
| none | 1 | 3000000 | 1475 ns (678 kpps) | 100.00% | 15/15 |
| xdpguard | 1 | 3000000 | 644 ns (1552 kpps) | 0.00% | 15/15 |
| hashlimit | 1 | 3000000 | 819 ns (1222 kpps) | 0.00% | 15/15 |
| nft | 1 | 3000000 | 833 ns (1200 kpps) | 0.00% | 15/15 |
| none | 1000 | 3000 | 1561 ns (640 kpps) | 100.00% | 15/15 |
| xdpguard | 1000 | 3000 | 676 ns (1480 kpps) | 1.03% | 15/15 |
| hashlimit | 1000 | 3000 | 847 ns (1180 kpps) | 1.07% | 15/15 |
| nft | 1000 | 3000 | 925 ns (1081 kpps) | 1.10% | 15/15 |
| none | 100000 | 30 | 1680 ns (595 kpps) | 100.00% | 15/15 |
| xdpguard | 100000 | 30 | 5587 ns (179 kpps) | 100.00% | 15/15 |
| hashlimit | 100000 | 30 | 3142 ns (318 kpps) | 100.00% | 15/15 |
| nft | 100000 | 30 | 3495 ns (286 kpps) | 100.00% | 15/15 |
| none | 1000000 | 3 | 1392 ns (718 kpps) | 100.00% | 15/15 |
| xdpguard | 1000000 | 3 | 10653 ns (94 kpps) | 100.00% | 15/15 |
| hashlimit | 1000000 | 3 | 8856 ns (113 kpps) | 86.00% | 15/15 |
| nft | 1000000 | 3 | 5204 ns (192 kpps) | 100.00% | 15/15 |
