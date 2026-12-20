# 6.18.44-fc-v3140, 4 CPUs; 3000000 flood SYNs per run, median of 3; limit 5/s per source, burst 20, table 262144

| Limiter | Flood sources | SYNs each | Cost per flood SYN | Flood reaching TCP | Client SYNs delivered |
| --- | ---: | ---: | ---: | ---: | ---: |
| none | 1 | 3000000 | 1405 ns (712 kpps) | 100.00% | 15/15 |
| xdpguard | 1 | 3000000 | 632 ns (1583 kpps) | 0.00% | 15/15 |
| hashlimit | 1 | 3000000 | 830 ns (1205 kpps) | 0.00% | 15/15 |
| nft | 1 | 3000000 | 842 ns (1188 kpps) | 0.00% | 15/15 |
| none | 1000 | 3000 | 1428 ns (700 kpps) | 100.00% | 15/15 |
| xdpguard | 1000 | 3000 | 687 ns (1456 kpps) | 1.03% | 15/15 |
| hashlimit | 1000 | 3000 | 840 ns (1190 kpps) | 1.07% | 15/15 |
| nft | 1000 | 3000 | 911 ns (1097 kpps) | 1.10% | 15/15 |
| none | 100000 | 30 | 1494 ns (669 kpps) | 100.00% | 15/15 |
| xdpguard | 100000 | 30 | 1562 ns (640 kpps) | 100.00% | 15/15 |
| hashlimit | 100000 | 30 | 1719 ns (582 kpps) | 100.00% | 15/15 |
| nft | 100000 | 30 | 4561 ns (219 kpps) | 100.00% | 15/15 |
| none | 1000000 | 3 | 1457 ns (686 kpps) | 100.00% | 15/15 |
| xdpguard | 1000000 | 3 | 1640 ns (610 kpps) | 100.00% | 15/15 |
| hashlimit | 1000000 | 3 | 6567 ns (152 kpps) | 74.67% | 15/15 |
| nft | 1000000 | 3 | 4271 ns (234 kpps) | 100.00% | 15/15 |
