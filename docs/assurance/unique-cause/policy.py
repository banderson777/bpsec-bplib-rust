# SPDX-License-Identifier: Apache-2.0
"""Per-leaf policy reviewed against 8765181 only. Every unlisted leaf is execution-only."""

# Stable local values or pure, total predicates. The first leaf always executes.
STABLE=set(map(int,"""
2 5 14 19 28 29 30 51 54 64 66 68 69 81 89 90 96 103 108 109 122 131
149 188 189 200 214 221 241 244 255 270 271 272 285 290 306 307 308
310 311 331 335 345 371 388 389 409 547 549 551 554 555 556 557 573
578 579 581 585 590 592 604 634 645 647 654 658 664 690 693 700 710 711
713 719 733 739 742 758 760 765 767 768 772 787 796
803 805 807 808 809 811 813 814 815 816 817 829 830 842 849 851
852 853 858 872 895 897 901 906 912 926 927 944 953 954 955 958 967 971
973 974 975 976 977 1000 1003 1006 1014 1028 1055 1058 1067 1070 1071 1074 1080
1123 1127 1132 1140 1141 1143 1165 1169 1171 1187 1191
1202 1205 1210 1229 1238 1239 1241 1244 1247 1269 1271 1281 1283 1284 1291
1292 1296 1298 1300 1301 1304 1307 1337 1346 1347 1350 1374 1377 1384 1385 1390
1396 1398 1408 1415 1422 1425 1432 1445 1446 1447 1455 1458 1474 1477
1479 1480 1503 1505 1507 1508 1512 1551 1559 1585 1594 1600 1602 1605 1606
1607 1610 1616 1617 1626 1635 1636 1642 1643 1644 1645 1648 1653 1666
1677 1691 1718 1729 1731 1740 1747 1748 1749 1773 1774 1777 1778
1791 1815 1817 1821 1826 1835 1836 1842 1856 1870 1908 1919 1944 1961
1962 1963 1965 1970 1972 1979 1982 1986 1987 1993 1994 1998 2002 2007 2025
2028 2031 2033 2034
""".split()))

# Never force a fallible or state-changing neighbor to obtain a complete vector.
PARTIAL={
    52:{3},102:{2},192:{2,3},212:{2,3},223:{2,3,4},341:{2},373:{2},
    582:{2,4,5},646:{3},806:{2,3},846:{2},
    887:{2},942:{2},950:{2},998:{2,3},1017:{2,3},1134:{2,3},1339:{2},
    1535:{2},1596:{2},1784:{2},1868:{2,3},1869:{2}
}

# Bounds and arithmetic checks precede any extra read. If false, the input
# stays unknown, even if one could guess the result from another predicate.
GUARDS={
    (305,2):'id.len() >= 8 && session.len() >= 8',(305,3):'id.len() >= 8',
    (1736,2):'i < self.bytes.len()',
    (300,2):'count != 0',
    (302,2):'true',
    **{(302,i):'data.len() >= 40' for i in range(3,8)},
    (341,4):'frame.len() >= 8 && data.len() >= 12',
    (341,5):'frame.len() >= 16',
    (407,2):'args.len() > 1',
    (408,2):'count != 0',
    (1054,2):'self.bytes.checked_add(data.len()).is_some()',
    (1057,2):'record.len() >= 20',
    (1441,2):'cursor >= first && cursor - first <= 10_000',
    (1441,3):'cursor >= first && cursor - first <= 10_000',
    (1451,2):'true',(1451,3):'true',(1451,4):'packet.len() >= 2',
    (1451,5):'true',(1451,6):'packet.len() >= 4',
    (1743,2):'i < self.have.len()',
    (1766,2):'self.serial != 0',
    (1784,3):'self.bytes.get(d.extent.clone()).is_some()',
    (1868,4):'p.len() >= 4',(1868,5):'p.len() >= 5',(1868,6):'p.len() >= 13',
    (1869,3):'now >= u128::from(b.creation_time_ms)',
    (1902,2):'bytes.len() >= HEADER',(1917,2):'bytes.len() >= 4'
}


def guard(k,n):
    """Return the snapshot precondition, or None for actual evaluation only."""
    if n==1:
        return None
    if k in STABLE or n in PARTIAL.get(k,()):
        return 'true'
    return GUARDS.get((k,n))
