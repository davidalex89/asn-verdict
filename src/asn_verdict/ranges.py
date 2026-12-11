"""A set of IP ranges, stored as merged integer intervals and searched by bisection."""

import bisect
import ipaddress


class RangeSet:
    def __init__(self, cidrs=()):
        v4, v6 = [], []
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(str(cidr).strip(), strict=False)
            except ValueError:
                continue
            span = (int(net.network_address), int(net.broadcast_address))
            (v4 if net.version == 4 else v6).append(span)
        self._v4 = _merge(v4)
        self._v6 = _merge(v6)
        self._v4_starts = [s for s, _ in self._v4]
        self._v6_starts = [s for s, _ in self._v6]

    def __len__(self):
        return len(self._v4) + len(self._v6)

    def contains(self, ip):
        addr = ipaddress.ip_address(ip)
        if addr.version == 4:
            spans, starts = self._v4, self._v4_starts
        else:
            spans, starts = self._v6, self._v6_starts
        value = int(addr)
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and spans[i][0] <= value <= spans[i][1]


def first_csv_column(text):
    """CIDRs from a CSV or geofeed (RFC 8805): first column, # comments skipped."""
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield line.split(",", 1)[0].strip()


def _merge(spans):
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged
