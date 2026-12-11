"""Apple iCloud Private Relay egress ranges.

Apple publishes every egress range at the URL below for network operators
and geolocation providers. The file is about 12 MB, so it is cached on disk
and refreshed once a day. An address in the list is a Private Relay user,
behind which sits an ordinary person on an Apple device.
"""

import bisect
import ipaddress
import os
import tempfile
import time
from pathlib import Path

from .. import http

URL = "https://mask-api.icloud.com/egress-ip-ranges.csv"
CACHE_NAME = "apple-relay-egress.csv"
MAX_AGE = 24 * 3600

# Networks that carry Private Relay egress. Blocking one of these ASNs whole
# blocks relay users along with everything else on it. Checked 2026-12-10 by
# mapping a random sample of 600 of the list's 285,209 ranges to their origin
# ASN; all 600 fell in these four. Re-check if Apple adds egress partners.
RELAY_OPERATOR_ASNS = {
    13335: "Cloudflare",
    20940: "Akamai",
    36183: "Akamai",
    54113: "Fastly",
}


class RelayList:
    """Sorted, merged integer intervals per IP version, searched by bisection."""

    def __init__(self, v4, v6):
        self._v4 = _merge(v4)
        self._v6 = _merge(v6)
        self._v4_starts = [s for s, _ in self._v4]
        self._v6_starts = [s for s, _ in self._v6]

    @classmethod
    def from_csv(cls, text):
        v4, v6 = [], []
        for line in text.splitlines():
            cidr = line.split(",", 1)[0].strip()
            if not cidr:
                continue
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            span = (int(net.network_address), int(net.broadcast_address))
            (v4 if net.version == 4 else v6).append(span)
        return cls(v4, v6)

    def __len__(self):
        return len(self._v4) + len(self._v6)

    def contains(self, ip):
        addr = ipaddress.ip_address(ip)
        spans, starts = (self._v4, self._v4_starts) if addr.version == 4 else (self._v6, self._v6_starts)
        value = int(addr)
        i = bisect.bisect_right(starts, value) - 1
        return i >= 0 and spans[i][0] <= value <= spans[i][1]


def default_cache_dir():
    override = os.environ.get("ASN_VERDICT_CACHE")
    if override:
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(Path.home(), ".cache")
    return Path(base) / "asn-verdict"


def load(cache_dir=None, max_age=MAX_AGE, fetch=None, now=None):
    """Return (RelayList, note). Uses the cache when fresh; falls back to a
    stale cache if the download fails; raises SourceError if there is neither."""
    fetch = fetch or http.get
    now = time.time() if now is None else now
    cache = Path(cache_dir or default_cache_dir()) / CACHE_NAME
    age = now - cache.stat().st_mtime if cache.exists() else None
    if age is not None and age < max_age:
        return RelayList.from_csv(cache.read_text()), f"cached list, {_hours(age)} old"
    try:
        body = fetch(URL)
    except http.SourceError as exc:
        if age is not None:
            return RelayList.from_csv(cache.read_text()), f"download failed ({exc}); using cached list {_hours(age)} old"
        raise
    text = body.decode("utf-8", errors="replace")
    relay = RelayList.from_csv(text)
    if len(relay) == 0:
        raise http.SourceError("Apple relay list downloaded but contained no ranges")
    _write_atomic(cache, text)
    return relay, "downloaded fresh list"


def _write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".relay-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _merge(spans):
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1] + 1:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def _hours(seconds):
    return f"{seconds / 3600:.1f}h"
