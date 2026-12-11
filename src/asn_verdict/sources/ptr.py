"""Reverse DNS (PTR) names, and what they suggest about the address.

The lists lean one way on purpose. A residential pattern that fires on a
hosting address only adds a "do not block" caution, which costs nothing. A
hosting pattern that fires on a home connection could get an ISP blocked, so
hosting patterns are limited to provider domains and unambiguous words.
"""

import re
import socket
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout

TIMEOUT = 4.0
WORKERS = 16

# Words that, as a whole label or dash-separated token, mark a consumer line.
RESIDENTIAL_TOKENS = frozenset({
    "adsl", "broadband", "cable", "cpe", "dhcp", "dialup", "dsl", "dyn",
    "dynamic", "dynamicip", "fios", "ftth", "fttx", "hsd1", "pool", "ppp",
    "pppoe", "res", "resi", "residential", "vdsl", "xdsl",
})
MOBILE_TOKENS = frozenset({"gprs", "lte", "mobile", "mobiledata", "umts"})

# Consumer ISP and mobile carrier domains. Compiled from common knowledge and
# not each checked against live PTRs (comcast.net was); a wrong entry can only
# add a "do not block" caution, never a hosting vote.
RESIDENTIAL_SUFFIXES = (
    "comcast.net", "rr.com", "charter.com", "spectrum.com", "cox.net",
    "verizon.net", "sbcglobal.net", "att.net", "optonline.net",
    "frontiernet.net", "centurylink.net", "qwest.net", "shawcable.net",
    "telus.net", "virginm.net", "btcentralplus.com", "t-ipconnect.de",
    "wanadoo.fr", "proxad.net",
)
MOBILE_SUFFIXES = ("myvzw.com", "tmodns.net", "mycingular.net")

# Hosting and cloud provider domains whose PTRs name customer machines. Each
# was seen in live PTRs of addresses in the provider's own announced space on
# 2026-12-10 (Amazon from EC2 ranges in ip-ranges.json).
HOSTING_SUFFIXES = (
    "amazonaws.com",          # Amazon EC2
    "choopa.net",             # Vultr
    "colocrossing.com",       # ColoCrossing
    "contaboserver.net",      # Contabo
    "googleusercontent.com",  # Google Cloud
    "hostwindsdns.com",       # Hostwinds
    "linodeusercontent.com",  # Linode / Akamai
    "scw.cloud",              # Scaleway
    "your-server.de",         # Hetzner
)
HOSTING_TOKENS = frozenset({
    "dedi", "dedicated", "hosted", "hosting", "server", "servers", "vds", "vps",
})


def classify(hostname):
    """Return (vote, reason) for a PTR name. vote is "isp", "hosting" or None.

    Mobile is reported as "isp" with a reason that says mobile: for blocking
    purposes the two are the same, a network of people's own devices.
    """
    if not hostname:
        return None, "no reverse DNS name"
    host = hostname.lower().rstrip(".")
    for suffix in MOBILE_SUFFIXES:
        if _ends_with(host, suffix):
            return "isp", f"mobile carrier domain {suffix}"
    for suffix in RESIDENTIAL_SUFFIXES:
        if _ends_with(host, suffix):
            return "isp", f"consumer ISP domain {suffix}"
    tokens = set(re.split(r"[.\-_]", host))
    hit = sorted(tokens & MOBILE_TOKENS)
    if hit:
        return "isp", f"mobile word {hit[0]!r}"
    hit = sorted(tokens & RESIDENTIAL_TOKENS)
    if hit:
        return "isp", f"residential word {hit[0]!r}"
    for suffix in HOSTING_SUFFIXES:
        if _ends_with(host, suffix):
            return "hosting", f"hosting provider domain {suffix}"
    hit = sorted(tokens & HOSTING_TOKENS)
    if hit:
        return "hosting", f"hosting word {hit[0]!r}"
    return None, "no pattern matched"


def reverse(ips, resolver=None, timeout=TIMEOUT):
    """Return {ip: hostname or None}. Lookups run in parallel with a deadline."""
    resolver = resolver or _gethostbyaddr
    ips = list(dict.fromkeys(ips))
    results = {}
    if not ips:
        return results
    pool = ThreadPoolExecutor(max_workers=min(WORKERS, len(ips)))
    try:
        futures = {ip: pool.submit(resolver, ip) for ip in ips}
        for ip, future in futures.items():
            try:
                results[ip] = future.result(timeout=timeout)
            except (FutureTimeout, OSError):
                results[ip] = None
    finally:
        # A stuck resolver thread cannot be killed; do not wait for it.
        pool.shutdown(wait=False, cancel_futures=True)
    return results


def _gethostbyaddr(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


def _ends_with(host, suffix):
    return host == suffix or host.endswith("." + suffix)
