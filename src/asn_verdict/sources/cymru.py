"""Team Cymru IP-to-ASN mapping, over bulk WHOIS (TCP 43).

One connection answers every IP and ASN in a run. Team Cymru documents bulk
WHOIS as the interface for scripted lookups, and the service is free.
https://team-cymru.com/ip-asn-mapping
"""

import socket
from dataclasses import dataclass

from ..http import SourceError

HOST = "whois.cymru.com"
PORT = 43
TIMEOUT = 60
MAX_RESPONSE = 16 * 1024 * 1024


@dataclass(frozen=True)
class IpOrigin:
    ip: str
    asn: int | None
    prefix: str | None
    country: str
    registry: str
    allocated: str
    name: str | None


@dataclass(frozen=True)
class AsnInfo:
    asn: int
    country: str
    registry: str
    allocated: str
    name: str | None


def build_query(ips, asns):
    lines = ["begin", "verbose"]
    lines.extend(ips)
    lines.extend(f"AS{asn}" for asn in asns)
    lines.append("end")
    return "\n".join(lines) + "\n"


def parse(text):
    """Parse a bulk response into ({ip: IpOrigin}, {asn: AsnInfo}).

    IP rows have seven pipe-separated fields, ASN rows have five. Unrouted
    IPs come back with "NA" in place of the ASN, unknown ASNs with the name
    "NO_NAME", and unparseable input lines as "Error: ..." lines, which are
    skipped. When an IP has more than one origin, the first row wins.
    """
    ips, asns = {}, {}
    for line in text.splitlines():
        if not line.strip() or line.startswith(("Bulk mode", "Error:")):
            continue
        fields = [f.strip() for f in line.split("|")]
        if len(fields) >= 7:
            ip = fields[1]
            if ip in ips:
                continue
            ips[ip] = IpOrigin(
                ip=ip,
                asn=_int_or_none(fields[0]),
                prefix=_na(fields[2]),
                country=fields[3],
                registry=fields[4],
                allocated=fields[5],
                name=_na("|".join(fields[6:])),
            )
        elif len(fields) == 5:
            asn = _int_or_none(fields[0])
            if asn is None or asn in asns:
                continue
            name = fields[4]
            asns[asn] = AsnInfo(
                asn=asn,
                country=fields[1],
                registry=fields[2],
                allocated=fields[3],
                name=None if name in ("NO_NAME", "NA", "") else name,
            )
    return ips, asns


def lookup(ips, asns, transport=None):
    """Look up IPs and ASNs in one bulk query."""
    ips, asns = list(ips), list(asns)
    if not ips and not asns:
        return {}, {}
    transport = transport or _whois
    return parse(transport(build_query(ips, asns)))


def _whois(query):
    try:
        with socket.create_connection((HOST, PORT), timeout=TIMEOUT) as sock:
            sock.sendall(query.encode("ascii"))
            chunks, size = [], 0
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise SourceError("Team Cymru response too large")
                chunks.append(chunk)
    except OSError as exc:
        raise SourceError(f"could not reach {HOST}: {exc}") from exc
    return b"".join(chunks).decode("utf-8", errors="replace")


def _int_or_none(value):
    try:
        return int(value)
    except ValueError:
        return None


def _na(value):
    return None if value in ("NA", "") else value
