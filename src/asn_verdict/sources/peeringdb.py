"""PeeringDB network records.

Everything here is self-reported by the network's own operators. Some small
hosting companies list themselves as "Cable/DSL/ISP", so the rules give the
network type little weight and never let it decide alone.

PeeringDB's Acceptable Use Policy (https://www.peeringdb.com/aup) forbids
storing or redistributing its data without permission, outside Internet
operational purposes. This module therefore keeps results in memory for the
length of one run and writes nothing to disk. The anonymous API allows about
20 requests a minute, so ASNs are queried in batches.
"""

from .. import http

API = "https://www.peeringdb.com/api/net"
FIELDS = "asn,name,info_type,info_types,info_ratio,info_scope"
BATCH = 100


def lookup(asns, fetch=None):
    """Return {asn: record} for every ASN PeeringDB knows. Missing ASNs are absent."""
    fetch = fetch or http.get_json
    asns = sorted({int(a) for a in asns})
    records = {}
    for start in range(0, len(asns), BATCH):
        chunk = asns[start:start + BATCH]
        url = f"{API}?asn__in={','.join(map(str, chunk))}&fields={FIELDS}"
        try:
            payload = fetch(url)
        except http.SourceError as exc:
            if "HTTP 429" in str(exc):
                raise http.SourceError(
                    "PeeringDB rate limit reached (anonymous API: about 20 requests a minute)"
                ) from exc
            raise
        for record in payload.get("data", []):
            if isinstance(record, dict) and isinstance(record.get("asn"), int):
                records[record["asn"]] = record
    return records


def types_of(record):
    """The network's declared types, as a list (newer records allow several)."""
    types = record.get("info_types") or []
    if not types and record.get("info_type"):
        types = [record["info_type"]]
    return [t for t in types if t]
