"""Cloud providers' own published IP ranges.

An address in one of these lists is a cloud machine by the provider's own
account, which is the strongest hosting evidence the tool has. Each list is
cached on disk and refreshed daily, like the Apple relay list.

For a bare ASN there is no address to check, so CLOUD_ASNS records which
ASNs originate each provider's published ranges.
"""

import json

from .. import cache, net
from ..ranges import RangeSet, first_csv_column


def _aws(text):
    data = json.loads(text)
    # EC2 only: customer machines. The full list also covers S3, CloudFront,
    # Route 53 and other Amazon services that are not rented servers.
    v4 = [p["ip_prefix"] for p in data.get("prefixes", []) if p.get("service") == "EC2"]
    v6 = [p["ipv6_prefix"] for p in data.get("ipv6_prefixes", []) if p.get("service") == "EC2"]
    return v4 + v6


def _gcp(text):
    data = json.loads(text)
    return [p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in data.get("prefixes", [])
            if p.get("ipv4Prefix") or p.get("ipv6Prefix")]


def _oracle(text):
    data = json.loads(text)
    return [c["cidr"] for region in data.get("regions", []) for c in region.get("cidrs", [])
            if c.get("cidr")]


def _geofeed(text):
    return list(first_csv_column(text))


# (provider, cache file, URL, parser). All checked live on 2026-12-10.
PROVIDERS = (
    ("Amazon EC2", "cloud-aws.json", "https://ip-ranges.amazonaws.com/ip-ranges.json", _aws),
    ("Google Cloud", "cloud-gcp.json", "https://www.gstatic.com/ipranges/cloud.json", _gcp),
    ("Oracle Cloud", "cloud-oracle.json",
     "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json", _oracle),
    ("DigitalOcean", "cloud-digitalocean.csv", "https://digitalocean.com/geo/google.csv", _geofeed),
    ("Vultr", "cloud-vultr.csv", "https://geofeed.constant.com/?text", _geofeed),
    ("Linode", "cloud-linode.csv", "https://geoip.linode.com/", _geofeed),
)

# ASNs that originate each provider's published ranges, from mapping a
# random sample of 150 ranges per list to origin ASNs on 2026-12-10 (counts
# out of 150 in brackets). Left out on purpose: Google's main ASNs 15169 and
# 19527 (8 each), which also carry Google's own services and crawler, and a
# handful of AWS China partner ASNs, one of them China Mobile.
CLOUD_ASNS = {
    16509: "Amazon EC2",     # [118]
    14618: "Amazon EC2",     # [8]
    8987: "Amazon EC2",      # GovCloud [5]
    396982: "Google Cloud",  # [136]
    31898: "Oracle Cloud",   # [149]
    14061: "DigitalOcean",   # [149]
    20473: "Vultr",          # [149]
    46407: "Vultr",          # [1]
    63949: "Linode",         # [149]
}


class CloudRanges:
    def __init__(self, sets):
        self._sets = sets  # [(provider, RangeSet)]

    def provider_of(self, ip):
        for provider, ranges in self._sets:
            if ranges.contains(ip):
                return provider
        return None


def load(cache_dir=None, fetch=None, now=None):
    """Return (CloudRanges, notes). A provider whose list cannot be had is
    skipped and named in the notes; raises SourceError only if all fail."""
    sets, notes, failed = [], [], []
    for provider, name, url, parser in PROVIDERS:
        def validate(text, parser=parser):
            try:
                return len(parser(text)) > 0
            except (ValueError, KeyError, TypeError):
                return False
        try:
            text, note = cache.fetch_text(name, url, validate, cache_dir=cache_dir,
                                          fetch=fetch, now=now)
        except net.SourceError as exc:
            failed.append(f"{provider} ({exc})")
            continue
        sets.append((provider, RangeSet(parser(text))))
        if not note.startswith("cached"):
            notes.append(f"{provider}: {note}")
    if failed:
        notes.append("cloud lists unavailable: " + "; ".join(failed))
    if not sets:
        raise net.SourceError("no cloud range list could be loaded")
    return CloudRanges(sets), notes
