"""Apple iCloud Private Relay egress ranges.

Apple publishes every egress range at the URL below for network operators
and geolocation providers. The file is about 12 MB, so it is cached on disk
and refreshed once a day. An address in the list is a Private Relay user,
behind which sits an ordinary person on an Apple device.
"""

from .. import cache
from ..ranges import RangeSet, first_csv_column

URL = "https://mask-api.icloud.com/egress-ip-ranges.csv"
CACHE_NAME = "apple-relay-egress.csv"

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


def parse(text):
    return RangeSet(first_csv_column(text))


def load(cache_dir=None, fetch=None, now=None):
    """Return (RangeSet, note). Raises SourceError if there is no usable list."""
    text, note = cache.fetch_text(CACHE_NAME, URL, validate=lambda t: len(parse(t)) > 0,
                                  cache_dir=cache_dir, fetch=fetch, now=now)
    return parse(text), note
