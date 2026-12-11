"""Keywords in a network's registered name.

A weak signal: names are chosen by the network and many say nothing about
what it does ("Hetzner Online GmbH"). Words are matched as whole tokens, so
"cloud" does not fire on "CLOUDFLARENET".
"""

import re

HOSTING_WORDS = frozenset({
    "cloud", "colo", "colocation", "datacenter", "datacentre", "dedicated",
    "host", "hosting", "idc", "server", "servers", "vps",
})
ISP_WORDS = frozenset({
    "broadband", "cable", "cellular", "communications", "dsl", "fiber",
    "fibre", "mobile", "mobility", "telecom", "telecommunications", "telekom",
    "wireless",
})
# Two-word phrases, checked against the joined token stream. "veri merkezi"
# is Turkish for data center.
HOSTING_PHRASES = ("data center", "data centre", "veri merkezi")


def tokenize(name):
    """Split on punctuation and on camel case: "ExampleHost" -> ["example", "host"]."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def classify(name):
    """Return (hosting_hits, isp_hits) as sorted lists of matched words."""
    if not name:
        return [], []
    tokens = tokenize(name)
    joined = " ".join(tokens)
    hosting = sorted(set(tokens) & HOSTING_WORDS)
    hosting += [p for p in HOSTING_PHRASES if f" {p} " in f" {joined} "]
    isp = sorted(set(tokens) & ISP_WORDS)
    return hosting, isp
