"""Turn signals into a verdict.

Each signal votes "hosting", "isp", or nothing, with a weight. A verdict
needs a total of at least 2 on one side and a lead of at least 2 over the
other; anything less is "unclear". An address in Apple's relay list is
"privacy-relay" whatever else says.

The verdict never says "block". It says "do not block" when blocking would
catch people: an ISP or mobile network, a relay address, or an ASN that
carries Apple Private Relay egress.
"""

from dataclasses import asdict, dataclass, field

from .sources import names as name_rules
from .sources import peeringdb, ptr
from .sources.apple_relay import RELAY_OPERATOR_ASNS
from .sources.cloud import CLOUD_ASNS

HOSTING, ISP, RELAY, UNCLEAR = "hosting", "isp/mobile", "privacy-relay", "unclear"
MIN_SCORE = 2
MIN_LEAD = 2

# PeeringDB is self-reported, and some hosting companies call themselves
# ISPs. A consumer ISP takes in far more traffic than it sends, so a record
# that says "Cable/DSL/ISP" and also "Mostly Outbound" contradicts itself;
# in that case the type gets no vote (see OUTBOUND_RATIOS below).
PDB_TYPE_VOTES = {
    "Content": ("hosting", 2),
    "Cable/DSL/ISP": ("isp", 2),
}
OUTBOUND_RATIOS = frozenset({"Heavy Outbound", "Mostly Outbound"})
PDB_TYPE_NOTES = {
    "NSP": "transit network; carries other networks' traffic",
    "Enterprise": "a company's own network",
    "Educational/Research": "a university or research network",
    "Government": "a government network",
    "Non-Profit": "a non-profit network",
    "Route Server": "an exchange route server",
    "Network Services": "network services provider",
}
# Inbound-heavy traffic is what a network of people's own devices looks like;
# hosting networks send more than they receive. Outbound-heavy also fits CDNs
# and content networks, so it counts for less.
PDB_RATIO_VOTES = {
    "Heavy Outbound": ("hosting", 1),
    "Mostly Outbound": ("hosting", 1),
    "Mostly Inbound": ("isp", 2),
    "Heavy Inbound": ("isp", 2),
}
PTR_WEIGHT = 3
NAME_WEIGHT = 2
# A provider's own list of its cloud ranges is the strongest hosting evidence.
CLOUD_IP_WEIGHT = 4
CLOUD_ASN_WEIGHT = 3


@dataclass
class Signal:
    source: str
    detail: str
    vote: str | None = None   # "hosting", "isp", or None
    weight: int = 0


@dataclass
class Result:
    target: str
    kind: str                 # "ip" or "asn"
    asn: int | None = None
    name: str | None = None
    country: str | None = None
    prefix: str | None = None
    verdict: str = UNCLEAR
    do_not_block: bool = False
    cautions: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    score: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


def evaluate(result, cymru_name=None, pdb_record=None, ptr_name=None,
             ptr_checked=False, in_relay=None, cloud_provider=None, cloud_checked=False):
    """Fill in result.signals, verdict and cautions from the gathered data."""
    signals = result.signals

    if in_relay:
        signals.append(Signal("apple-relay", "address is in Apple's Private Relay egress list"))
    elif in_relay is False:
        signals.append(Signal("apple-relay", "address is not in Apple's Private Relay egress list"))

    if cloud_provider:
        signals.append(Signal("cloud-ranges", f"address is in {cloud_provider}'s published ranges",
                              "hosting", CLOUD_IP_WEIGHT))
    elif cloud_checked:
        signals.append(Signal("cloud-ranges", "address is in no listed cloud provider's published ranges"))
    if result.asn in CLOUD_ASNS:
        signals.append(Signal("cloud-ranges",
                              f"AS{result.asn} originates {CLOUD_ASNS[result.asn]}'s published ranges",
                              "hosting", CLOUD_ASN_WEIGHT))

    if ptr_checked:
        vote, reason = ptr.classify(ptr_name)
        detail = f"{ptr_name}: {reason}" if ptr_name else reason
        signals.append(Signal("reverse-dns", detail, vote, PTR_WEIGHT if vote else 0))

    if pdb_record is not None:
        ratio = pdb_record.get("info_ratio")
        types = peeringdb.types_of(pdb_record)
        for kind in types:
            vote, weight = PDB_TYPE_VOTES.get(kind, (None, 0))
            note = PDB_TYPE_NOTES.get(kind)
            if kind == "Cable/DSL/ISP" and ratio in OUTBOUND_RATIOS:
                vote, weight = None, 0
                note = "not counted: a consumer ISP does not send more than it receives"
            detail = f'type "{kind}" (self-reported)' + (f"; {note}" if note else "")
            signals.append(Signal("peeringdb", detail, vote, weight))
        if ratio and ratio != "Not Disclosed":
            vote, weight = PDB_RATIO_VOTES.get(ratio, (None, 0))
            signals.append(Signal("peeringdb", f'traffic ratio "{ratio}" (self-reported)', vote, weight))
        if not types and (not ratio or ratio == "Not Disclosed"):
            signals.append(Signal("peeringdb", "record lists no type and no traffic ratio"))
    elif result.asn is not None:
        signals.append(Signal("peeringdb", "no PeeringDB record"))

    names = [n for n in (cymru_name, (pdb_record or {}).get("name")) if n]
    hosting_words, isp_words = set(), set()
    for n in names:
        h, i = name_rules.classify(n)
        hosting_words.update(h)
        isp_words.update(i)
    if hosting_words:
        signals.append(Signal("name", f"hosting word(s): {', '.join(sorted(hosting_words))}", "hosting", NAME_WEIGHT))
    if isp_words:
        signals.append(Signal("name", f"ISP word(s): {', '.join(sorted(isp_words))}", "isp", NAME_WEIGHT))
    if names and not hosting_words and not isp_words:
        signals.append(Signal("name", "no telling words in the name"))

    hosting = sum(s.weight for s in signals if s.vote == "hosting")
    isp = sum(s.weight for s in signals if s.vote == "isp")
    result.score = {"hosting": hosting, "isp": isp}

    if in_relay:
        result.verdict = RELAY
    elif hosting >= MIN_SCORE and hosting - isp >= MIN_LEAD:
        result.verdict = HOSTING
    elif isp >= MIN_SCORE and isp - hosting >= MIN_LEAD:
        result.verdict = ISP
    else:
        result.verdict = UNCLEAR

    if result.verdict == RELAY:
        result.cautions.append("Apple Private Relay address: the user behind it is a person on an Apple device")
    if result.verdict == ISP:
        result.cautions.append("ISP or mobile network: blocking it blocks people at home and on phones")
    if result.asn in RELAY_OPERATOR_ASNS:
        result.cautions.append(
            f"AS{result.asn} ({RELAY_OPERATOR_ASNS[result.asn]}) carries Apple Private Relay egress; "
            "blocking the whole ASN blocks relay users"
        )
    result.do_not_block = bool(result.cautions)
    return result
