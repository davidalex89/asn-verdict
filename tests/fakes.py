"""Synthetic data for tests. Nothing here was recorded from a live service.

ASNs come from the documentation ranges (RFC 5398: 64496-64511 and
65536-65551). Where the code needs a globally routable address, the tests
use public DNS resolver addresses (8.8.8.8, 9.9.9.9, 1.1.1.1, and
2606:4700:4700::1111) as stand-ins; the network data attached to them below
is invented and does not describe their real owners.
"""

from asn_verdict.ranges import RangeSet
from asn_verdict.sources import apple_relay
from asn_verdict.sources.cloud import CloudRanges
from asn_verdict.sources.cymru import AsnInfo, IpOrigin

HOST_IP = "8.8.8.8"        # stands in for a hosting customer address
HOME_IP = "9.9.9.9"        # stands in for a home broadband address
RELAY_IP = "1.1.1.1"       # stands in for an Apple relay egress address
V6_IP = "2606:4700:4700::1111"

HOST_ASN = 64500
HOME_ASN = 64501
LIAR_ASN = 64502           # hosting company that lists itself as an ISP
RELAY_ASN = 13335          # a real relay operator ASN, to exercise the caution
EMPTY_ASN = 64503          # nothing known anywhere

CYMRU_IPS = {
    HOST_IP: IpOrigin(HOST_IP, HOST_ASN, "8.8.8.0/24", "DE", "ripencc", "2002-06-03", "EXAMPLE-HOST - Example Hosting GmbH, DE"),
    HOME_IP: IpOrigin(HOME_IP, HOME_ASN, "9.9.9.0/24", "US", "arin", "1997-02-14", "EXAMPLE-CABLE - Example Cable Communications, US"),
    RELAY_IP: IpOrigin(RELAY_IP, RELAY_ASN, "1.1.1.0/24", "US", "arin", "2011-08-11", "EXAMPLE-EDGE - Example Edge, US"),
    V6_IP: IpOrigin(V6_IP, None, None, "", "other", "", None),
}
CYMRU_ASNS = {
    HOST_ASN: AsnInfo(HOST_ASN, "DE", "ripencc", "2002-06-03", "EXAMPLE-HOST - Example Hosting GmbH, DE"),
    HOME_ASN: AsnInfo(HOME_ASN, "US", "arin", "1997-02-14", "EXAMPLE-CABLE - Example Cable Communications, US"),
    LIAR_ASN: AsnInfo(LIAR_ASN, "US", "arin", "2015-01-01", "EXAMPLE-SRV - Example Servers LLC, US"),
    RELAY_ASN: AsnInfo(RELAY_ASN, "US", "arin", "2011-08-11", "EXAMPLE-EDGE - Example Edge, US"),
}
PEERINGDB = {
    HOST_ASN: {"asn": HOST_ASN, "name": "Example Hosting", "info_types": ["Content"], "info_ratio": "Mostly Outbound"},
    HOME_ASN: {"asn": HOME_ASN, "name": "Example Cable", "info_types": ["Cable/DSL/ISP"], "info_ratio": "Heavy Inbound"},
    LIAR_ASN: {"asn": LIAR_ASN, "name": "Example Servers", "info_types": ["Cable/DSL/ISP"], "info_ratio": "Mostly Outbound"},
    RELAY_ASN: {"asn": RELAY_ASN, "name": "Example Edge", "info_types": ["Content"], "info_ratio": "Mostly Outbound"},
}
PTR = {
    HOST_IP: "static.8.8.8.8.clients.your-server.de",
    HOME_IP: "c-9-9-9-9.hsd1.ca.comcast.net",
    RELAY_IP: None,
}
RELAY_CSV = f"{RELAY_IP}/32,US,US-CA,Example,\n2001:db8::/32,US,US-CA,Example,\n"


def cymru(ips, asns):
    ips_out = {ip: CYMRU_IPS[ip] for ip in ips if ip in CYMRU_IPS}
    asns_out = {a: CYMRU_ASNS[a] for a in asns if a in CYMRU_ASNS}
    for origin in ips_out.values():
        if origin.asn in CYMRU_ASNS:
            asns_out.setdefault(origin.asn, CYMRU_ASNS[origin.asn])
    return ips_out, asns_out


def peeringdb(asns):
    return {a: PEERINGDB[a] for a in asns if a in PEERINGDB}


def reverse(ips):
    return {ip: PTR.get(ip) for ip in ips}


def relay():
    return apple_relay.parse(RELAY_CSV), "test list"


def cloud():
    # The hosting stand-in address is inside an invented cloud provider's ranges.
    return CloudRanges([("Example Cloud", RangeSet([f"{HOST_IP}/32"]))]), []
