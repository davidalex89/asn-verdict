"""Gather data for a batch of targets and evaluate each one."""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable

from . import rules
from .net import SourceError
from .sources import apple_relay, cloud, cymru, peeringdb, ptr

ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)


@dataclass
class Sources:
    """The functions that reach the network. Tests replace them with fakes."""
    cymru: Callable = cymru.lookup
    peeringdb: Callable = peeringdb.lookup
    reverse: Callable = ptr.reverse
    relay: Callable = apple_relay.load
    cloud: Callable = cloud.load


@dataclass
class Report:
    results: list
    notes: list = field(default_factory=list)


def parse_target(text):
    """Return ("asn", int) or ("ip", normalized str). Raises ValueError."""
    text = text.strip()
    match = ASN_RE.match(text)
    if match:
        asn = int(match.group(1))
        if asn > 4294967295:
            raise ValueError(f"ASN out of range: {text}")
        return "asn", asn
    try:
        return "ip", str(ipaddress.ip_address(text))
    except ValueError:
        raise ValueError(f"not an ASN or IP address: {text!r}") from None


def run(targets, sources=None, use_ptr=True, use_relay=True, use_cloud=True):
    """targets: list of (kind, value) from parse_target. Returns a Report."""
    sources = sources or Sources()
    targets = list(dict.fromkeys(targets))
    notes = []
    errors = {}  # source name -> message

    public_ips = [v for k, v in targets if k == "ip" and ipaddress.ip_address(v).is_global]
    direct_asns = [v for k, v in targets if k == "asn"]

    ip_origins, asn_info = {}, {}
    try:
        ip_origins, asn_info = sources.cymru(public_ips, direct_asns)
    except SourceError as exc:
        errors["team-cymru"] = str(exc)

    all_asns = set(direct_asns) | {o.asn for o in ip_origins.values() if o.asn is not None}
    pdb = {}
    if all_asns:
        try:
            pdb = sources.peeringdb(all_asns)
        except SourceError as exc:
            errors["peeringdb"] = str(exc)

    ptr_names = {}
    if use_ptr and public_ips:
        ptr_names = sources.reverse(public_ips)

    relay = None
    if use_relay and public_ips:
        try:
            relay, note = sources.relay()
            notes.append(f"Apple relay list: {note}")
        except SourceError as exc:
            errors["apple-relay"] = str(exc)

    clouds = None
    if use_cloud and public_ips:
        try:
            clouds, cloud_notes = sources.cloud()
            notes.extend(cloud_notes)
        except SourceError as exc:
            errors["cloud-ranges"] = str(exc)

    for name, message in errors.items():
        notes.append(f"{name} unavailable: {message}")

    results = []
    for kind, value in targets:
        if kind == "asn":
            results.append(_evaluate_asn(value, asn_info, pdb, errors))
        else:
            results.append(_evaluate_ip(value, ip_origins, pdb, ptr_names, relay, clouds,
                                        use_ptr, errors))
    return Report(results, notes)


def _evaluate_asn(asn, asn_info, pdb, errors):
    result = rules.Result(target=f"AS{asn}", kind="asn", asn=asn)
    info = asn_info.get(asn)
    if info:
        result.name, result.country = info.name, info.country or None
    _carry_errors(result, errors, ("team-cymru", "peeringdb"))
    return rules.evaluate(result, cymru_name=result.name, pdb_record=pdb.get(asn))


def _evaluate_ip(ip, ip_origins, pdb, ptr_names, relay, clouds, use_ptr, errors):
    result = rules.Result(target=ip, kind="ip")
    if not ipaddress.ip_address(ip).is_global:
        result.errors.append("not a public address; nothing to look up")
        return result
    origin = ip_origins.get(ip)
    if origin:
        result.asn, result.prefix = origin.asn, origin.prefix
        result.name, result.country = origin.name, origin.country or None
        if origin.asn is None:
            result.errors.append("not announced in BGP (Team Cymru has no origin for it)")
    _carry_errors(result, errors, ("team-cymru", "peeringdb", "apple-relay", "cloud-ranges"))
    in_relay = relay.contains(ip) if relay is not None else None
    cloud_provider = clouds.provider_of(ip) if clouds is not None else None
    return rules.evaluate(
        result,
        cymru_name=result.name,
        pdb_record=pdb.get(result.asn) if result.asn is not None else None,
        ptr_name=ptr_names.get(ip),
        ptr_checked=use_ptr,
        in_relay=in_relay,
        cloud_provider=cloud_provider,
        cloud_checked=clouds is not None,
    )


def _carry_errors(result, errors, names):
    for name in names:
        if name in errors:
            result.errors.append(f"{name} unavailable")
