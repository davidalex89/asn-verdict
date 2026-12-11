"""Command-line interface."""

import argparse
import json
import sys

from . import __version__
from .lookup import Sources, parse_target, run

MARK = {"hosting": "+hosting", "isp": "+isp    ", None: "        "}


def build_parser():
    parser = argparse.ArgumentParser(
        prog="asn-verdict",
        description=(
            "Say whether an ASN or IP belongs to a hosting network, an ISP or mobile "
            "network, or Apple Private Relay, and show the evidence. It never says "
            "\"block\"; it says \"do not block\" when blocking would catch people."
        ),
    )
    parser.add_argument("targets", nargs="*", metavar="TARGET",
                        help="ASN (AS15169 or 15169) or IP address (v4 or v6)")
    parser.add_argument("-f", "--file", action="append", default=[],
                        help="read targets from a file, one per line ('-' for stdin); "
                             "blank lines and # comments are skipped")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print JSON")
    output.add_argument("--table", action="store_true",
                        help="one line per target, without the evidence")
    parser.add_argument("--no-ptr", action="store_true", help="skip reverse DNS lookups")
    parser.add_argument("--no-relay", action="store_true",
                        help="skip the Apple Private Relay check (avoids the 12 MB download)")
    parser.add_argument("--no-cloud", action="store_true",
                        help="skip the cloud providers' published range lists")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def read_targets(args, stdin=sys.stdin):
    raw = list(args.targets)
    for path in args.file:
        handle = stdin if path == "-" else open(path, encoding="utf-8")
        try:
            for line in handle:
                line = line.split("#", 1)[0].strip()
                if line:
                    raw.append(line)
        finally:
            if handle is not stdin:
                handle.close()
    parsed, bad = [], []
    for item in raw:
        try:
            parsed.append(parse_target(item))
        except ValueError as exc:
            bad.append(str(exc))
    return parsed, bad


def render_text(report, out):
    for result in report.results:
        head = result.target
        if result.kind == "ip" and result.asn is not None:
            head += f"  ->  AS{result.asn}"
        if result.name:
            head += f"  {result.name}"
        print(head, file=out)
        verdict = result.verdict
        if result.do_not_block:
            verdict += "  (DO NOT BLOCK)"
        print(f"  verdict: {verdict}   score hosting {result.score.get('hosting', 0)}"
              f" / isp {result.score.get('isp', 0)}", file=out)
        for caution in result.cautions:
            print(f"  caution: {caution}", file=out)
        for signal in result.signals:
            print(f"    {MARK.get(signal.vote, MARK[None])} {signal.source}: {signal.detail}", file=out)
        for error in result.errors:
            print(f"  note: {error}", file=out)
        print(file=out)
    for note in report.notes:
        print(f"# {note}", file=out)


def render_table(report, out):
    rows = [("TARGET", "ASN", "VERDICT", "DO NOT BLOCK", "NAME")]
    for r in report.results:
        rows.append((r.target, f"AS{r.asn}" if r.asn is not None else "-", r.verdict,
                     "yes" if r.do_not_block else "", r.name or ""))
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row[:4])) + "  " + row[4],
              file=out)
    for note in report.notes:
        print(f"# {note}", file=out)


def main(argv=None, sources=None, out=None, err=None, stdin=None):
    out = out or sys.stdout
    err = err or sys.stderr
    args = build_parser().parse_args(argv)
    try:
        targets, bad = read_targets(args, stdin=stdin or sys.stdin)
    except OSError as exc:
        print(f"asn-verdict: {exc}", file=err)
        return 2
    for message in bad:
        print(f"asn-verdict: {message}", file=err)
    if bad:
        return 2
    if not targets:
        print("asn-verdict: give at least one ASN or IP (or -f FILE)", file=err)
        return 2
    report = run(targets, sources=sources or Sources(),
                 use_ptr=not args.no_ptr, use_relay=not args.no_relay,
                 use_cloud=not args.no_cloud)
    if args.json:
        json.dump({"results": [r.to_dict() for r in report.results], "notes": report.notes},
                  out, indent=2)
        out.write("\n")
    elif args.table:
        render_table(report, out)
    else:
        render_text(report, out)
    return 0
