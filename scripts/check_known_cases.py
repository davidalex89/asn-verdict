"""Live check against well-known public networks. Needs the network; not run in CI.

    PYTHONPATH=src python3 scripts/check_known_cases.py

A hosting network called "isp/mobile", or an ISP called "hosting", is a
failure. "unclear" is allowed and counted, since the tool is meant to say so
when the evidence is thin.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from asn_verdict.lookup import run  # noqa: E402

HOSTING = {
    24940: "Hetzner", 16276: "OVH", 14061: "DigitalOcean", 63949: "Linode",
    20473: "Vultr", 51167: "Contabo", 16509: "Amazon", 14618: "Amazon",
    396982: "Google Cloud", 45102: "Alibaba", 132203: "Tencent", 9009: "M247",
    60068: "Datacamp", 62240: "Clouvider", 31898: "Oracle Cloud", 36352: "ColoCrossing",
    53667: "FranTech", 46606: "Unified Layer", 26347: "DreamHost",
}
ISP = {
    7922: "Comcast", 20115: "Charter", 11427: "Charter", 22773: "Cox",
    701: "Verizon", 7018: "AT&T", 3320: "Deutsche Telekom", 2856: "BT",
    3215: "Orange", 12322: "Free", 5089: "Virgin Media", 812: "Rogers",
    852: "Telus", 6327: "Shaw", 21928: "T-Mobile US", 6167: "Verizon Wireless",
    20057: "AT&T Mobility", 9829: "BSNL", 17676: "SoftBank", 4713: "NTT OCN",
}


def main():
    targets = [("asn", a) for a in list(HOSTING) + list(ISP)]
    report = run(targets, use_ptr=False, use_relay=False)
    failures, unclear = [], []
    for result in report.results:
        expected = "hosting" if result.asn in HOSTING else "isp/mobile"
        label = HOSTING.get(result.asn) or ISP.get(result.asn)
        line = (f"AS{result.asn:<7} {label:<17} expected {expected:<11} got {result.verdict:<11} "
                f"h{result.score['hosting']}/i{result.score['isp']}  [{result.name}]")
        if result.verdict == expected:
            print("  ok     " + line)
        elif result.verdict == "unclear":
            unclear.append(line)
            print("  unclr  " + line)
        else:
            failures.append(line)
            print("  FAIL   " + line)
    for note in report.notes:
        print("# " + note)
    total = len(targets)
    print(f"\n{total - len(failures) - len(unclear)}/{total} right, "
          f"{len(unclear)} unclear, {len(failures)} wrong")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
