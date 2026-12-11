# asn-verdict

`asn-verdict` tells you what kind of network an ASN or IP address belongs to:
a hosting provider, an ISP or mobile carrier, or Apple's iCloud Private Relay.
It prints the evidence behind every verdict, and it says `unclear` when the
evidence is thin.

It is meant for one decision: whether it is safe to block a network at your
firewall or WAF. It never tells you to block anything. It tells you when
blocking would catch ordinary people, and marks those results
**DO NOT BLOCK**.

It uses free public data and needs no API keys or accounts. It is pure
Python standard library, with no third-party dependencies.

## Install

```sh
pip install git+https://github.com/davidalex89/asn-verdict
```

It needs Python 3.11 or newer.

## Use

```console
$ asn-verdict 95.216.0.1 AS7922
95.216.0.1  ->  AS24940  HETZNER-AS - Hetzner Online GmbH, DE
  verdict: hosting   score hosting 6 / isp 0
             apple-relay: address is not in Apple's Private Relay egress list
    +hosting reverse-dns: static.1.0.216.95.clients.your-server.de: hosting provider domain your-server.de
    +hosting peeringdb: type "Content" (self-reported)
    +hosting peeringdb: traffic ratio "Mostly Outbound" (self-reported)
             name: no telling words in the name

AS7922  COMCAST-7922 - Comcast Cable Communications, LLC, US
  verdict: isp/mobile  (DO NOT BLOCK)   score hosting 0 / isp 4
  caution: ISP or mobile network: blocking it blocks people at home and on phones
    +isp     peeringdb: type "Cable/DSL/ISP" (self-reported)
             peeringdb: traffic ratio "Balanced" (self-reported)
    +isp     name: ISP word(s): cable, communications
```

The evidence matters because the inputs disagree with each other. Some VPS
hosts list themselves in PeeringDB as ISPs. When a record says
"Cable/DSL/ISP" but also reports mostly outbound traffic, which no consumer
ISP does, the type is not counted and the output says why.

Other forms:

```sh
asn-verdict --table AS24940 AS7922 AS13335     # one line each, no evidence
asn-verdict --json 203.0.113.7                 # machine-readable
asn-verdict -f candidates.txt                  # one ASN or IP per line; # comments allowed
cat candidates.txt | asn-verdict -f -
asn-verdict --no-relay --no-cloud --no-ptr AS64500   # skip the downloads and reverse DNS
```

Targets can be `AS15169`, `15169`, an IPv4 address or an IPv6 address.

## How the verdict is reached

Each piece of evidence votes `hosting`, `isp`, or nothing, with a weight:

| Evidence | Applies to | Vote |
|---|---|---|
| Address is in a cloud provider's own published ranges (Amazon EC2, Google Cloud, Oracle Cloud, DigitalOcean, Vultr, Linode) | IP | hosting 4 |
| ASN originates one of those providers' published ranges | ASN | hosting 3 |
| Reverse DNS name matches a hosting provider's domain (e.g. `your-server.de`, `compute.amazonaws.com`) or a word like `vps` or `dedicated` | IP | hosting 3 |
| Reverse DNS name matches a consumer ISP or mobile domain, or a word like `dsl`, `pool`, `dyn`, `cable` | IP | isp 3 |
| PeeringDB type "Content" | ASN | hosting 2 |
| PeeringDB type "Cable/DSL/ISP" (not counted if the same record reports outbound-heavy traffic) | ASN | isp 2 |
| PeeringDB traffic ratio "Mostly/Heavy Inbound" | ASN | isp 2 |
| PeeringDB traffic ratio "Mostly/Heavy Outbound" | ASN | hosting 1 |
| Name contains a hosting word (`hosting`, `cloud`, `servers`, `datacenter`...) | ASN | hosting 2 |
| Name contains an ISP word (`cable`, `broadband`, `telecom`, `wireless`...) | ASN | isp 2 |

A verdict needs a score of at least 2 on one side and a lead of at least 2
over the other. Anything less is `unclear`. An address in Apple's Private
Relay list is `privacy-relay`, whatever else says.

The rules lean one way on purpose. A residential pattern that fires on a
hosting address only adds a caution. A hosting pattern that fires on a home
connection could get an ISP blocked, so the hosting patterns are kept to
provider domains and unambiguous words.

**DO NOT BLOCK** appears when the verdict is `isp/mobile` or
`privacy-relay`, or when the ASN is one of the networks that carry Apple
Private Relay traffic (Akamai AS36183 and AS20940, Cloudflare AS13335,
Fastly AS54113). Blocking one of those whole ASNs blocks relay users, even
though the network itself is hosting.

## Data sources

| Source | Used for | Notes |
|---|---|---|
| [Team Cymru IP-to-ASN](https://team-cymru.com/ip-asn-mapping) | IP to ASN, prefix, registered name | One bulk WHOIS query per run (TCP 43). Free community service. |
| [PeeringDB](https://www.peeringdb.com/) | Network type and traffic ratio | Self-reported by each network. Queried in batches; anonymous API allows about 20 requests a minute. Kept in memory only, never written to disk, per the [PeeringDB AUP](https://www.peeringdb.com/aup). |
| [Apple Private Relay egress list](https://mask-api.icloud.com/egress-ip-ranges.csv) | Relay check | About 12 MB. Cached in `~/.cache/asn-verdict/` (or `$XDG_CACHE_HOME`, or `$ASN_VERDICT_CACHE`) and refreshed daily. |
| Cloud providers' published ranges: [Amazon](https://ip-ranges.amazonaws.com/ip-ranges.json) (EC2 entries only), [Google Cloud](https://www.gstatic.com/ipranges/cloud.json), [Oracle](https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json), and the geofeeds of [DigitalOcean](https://digitalocean.com/geo/google.csv), [Vultr](https://geofeed.constant.com/?text) and [Linode](https://geoip.linode.com/) | Cloud check | About 3.4 MB together. Cached and refreshed daily like the relay list. A provider whose list fails to download is skipped and named in the output. |
| Your system's DNS resolver | Reverse DNS names | Standard PTR lookups. |

**What leaves your machine.** Every IP and ASN you look up is sent to Team
Cymru. ASNs are sent to PeeringDB. IPs are sent to your DNS resolver for
reverse lookups. Use `--no-ptr` if your resolver logs queries and that
matters to you. The User-Agent is `asn-verdict/<version>` and carries
nothing else.

## How accurate is it

`scripts/check_known_cases.py` runs 39 well-known networks (19 hosting and
cloud providers, 20 ISPs and mobile carriers) through the tool, using ASN
evidence only. On 2026-12-10 it got 34 right, called 5 `unclear`, and got
none wrong. The unclear ones were M247, FranTech, Verizon's backbone and
wireless ASNs, and BSNL, all networks whose PeeringDB record and name say
little.

Small hosting companies are where it is weakest. Many have no PeeringDB
record and a name like "Example LLC", so expect `unclear` for them. Looking
up an IP from the network, rather than the ASN, adds reverse DNS and often
settles it.

## Limits

- One label per ASN is a simplification. Some ASNs carry both hosting and
  consumer traffic.
- PeeringDB data is self-reported, and some networks misstate their type.
- The cloud ASN list (which ASNs originate each provider's published
  ranges) was built on 2026-12-10 from a sample of 150 ranges per provider.
  Google's main ASNs, which also carry Google's own services and crawler,
  are deliberately not on it. Microsoft Azure is not covered: it publishes
  its ranges only through a download page whose URL changes.
- The list of networks that carry Apple Private Relay traffic was checked
  on 2026-12-10 by mapping a random sample of 600 of Apple's 285,209 ranges
  to their ASNs. All 600 fell in the four networks above. Apple can add
  partners.
- The reverse DNS lists cover the providers they name. A provider not on the
  list gets no reverse DNS vote.

## Development

```sh
python -m unittest discover -v           # unit tests; synthetic data, no network
python scripts/check_known_cases.py      # live check against public networks
```

The unit tests never touch the network and contain no recorded responses
from any service. Pull requests run the unit tests on Python 3.11 to 3.15,
CodeQL, Semgrep, gitleaks, zizmor and dependency review.

## License

MIT
