import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from asn_verdict.net import SourceError
from asn_verdict.sources import apple_relay, cloud, cymru, names, peeringdb, ptr

# A bulk response in Team Cymru's verbose format, written by hand.
CYMRU_RESPONSE = """Bulk mode; whois.cymru.com [2026-12-10 00:00:00 +0000]
64500   | 192.0.2.10       | 192.0.2.0/24        | DE | ripencc  | 2002-06-03 | EXAMPLE-HOST - Example Hosting GmbH, DE
64511   | 192.0.2.10       | 192.0.2.0/24        | US | arin     | 2010-01-01 | SECOND-ORIGIN - Should Be Ignored, US
NA      | 198.51.100.1     | NA                  |    | other    |            | NA
64501   | 2001:db8::1                              | 2001:db8::/32       | US | arin     | 2005-03-14 | EXAMPLE-V6 - Example, US
64502   | US | arin     | 2023-05-16 | EXAMPLE-AS - Example Inc., US
64503   |    |          |            | NO_NAME
Error: no ASN or IP match on line 9.
"""


class CymruTests(unittest.TestCase):
    def test_query_format(self):
        query = cymru.build_query(["192.0.2.1"], [64500])
        self.assertEqual(query, "begin\nverbose\n192.0.2.1\nAS64500\nend\n")

    def test_parse_ips_and_asns(self):
        ips, asns = cymru.parse(CYMRU_RESPONSE)
        self.assertEqual(ips["192.0.2.10"].asn, 64500)
        self.assertEqual(ips["192.0.2.10"].name, "EXAMPLE-HOST - Example Hosting GmbH, DE")
        self.assertEqual(ips["2001:db8::1"].prefix, "2001:db8::/32")
        self.assertEqual(asns[64502].name, "EXAMPLE-AS - Example Inc., US")

    def test_first_origin_wins(self):
        ips, _ = cymru.parse(CYMRU_RESPONSE)
        self.assertEqual(ips["192.0.2.10"].country, "DE")

    def test_unrouted_and_unknown(self):
        ips, asns = cymru.parse(CYMRU_RESPONSE)
        self.assertIsNone(ips["198.51.100.1"].asn)
        self.assertIsNone(ips["198.51.100.1"].prefix)
        self.assertIsNone(asns[64503].name)

    def test_lookup_uses_transport_and_skips_empty(self):
        seen = []
        result = cymru.lookup(["192.0.2.10"], [], transport=lambda q: seen.append(q) or CYMRU_RESPONSE)
        self.assertEqual(len(seen), 1)
        self.assertIn("192.0.2.10", result[0])
        self.assertEqual(cymru.lookup([], [], transport=lambda q: self.fail("called")), ({}, {}))


class PeeringDbTests(unittest.TestCase):
    def test_batches_and_keys_by_asn(self):
        urls = []

        def fetch(url):
            urls.append(url)
            asns = [int(a) for a in url.split("asn__in=")[1].split("&")[0].split(",")]
            return {"data": [{"asn": a, "name": f"n{a}"} for a in asns if a % 2 == 0]}

        records = peeringdb.lookup(range(64496, 64496 + 150), fetch=fetch)
        self.assertEqual(len(urls), 2)
        self.assertTrue(all(u.startswith("https://www.peeringdb.com/api/net?asn__in=") for u in urls))
        self.assertEqual(len(records), 75)
        self.assertEqual(records[64496]["name"], "n64496")

    def test_rate_limit_message(self):
        def fetch(url):
            raise SourceError("HTTP 429 from www.peeringdb.com")

        with self.assertRaisesRegex(SourceError, "rate limit"):
            peeringdb.lookup([64500], fetch=fetch)

    def test_types_of_falls_back_to_single_field(self):
        self.assertEqual(peeringdb.types_of({"info_type": "NSP", "info_types": []}), ["NSP"])
        self.assertEqual(peeringdb.types_of({"info_types": ["Content", "NSP"]}), ["Content", "NSP"])
        self.assertEqual(peeringdb.types_of({"info_type": ""}), [])


class PtrTests(unittest.TestCase):
    def check(self, host, vote):
        self.assertEqual(ptr.classify(host)[0], vote, host)

    def test_residential(self):
        self.check("c-192-0-2-1.hsd1.ca.comcast.net", "isp")
        self.check("pool-192-0-2-1.nycmny.fios.example.net", "isp")
        self.check("192-0-2-1.dyn.example.net", "isp")
        self.check("cpe-192-0-2-1.example.res.rr.com", "isp")

    def test_mobile(self):
        self.check("192.sub-174-0-0.myvzw.com", "isp")
        self.assertIn("mobile", ptr.classify("x.mobile.example.net")[1])

    def test_hosting(self):
        self.check("static.1.2.0.192.clients.your-server.de", "hosting")
        self.check("ec2-192-0-2-1.compute-1.amazonaws.com", "hosting")
        self.check("vps-12345.example.com", "hosting")

    def test_residential_beats_hosting_word(self):
        # If both kinds of pattern appear, take the side that does not block people.
        self.check("server.dsl.example.net", "isp")

    def test_suffix_must_be_whole_labels(self):
        self.check("vps.notcomcast.net.example", "hosting")
        self.check("example.myvzw.com.evil.example", None)

    def test_nothing(self):
        self.check(None, None)
        self.check("dns.example", None)

    def test_reverse_handles_errors_and_timeouts(self):
        def resolver(ip):
            if ip == "192.0.2.2":
                raise OSError("boom")
            if ip == "192.0.2.3":
                time.sleep(1)
            return f"host-{ip}.example"

        result = ptr.reverse(["192.0.2.1", "192.0.2.2", "192.0.2.3"], resolver=resolver, timeout=0.2)
        self.assertEqual(result["192.0.2.1"], "host-192.0.2.1.example")
        self.assertIsNone(result["192.0.2.2"])
        self.assertIsNone(result["192.0.2.3"])


class NameTests(unittest.TestCase):
    def test_whole_tokens(self):
        self.assertEqual(names.classify("CLOUDFLARENET - Example"), ([], []))
        self.assertEqual(names.classify("EXAMPLE - Example Cloud Ltd"), (["cloud"], []))

    def test_camel_case(self):
        self.assertEqual(names.classify("ExampleHost - SIA Example")[0], ["host"])
        self.assertEqual(names.classify("ExampleCloud - Example LTD")[0], ["cloud"])

    def test_isp_words(self):
        self.assertEqual(names.classify("EXAMPLE - Example Cable Communications, US")[1],
                         ["cable", "communications"])

    def test_phrases(self):
        self.assertIn("data center", names.classify("Example Data Center Inc")[0])
        self.assertIn("veri merkezi", names.classify("Example Veri Merkezi Hizmetleri")[0])

    def test_empty(self):
        self.assertEqual(names.classify(None), ([], []))


class AppleRelayTests(unittest.TestCase):
    CSV = ("192.0.2.0/25,US,US-CA,Example,\n"
           "192.0.2.128/25,US,US-CA,Example,\n"
           "198.51.100.7/32,GB,GB-EN,Example,\n"
           "2001:db8:1::/48,US,US-NY,Example,\n"
           "garbage line\n\n")

    def test_contains(self):
        relay = apple_relay.parse(self.CSV)
        self.assertTrue(relay.contains("192.0.2.200"))
        self.assertTrue(relay.contains("198.51.100.7"))
        self.assertFalse(relay.contains("198.51.100.8"))
        self.assertFalse(relay.contains("192.0.1.255"))
        self.assertTrue(relay.contains("2001:db8:1::abcd"))
        self.assertFalse(relay.contains("2001:db8:2::1"))

    def test_adjacent_ranges_merge(self):
        relay = apple_relay.parse(self.CSV)
        self.assertEqual(len(relay), 3)

    def test_cache_fresh_stale_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []

            def fetch(url):
                calls.append(url)
                return self.CSV.encode()

            relay, note = apple_relay.load(cache_dir=tmp, fetch=fetch, now=1_000_000)
            self.assertEqual(note, "downloaded fresh")
            self.assertTrue(relay.contains("198.51.100.7"))
            cache = Path(tmp) / apple_relay.CACHE_NAME
            os.utime(cache, (1_000_000, 1_000_000))

            _, note = apple_relay.load(cache_dir=tmp, fetch=fetch, now=1_000_000 + 60)
            self.assertIn("cached", note)
            self.assertEqual(len(calls), 1)

            def broken(url):
                raise SourceError("down")

            relay, note = apple_relay.load(cache_dir=tmp, fetch=broken, now=1_000_000 + 2 * 86400)
            self.assertIn("download failed", note)
            self.assertTrue(relay.contains("198.51.100.7"))

    def test_no_cache_and_no_network_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            def broken(url):
                raise SourceError("down")

            with self.assertRaises(SourceError):
                apple_relay.load(cache_dir=tmp, fetch=broken)

    def test_empty_download_is_an_error_and_not_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SourceError):
                apple_relay.load(cache_dir=tmp, fetch=lambda url: b"<html>oops</html>")
            self.assertFalse((Path(tmp) / apple_relay.CACHE_NAME).exists())



# Hand-written stand-ins in each provider's published format.
AWS_JSON = json.dumps({
    "prefixes": [{"ip_prefix": "192.0.2.0/25", "service": "EC2"},
                 {"ip_prefix": "192.0.2.128/25", "service": "CLOUDFRONT"}],
    "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:a::/48", "service": "EC2"}],
})
GCP_JSON = json.dumps({"prefixes": [{"ipv4Prefix": "198.51.100.0/26"}, {"ipv6Prefix": "2001:db8:b::/48"}]})
ORACLE_JSON = json.dumps({"regions": [{"region": "x", "cidrs": [{"cidr": "198.51.100.64/26"}]}]})
GEOFEED = "# geofeed\n203.0.113.0/26,US,US-NJ,Example,\n203.0.113.64/26\n"


class CloudTests(unittest.TestCase):
    def fetcher(self, broken=()):
        bodies = {
            "https://ip-ranges.amazonaws.com/ip-ranges.json": AWS_JSON,
            "https://www.gstatic.com/ipranges/cloud.json": GCP_JSON,
            "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json": ORACLE_JSON,
        }

        def fetch(url):
            if any(b in url for b in broken):
                raise SourceError("down")
            return bodies.get(url, GEOFEED).encode()

        return fetch

    def test_parsers(self):
        self.assertEqual(cloud._aws(AWS_JSON), ["192.0.2.0/25", "2001:db8:a::/48"])
        self.assertEqual(cloud._gcp(GCP_JSON), ["198.51.100.0/26", "2001:db8:b::/48"])
        self.assertEqual(cloud._oracle(ORACLE_JSON), ["198.51.100.64/26"])
        self.assertEqual(cloud._geofeed(GEOFEED), ["203.0.113.0/26", "203.0.113.64/26"])

    def test_provider_of(self):
        with tempfile.TemporaryDirectory() as tmp:
            ranges, notes = cloud.load(cache_dir=tmp, fetch=self.fetcher())
        self.assertEqual(ranges.provider_of("192.0.2.5"), "Amazon EC2")
        self.assertIsNone(ranges.provider_of("192.0.2.200"))  # CloudFront, not EC2
        self.assertEqual(ranges.provider_of("2001:db8:b::1"), "Google Cloud")
        self.assertEqual(ranges.provider_of("198.51.100.70"), "Oracle Cloud")
        self.assertEqual(ranges.provider_of("203.0.113.70"), "DigitalOcean")  # first geofeed wins
        self.assertIsNone(ranges.provider_of("203.0.113.200"))
        self.assertEqual(len(notes), len(cloud.PROVIDERS))

    def test_one_provider_down_is_noted(self):
        with tempfile.TemporaryDirectory() as tmp:
            ranges, notes = cloud.load(cache_dir=tmp, fetch=self.fetcher(broken=("amazonaws",)))
        self.assertIsNone(ranges.provider_of("192.0.2.5"))
        self.assertTrue(any("Amazon EC2" in n and "unavailable" in n for n in notes))

    def test_all_down_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SourceError):
                cloud.load(cache_dir=tmp, fetch=self.fetcher(broken=("https",)))

    def test_bad_json_is_not_cached(self):
        def fetch(url):
            return b"<html>" if "amazonaws" in url else GEOFEED.encode()

        with tempfile.TemporaryDirectory() as tmp:
            _, notes = cloud.load(cache_dir=tmp, fetch=fetch)
            self.assertFalse((Path(tmp) / "cloud-aws.json").exists())
        self.assertTrue(any("Amazon EC2" in n for n in notes))

    def test_cloud_asns_name_listed_providers(self):
        providers = {p[0] for p in cloud.PROVIDERS}
        self.assertLessEqual(set(cloud.CLOUD_ASNS.values()), providers)


if __name__ == "__main__":
    unittest.main()
