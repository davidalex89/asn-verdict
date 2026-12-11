import io
import json
import tempfile
import unittest

from asn_verdict import cli, rules
from asn_verdict.net import SourceError
from asn_verdict.lookup import Sources, parse_target, run

from . import fakes

FAKE_SOURCES = Sources(cymru=fakes.cymru, peeringdb=fakes.peeringdb,
                       reverse=fakes.reverse, relay=fakes.relay, cloud=fakes.cloud)


def by_target(report):
    return {r.target: r for r in report.results}


class ParseTargetTests(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(parse_target("AS64500"), ("asn", 64500))
        self.assertEqual(parse_target("as64500"), ("asn", 64500))
        self.assertEqual(parse_target(" 64500 "), ("asn", 64500))
        self.assertEqual(parse_target("192.0.2.1"), ("ip", "192.0.2.1"))
        self.assertEqual(parse_target("2001:DB8::1"), ("ip", "2001:db8::1"))

    def test_rejects(self):
        for bad in ("AS", "ASX", "example.com", "192.0.2.256", "AS99999999999"):
            with self.assertRaises(ValueError, msg=bad):
                parse_target(bad)


class RuleTests(unittest.TestCase):
    def evaluate(self, **kwargs):
        result = rules.Result(target="t", kind="asn", asn=kwargs.pop("asn", 64500))
        return rules.evaluate(result, **kwargs)

    def test_hosting(self):
        r = self.evaluate(pdb_record=fakes.PEERINGDB[fakes.HOST_ASN])
        self.assertEqual(r.verdict, rules.HOSTING)
        self.assertFalse(r.do_not_block)

    def test_isp_gets_do_not_block(self):
        r = self.evaluate(pdb_record=fakes.PEERINGDB[fakes.HOME_ASN])
        self.assertEqual(r.verdict, rules.ISP)
        self.assertTrue(r.do_not_block)

    def test_isp_claim_with_outbound_traffic_is_not_counted(self):
        r = self.evaluate(cymru_name=fakes.CYMRU_ASNS[fakes.LIAR_ASN].name,
                          pdb_record=fakes.PEERINGDB[fakes.LIAR_ASN])
        self.assertEqual(r.verdict, rules.HOSTING)
        self.assertEqual(r.score, {"hosting": 3, "isp": 0})
        self.assertTrue(any("not counted" in s.detail for s in r.signals))

    def test_nothing_known_is_unclear(self):
        r = self.evaluate()
        self.assertEqual(r.verdict, rules.UNCLEAR)
        self.assertFalse(r.do_not_block)

    def test_conflict_is_unclear(self):
        r = self.evaluate(cymru_name="Example Cable Hosting",
                          pdb_record={"info_types": ["Content"], "info_ratio": "Heavy Inbound"})
        self.assertEqual(r.score, {"hosting": 4, "isp": 4})
        self.assertEqual(r.verdict, rules.UNCLEAR)

    def test_one_weak_signal_is_not_enough(self):
        r = self.evaluate(pdb_record={"info_types": ["NSP"], "info_ratio": "Mostly Outbound"})
        self.assertEqual(r.score["hosting"], 1)
        self.assertEqual(r.verdict, rules.UNCLEAR)

    def test_relay_wins(self):
        r = self.evaluate(pdb_record=fakes.PEERINGDB[fakes.HOST_ASN], in_relay=True)
        self.assertEqual(r.verdict, rules.RELAY)
        self.assertTrue(r.do_not_block)

    def test_relay_operator_asn_gets_caution_even_as_hosting(self):
        r = self.evaluate(asn=fakes.RELAY_ASN, pdb_record=fakes.PEERINGDB[fakes.RELAY_ASN])
        self.assertEqual(r.verdict, rules.HOSTING)
        self.assertTrue(r.do_not_block)
        self.assertTrue(any("Private Relay" in c for c in r.cautions))

    def test_cloud_asn_alone_is_hosting(self):
        r = self.evaluate(asn=16509)
        self.assertEqual(r.verdict, rules.HOSTING)
        self.assertTrue(any("Amazon EC2" in s.detail for s in r.signals))

    def test_cloud_address_outweighs_isp_claims(self):
        r = self.evaluate(pdb_record={"info_types": ["Cable/DSL/ISP"], "info_ratio": "Balanced"},
                          cloud_provider="Example Cloud", cloud_checked=True)
        self.assertEqual(r.score, {"hosting": 4, "isp": 2})
        self.assertEqual(r.verdict, rules.HOSTING)

    def test_empty_peeringdb_record_says_so(self):
        r = self.evaluate(pdb_record={"info_types": [], "info_ratio": "Not Disclosed"})
        self.assertTrue(any("no type" in s.detail for s in r.signals))


class RunTests(unittest.TestCase):
    def test_ip_and_asn_end_to_end(self):
        targets = [parse_target(t) for t in (fakes.HOST_IP, fakes.HOME_IP, fakes.RELAY_IP,
                                             f"AS{fakes.LIAR_ASN}", f"AS{fakes.EMPTY_ASN}")]
        results = by_target(run(targets, sources=FAKE_SOURCES))
        self.assertEqual(results[fakes.HOST_IP].verdict, rules.HOSTING)
        # cloud range 4 + ptr 3 + Content 2 + outbound 1 + name 2
        self.assertEqual(results[fakes.HOST_IP].score["hosting"], 12)
        self.assertEqual(results[fakes.HOME_IP].verdict, rules.ISP)
        self.assertEqual(results[fakes.RELAY_IP].verdict, rules.RELAY)
        self.assertEqual(results[f"AS{fakes.LIAR_ASN}"].verdict, rules.HOSTING)
        self.assertEqual(results[f"AS{fakes.EMPTY_ASN}"].verdict, rules.UNCLEAR)

    def test_private_address_is_not_looked_up(self):
        def cymru(ips, asns):
            self.assertEqual(ips, [])
            return {}, {}

        sources = Sources(cymru=cymru, peeringdb=fakes.peeringdb,
                          reverse=lambda ips: self.fail("reverse called"),
                          relay=lambda: self.fail("relay called"),
                          cloud=lambda: self.fail("cloud called"))
        result = run([parse_target("10.0.0.1")], sources=sources).results[0]
        self.assertIn("not a public address", result.errors[0])

    def test_unrouted_ip(self):
        result = run([parse_target(fakes.V6_IP)], sources=FAKE_SOURCES).results[0]
        self.assertIsNone(result.asn)
        self.assertTrue(any("not announced" in e for e in result.errors))

    def test_source_failure_is_reported_not_fatal(self):
        def down(*args):
            raise SourceError("down")

        sources = Sources(cymru=fakes.cymru, peeringdb=down, reverse=fakes.reverse, relay=down,
                          cloud=down)
        report = run([parse_target(fakes.HOST_IP)], sources=sources)
        result = report.results[0]
        self.assertIn("peeringdb unavailable", result.errors)
        self.assertIn("apple-relay unavailable", result.errors)
        self.assertIn("cloud-ranges unavailable", result.errors)
        # The PTR name alone still carries the hosting verdict.
        self.assertEqual(result.verdict, rules.HOSTING)
        self.assertTrue(any("peeringdb unavailable: down" in n for n in report.notes))

    def test_skip_flags(self):
        sources = Sources(cymru=fakes.cymru, peeringdb=fakes.peeringdb,
                          reverse=lambda ips: self.fail("reverse called"),
                          relay=lambda: self.fail("relay called"),
                          cloud=lambda: self.fail("cloud called"))
        result = run([parse_target(fakes.HOST_IP)], sources=sources,
                     use_ptr=False, use_relay=False, use_cloud=False).results[0]
        self.assertFalse(any(s.source in ("reverse-dns", "apple-relay", "cloud-ranges")
                             for s in result.signals))

    def test_duplicates_collapse(self):
        targets = [parse_target("AS64500"), parse_target("64500")]
        self.assertEqual(len(run(targets, sources=FAKE_SOURCES).results), 1)


class CliTests(unittest.TestCase):
    def call(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(argv, sources=FAKE_SOURCES, out=out, err=err, stdin=io.StringIO(stdin))
        return code, out.getvalue(), err.getvalue()

    def test_text_output(self):
        code, out, _ = self.call([fakes.HOME_IP])
        self.assertEqual(code, 0)
        self.assertIn("verdict: isp/mobile  (DO NOT BLOCK)", out)
        self.assertIn("comcast.net", out)

    def test_json_output(self):
        code, out, _ = self.call(["--json", fakes.HOST_IP, "AS64501"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual([r["verdict"] for r in data["results"]], ["hosting", "isp/mobile"])
        self.assertIn("signals", data["results"][0])

    def test_table_output(self):
        code, out, _ = self.call(["--table", "AS64500", "AS64501"])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("TARGET"))
        self.assertIn("yes", lines[2])

    def test_file_and_stdin_with_comments(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("# header\nAS64500  # trailing comment\n\n")
            path = handle.name
        code, out, _ = self.call(["--table", "-f", path, "-f", "-"], stdin="AS64501\n")
        self.assertEqual(code, 0)
        self.assertIn("AS64500", out)
        self.assertIn("AS64501", out)

    def test_bad_input_exits_2(self):
        code, _, err = self.call(["AS64500", "not-a-target"])
        self.assertEqual(code, 2)
        self.assertIn("not an ASN or IP", err)

    def test_no_input_exits_2(self):
        code, _, err = self.call([])
        self.assertEqual(code, 2)

    def test_missing_file_exits_2(self):
        code, _, err = self.call(["-f", "/nonexistent/asn-verdict-test.txt"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
