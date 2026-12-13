import json
import unittest

from fakes import REFUSED, WHOIS_FOUND, WHOIS_MISSING, FakeNet, rdap_domain

from namecheck import sources
from namecheck.net import Response


class WhoisReading(unittest.TestCase):
    def test_every_registry_format_reads_both_ways(self):
        for style, text in WHOIS_FOUND.items():
            with self.subTest(found=style):
                self.assertEqual(sources.whois_read(text.format(name="example.test")), "found")
        for style, text in WHOIS_MISSING.items():
            with self.subTest(missing=style):
                self.assertEqual(sources.whois_read(text.format(name="zz.test")), "not_found")

    def test_not_available_is_not_available(self):
        # "Status: NOT AVAILABLE" contains "AVAILABLE"; it must read as taken
        self.assertEqual(sources.whois_read("Domain:\texample.be\nStatus:\tNOT AVAILABLE\n"), "found")

    def test_refusals_and_noise(self):
        self.assertEqual(sources.whois_read(REFUSED), "refused")
        self.assertEqual(sources.whois_read("Your connection limit exceeded. Please slow down and try again later.\n"), "refused")
        self.assertEqual(sources.whois_read(""), "unclear")
        self.assertEqual(sources.whois_read("% Welcome\n% nothing here\n"), "unclear")

    def test_a_legal_footer_does_not_make_a_name_free(self):
        text = WHOIS_FOUND["icann"].format(name="example.io") + "\nIf the domain is not found, check the spelling.\n"
        self.assertEqual(sources.whois_read(text), "found")

    def test_fields(self):
        rec = sources.whois_fields(WHOIS_FOUND["icann"].format(name="example.io"))
        self.assertEqual(rec.registrar, "Example Registrar, Inc.")
        self.assertEqual(rec.created, "2001-02-03T04:05:06Z")
        self.assertEqual(rec.expires, "2031-02-03T04:05:06Z")
        self.assertEqual(rec.registry_status, ["clientTransferProhibited"])
        # value on the line after its label
        self.assertEqual(sources.whois_fields(WHOIS_FOUND["gg"].format(name="example.gg")).registrar, "Example Registrar (https://registrar.example)")


class RdapReading(unittest.TestCase):
    def test_record(self):
        rec = sources.rdap_record(Response(200, rdap_domain("example.com", "MarkMonitor Inc.")))
        self.assertEqual(rec.registrar, "MarkMonitor Inc.")
        self.assertEqual(rec.created, "2001-02-03T04:05:06Z")
        self.assertEqual(rec.expires, "2031-02-03T04:05:06Z")
        self.assertEqual(rec.registry_status, ["client transfer prohibited"])

    def test_an_error_sent_with_http_200_is_an_error(self):
        net = FakeNet()
        net.get = lambda url, accept="": Response(200, json.dumps({"errorCode": 404, "title": "Not Found"}).encode())
        self.assertEqual(sources.rdap_query(net, "https://rdap.example/", "x.com").status, 404)

    def test_a_reply_that_is_not_a_domain_is_no_answer(self):
        net = FakeNet()
        net.get = lambda url, accept="": Response(200, b"<html>search page</html>")
        self.assertIsNone(sources.rdap_query(net, "https://rdap.example/", "x.com").status)


class Dns(unittest.TestCase):
    def test_delegation(self):
        net = FakeNet(dns={"example.io": "delegated"})
        self.assertEqual(sources.dns_delegated(net, "example.io"), "delegated")
        self.assertEqual(sources.dns_delegated(net, "zz.io"), "absent")

    def test_a_broken_zone_still_proves_the_name_exists(self):
        # NOERROR with no NS records: the child zone is broken, but the TLD lists the name
        net = FakeNet()
        body = json.dumps({"Status": 0, "Authority": [{"name": "example.io.", "type": 6, "data": "ns. host. 1 2 3 4 5"}]}).encode()
        net.get = lambda url, accept="": Response(200, body)
        self.assertEqual(sources.dns_delegated(net, "example.io"), "delegated")

    def test_resolver_failure(self):
        net = FakeNet()
        net.get = lambda url, accept="": Response(None, error="timed out")
        self.assertEqual(sources.dns_delegated(net, "example.io"), "error")


if __name__ == "__main__":
    unittest.main()
