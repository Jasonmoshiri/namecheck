import os
import tempfile
import time
import unittest
from pathlib import Path

from fakes import FakeNet

from namecheck.check import INVALID, REGISTERED, UNKNOWN, UNREGISTERED, Checker
from namecheck.net import BOOTSTRAP_URL, Store


def world() -> FakeNet:
    return FakeNet(
        rdap={
            "com": {"server": "https://rdap.com.example/v1/", "registered": {"example.com", "taken.com"}},
            "ai": {"server": "https://rdap.ai.example/", "registered": {"nic.ai", "taken.ai"}},
            "dev": {"server": "https://rdap.broken.example/", "mode": "404-all"},  # says 404 to everything
            "app": {"server": "https://rdap.app.example/", "mode": "down"},
            "uk": {"server": "https://rdap.uk.example/uk/", "registered": {"nic.uk", "bbc.co.uk"}},
        },
        whois={
            "io": {"server": "whois.io.example", "style": "icann", "missing": "identity", "registered": {"nic.io", "taken.io", "quiet.io"}},
            "de": {"server": "whois.de.example", "style": "denic", "missing": "denic", "registered": {"nic.de", "taken.de"}},
            "be": {"server": "whois.be.example", "style": "dnsbe", "missing": "dnsbe", "registered": {"google.be"}},
            "gg": {"server": "whois.gg.example", "style": "gg", "missing": "gg", "registered": set()},  # nothing known to test with
            "ch": {"server": "whois.ch.example", "mode": "refuse"},
            "wild": {"server": "whois.wild.example", "style": "icann", "missing": "icann", "registered": {"nic.wild", "real.wild"}},
            "co": {"server": None},
            "be2": {"server": "whois.be2.example", "style": "icann", "missing": "icann", "registered": {"nic.be2"}, "mode": "flaky"},
        },
        dns={"taken.io": "delegated", "real.dev": "delegated", "live.app": "delegated", "live.co": "delegated", "*.wild": "delegated"},
    )


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.net = world()
        self.checker = Checker(net=self.net, store=Store(self.net, Path(self.tmp.name)), retry_wait=0)

    def tearDown(self):
        self.tmp.cleanup()

    def one(self, name):
        return self.checker.check([name])[0]


class Rdap(Base):
    def test_registered_with_details(self):
        r = self.one("taken.com")
        self.assertEqual((r.status, r.source), (REGISTERED, "rdap"))
        self.assertEqual(r.registrar, "Example Registrar, Inc.")
        self.assertEqual(r.expires, "2031-02-03T04:05:06Z")
        self.assertTrue(r.checked_at.endswith("Z"))

    def test_unregistered_only_after_the_server_passes_its_test(self):
        r = self.one("nobody-has-this.com")
        self.assertEqual(r.status, UNREGISTERED)
        self.assertEqual(self.net.count(r"GET .*/domain/zq\w+\.com"), 1)  # a made-up name: must be 404
        self.assertEqual(self.net.count(r"GET .*/domain/example\.com"), 1)  # a known name: must be 200

    def test_a_server_that_says_404_to_everything_is_not_believed(self):
        # the rdap.org trap: a 404 from a service that can't see the registry
        r = self.one("anything.dev")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("failed a test", r.note)

    def test_dns_can_still_prove_a_name_taken(self):
        self.assertEqual(self.one("real.dev").status, REGISTERED)
        r = self.one("live.app")  # RDAP down, name servers present
        self.assertEqual((r.status, r.source), (REGISTERED, "dns"))
        r = self.one("quietname.app")  # RDAP down, nothing in DNS
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("did not answer", r.note)

    def test_second_level_suffix_goes_to_the_tld_registry(self):
        self.assertEqual(self.one("www.bbc.co.uk").domain, "bbc.co.uk")
        self.assertEqual(self.one("www.bbc.co.uk").status, REGISTERED)
        self.assertEqual(self.one("nobody.co.uk").status, UNREGISTERED)


class Whois(Base):
    def test_dns_answers_first_when_a_name_is_delegated(self):
        r = self.one("taken.io")
        self.assertEqual((r.status, r.source), (REGISTERED, "dns"))
        self.assertEqual(self.net.count(r"WHOIS whois\.io\.example taken\.io"), 0)

    def test_registered_but_not_delegated(self):
        # no name servers, yet registered: DNS alone would have called it free
        r = self.one("quiet.io")
        self.assertEqual((r.status, r.source), (REGISTERED, "whois"))
        self.assertEqual(r.registrar, "Example Registrar, Inc.")

    def test_unregistered(self):
        for name in ("nobody.io", "nobody.de"):
            with self.subTest(name):
                self.assertEqual(self.one(name).status, UNREGISTERED)

    def test_the_test_name_can_be_googles(self):
        self.assertEqual(self.one("nobody.be").status, UNREGISTERED)  # nic.be isn't registered here; google.be is

    def test_no_known_name_to_test_with_means_unknown(self):
        r = self.one("nobody.gg")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("failed a test", r.note)

    def test_refused(self):
        r = self.one("nobody.ch")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("refused", r.note)

    def test_one_patient_retry_after_a_refusal(self):
        r = self.one("nobody.be2")  # each new query is refused once, then answered
        self.assertEqual(r.status, UNREGISTERED)
        self.assertEqual(self.net.count(r"WHOIS whois\.be2\.example nobody\.be2"), 2)

    def test_no_whois_server(self):
        r = self.one("nobody.co")
        self.assertEqual(r.status, UNKNOWN)
        self.assertIn("does not mean it is free", r.note)
        self.assertEqual(self.one("live.co").status, REGISTERED)

    def test_wildcard_dns_proves_nothing(self):
        r = self.one("nobody.wild")
        self.assertEqual((r.status, r.source), (UNREGISTERED, "whois"))
        self.assertEqual(self.one("real.wild").status, REGISTERED)


class Batches(Base):
    def test_order_input_and_shared_lookups(self):
        inputs = ["www.taken.com", "x.crypto", "TAKEN.com", "taken.com"]
        out = self.checker.check(inputs)
        self.assertEqual([r.input for r in out], inputs)
        self.assertEqual([r.status for r in out], [REGISTERED, INVALID, REGISTERED, REGISTERED])
        self.assertEqual(self.net.count(r"GET .*/domain/taken\.com"), 1)
        self.assertIsNone(out[1].domain)

    def test_results_are_cached_for_a_while(self):
        self.one("taken.ai")
        self.one("taken.ai")
        self.assertEqual(self.net.count(r"GET .*/domain/taken\.ai"), 1)

    def test_tests_of_sources_are_kept_on_disk(self):
        self.one("nobody.com")
        net2 = world()
        again = Checker(net=net2, store=Store(net2, Path(self.tmp.name)), retry_wait=0)
        self.assertEqual(again.check(["other.com"])[0].status, UNREGISTERED)
        self.assertEqual(net2.count(r"/domain/zq"), 0)

    def test_check_name_across_tlds(self):
        out = self.checker.check_name("taken", ["com", ".io", "AI"])
        self.assertEqual([r.domain for r in out], ["taken.com", "taken.io", "taken.ai"])
        self.assertTrue(all(r.status == REGISTERED for r in out))
        self.assertEqual(len(self.checker.check_name("acme.com")), 8)


class Reference(Base):
    def test_tld_info(self):
        io = self.checker.tld_info(".IO")
        self.assertEqual((io["rdap_server"], io["whois_server"], io["whois_trusted"]), (None, "whois.io.example", True))
        dev = self.checker.tld_info("dev")
        self.assertFalse(dev["rdap_trusted"])
        self.assertFalse(self.checker.tld_info("crypto")["in_root_zone"])

    def test_no_reference_data_at_all(self):
        net = FakeNet(down={BOOTSTRAP_URL})
        with self.assertRaises(LookupError):
            Checker(net=net, store=Store(net, Path(self.tmp.name) / "empty"), retry_wait=0).check(["example.com"])

    def test_a_stale_copy_beats_no_copy(self):
        self.one("taken.com")  # fills the cache
        old = time.time() - 30 * 86400
        for f in Path(self.tmp.name).iterdir():
            os.utime(f, (old, old))
        net = world()
        net.down = {BOOTSTRAP_URL}
        r = Checker(net=net, store=Store(net, Path(self.tmp.name)), retry_wait=0).check(["taken.com"])[0]
        self.assertEqual(r.status, REGISTERED)


if __name__ == "__main__":
    unittest.main()
