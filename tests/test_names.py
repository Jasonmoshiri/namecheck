import unittest

from fakes import fixture

from namecheck.names import InvalidName, SuffixList, clean, parse

SUFFIXES = SuffixList(fixture("public_suffix_list.dat"))
TLDS = {line.strip().lower() for line in fixture("tlds.txt").splitlines() if line.strip() and not line.startswith("#")}


def reg(text: str) -> str:
    return parse(text, SUFFIXES, TLDS).domain


class Cleaning(unittest.TestCase):
    def test_what_people_paste(self):
        self.assertEqual(clean("  Example.COM.  "), "example.com")
        self.assertEqual(clean("https://www.example.com/path?q=1#x"), "www.example.com")
        self.assertEqual(clean("example.com:8080/admin"), "example.com")
        self.assertEqual(clean("<example.com>"), "example.com")
        self.assertEqual(clean("someone@example.com"), "example.com")


class Registrable(unittest.TestCase):
    def test_a_subdomain_is_checked_at_the_name_a_registry_holds(self):
        self.assertEqual(reg("www.example.com"), "example.com")
        self.assertEqual(reg("a.b.c.example.com"), "example.com")
        n = parse("docs.example.com", SUFFIXES, TLDS)
        self.assertIn("subdomain", n.note)

    def test_second_level_suffixes(self):
        self.assertEqual(reg("www.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(reg("shop.example.com.co"), "example.com.co")
        self.assertEqual(reg("example.uk"), "example.uk")

    def test_private_suffixes_are_not_registry_suffixes(self):
        # foo.github.io can't be bought from a registry: github.io is the registration
        self.assertEqual(reg("foo.github.io"), "github.io")
        self.assertEqual(reg("me.blogspot.com"), "blogspot.com")

    def test_wildcard_and_exception_rules(self):
        self.assertEqual(reg("shop.example.ck"), "shop.example.ck")  # *.ck: example.ck is a suffix
        self.assertEqual(reg("www.ck"), "www.ck")  # !www.ck: an exception, registrable itself

    def test_unicode_names_become_punycode(self):
        n = parse("Bücher.de", SUFFIXES, TLDS)
        self.assertEqual(n.domain, "xn--bcher-kva.de")
        self.assertEqual(n.unicode, "bücher.de")
        self.assertEqual(n.note, "")
        self.assertEqual(reg("пример.рф"), "xn--e1afmkfd.xn--p1ai")

    def test_names_that_cannot_exist(self):
        cases = {
            "example": "no top-level domain",
            "exa_mple.com": "character",
            "-example.com": "character",
            "a" * 64 + ".com": "63",
            "example.crypto": "not a top-level domain",
            "co.uk": "public suffix",
            "192.168.1.1": "IP address",
            "": "empty",
            "example..com": "empty",
        }
        for text, why in cases.items():
            with self.subTest(text):
                with self.assertRaises(InvalidName) as e:
                    parse(text, SUFFIXES, TLDS)
                self.assertIn(why, str(e.exception))

    def test_the_suffix_list_must_have_an_icann_section(self):
        with self.assertRaises(ValueError):
            SuffixList("com\nnet\n")


if __name__ == "__main__":
    unittest.main()
