import os
import struct
import unittest

import build

HERE = os.path.dirname(os.path.abspath(__file__))


class HashVectors(unittest.TestCase):
    def test_vectors(self):
        with open(os.path.join(HERE, "hash_vectors.txt"), encoding="utf-8") as f:
            rows = [l.rstrip("\n").split("\t") for l in f if l.strip()]
        self.assertGreaterEqual(len(rows), 8)
        for name, hexv in rows:
            self.assertEqual("%016x" % build.fnv1a64(name), hexv, name)


class Normalize(unittest.TestCase):
    def test_cases(self):
        n = build.normalize
        self.assertEqual(n(" Ads.Example.COM. "), "ads.example.com")
        self.assertIsNone(n("localhost"))
        self.assertIsNone(n("a..com"))
        self.assertIsNone(n("x" * 64 + ".com"))
        self.assertEqual(n("bücher.example"), "xn--bcher-kva.example")

    def test_clean(self):
        got = build.clean({"a.com", "x.a.com", "b.com", "y.ok.com", "ok.com", "z.b.com"}, {"ok.com"})
        self.assertEqual(got, ["a.com", "b.com"])


class Adblock(unittest.TestCase):
    def parse(self, *lines):
        return build.parse_adblock(list(lines))

    def test_plain_and_allowed_modifiers(self):
        b, e = self.parse("! comment", "||Ads.Example.com^", "||a.com^$third-party", "||b.com^$3p,important",
                          "||c.com^$important", "", "[Adblock Plus 2.0]")
        self.assertEqual(b, {"ads.example.com", "a.com", "b.com", "c.com"})
        self.assertEqual(e, set())

    def test_rejected(self):
        b, e = self.parse("||a.com^$client=1.2.3.4", "||b.com^$dnstype=A", "||c.com^$denyallow=x.com",
                          "||d.com^$badfilter", "||e.com^$ctag=x", "||f.com^$dnsrewrite=1.1.1.1",
                          "||g.com^$important,badfilter", "||h.com^$~third-party",
                          "@@||i.com^$badfilter")
        self.assertEqual((b, e), (set(), set()))

    def test_wildcard_regex_path_skipped(self):
        b, e = self.parse("||ad-*.example.com^", "/ads\\d+\\.com/", "||example.com/ads^", "||example.com^|",
                          "||direct.com", "|http://x.com^", "0.0.0.0 hosts.com", "||1.2.3.4^", "||localhost^",
                          "@@|x.com^|", "@@|x.com^", "@@/regex/")
        self.assertEqual((b, e), (set(), set()))

    def test_exceptions_remove_domain_and_subdomains(self):
        b, e = self.parse("||a.com^", "||x.a.com^", "||y.b.com^", "||keep.com^", "@@||a.com^", "@@||b.com^$important")
        final, allow = build.apply_exceptions(b, e)
        self.assertEqual(final, {"keep.com"})
        self.assertEqual(allow, set())

    def test_exception_under_blocked_parent_goes_to_allow(self):
        b, e = self.parse("||example.com^", "||cdn.example.com^", "@@||cdn.example.com^", "@@||unrelated.org^",
                          "||t.example.com^", "@@||deep.sub.example.com^")
        final, allow = build.apply_exceptions(b, e)
        self.assertEqual(final, {"example.com"})
        self.assertEqual(allow, {"cdn.example.com", "deep.sub.example.com"})

    def test_exception_with_end_anchor(self):
        b, e = self.parse("||a.com^", "@@||a.com^|", "@@||b.com^|$important")
        self.assertEqual((b, e), ({"a.com"}, {"a.com", "b.com"}))

    def test_subdomain_dedup_and_ip(self):
        b, _ = self.parse("||example.com^", "||sub.example.com^", "||8.8.8.8^")
        final, _ = build.apply_exceptions(b, set())
        self.assertEqual(final, {"example.com"})


class Adjust(unittest.TestCase):
    def test_remove_is_exact_and_add_puts_in(self):
        got = build.adjust({"example.com", "sub.example.com", "other.net"},
                           {"remove": ["example.com"], "add": ["New.Example.org"]})
        self.assertEqual(got, {"sub.example.com", "other.net", "new.example.org"})

    def test_plain_url_spec_changes_nothing(self):
        self.assertEqual(build.adjust({"example.com"}, "https://x/"), {"example.com"})


class Version(unittest.TestCase):
    def test_fits_a_32_bit_int(self):
        import datetime
        self.assertEqual(build.manifest_version(datetime.datetime(2026, 12, 27, 11, 40)), 20261227)
        self.assertLess(build.manifest_version(datetime.datetime(2099, 12, 31)), 2 ** 31)


class RoundTrip(unittest.TestCase):
    def test_bin(self):
        doms = ["example.com", "doubleclick.net", "ads.doubleclick.net", "example.com"]
        data = build.build_bin(doms)
        self.assertEqual(data[:8], b"NOADSBL1")
        (count,) = struct.unpack(">I", data[8:12])
        self.assertEqual(count, 3)
        self.assertEqual(len(data), 12 + 8 * count)
        hs = struct.unpack(">%dQ" % count, data[12:])
        self.assertEqual(list(hs), sorted({build.fnv1a64(d) for d in doms}))


if __name__ == "__main__":
    unittest.main()
