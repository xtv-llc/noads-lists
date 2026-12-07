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
