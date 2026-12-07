#!/usr/bin/env python3
"""Build merged DNS blocklists (plain text + binary) from HaGeZi DNS Blocklists.

Python 3 standard library only. Output goes to dist/.
The hashing and binary format are identical to the NoAds app
(magic NOADSBL1, uint32 BE count, sorted unique unsigned int64 BE FNV-1a hashes).
"""
import datetime
import hashlib
import json
import os
import struct
import sys
import time
import urllib.request
import encodings.idna  # noqa: F401  (ensures the IDNA codec is available)

HERE = os.path.dirname(os.path.abspath(__file__))
DIST = os.path.join(HERE, "dist")
PUBLISHED_MANIFEST = "https://xtv-llc.github.io/noads-lists/manifest.json"
USER_AGENT = "noads-lists-builder"
MIN_COUNT = 1000
MAX_DROP = 0.30

MAGIC = b"NOADSBL1"
OFFSET = 0xCBF29CE484222325
PRIME = 0x100000001B3
MASK = (1 << 64) - 1


def normalize(raw):
    """Return the normalized domain, or None if invalid."""
    s = raw.strip(" \t\r\n")
    if not s or any(c.isspace() for c in s):
        return None
    if not s.isascii():
        try:
            s = s.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            return None
    s = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in s)
    if s.endswith("."):
        s = s[:-1]
    if not s or len(s) > 253:
        return None
    labels = s.split(".")
    if len(labels) < 2 or any(len(l) == 0 or len(l) > 63 for l in labels):
        return None
    return s


def fnv1a64(name):
    h = OFFSET
    for b in name.encode("utf-8"):
        h = ((h ^ b) * PRIME) & MASK
    return h


def build_bin(domains):
    hashes = set()
    for d in domains:
        hashes.add(fnv1a64(d))
    ordered = sorted(hashes)  # unsigned ascending
    return MAGIC + struct.pack(">I", len(ordered)) + b"".join(struct.pack(">Q", h) for h in ordered)


def parse_lines(lines):
    out = set()
    for line in lines:
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        n = normalize(line)
        if n is not None:
            out.add(n)
    return out


def has_parent(domain, domains):
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):  # parents with >= 2 labels
        if ".".join(labels[i:]) in domains:
            return True
    return False


def clean(domains, allow):
    domains = {d for d in domains if not (d in allow or has_parent(d, allow))}
    return sorted(d for d in domains if not has_parent(d, domains))


def fetch(url, retries=4, timeout=60):
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", errors="replace")
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (i + 1))
    raise RuntimeError("failed to fetch %s: %s" % (url, last))


def load_allowlist():
    with open(os.path.join(HERE, "allowlist.txt"), encoding="utf-8") as f:
        return parse_lines(f)


def previous_manifest():
    try:
        return json.loads(fetch(PUBLISHED_MANIFEST, retries=1, timeout=20))
    except Exception:  # noqa: BLE001
        return None


def main():
    with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as f:
        sources = json.load(f)
    allow = load_allowlist()
    now = datetime.datetime.now(datetime.timezone.utc)
    prev = previous_manifest()

    results = {}
    for cat, url in sources.items():
        raw = parse_lines(fetch(url).splitlines())
        results[cat] = clean(raw, allow)
        print("%s: %d raw -> %d" % (cat, len(raw), len(results[cat])))

    for cat, doms in results.items():
        n = len(doms)
        if n < MIN_COUNT:
            print("ERROR: %s count %d below %d" % (cat, n, MIN_COUNT), file=sys.stderr)
            return 1
        old = (((prev or {}).get("lists") or {}).get(cat) or {}).get("count")
        if isinstance(old, int) and old > 0 and n < old * (1 - MAX_DROP):
            print("ERROR: %s count dropped %d -> %d" % (cat, old, n), file=sys.stderr)
            return 1

    os.makedirs(DIST, exist_ok=True)
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest = {"version": int(now.strftime("%Y%m%d%H%M")), "generated_at": stamp, "lists": {}}
    for cat, doms in results.items():
        header = (
            "# NoAds list: %s\n"
            "# Source: %s\n"
            "# Derived from HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists), GPL-3.0\n"
            "# Modified: normalized, deduplicated, subdomains covered by a parent removed, allowlist applied\n"
            "# License: GPL-3.0 (see LICENSE)\n"
            "# Generated: %s\n"
            "# Count: %d\n"
        ) % (cat, sources[cat], stamp, len(doms))
        with open(os.path.join(DIST, cat + ".txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write(header + "\n".join(doms) + "\n")
        data = build_bin(doms)
        with open(os.path.join(DIST, cat + ".bin"), "wb") as f:
            f.write(data)
        manifest["lists"][cat] = {
            "bin": cat + ".bin",
            "txt": cat + ".txt",
            "count": len(doms),
            "sha256": hashlib.sha256(data).hexdigest(),
            "source": sources[cat],
        }
        print("%s.bin: %d bytes" % (cat, len(data)))
    with open(os.path.join(DIST, "manifest.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")

    links = "".join('<li><a href="%s.txt">%s.txt</a> / <a href="%s.bin">%s.bin</a> (%d domains)</li>\n'
                    % (c, c, c, c, len(d)) for c, d in results.items())
    with open(os.path.join(DIST, "index.html"), "w", encoding="utf-8") as f:
        f.write(
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            "<title>noads-lists</title></head><body><h1>noads-lists</h1>"
            "<p>Merged DNS blocklists for NoAds. Updated daily. Generated %s.</p>"
            '<ul><li><a href="manifest.json">manifest.json</a></li>\n%s'
            '<li><a href="LICENSE">LICENSE</a> (GPL-3.0)</li></ul>'
            "<p>Includes data from <a href=\"https://github.com/hagezi/dns-blocklists\">HaGeZi DNS Blocklists</a>, "
            "licensed under GPL-3.0. These lists are modified (merged, normalized, deduplicated). "
            'Source: <a href="https://github.com/xtv-llc/noads-lists">github.com/xtv-llc/noads-lists</a>.</p>'
            "</body></html>\n" % (stamp, links)
        )
    with open(os.path.join(HERE, "LICENSE"), "rb") as src, open(os.path.join(DIST, "LICENSE"), "wb") as dst:
        dst.write(src.read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
