#!/usr/bin/env python3
"""Build merged DNS blocklists (plain text + binary) from the AdGuard DNS filter and HaGeZi DNS Blocklists.

Python 3 standard library only. Output goes to dist/.
The hashing and binary format are identical to the NoAds app
(magic NOADSBL1, uint32 BE count, sorted unique unsigned int64 BE FNV-1a hashes).
"""
import datetime
import hashlib
import json
import os
import re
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
    if labels[-1].isdigit():  # IPv4 address (a TLD is never all digits)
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


ADBLOCK_RE = re.compile(r"^(@@)?\|\|([^\s^/*$|:@,]+)\^(\|)?(?:\$(\S+))?$")
ALLOWED_MODIFIERS = {"third-party", "3p", "important"}


def parse_adblock(lines):
    """Parse AdGuard/Adblock-syntax lines. Returns (blocks, exceptions).

    Accepted: ||domain^ and ||domain^$m1,m2 where every modifier is one of
    third-party, 3p, important. Same for @@|| exceptions (for exceptions a
    trailing end anchor, @@||domain^|, is also accepted: AdGuard uses it for
    ~190 DNS exceptions). Everything else
    (other modifiers, wildcards, regex, paths, hosts-style) is skipped.
    """
    blocks, excepts = set(), set()
    for line in lines:
        line = line.strip()
        if not line or line.startswith("!"):
            continue
        m = ADBLOCK_RE.match(line)
        if not m:
            continue
        if m.group(3) and not m.group(1):
            continue  # ||domain^| as a block rule is not a plain domain rule
        if m.group(4) is not None and not set(m.group(4).split(",")) <= ALLOWED_MODIFIERS:
            continue
        n = normalize(m.group(2))
        if n is None:
            continue
        (excepts if m.group(1) else blocks).add(n)
    return blocks, excepts


def apply_exceptions(blocks, excepts):
    """Remove blocked domains covered (exact or suffix) by an exception.

    Returns (blocks, allow). allow holds the exceptions that are subdomains of
    a still-blocked parent; those cannot be expressed by removal and must be
    shipped as an allow list.
    """
    blocks = {d for d in blocks if not (d in excepts or has_parent(d, excepts))}
    final = {d for d in blocks if not has_parent(d, blocks)}
    allow = {e for e in excepts if has_parent(e, final)}
    # an allow entry covered by a shorter allow entry is redundant
    allow = {e for e in allow if not has_parent(e, allow)}
    return final, allow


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


def adjust(domains, spec):
    """Apply a category's own changes from sources.json: "remove" drops exactly those entries (unlike allowlist.txt,
    a listed subdomain stays blocked), "add" puts entries in."""
    if not isinstance(spec, dict):
        return domains
    return (domains - parse_lines(spec.get("remove", []))) | parse_lines(spec.get("add", []))


def load_allowlist():
    with open(os.path.join(HERE, "allowlist.txt"), encoding="utf-8") as f:
        return parse_lines(f)


def previous_manifest():
    try:
        return json.loads(fetch(PUBLISHED_MANIFEST, retries=1, timeout=20))
    except Exception:  # noqa: BLE001
        return None


HAGEZI_CREDIT = "Derived from HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists), GPL-3.0"
ADGUARD_CREDIT = ("Derived from the AdGuard DNS filter (https://github.com/AdguardTeam/AdGuardSDNSFilter), GPL-3.0, "
                  "which is compiled from the upstream lists named in NOTICE.txt")

# (name, URL, license) -- from AdGuardSDNSFilter configuration.json
ADGUARD_UPSTREAMS = [
    ("AdGuard filters (Base, Mobile Ads, Tracking Protection and the regional AdGuard filters)",
     "https://github.com/AdguardTeam/AdguardFilters", "GPL-3.0"),
    ("EasyList, EasyPrivacy, EasyList China, Dutch, Germany, Hebrew, Italy and the EasyList adult lists",
     "https://github.com/easylist", "GPL-3.0 or CC BY-SA 3.0 (dual); attribution: The EasyList authors (https://easylist.to/)"),
    ("ABPindo (Indonesian Adblock Rules)", "https://github.com/ABPindo/indonesianadblockrules", "GPL-3.0 / CC BY-SA 3.0"),
    ("AdBlockID", "https://github.com/realodix/AdBlockID", "GPL-3.0"),
    ("filterslists-KO (FilteringDev)", "https://github.com/FilteringDev/filterslists-KO", "GPL-3.0"),
    ("Frellwits Swedish Filter", "https://github.com/lassekongo83/Frellwits-filter-lists", "GPL-3.0"),
    ("hostsVN (BigDargon)", "https://github.com/bigdargon/hostsVN", "MIT (Copyright (c) 2026 BigDargon)"),
    ("hufilter", "https://github.com/hufilter/hufilter", "CC BY 4.0 (credit: hufilter authors)"),
    ("PersianBlocker", "https://github.com/PersianBlocker/PersianBlocker", "AGPL-3.0"),
]


def notice_text(sources):
    cats = {c: (v.get("format", "domains") if isinstance(v, dict) else "domains") for c, v in sources.items()}
    out = ["NoAds lists - NOTICE", "",
           "These lists are derived works, modified by https://github.com/xtv-llc/noads-lists and published under GPL-3.0",
           "(see LICENSE). No additional restrictions are imposed.", ""]
    ads = [c for c, f in cats.items() if f == "adblock"]
    other = [c for c, f in cats.items() if f != "adblock"]
    if ads:
        out += ["Category %s: AdGuard DNS filter" % ", ".join(ads),
                "  https://github.com/AdguardTeam/AdGuardSDNSFilter (GPL-3.0, maintained by AdGuard)",
                "  Modified: only plain domain rules are used, exceptions applied, normalized, deduplicated.",
                "  The AdGuard DNS filter is compiled from these upstream lists:"]
        for n, u, l in ADGUARD_UPSTREAMS:
            out.append("    - %s: %s [%s]" % (n, u, l))
        out += ["  Note: PersianBlocker is AGPL-3.0; its rules are redistributed here in source form under the same",
                "  terms (this repository is public). The EasyList authors (https://easylist.to/) are credited as",
                "  the source of the EasyList material. hufilter material is credited to the hufilter authors (CC BY 4.0).", ""]
    if other:
        out += ["Categories %s: HaGeZi DNS Blocklists" % ", ".join(other),
                "  https://github.com/hagezi/dns-blocklists (GPL-3.0)",
                "  Modified: normalized, deduplicated; entries removed or added per category are listed in sources.json.", ""]
    return "\n".join(out)


def write_list(cat, doms, header_src, stamp, sources_url, suffix=""):
    name = cat + suffix
    header = (
        "# NoAds list: %s\n"
        "# Source: %s\n"
        "# %s\n"
        "# Modified: normalized, deduplicated, subdomains covered by a parent removed, allowlist applied\n"
        "# License: GPL-3.0 (see LICENSE)\n"
        "# Generated: %s\n"
        "# Count: %d\n"
    ) % (name, sources_url, header_src, stamp, len(doms))
    with open(os.path.join(DIST, name + ".txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(header + "".join(d + "\n" for d in doms))
    data = build_bin(doms)
    with open(os.path.join(DIST, name + ".bin"), "wb") as f:
        f.write(data)
    print("%s.bin: %d bytes" % (name, len(data)))
    return data


def manifest_version(now):
    """The date as 8 digits (20261227). NoAds up to 0.9.2 reads this as a 32-bit int: a longer number made every update fail."""
    return int(now.strftime("%Y%m%d"))


def main():
    with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as f:
        sources = json.load(f)
    allow = load_allowlist()
    now = datetime.datetime.now(datetime.timezone.utc)
    prev = previous_manifest()

    results = {}
    allows = {}
    urls = {}
    fmts = {}
    for cat, spec in sources.items():
        url = spec["url"] if isinstance(spec, dict) else spec
        fmt = spec.get("format", "domains") if isinstance(spec, dict) else "domains"
        urls[cat], fmts[cat] = url, fmt
        text = fetch(url).splitlines()
        if fmt == "adblock":
            blocks, excepts = parse_adblock(text)
            blocks = {d for d in blocks if not (d in allow or has_parent(d, allow))}
            final, al = apply_exceptions(blocks, excepts)
            results[cat] = sorted(final)
            allows[cat] = sorted(al)
            print("%s: %d raw blocks, %d exceptions -> %d blocks, %d allow" % (cat, len(blocks), len(excepts), len(final), len(al)))
        else:
            raw = adjust(parse_lines(text), spec)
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
    manifest = {"version": manifest_version(now), "generated_at": stamp, "lists": {}}
    for cat, doms in results.items():
        credit = ADGUARD_CREDIT if fmts[cat] == "adblock" else HAGEZI_CREDIT
        data = write_list(cat, doms, credit, stamp, urls[cat])
        entry = {
            "bin": cat + ".bin",
            "txt": cat + ".txt",
            "count": len(doms),
            "sha256": hashlib.sha256(data).hexdigest(),
            "source": urls[cat],
        }
        if cat in allows:
            adata = write_list(cat, allows[cat], credit + " (exceptions)", stamp, urls[cat], ".allow")
            entry["allow_bin"] = cat + ".allow.bin"
            entry["allow_sha256"] = hashlib.sha256(adata).hexdigest()
            entry["allow_count"] = len(allows[cat])
        manifest["lists"][cat] = entry
    with open(os.path.join(DIST, "manifest.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    with open(os.path.join(DIST, "NOTICE.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(notice_text(sources))

    links = "".join('<li><a href="%s.txt">%s.txt</a> / <a href="%s.bin">%s.bin</a> (%d domains)</li>\n'
                    % (c, c, c, c, len(d)) for c, d in results.items())
    with open(os.path.join(DIST, "index.html"), "w", encoding="utf-8") as f:
        f.write(
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            "<title>noads-lists</title></head><body><h1>noads-lists</h1>"
            "<p>Merged DNS blocklists for NoAds and NoAdult. Updated weekly. Generated %s.</p>"
            '<ul><li><a href="manifest.json">manifest.json</a></li>\n%s'
            '<li><a href="NOTICE.txt">NOTICE.txt</a> (sources and attribution)</li>'
            '<li><a href="LICENSE">LICENSE</a> (GPL-3.0)</li></ul>'
            "<p>The ads list includes data from the <a href=\"https://github.com/AdguardTeam/AdGuardSDNSFilter\">AdGuard DNS filter</a> "
            "(GPL-3.0) and its upstream lists (EasyList authors, hufilter, PersianBlocker and others; see NOTICE.txt). "
            "Trackers and threats include data from <a href=\"https://github.com/hagezi/dns-blocklists\">HaGeZi DNS Blocklists</a> (GPL-3.0). "
            "These lists are modified (merged, normalized, deduplicated). "
            'Source: <a href="https://github.com/xtv-llc/noads-lists">github.com/xtv-llc/noads-lists</a>.</p>'
            "</body></html>\n" % (stamp, links)
        )
    with open(os.path.join(HERE, "LICENSE"), "rb") as src, open(os.path.join(DIST, "LICENSE"), "wb") as dst:
        dst.write(src.read())
    return 0


if __name__ == "__main__":
    sys.exit(main())
