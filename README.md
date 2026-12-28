# noads-lists

Merged DNS blocklists for the Android apps "NoAds" (ad blocker: `ads`, `trackers`, `threats`) and "NoAdult" (adult content blocker: `adult`, `doh`), rebuilt weekly and published with GitHub Pages. This repository contains only the list builder and its configuration, no app code.

The ads list is derived from the [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) (GPL-3.0). The trackers, threats, adult and doh lists are derived from [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) (GPL-3.0). See `NOTICE.txt` (also published) for the full attribution.

## Sources

| Category | Source | Format |
|---|---|---|
| `ads` | https://raw.githubusercontent.com/AdguardTeam/AdGuardSDNSFilter/gh-pages/Filters/filter.txt (AdGuard DNS filter) | AdGuard/Adblock syntax |
| `trackers` | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt (HaGeZi) | domains |
| `threats` | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt (HaGeZi) | domains |
| `adult` | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt (HaGeZi) | domains |
| `doh` (encrypted DNS servers) | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/doh-onlydomains.txt (HaGeZi) | domains |

### Upstream lists of the AdGuard DNS filter

The AdGuard DNS filter is compiled by AdGuard from the following lists (per its `configuration.json`):

| Upstream | URL | License |
|---|---|---|
| AdGuard filters (Base, Mobile Ads, Tracking Protection, regional filters) | https://github.com/AdguardTeam/AdguardFilters | GPL-3.0 |
| EasyList, EasyPrivacy, EasyList China / Dutch / Germany / Hebrew / Italy, EasyList adult | https://github.com/easylist | GPL-3.0 or CC BY-SA 3.0 (dual) |
| ABPindo | https://github.com/ABPindo/indonesianadblockrules | GPL-3.0 / CC BY-SA 3.0 |
| AdBlockID | https://github.com/realodix/AdBlockID | GPL-3.0 |
| filterslists-KO | https://github.com/FilteringDev/filterslists-KO | GPL-3.0 |
| Frellwits Swedish Filter | https://github.com/lassekongo83/Frellwits-filter-lists | GPL-3.0 |
| hostsVN | https://github.com/bigdargon/hostsVN | MIT |
| hufilter | https://github.com/hufilter/hufilter | CC BY 4.0 |
| PersianBlocker | https://github.com/PersianBlocker/PersianBlocker | AGPL-3.0 |

Attribution: "The EasyList authors (https://easylist.to/)" are credited as the source of the EasyList material. hufilter material is credited to the hufilter authors (CC BY 4.0). PersianBlocker is AGPL-3.0; its rules are redistributed in source form (this repository is public) under the same terms.

## Changes made to the source lists

0. `ads` only (AdGuard syntax): only `||domain^` rules are used, optionally with the modifiers `third-party`, `3p` or `important` (treated as plain domain blocks). Rules with any other modifier (`$client`, `$dnstype`, `$denyallow`, `$badfilter`, `$ctag`, `$dnsrewrite`, ...), wildcards, regular expressions, paths or hosts-style entries are skipped. Exception rules (`@@||domain^` or `@@||domain^|`, same modifier rule) remove that domain and its subdomains from the list; an exception below a still-blocked parent domain is published as the separate allow list `ads.allow.txt` / `ads.allow.bin`, which the app applies before the block list.
1. Comment and blank lines are skipped; entries are trimmed, lowercased (ASCII), and a trailing dot is removed.
2. Internationalized names are converted to Punycode; invalid entries are dropped (labels longer than 63 characters, names longer than 253 characters, fewer than 2 labels, IP addresses).
3. Duplicates are removed.
4. A domain is removed when one of its parent domains (2 or more labels) is already in the same list, since the parent covers it.
5. `adult` and `doh` only: the entries under `remove` in `sources.json` are dropped (exact match) and those under `add` are put in.
6. Domains in `allowlist.txt`, and their subdomains, are removed.
7. Each list is additionally converted to a binary file of 64-bit FNV-1a hashes (format below).

## Published files

Base URL: https://xtv-llc.github.io/noads-lists/

- `manifest.json` (version, generation time, per-list count, SHA-256 of the `.bin`, source URL)
- `ads.txt`, `trackers.txt`, `threats.txt`, `adult.txt`, `doh.txt` (plain text, one domain per line)
- `ads.allow.txt`, `ads.allow.bin` (exceptions of the AdGuard DNS filter that sit below a blocked parent; listed in the manifest as `allow_bin`, `allow_sha256`, `allow_count`)
- `NOTICE.txt` (sources and attribution)
- `ads.bin`, `trackers.bin`, `threats.bin`, `adult.bin`, `doh.bin` (binary)

The plain-text lists are the preferred form for making modifications. The `.bin` files are derived from them.

Binary format: magic `NOADSBL1` (8 bytes), uint32 big-endian count, then count unsigned 64-bit big-endian hashes, sorted ascending and unique. The hash is 64-bit FNV-1a (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`) over the UTF-8 bytes of the normalized domain. See `hash_vectors.txt` for test vectors.

## Build

```
python3 -m unittest
python3 build.py     # writes dist/
```

Python 3 standard library only. A build is aborted, and nothing is published, if any list has fewer than 1000 entries or shrank by 30% or more compared to the currently published manifest.

## License

This repository and the generated lists are licensed under the GNU General Public License v3.0 (see `LICENSE`), as derivative works of the AdGuard DNS filter (and its upstream lists) and HaGeZi DNS Blocklists. No additional restrictions are imposed beyond the GPL-3.0.
