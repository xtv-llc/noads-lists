# noads-lists

Merged DNS blocklists for the Android ad blocker "NoAds", rebuilt daily and published with GitHub Pages. This repository contains only the list builder and its configuration, no app code.

Includes data from [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists), licensed under GPL-3.0.

## Sources

| Category | Source |
|---|---|
| `ads` | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt |
| `trackers` | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt |
| `threats` | https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt |

## Changes made to the source lists

1. Comment and blank lines are skipped; entries are trimmed, lowercased (ASCII), and a trailing dot is removed.
2. Internationalized names are converted to Punycode; invalid entries are dropped (labels longer than 63 characters, names longer than 253 characters, fewer than 2 labels).
3. Duplicates are removed.
4. A domain is removed when one of its parent domains (2 or more labels) is already in the same list, since the parent covers it.
5. Domains in `allowlist.txt`, and their subdomains, are removed.
6. Each list is additionally converted to a binary file of 64-bit FNV-1a hashes (format below).

## Published files

Base URL: https://xtv-llc.github.io/noads-lists/

- `manifest.json` (version, generation time, per-list count, SHA-256 of the `.bin`, source URL)
- `ads.txt`, `trackers.txt`, `threats.txt` (plain text, one domain per line)
- `ads.bin`, `trackers.bin`, `threats.bin` (binary)

The plain-text lists are the preferred form for making modifications. The `.bin` files are derived from them.

Binary format: magic `NOADSBL1` (8 bytes), uint32 big-endian count, then count unsigned 64-bit big-endian hashes, sorted ascending and unique. The hash is 64-bit FNV-1a (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`) over the UTF-8 bytes of the normalized domain. See `hash_vectors.txt` for test vectors.

## Build

```
python3 -m unittest
python3 build.py     # writes dist/
```

Python 3 standard library only. A build is aborted, and nothing is published, if any list has fewer than 1000 entries or shrank by 30% or more compared to the currently published manifest.

## License

This repository and the generated lists are licensed under the GNU General Public License v3.0 (see `LICENSE`), as derivative works of HaGeZi DNS Blocklists. No additional restrictions are imposed beyond the GPL-3.0.
