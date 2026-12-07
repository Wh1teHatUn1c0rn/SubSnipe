# SubSnipe

[![test](https://github.com/Wh1teHatUn1c0rn/SubSnipe/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/SubSnipe/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/SubSnipe)](https://github.com/Wh1teHatUn1c0rn/SubSnipe/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/SubSnipe)](LICENSE)

Finds subdomains that can be taken over — DNS names still pointing at a cloud service, SaaS or DNS
provider the owner abandoned, which anyone could claim. Python standard library only. Only assess
domains you own or are authorized to test.

![SubSnipe scanning offsecvukmarkovic.com: wildcard DNS filtered, 130 names checked, no takeovers](docs/demo.svg)

## Architecture

![SubSnipe architecture: discovery, resolution, NS delegation and fingerprint checks leading to a verdict per name](docs/architecture.drawio.svg)

The SVG carries its draw.io source, so it opens for editing in [draw.io](https://app.diagrams.net).

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/SubSnipe.git
```

Each [release](https://github.com/Wh1teHatUn1c0rn/SubSnipe/releases) carries a wheel; from a clone, `python3 -m subsnipe` works without installing.

## How it works

1. **Discover** subdomains passively from certificate transparency logs (crt.sh, Cert Spotter); `--brute` adds ~130 common names, `-w` your own wordlist.
2. **Resolve** every name over DNS-over-HTTPS, keeping the full CNAME chain and noticing NXDOMAIN targets.
3. **Filter wildcards** by sampling random names, so catch-all pages don't look like live hosts; CT names and real dangling CNAMEs are always kept.
4. **Probe** HTTPS/HTTP and **match** CNAMEs, addresses and error pages against 76 takeover fingerprints (curated + the [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) community set).
5. **Check delegations** for names that fail to resolve: it asks the parent zone's nameservers directly whether the name is delegated, and whether those nameservers still serve the zone.

**Dangling NS delegations** are the most serious case — a subdomain delegated to a DNS zone that no
longer exists (e.g. a deleted Route 53 zone), where whoever recreates the zone controls every record
under it. SubSnipe flags these as `vulnerable` or `dangling NS` and names the provider when known.
(`--no-ns` skips this; blocked UDP 53 lists names as "not verified" rather than guessing.)

Providers change behaviour — confirm every finding before reporting it.

## Usage

```bash
subsnipe example.com                                   # passive discovery
subsnipe example.com --brute -o example.json           # + bundled wordlist, JSON out
subsnipe example.com --update-fingerprints             # refresh community fingerprints, then scan
subsnipe example.com -i subdomains.txt --no-http       # your own names, DNS checks only
```

Exit code 1 when a possible takeover is found.

## Tests & releases

```bash
pip install pytest && pytest
```

48 tests run offline against a fake DNS/HTTP world (CNAME chains, wildcard rotation, fingerprints,
dangling/expired delegations). CI runs them on Python 3.10–3.14. Release provenance:
`gh attestation verify subsnipe-*.whl --repo Wh1teHatUn1c0rn/SubSnipe`.

## License

MIT, see [LICENSE](LICENSE). `fingerprints-community.json` is derived from
[can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) (CC BY 4.0).
