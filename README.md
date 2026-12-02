# SubSnipe

[![test](https://github.com/Wh1teHatUn1c0rn/SubSnipe/actions/workflows/test.yml/badge.svg)](https://github.com/Wh1teHatUn1c0rn/SubSnipe/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/Wh1teHatUn1c0rn/SubSnipe)](https://github.com/Wh1teHatUn1c0rn/SubSnipe/releases/latest)
[![python](https://img.shields.io/badge/python-3.10%E2%80%933.14-blue)](pyproject.toml)
[![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](pyproject.toml)
[![license](https://img.shields.io/github/license/Wh1teHatUn1c0rn/SubSnipe)](LICENSE)

Finds subdomains that can be taken over: DNS names still pointing at a cloud service, SaaS or DNS
provider that the owner abandoned, which anyone could claim. Python standard library only, no dependencies.

Only assess domains you own or are authorized to test.

![SubSnipe scanning offsecvukmarkovic.com: wildcard DNS filtered, 130 names checked, no takeovers](docs/demo.svg)

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/SubSnipe.git      # isolated, puts `subsnipe` on your PATH
pip install git+https://github.com/Wh1teHatUn1c0rn/SubSnipe.git       # or into the current environment
```

Without installing: `git clone https://github.com/Wh1teHatUn1c0rn/SubSnipe.git`, then `python3 -m subsnipe` from inside the folder.
Each [release](https://github.com/Wh1teHatUn1c0rn/SubSnipe/releases) also carries a wheel you can `pip install` directly.

## How it works

1. **Discover:** subdomains are read passively from certificate transparency logs (crt.sh and Cert Spotter). Add `--brute` to also guess about 130 common names, or `-w` for your own wordlist. Names behind a wildcard certificate never show up in CT logs, and SubSnipe tells you when that is the case.
2. **Resolve:** every name is resolved over DNS-over-HTTPS (Cloudflare or Google), keeping the full CNAME chain. It notices when a CNAME points at a name that no longer exists (NXDOMAIN).
3. **Filter wildcards:** it samples random names to detect wildcard DNS. Guesses that serve the catch-all page are dropped, even from addresses the samples never saw, because load balancers rotate through more addresses than a few samples reveal. A guess with a CNAME of its own is always kept: it is a real record, and a dangling one is a takeover. Names from certificate logs are never filtered.
4. **Probe:** it fetches HTTPS (falling back to HTTP), records the status, title and server, and keeps the page for fingerprinting.
5. **Match:** CNAME targets, addresses and error pages are compared with 76 fingerprints, each marked `vulnerable` or `edge case`. Any other CNAME that dangles is reported as `dangling CNAME` for you to check by hand.
6. **Check delegations:** names that fail to resolve (SERVFAIL) get one more test. SubSnipe asks the parent zone's nameservers directly, over UDP port 53, whether the name is delegated. It then asks each delegated nameserver whether it still serves the zone.

## Dangling NS delegations

A subdomain delegated to a DNS zone that no longer exists, such as a deleted Route 53 hosted zone, is the most serious kind of takeover. Whoever recreates the zone controls every record under that name. SubSnipe reports two cases:

- **`vulnerable`:** a delegated nameserver's own domain does not exist. Registering that domain gives control of the zone.
- **`dangling NS`:** none of the delegated nameservers serve the zone. They answer `REFUSED` or `SERVFAIL`, give no authoritative answer, or do not answer at all. The DNS provider is named when recognized (AWS Route 53, Azure DNS, Google Cloud DNS, DigitalOcean and others), because whether anyone can recreate the zone depends on the provider.

If UDP port 53 is blocked on your network, these names are listed as "not verified" instead of guessed at. Use `--no-ns` to skip the check.

## Fingerprints

There are two sources. The curated list is tried first and wins where both cover the same service.

- **`fingerprints.json` (curated, 27 services):** each entry is identified by its CNAME target.
- **`fingerprints-community.json`:** converted from the [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) project.
  - **Refreshing:** `--update-fingerprints` downloads the latest version into your user data folder (`%LOCALAPPDATA%\subsnipe` on Windows, `~/Library/Application Support/subsnipe` on macOS, `~/.local/share/subsnipe` on Linux). From then on it is used instead of the copy shipped with the package, and it survives upgrades.
  - **Left out:** entries the project marks "Not vulnerable", and patterns that are not usable.
  - **Entries with no CNAME pattern:** these only match when the subdomain's CNAME contains the service's name, for example `intercom` for Intercom. A familiar-looking error page on an unrelated host never counts.

**How CNAMEs are matched:** on whole labels from the end, so `github.io` matches `x.github.io` but not `github.io.evil.com` or `notgithub.io`. A pattern starting with `re:` is a regular expression, which the curated S3 entry uses to cover every S3 endpoint style.

**How phrases are matched:** they tolerate straight or curly quotes and HTML entities.

Providers change their behaviour, so confirm every finding before reporting it, and only claim resources on assets you are authorized to test.

## Usage

```bash
# passive discovery only
subsnipe example.com

# add the bundled wordlist and save everything as JSON
subsnipe example.com --brute -o example.json

# refresh the community fingerprints, then scan
subsnipe example.com --update-fingerprints

# your own list of names, DNS checks only, Google's resolver
subsnipe example.com --sources none -i subdomains.txt --no-http --resolver google
```

- **Other options:** `--no-community` uses only the curated fingerprints, and `--no-ns` skips the delegation check.
- **Exit code:** 1 when a possible takeover is found.

Real output, against the domain of this tool's author:

```text
[*] crtsh: 1 names
[*] certspotter: 1 names
[*] 76 fingerprints loaded
[*] Wildcard DNS: random names resolve to 216.198.79.1, 216.198.79.65, 64.29.17.1, 64.29.17.65, serving HTTP 404. Guesses that only reach the catch-all are dropped.
[*] Checking 130 names via cloudflare DNS-over-HTTPS (129 guessed)

SUBDOMAIN                                  DNS       HTTP  TARGET / TITLE
offsecvukmarkovic.com                      NOERROR   200   216.198.79.1, 216.198.79.65 | Vuk Markovic | Offensive Unicorn Crew
www.offsecvukmarkovic.com                  NOERROR   200   64.29.17.1, 64.29.17.65 | Vuk Markovic | Offensive Unicorn Crew

[*] 2 names checked, 2 resolve or fail to resolve, 0 possible takeover(s)
```

Without the wildcard filter, all 129 guesses would have "resolved".

## Adding fingerprints

Each entry in `fingerprints.json` has:
- the service name
- `cname` patterns: domain suffixes, or `re:` regular expressions
- `fingerprint` phrases that prove the resource is unclaimed, or `"nxdomain": true` when the dangling CNAME alone proves it
- a status of `vulnerable` or `edge case`

## Tests

```bash
pip install pytest
pytest
```

The 48 tests run offline:
- **DNS and wildcards:** a fake DNS-over-HTTPS world covers CNAME chains, NXDOMAIN detection and CT parsing. Wildcard filtering is tested with rotating addresses, a pool bigger than the samples see, and an explicit CNAME that lands on the wildcard's own servers.
- **Fingerprints:** the S3, Azure, GitHub Pages and community fingerprints are checked, including regexes, status-code-only entries, address-gated entries and entries tied to a service name. So are whole-label matching and the conversion of the community list.
- **Delegations:** a fake authoritative DNS server plays dangling, working and expired-nameserver delegations, and a delegation that cannot be reached.

GitHub Actions runs the suite on Python 3.10 to 3.14.

## Verifying a download

Release files are built by GitHub Actions, which signs a record of how each one was built.
To check that a file you downloaded came from this repository's CI, use the GitHub CLI:

```bash
gh attestation verify subsnipe-1.1.0-py3-none-any.whl --repo Wh1teHatUn1c0rn/SubSnipe
```

## License

MIT, see [LICENSE](LICENSE).

`fingerprints-community.json` is derived from [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) by EdOverflow and contributors, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). SubSnipe converts its format and leaves out entries marked not vulnerable.
