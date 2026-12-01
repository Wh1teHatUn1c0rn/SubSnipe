# SubSnipe

Finds subdomains that can be taken over: DNS names still pointing at a cloud service or SaaS
that the owner abandoned, which anyone could claim. One Python file, standard library only.

Only assess domains you own or are authorized to test.

## How it works

1. **Discover:** subdomains are read passively from certificate transparency logs (crt.sh and Cert Spotter). Add `--brute` to also guess about 130 common names, or `-w` for your own wordlist. Names behind a wildcard certificate never show up in CT logs, and SubSnipe tells you when that is the case.
2. **Resolve:** every name is resolved over DNS-over-HTTPS (Cloudflare or Google), keeping the full CNAME chain. It notices when a CNAME points at a name that no longer exists (NXDOMAIN).
3. **Filter wildcards:** it samples random names to detect wildcard DNS, including load balancers that rotate their addresses. Guesses that only reach the catch-all page are dropped.
4. **Probe:** it fetches HTTPS (falling back to HTTP), records the status, title and server, and keeps the page for fingerprinting.
5. **Match:** CNAME targets and error pages are compared with `fingerprints.json`: 27 services, each marked `vulnerable` or `edge case`. Examples include S3, Azure, GitHub Pages, Heroku, Shopify, Fastly, Pantheon, Ghost and ReadMe.io. Any other CNAME that dangles is reported as `dangling CNAME` for you to check by hand.

The fingerprints follow the community research in [can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz). Providers change their behaviour, so confirm every finding before reporting it, and only claim resources on assets you are authorized to test.

## Usage

```bash
# passive discovery only
python3 subsnipe.py example.com

# add the bundled wordlist and save everything as JSON
python3 subsnipe.py example.com --brute -o example.json

# your own list of names, DNS checks only, Google's resolver
python3 subsnipe.py example.com --sources none -i subdomains.txt --no-http --resolver google
```

The exit code is 1 when a possible takeover is found.

Real output, against the domain of this tool's author:

```text
[*] crtsh: 1 names
[*] certspotter: 1 names
[*] Wildcard DNS: random names resolve to 216.198.79.65, 64.29.17.1, 64.29.17.65, serving HTTP 404. Guesses that only reach the catch-all are dropped.
[*] Checking 130 names via cloudflare DNS-over-HTTPS (129 guessed)

SUBDOMAIN                                  DNS       HTTP  TARGET / TITLE
offsecvukmarkovic.com                      NOERROR   200   216.198.79.65, 64.29.17.1 | Vuk Markovic | Offensive Unicorn Crew
www.offsecvukmarkovic.com                  NOERROR   200   64.29.17.65, 216.198.79.1 | Vuk Markovic | Offensive Unicorn Crew

[*] 2 names checked, 2 resolve, 0 possible takeover(s)
```

Without the wildcard filter, all 129 guesses would have "resolved".

## Adding fingerprints

Each entry in `fingerprints.json` has:
- the service name
- CNAME substrings that identify it
- page strings that prove the resource is unclaimed, or `"nxdomain": true` when the dangling CNAME alone proves it
- a status of `vulnerable` or `edge case`

## Tests

```bash
pip install pytest
pytest
```

The suite runs offline against a fake DNS-over-HTTPS world and fake pages. It covers CNAME chains, NXDOMAIN detection, the S3, Azure and GitHub Pages fingerprints, live services that must not be flagged, CT parsing, and wildcard filtering with rotating addresses. GitHub Actions runs it on Python 3.10 to 3.14.

## License

MIT, see [LICENSE](LICENSE).
