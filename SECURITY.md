# Security policy

## Reporting a vulnerability

Please report security issues through
[private vulnerability reporting](https://github.com/Wh1teHatUn1c0rn/SubSnipe/security/advisories/new)
rather than a public issue, and allow time for a fix before discussing it in the open.

Include the version (`subsnipe --version`), what you ran, and what happened.

## What counts

- A crafted DNS answer, certificate log entry or web page that makes SubSnipe run code, write a file other than its output, or hang.
- Certificate verification skipped anywhere other than the takeover probe, for example on crt.sh, Cert Spotter, DNS-over-HTTPS or the fingerprint update. The probe is a plain GET that sends no credentials, and abandoned services often present the wrong certificate, so it retries without verification by design.
- `--update-fingerprints` loading data from anywhere other than the can-i-take-over-xyz list over HTTPS.

## What does not

- Querying certificate logs, resolvers and the discovered hosts is what SubSnipe is for.
- The fake DNS and HTTP servers in `tests/` are fixtures.

Only use this on systems you own or are authorized to test.

## Supported versions

The latest release is supported. Fixes go to `main` and into the next release; older versions are not patched.
