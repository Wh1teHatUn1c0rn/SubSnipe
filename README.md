# SubSnipe

Finds subdomains that can be taken over: DNS records still pointing at a cloud service, SaaS or DNS
provider the owner stopped using, which anyone could now claim. Python standard library only. Only
scan domains you own or have permission to test.

![SubSnipe scanning offsecvukmarkovic.com: 130 names checked, no takeovers](docs/demo.svg)

## Install

```bash
pipx install git+https://github.com/Wh1teHatUn1c0rn/SubSnipe.git
```

Or from a clone: `python3 -m subsnipe`.

## Usage

```bash
subsnipe example.com                                   # subdomains from public certificate logs
subsnipe example.com --brute -o example.json           # plus about 130 common names, JSON out
subsnipe example.com --update-fingerprints             # refresh the fingerprints, then scan
subsnipe example.com -i subdomains.txt --no-http       # your own list, DNS checks only
```

Exit code 1 when a possible takeover is found.

## How it works

1. Finds subdomains in certificate transparency logs (crt.sh, Cert Spotter). `--brute` adds common
   names, `-w` your own wordlist.
2. Resolves each name over DNS-over-HTTPS and follows the CNAME chain.
3. Tests random names to spot wildcard DNS, so catch-all records don't look like real hosts.
4. Compares the DNS records and the HTTP responses with 76 takeover fingerprints.
5. For names that don't resolve, asks the parent zone's nameservers whether the name is delegated
   to a DNS zone that no longer exists. Whoever recreates that zone controls every record under
   it, so these are the worst findings. `--no-ns` skips this step.

Providers change how they behave, so confirm a finding by hand before you report it.

![SubSnipe architecture](docs/architecture.drawio.svg)

## Tests

```bash
pip install pytest && pytest
```

The tests run offline against a fake DNS and HTTP setup.

## License

MIT, see [LICENSE](LICENSE). `fingerprints-community.json` comes from
[can-i-take-over-xyz](https://github.com/EdOverflow/can-i-take-over-xyz) (CC BY 4.0).
