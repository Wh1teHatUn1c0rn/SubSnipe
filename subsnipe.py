#!/usr/bin/env python3
"""SubSnipe: finds subdomains that can be taken over.

1. Discovers subdomains passively from certificate transparency logs
   (crt.sh and Cert Spotter), from a wordlist, or from a file you supply.
2. Resolves each one over DNS-over-HTTPS (Cloudflare or Google), keeping the
   full CNAME chain and noticing when it ends in a name that does not exist.
3. Probes HTTP and HTTPS and matches the CNAME targets and error pages against
   fingerprints of services where an abandoned name can be claimed by anyone.

Standard library only. Only assess domains you own or are authorized to test.
"""
import argparse
import json
import os
import random
import re
import ssl
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

__version__ = "1.0.0"

HERE = os.path.dirname(os.path.abspath(__file__))
FINGERPRINTS = os.path.join(HERE, "fingerprints.json")
DEFAULT_WORDLIST = os.path.join(HERE, "wordlists", "subdomains-top.txt")
RESOLVERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query?name={name}&type={type}",
    "google": "https://dns.google/resolve?name={name}&type={type}",
}
DNS_STATUS = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
UA = f"SubSnipe/{__version__} (+https://github.com/Wh1teHatUn1c0rn/SubSnipe)"


# ---------------------------------------------------------------- HTTP helpers

def fetch(url, headers=None, timeout=20, retries=2):
    """GET a URL and return the body as text; retries transient failures."""
    last = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, headers=dict({"User-Agent": UA}, **(headers or {})))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            last = e
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{url.split('?')[0]}: {last}")


# ---------------------------------------------------------------- discovery

def clean_names(names, domain, wildcards=None):
    """Lower-case, strip '*.' and keep only names inside the domain. Wildcards seen are added to `wildcards`."""
    out = set()
    for raw in names:
        for name in str(raw).lower().split():
            name = name.strip().rstrip(".")
            if name.startswith("*.") and wildcards is not None:
                wildcards.add(name)
            name = name.lstrip("*.")
            if name == domain or name.endswith("." + domain):
                if re.fullmatch(r"[a-z0-9._-]+", name):
                    out.add(name)
    return out


def page_signature(page):
    """What a page looks like, ignoring request IDs and timestamps that change on every hit."""
    if not page:
        return None
    body = re.sub(r"[0-9a-f]{6,}|\d+", "", page.get("body", "").lower())[:4000]
    return {"status": page.get("status"), "title": page.get("title", ""), "body": body}


def same_page(sig, page):
    other = page_signature(page)
    return bool(sig and other) and sig["status"] == other["status"] and sig["title"] == other["title"] \
        and abs(len(sig["body"]) - len(other["body"])) <= max(32, len(sig["body"]) // 10)


def wildcard_signature(resolver, domain, probe=None, samples=3):
    """Resolve a few random names. If they answer, the domain has wildcard DNS: return the
    addresses and targets seen (load balancers rotate them) and what the catch-all page looks like."""
    targets, page = set(), None
    for _ in range(samples):
        label = "subsnipe-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
        record = resolver.resolve(f"{label}.{domain}")
        targets |= set(record["addresses"]) | set(record["cnames"])
        if probe and page is None and targets:
            page = probe(f"{label}.{domain}")
    if not targets:
        return None
    return {"targets": targets, "page": page_signature(page)}


def from_crtsh(domain, fetcher=fetch, wildcards=None):
    data = json.loads(fetcher(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout=60))
    return clean_names((row.get("name_value", "") for row in data), domain, wildcards)


def from_certspotter(domain, fetcher=fetch, wildcards=None):
    url = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
           "&include_subdomains=true&expand=dns_names")
    data = json.loads(fetcher(url))
    return clean_names((n for row in data for n in row.get("dns_names", [])), domain, wildcards)


SOURCES = {"crtsh": from_crtsh, "certspotter": from_certspotter}


# ---------------------------------------------------------------- DNS

class Resolver:
    def __init__(self, provider="cloudflare", fetcher=fetch):
        self.url = RESOLVERS[provider]
        self.fetcher = fetcher

    def query(self, name, rtype="A"):
        """Return (status, [(type, data)]) from a DNS-over-HTTPS JSON answer."""
        text = self.fetcher(self.url.format(name=urllib.parse.quote(name), type=rtype),
                            headers={"Accept": "application/dns-json"}, timeout=10)
        data = json.loads(text)
        answers = [(a.get("type"), a.get("data", "").rstrip(".")) for a in data.get("Answer", []) or []]
        return DNS_STATUS.get(data.get("Status"), str(data.get("Status"))), answers

    def resolve(self, name):
        """Full picture of a name: CNAME chain, addresses, and whether the chain dangles."""
        status, answers = self.query(name, "A")
        cnames = [d.lower() for t, d in answers if t == 5]
        addresses = [d for t, d in answers if t == 1]
        if status == "NOERROR" and not addresses:
            s6, a6 = self.query(name, "AAAA")
            addresses += [d for t, d in a6 if t == 28]
            cnames += [d.lower() for t, d in a6 if t == 5 and d.lower() not in cnames]
        return {"name": name, "status": status, "cnames": cnames, "addresses": addresses,
                "dangling": status == "NXDOMAIN" and bool(cnames)}


# ---------------------------------------------------------------- HTTP probe

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def http_probe(name, timeout=8):
    """Try HTTPS then HTTP; return status, title, server and up to 200 KB of body."""
    verified = ssl.create_default_context()
    # Abandoned services often present the wrong certificate; reading their error page
    # (no credentials, nothing sent but a GET) is the whole point of the probe.
    unverified = ssl._create_unverified_context()
    attempts = [("https", verified), ("https", unverified), ("http", None)]
    i = 0
    while i < len(attempts):
        scheme, context = attempts[i]
        req = urllib.request.Request(f"{scheme}://{name}/", headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=context) as resp:
                status, body, server = resp.status, resp.read(200_000), resp.headers.get("Server", "")
        except urllib.error.HTTPError as e:
            status, body, server = e.code, e.read(200_000) or b"", e.headers.get("Server", "")
        except (urllib.error.URLError, OSError, ValueError) as e:
            reason = getattr(e, "reason", e)
            if context is verified and isinstance(reason, ssl.SSLError):
                i += 1                      # certificate problem: retry HTTPS without verification
            else:
                i = 2 if scheme == "https" else 3   # no HTTPS answer: fall back to HTTP, then give up
            continue
        text = body.decode("utf-8", errors="replace")
        title = TITLE_RE.search(text)
        return {"url": f"{scheme}://{name}/", "status": status, "server": server,
                "title": re.sub(r"\s+", " ", title.group(1)).strip()[:100] if title else "",
                "body": text, "tls_verified": context is verified}
    return None


# ---------------------------------------------------------------- fingerprints

def load_fingerprints(path=FINGERPRINTS):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def cname_matches(cnames, patterns):
    return any(p in c or c.endswith(p.lstrip(".")) for c in cnames for p in patterns)


def assess(record, http, fingerprints):
    """Return a finding dict, or None when nothing points to a takeover."""
    cnames = record["cnames"]
    body = (http or {}).get("body", "")
    for fp in fingerprints:
        if not cname_matches(cnames, fp["cname"]):
            continue
        if fp.get("nxdomain") and record["dangling"]:
            return {"service": fp["service"], "status": fp["status"],
                    "evidence": f"CNAME to {cnames[-1]}, which does not exist (NXDOMAIN)"}
        strings = fp.get("fingerprint", [])
        hit = all(s in body for s in strings) if fp.get("fingerprint_all") else any(s in body for s in strings)
        if strings and hit:
            matched = next(s for s in strings if s in body)
            return {"service": fp["service"], "status": fp["status"],
                    "evidence": f"CNAME to {cnames[-1]} and the page says: {matched!r}"}
    if record["dangling"]:
        return {"service": "unknown", "status": "dangling CNAME",
                "evidence": f"CNAME to {cnames[-1]}, which does not exist (NXDOMAIN). Check who can register it."}
    return None


# ---------------------------------------------------------------- run

def scan(names, resolver, fingerprints, threads=20, probe_http=True, http=http_probe, guessed=(), wildcard=None):
    """Resolve, probe and assess every name. Guessed names that only hit wildcard DNS are dropped."""
    def one(name):
        try:
            record = resolver.resolve(name)
        except (RuntimeError, ValueError) as e:
            return {"name": name, "status": "ERROR", "cnames": [], "addresses": [], "dangling": False,
                    "error": str(e), "http": None, "finding": None}
        if name in guessed and not (record["addresses"] or record["cnames"] or record["dangling"]):
            return None                     # a guess that does not exist
        page = http(name) if probe_http and (record["addresses"] or record["cnames"]) else None
        if name in guessed and wildcard and (set(record["addresses"]) | set(record["cnames"])) & wildcard["targets"]:
            # same servers as the wildcard: only a real host if it serves something else
            if not wildcard["page"] or same_page(wildcard["page"], page):
                return None
        record["http"] = {k: v for k, v in page.items() if k != "body"} if page else None
        record["finding"] = assess(record, page, fingerprints)
        return record

    with ThreadPoolExecutor(max_workers=threads) as pool:
        return sorted((r for r in pool.map(one, sorted(names)) if r), key=lambda r: r["name"])


def print_report(records):
    live = [r for r in records if r["addresses"] or r["cnames"]]
    print(f"\n{'SUBDOMAIN':<42} {'DNS':<9} {'HTTP':<5} TARGET / TITLE")
    for r in live:
        target = r["cnames"][-1] if r["cnames"] else ", ".join(r["addresses"][:2])
        http = r.get("http") or {}
        extra = f" | {http.get('title')}" if http.get("title") else ""
        print(f"{r['name']:<42} {r['status']:<9} {str(http.get('status', '-')):<5} {target}{extra}")
    findings = [r for r in records if r.get("finding")]
    print(f"\n[*] {len(records)} names checked, {len(live)} resolve, {len(findings)} possible takeover(s)")
    for r in findings:
        f = r["finding"]
        print(f"  [{f['status'].upper()}] {r['name']} -> {f['service']}: {f['evidence']}")
    if findings:
        print("[*] Confirm before reporting: claim the resource only on assets you are authorized to test.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="subsnipe", description="Find subdomains that can be taken over. "
                                     "Only assess domains you are authorized to test.")
    parser.add_argument("--version", action="version", version=f"SubSnipe {__version__}")
    parser.add_argument("domain", help="apex domain, e.g. example.com")
    parser.add_argument("--sources", default="crtsh,certspotter", help="passive sources, comma-separated (default: %(default)s); 'none' to skip")
    parser.add_argument("-b", "--brute", action="store_true", help="also guess common names from the bundled wordlist")
    parser.add_argument("-w", "--wordlist", help="also guess WORD.domain for every word in this file")
    parser.add_argument("-i", "--input", help="file of subdomains to check (one per line), added to the discovered ones")
    parser.add_argument("--resolver", choices=sorted(RESOLVERS), default="cloudflare", help="DNS-over-HTTPS resolver")
    parser.add_argument("-t", "--threads", type=int, default=20)
    parser.add_argument("--no-http", action="store_true", help="DNS checks only")
    parser.add_argument("-o", "--output", help="write all results as JSON")
    args = parser.parse_args(argv)

    domain = args.domain.lower().strip().rstrip(".")
    names, wildcards = {domain}, set()
    for source in [s.strip() for s in args.sources.split(",") if s.strip() and s.strip() != "none"]:
        if source not in SOURCES:
            parser.error(f"unknown source {source!r}; choose from {', '.join(SOURCES)}")
        try:
            found = SOURCES[source](domain, wildcards=wildcards)
            print(f"[*] {source}: {len(found)} names")
            names |= found
        except (RuntimeError, ValueError) as e:
            print(f"[!] {source} failed: {e}")
    if wildcards and not (args.brute or args.wordlist):
        print(f"[*] Certificates include {', '.join(sorted(wildcards))}: names behind a wildcard never appear "
              "in CT logs. Add --brute to guess common ones.")

    guessed = set()
    for path in ([DEFAULT_WORDLIST] if args.brute else []) + ([args.wordlist] if args.wordlist else []):
        with open(path, encoding="utf-8") as fh:
            guessed |= clean_names((f"{w.strip()}.{domain}" for w in fh if w.strip() and not w.startswith("#")), domain)
    guessed -= names
    if args.input:
        with open(args.input, encoding="utf-8") as fh:
            names |= clean_names(fh.read().split(), domain)

    resolver = Resolver(args.resolver)
    wildcard = None
    if guessed:
        wildcard = wildcard_signature(resolver, domain, None if args.no_http else http_probe)
        if wildcard:
            page = wildcard["page"]
            seen = f", serving HTTP {page['status']}" if page else ""
            print(f"[*] Wildcard DNS: random names resolve to {', '.join(sorted(wildcard['targets']))}{seen}. "
                  "Guesses that only reach the catch-all are dropped.")
    print(f"[*] Checking {len(names | guessed)} names via {args.resolver} DNS-over-HTTPS "
          f"({len(guessed)} guessed)")
    records = scan(names | guessed, resolver, load_fingerprints(), args.threads, not args.no_http,
                   guessed=guessed, wildcard=wildcard)
    print_report(records)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2)
        print(f"[*] Saved to {args.output}")
    return 1 if any(r.get("finding") for r in records) else 0


if __name__ == "__main__":
    sys.exit(main())
