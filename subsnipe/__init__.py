#!/usr/bin/env python3
"""SubSnipe: finds subdomains that can be taken over.

1. Discovers subdomains passively from certificate transparency logs
   (crt.sh and Cert Spotter), from a wordlist, or from a file you supply.
2. Resolves each one over DNS-over-HTTPS (Cloudflare or Google), keeping the
   full CNAME chain and noticing when it ends in a name that does not exist.
3. Probes HTTP and HTTPS and matches the CNAME targets and error pages against
   fingerprints of services where an abandoned name can be claimed by anyone:
   a curated list plus the community list from can-i-take-over-xyz.
4. For names that fail to resolve, asks the parent zone's nameservers directly
   whether the name is delegated to nameservers that no longer serve it
   (dangling NS delegation), the takeover that hands over a whole zone.

Standard library only. Only assess domains you own or are authorized to test.
"""
import argparse
import datetime
import html
import json
import os
import random
import re
import socket
import ssl
import string
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

__version__ = "1.1.0"

HERE = os.path.dirname(os.path.abspath(__file__))
FINGERPRINTS = os.path.join(HERE, "fingerprints.json")
BUNDLED_COMMUNITY = os.path.join(HERE, "fingerprints-community.json")


def user_data_dir():
    """Where --update-fingerprints saves, so updates survive upgrades and need no write access to the install."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
    elif sys.platform == "darwin":
        base = os.path.join(os.path.expanduser("~"), "Library", "Application Support")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "subsnipe")


UPDATED_COMMUNITY = os.path.join(user_data_dir(), "fingerprints-community.json")


def community_path():
    """A downloaded update wins over the copy shipped with the package."""
    return UPDATED_COMMUNITY if os.path.exists(UPDATED_COMMUNITY) else BUNDLED_COMMUNITY
COMMUNITY_URL = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json"
DEFAULT_WORDLIST = os.path.join(HERE, "wordlists", "subdomains-top.txt")
RESOLVERS = {
    "cloudflare": "https://cloudflare-dns.com/dns-query?name={name}&type={type}",
    "google": "https://dns.google/resolve?name={name}&type={type}",
}
DNS_STATUS = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
UA = f"SubSnipe/{__version__} (+https://github.com/Wh1teHatUn1c0rn/SubSnipe)"

# nameserver name fragments -> provider, used to explain dangling delegations
DNS_PROVIDERS = [
    ("awsdns-", "AWS Route 53"), ("azure-dns.", "Azure DNS"), ("googledomains.com", "Google Cloud DNS"),
    ("digitalocean.com", "DigitalOcean"), ("linode.com", "Linode"), ("he.net", "Hurricane Electric"),
    ("nsone.net", "NS1"), ("dnsimple", "DNSimple"), ("cloudflare.com", "Cloudflare"),
    ("vercel-dns.com", "Vercel"), ("netlify", "Netlify"), ("dnsmadeeasy.com", "DNS Made Easy"),
    ("ultradns", "UltraDNS"), ("domaincontrol.com", "GoDaddy"), ("registrar-servers.com", "Namecheap"),
]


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


def from_crtsh(domain, fetcher=fetch, wildcards=None):
    data = json.loads(fetcher(f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout=60))
    return clean_names((row.get("name_value", "") for row in data), domain, wildcards)


def from_certspotter(domain, fetcher=fetch, wildcards=None):
    url = (f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}"
           "&include_subdomains=true&expand=dns_names")
    data = json.loads(fetcher(url))
    return clean_names((n for row in data for n in row.get("dns_names", [])), domain, wildcards)


SOURCES = {"crtsh": from_crtsh, "certspotter": from_certspotter}


# ---------------------------------------------------------------- DNS over HTTPS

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

    def first_ipv4(self, host):
        status, answers = self.query(host, "A")
        return status, next((d for t, d in answers if t == 1), None)


# ---------------------------------------------------------------- plain DNS over UDP
# DNS-over-HTTPS only gives a recursive resolver's view. To see a delegation that
# no longer works, SubSnipe has to ask the authoritative servers themselves.

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "AAAA": 28}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def encode_name(name):
    labels = [label for label in name.rstrip(".").split(".") if label]
    return b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\x00"


def decode_name(msg, offset):
    """Read a possibly compressed name; return (name, offset just past it)."""
    labels, end, hops = [], None, 0
    while True:
        length = msg[offset]
        if length & 0xC0 == 0xC0:                      # compression pointer
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | msg[offset + 1]
            hops += 1
            if hops > 50:
                raise ValueError("DNS name compression loop")
            continue
        offset += 1
        if length == 0:
            break
        labels.append(msg[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels).lower(), (end if end is not None else offset)


def parse_message(msg):
    _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    offset = 12
    for _ in range(qd):
        _, offset = decode_name(msg, offset)
        offset += 4
    sections = []
    for count in (an, ns, ar):
        records = []
        for _ in range(count):
            owner, offset = decode_name(msg, offset)
            rtype, _, _, rdlen = struct.unpack(">HHIH", msg[offset:offset + 10])
            offset += 10
            if rtype in (2, 5):
                value = decode_name(msg, offset)[0]
            elif rtype == 1 and rdlen == 4:
                value = socket.inet_ntoa(msg[offset:offset + 4])
            else:
                value = msg[offset:offset + rdlen]
            records.append((owner, rtype, value))
            offset += rdlen
        sections.append(records)
    return {"rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "aa": bool(flags & 0x0400),
            "answer": sections[0], "authority": sections[1], "additional": sections[2]}


def dns_query(server, name, qtype, port=53, timeout=3.0):
    """One non-recursive query straight to `server`. Returns the parsed reply, or None on silence."""
    qid = random.randint(0, 0xFFFF)
    packet = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + encode_name(name) + struct.pack(">HH", QTYPES[qtype], 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        for _ in range(2):
            try:
                sock.sendto(packet, (server, port))
                while True:
                    data, _ = sock.recvfrom(4096)
                    if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == qid:
                        return parse_message(data)
            except (socket.timeout, OSError):
                continue
    return None


def provider_of(nameservers):
    for ns in nameservers:
        for fragment, provider in DNS_PROVIDERS:
            if fragment in ns:
                return provider
    return None


def find_parent_zone(resolver, name):
    """The closest enclosing zone that resolves (it has an SOA of its own)."""
    labels = name.split(".")
    for i in range(1, len(labels)):
        parent = ".".join(labels[i:])
        status, answers = resolver.query(parent, "SOA")
        if status == "NOERROR" and any(t == 6 for t, _ in answers):
            return parent
    return None


def check_delegation(name, resolver, port=53):
    """Ask the parent zone whether `name` is delegated, then ask each delegated
    nameserver whether it still serves the zone."""
    parent = find_parent_zone(resolver, name)
    if not parent:
        return None
    _, ns_answers = resolver.query(parent, "NS")
    referral = None
    for parent_ns in [d.lower() for t, d in ns_answers if t == 2][:4]:
        _, ip = resolver.first_ipv4(parent_ns)
        if ip:
            referral = dns_query(ip, name, "NS", port=port)
            if referral:
                break
    if referral is None:
        return {"checked": False, "reason": f"the {parent} nameservers did not answer over UDP port 53"}
    delegated = sorted({v for owner, t, v in referral["answer"] + referral["authority"] if t == 2 and owner == name})
    if not delegated:
        return None                         # not a delegation point: the failure is something else
    servers = {}
    for ns in delegated:
        status, ip = resolver.first_ipv4(ns)
        if status == "NXDOMAIN":
            servers[ns] = "nameserver name does not exist"
            continue
        if not ip:
            servers[ns] = "nameserver has no address"
            continue
        reply = dns_query(ip, name, "SOA", port=port)
        if reply is None:
            servers[ns] = "no answer"
        elif reply["rcode"] != "NOERROR":
            servers[ns] = reply["rcode"]
        elif not reply["aa"] or not any(t == 6 and owner == name for owner, t, _ in reply["answer"]):
            servers[ns] = "not authoritative for the zone"
        else:
            servers[ns] = "ok"
    return {"checked": True, "parent": parent, "nameservers": servers}


def assess_delegation(name, delegation):
    if not delegation or not delegation.get("checked"):
        return None
    servers = delegation["nameservers"]
    missing = [ns for ns, state in servers.items() if state == "nameserver name does not exist"]
    if missing:
        return {"service": "NS delegation", "status": "vulnerable", "source": "subsnipe",
                "evidence": f"{name} is delegated to {', '.join(missing)}, whose domain does not exist: "
                            "whoever registers it controls the whole zone."}
    if servers and all(state != "ok" for state in servers.values()):
        provider = provider_of(servers) or "its"
        details = "; ".join(f"{ns}: {state}" for ns, state in servers.items())
        return {"service": f"NS delegation ({provider})" if provider != "its" else "NS delegation",
                "status": "dangling NS", "source": "subsnipe",
                "evidence": f"{name} is delegated to {provider} nameservers that do not serve it ({details}). "
                            "If the provider lets anyone create a zone with this name, the zone can be taken over."}
    return None


# ---------------------------------------------------------------- wildcard handling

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


def is_wildcard_answer(record, page, wildcard):
    """True when a guessed name is only the wildcard answering, not a host of its own.

    - A CNAME of its own (a first hop the wildcard never returned) is an explicit record: never
      the wildcard, even on the wildcard's servers, because a dangling one is a takeover.
    - Otherwise, when the wildcard serves a catch-all page, the page decides, whichever server
      answered: load balancers rotate through more addresses than a few probes see, so a new
      address alone proves nothing. A name that gave no page at all is kept.
    - With HTTP off there is no page, so only the wildcard's own servers count."""
    if record["cnames"] and record["cnames"][0] not in wildcard["targets"]:
        return False
    if wildcard["page"]:
        return same_page(wildcard["page"], page)
    return bool((set(record["addresses"]) | set(record["cnames"])) & wildcard["targets"])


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

def domain_matches(host, pattern):
    """Whole-label suffix match: 'github.io' matches 'x.github.io' but not 'github.io.evil.com'
    or 'notgithub.io'. Patterns starting with 're:' are regular expressions."""
    host = host.lower().rstrip(".")
    pattern = pattern.strip().lower()
    if pattern.startswith("re:"):
        return re.search(pattern[3:], host) is not None
    pattern = pattern.strip(".")
    return host == pattern or host.endswith("." + pattern)


def cname_matches(cnames, patterns):
    return any(domain_matches(c, p) for c in cnames for p in patterns)


TYPOGRAPHY = {"’": "['’]", "‘": "['‘]", "“": "[\"“]", "”": "[\"”]",
              "…": "(?:…|\\.\\.\\.)"}


def phrase_regex(phrase):
    """Escape a plain phrase; accept straight or curly quotes and '...' for an ellipsis,
    and any character where the source lost its encoding (U+FFFD)."""
    out = []
    for ch in phrase:
        if ch in TYPOGRAPHY:
            out.append(TYPOGRAPHY[ch])
        elif ch == "�":
            out.append(".{1,3}")
        else:
            out.append(re.escape(ch))
    return "".join(out)


def fingerprint_regex(text, min_phrase=0):
    """Community fingerprints are plain text, regexes, or several phrases joined by '` `'.
    Phrases shorter than min_phrase are dropped (too generic to trust). Returns None if nothing is left."""
    text = html.unescape(text.replace("&#124;", "|"))
    if ".*" in text or "\\." in text or "|" in text:
        try:
            re.compile(text)
            return text
        except re.error:
            pass
    phrases = [p.strip("` ") for p in text.split("` `") if len(p.strip("` ")) >= max(1, min_phrase)]
    return "|".join(phrase_regex(p) for p in phrases) or None


def convert_community(entries):
    """can-i-take-over-xyz JSON -> SubSnipe fingerprints, plus counts of what was left out and why."""
    kept, skipped = [], Counter()
    for e in entries:
        status = str(e.get("status", "")).lower()
        if status not in ("vulnerable", "edge case"):
            skipped["not vulnerable"] += 1
            continue
        cnames, ips = [], []
        for c in e.get("cname") or []:
            c = str(c).strip().lower()
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", c):
                ips.append(c)
            elif re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", c):
                cnames.append(c)
            else:
                skipped["unusable CNAME pattern"] += 1
        raw = str(e.get("fingerprint") or "").strip()
        entry = {"service": e.get("service", "?"), "status": status, "cname": cnames, "ips": ips,
                 "nxdomain": bool(e.get("nxdomain")) or raw == "NXDOMAIN",
                 "http_status": e.get("http_status"), "fingerprint": [], "regex": None,
                 "source": "can-i-take-over-xyz", "discussion": e.get("discussion")}
        gated = bool(cnames or ips)
        if not gated:
            # no CNAME pattern: the CNAME must at least contain the service's name (e.g. 'intercom')
            entry["name_token"] = re.sub(r"[^a-z0-9]", "", re.split(r"[\s/.]", entry["service"].lower())[0])
        if not entry["nxdomain"] and raw and not raw.startswith("HTTP_STATUS="):
            entry["regex"] = fingerprint_regex(raw, min_phrase=0 if gated else 10)
        if not gated and (entry["nxdomain"] or not entry["regex"] or len(entry["name_token"]) < 3):
            skipped["too generic without a CNAME pattern"] += 1
            continue
        if not (entry["nxdomain"] or entry["regex"] or entry["http_status"]):
            skipped["no usable fingerprint"] += 1
            continue
        kept.append(entry)
    return kept, skipped


def prepare(entry, source):
    fp = {"service": entry["service"], "status": entry["status"], "cname": entry.get("cname", []),
          "ips": entry.get("ips", []), "nxdomain": entry.get("nxdomain", False),
          "http_status": entry.get("http_status"), "source": entry.get("source", source),
          "name_token": entry.get("name_token")}
    regex = entry.get("regex") or "|".join(phrase_regex(html.unescape(s)) for s in entry.get("fingerprint", []))
    fp["compiled"] = re.compile(regex) if regex else None
    return fp


def load_fingerprints(path=FINGERPRINTS, community="auto"):
    """Curated fingerprints first (they win on overlap), then the community list if present.
    community: a file, None for curated only, or 'auto' for the update if any, else the bundled copy."""
    if community == "auto":
        community = community_path()
    with open(path, encoding="utf-8") as fh:
        fps = [prepare(e, "subsnipe") for e in json.load(fh)]
    if community and os.path.exists(community):
        with open(community, encoding="utf-8") as fh:
            fps += [prepare(e, "can-i-take-over-xyz") for e in json.load(fh)["fingerprints"]]
    return fps


def update_community(path=None, fetcher=fetch):
    """Download and convert the community list; returns (entries upstream, kept, skipped counts)."""
    path = path or UPDATED_COMMUNITY
    entries = json.loads(fetcher(COMMUNITY_URL, timeout=30))
    kept, skipped = convert_community(entries)
    doc = {"source": "https://github.com/EdOverflow/can-i-take-over-xyz",
           "license": "CC BY 4.0, (c) EdOverflow and the can-i-take-over-xyz contributors",
           "fetched": datetime.date.today().isoformat(), "fingerprints": kept}
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=False)
    return len(entries), kept, skipped


def match(fp, record, page):
    """Evidence string if this fingerprint fits the record, else None."""
    cnames, addresses = record["cnames"], record["addresses"]
    if fp["cname"]:
        hits = [c for c in cnames if any(domain_matches(c, p) for p in fp["cname"])]
        if not hits:
            return None
        where = f"CNAME to {hits[-1]}"
    elif fp["ips"]:
        hits = [a for a in addresses if a in fp["ips"]]
        if not hits:
            return None
        where = f"points to {hits[0]}"
    else:
        token = fp.get("name_token")
        hits = [c for c in cnames if token and token in c]
        if not hits:
            return None             # no CNAME pattern: the CNAME must name the service
        where = f"CNAME to {hits[-1]}"
    if fp["nxdomain"]:
        return f"{where}, which does not exist (NXDOMAIN)" if record["dangling"] else None
    if not page:
        return None
    if fp["http_status"] and page["status"] != fp["http_status"]:
        return None
    if fp["compiled"]:
        body = page.get("body", "")
        m = fp["compiled"].search(body) or fp["compiled"].search(html.unescape(body))
        return f"{where} and the page says: {m.group(0)[:100]!r}" if m else None
    return f"{where} and the page answers HTTP {page['status']}" if fp["http_status"] else None


def assess(record, page, fingerprints):
    """Return a finding dict, or None when nothing points to a takeover."""
    for fp in fingerprints:
        evidence = match(fp, record, page)
        if evidence:
            return {"service": fp["service"], "status": fp["status"], "evidence": evidence, "source": fp["source"]}
    if record["dangling"]:
        return {"service": "unknown", "status": "dangling CNAME", "source": "subsnipe",
                "evidence": f"CNAME to {record['cnames'][-1]}, which does not exist (NXDOMAIN). Check who can register it."}
    return None


# ---------------------------------------------------------------- run

def scan(names, resolver, fingerprints, threads=20, probe_http=True, http=http_probe, guessed=(), wildcard=None,
         check_ns=True, dns_port=53):
    """Resolve, probe and assess every name. Guessed names that only hit wildcard DNS are dropped."""
    def one(name):
        try:
            record = resolver.resolve(name)
        except (RuntimeError, ValueError) as e:
            return {"name": name, "status": "ERROR", "cnames": [], "addresses": [], "dangling": False,
                    "error": str(e), "http": None, "finding": None}
        broken = record["status"] == "SERVFAIL"
        if name in guessed and not (record["addresses"] or record["cnames"] or record["dangling"] or broken):
            return None                     # a guess that does not exist
        page = http(name) if probe_http and (record["addresses"] or record["cnames"]) else None
        if name in guessed and wildcard and is_wildcard_answer(record, page, wildcard):
            return None
        record["http"] = {k: v for k, v in page.items() if k != "body"} if page else None
        record["finding"] = assess(record, page, fingerprints)
        if broken and check_ns and not record["finding"]:
            try:
                record["delegation"] = check_delegation(name, resolver, port=dns_port)
            except (RuntimeError, ValueError, OSError) as e:
                record["delegation"] = {"checked": False, "reason": str(e)}
            record["finding"] = assess_delegation(name, record["delegation"])
        return record

    with ThreadPoolExecutor(max_workers=threads) as pool:
        return sorted((r for r in pool.map(one, sorted(names)) if r), key=lambda r: r["name"])


def print_report(records):
    live = [r for r in records if r["addresses"] or r["cnames"] or r["status"] == "SERVFAIL"]
    print(f"\n{'SUBDOMAIN':<42} {'DNS':<9} {'HTTP':<5} TARGET / TITLE")
    for r in live:
        target = r["cnames"][-1] if r["cnames"] else ", ".join(r["addresses"][:2]) or "-"
        http = r.get("http") or {}
        extra = f" | {http.get('title')}" if http.get("title") else ""
        print(f"{r['name']:<42} {r['status']:<9} {str(http.get('status', '-')):<5} {target}{extra}")
    findings = [r for r in records if r.get("finding")]
    print(f"\n[*] {len(records)} names checked, {len(live)} resolve or fail to resolve, {len(findings)} possible takeover(s)")
    for r in findings:
        f = r["finding"]
        print(f"  [{f['status'].upper()}] {r['name']} -> {f['service']}: {f['evidence']}")
    for r in records:
        d = r.get("delegation")
        if d and not d.get("checked"):
            print(f"  [note] {r['name']} fails to resolve; delegation not verified: {d.get('reason')}")
    if findings:
        print("[*] Confirm before reporting: claim the resource only on assets you are authorized to test.")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="subsnipe", description="Find subdomains that can be taken over. "
                                     "Only assess domains you are authorized to test.")
    parser.add_argument("--version", action="version", version=f"SubSnipe {__version__}")
    parser.add_argument("domain", nargs="?", help="apex domain, e.g. example.com")
    parser.add_argument("--sources", default="crtsh,certspotter", help="passive sources, comma-separated (default: %(default)s); 'none' to skip")
    parser.add_argument("-b", "--brute", action="store_true", help="also guess common names from the bundled wordlist")
    parser.add_argument("-w", "--wordlist", help="also guess WORD.domain for every word in this file")
    parser.add_argument("-i", "--input", help="file of subdomains to check (one per line), added to the discovered ones")
    parser.add_argument("--resolver", choices=sorted(RESOLVERS), default="cloudflare", help="DNS-over-HTTPS resolver")
    parser.add_argument("-t", "--threads", type=int, default=20)
    parser.add_argument("--no-http", action="store_true", help="DNS checks only")
    parser.add_argument("--no-ns", action="store_true", help="skip the NS delegation check (it queries nameservers over UDP port 53)")
    parser.add_argument("--no-community", action="store_true", help="use only the curated fingerprints")
    parser.add_argument("--update-fingerprints", action="store_true", help="download the latest can-i-take-over-xyz fingerprints, then scan if a domain is given")
    parser.add_argument("-o", "--output", help="write all results as JSON")
    args = parser.parse_args(argv)

    if args.update_fingerprints:
        try:
            total, kept, skipped = update_community()
        except (RuntimeError, ValueError) as e:
            print(f"[!] Could not update fingerprints: {e}")
            return 2
        reasons = ", ".join(f"{n} {why}" for why, n in skipped.most_common())
        print(f"[*] can-i-take-over-xyz: {total} entries, {len(kept)} kept ({reasons} left out). Saved to {UPDATED_COMMUNITY}")
        if not args.domain:
            return 0
    if not args.domain:
        parser.error("give a domain to scan")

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

    fingerprints = load_fingerprints(community=None if args.no_community else "auto")
    print(f"[*] {len(fingerprints)} fingerprints loaded")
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
    records = scan(names | guessed, resolver, fingerprints, args.threads, not args.no_http,
                   guessed=guessed, wildcard=wildcard, check_ns=not args.no_ns)
    print_report(records)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2, default=str)
        print(f"[*] Saved to {args.output}")
    return 1 if any(r.get("finding") for r in records) else 0


if __name__ == "__main__":
    sys.exit(main())
