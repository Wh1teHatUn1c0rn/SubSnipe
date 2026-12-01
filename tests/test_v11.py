"""Tests for 1.1: whole-label CNAME matching, community fingerprints, NS delegation checks."""
import json
import os
import socket
import struct
import sys
import threading

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subsnipe  # noqa: E402


# ---------------------------------------------------------------- CNAME matching

@pytest.mark.parametrize("host,pattern,expected", [
    ("example-org.github.io", "github.io", True),
    ("github.io", "github.io", True),
    ("github.io.evil.com", "github.io", False),
    ("notgithub.io", "github.io", False),
    ("x.readme.io", ".readme.io", True),
])
def test_domain_matches_whole_labels(host, pattern, expected):
    assert subsnipe.domain_matches(host, pattern) is expected


S3 = None


@pytest.mark.parametrize("host,expected", [
    ("bucket.s3.amazonaws.com", True),
    ("bucket.s3.us-east-1.amazonaws.com", True),
    ("bucket.s3-website-us-east-1.amazonaws.com", True),
    ("bucket.s3-website.eu-west-1.amazonaws.com", True),
    ("bucket.s3.dualstack.eu-west-1.amazonaws.com", True),
    ("ec2-1-2-3-4.compute-1.amazonaws.com", False),
    ("mys3-websitehost.com", False),
    ("cdn.s3.example.com", False),
])
def test_s3_pattern(host, expected):
    s3 = next(f for f in subsnipe.load_fingerprints(community=None) if f["service"] == "AWS S3")
    assert subsnipe.cname_matches([host], s3["cname"]) is expected


# ---------------------------------------------------------------- community fingerprints

SAMPLE = [
    {"service": "Ngrok", "status": "Vulnerable", "cname": ["ngrok.io"], "fingerprint": "Tunnel .*.ngrok.io not found", "nxdomain": False, "http_status": None},
    {"service": "Ghost", "status": "Vulnerable", "cname": ["ghost.io"], "fingerprint": "Site unavailable\\.&#124;Failed to resolve DNS path for this host", "nxdomain": False, "http_status": None},
    {"service": "LaunchRock", "status": "Vulnerable", "cname": ["launchrock.com"], "fingerprint": "HTTP_STATUS=500", "nxdomain": False, "http_status": 500},
    {"service": "SmartJobBoard", "status": "Vulnerable", "cname": ["52.16.160.97"], "fingerprint": "This job board website is either expired or its domain name is invalid.", "nxdomain": False, "http_status": None},
    {"service": "Worksites", "status": "Vulnerable", "cname": ["worksites.net"], "fingerprint": "Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist.", "nxdomain": False, "http_status": None},
    {"service": "Intercom", "status": "Edge case", "cname": [], "fingerprint": "Uh oh. That page doesn't exist.", "nxdomain": False, "http_status": None},
    {"service": "Vercel", "status": "Edge case", "cname": ["https://nonexistent-example.vercel.com/"], "fingerprint": "DEPLOYMENT_NOT_FOUND.", "nxdomain": False, "http_status": None},
    {"service": "AWS/Load Balancer (ELB)", "status": "Not vulnerable", "cname": ["elb.amazonaws.com"], "fingerprint": "NXDOMAIN", "nxdomain": True, "http_status": None},
    {"service": "Smugsmug", "status": "Vulnerable", "cname": [], "fingerprint": "", "nxdomain": False, "http_status": None},
]


@pytest.fixture(scope="module")
def community():
    kept, skipped = subsnipe.convert_community(SAMPLE)
    return {f["service"]: subsnipe.prepare(f, "can-i-take-over-xyz") for f in kept}, kept, skipped


def test_conversion_counts(community):
    by, kept, skipped = community
    assert skipped["not vulnerable"] == 1 and skipped["unusable CNAME pattern"] == 1
    assert "Smugsmug" not in by and "AWS/Load Balancer (ELB)" not in by
    assert by["SmartJobBoard"]["ips"] == ["52.16.160.97"]
    assert by["Vercel"]["name_token"] == "vercel"          # URL pattern dropped, falls back to the name


def rec(name, cnames=(), addresses=(), status="NOERROR"):
    return {"name": name, "status": status, "cnames": list(cnames), "addresses": list(addresses),
            "dangling": status == "NXDOMAIN" and bool(cnames)}


def page(body="", status=404):
    return {"status": status, "body": body, "title": ""}


def test_regex_fingerprint(community):
    fp = community[0]["Ngrok"]
    assert subsnipe.match(fp, rec("t.example.com", ["abc.ngrok.io"]), page("Tunnel abc.ngrok.io not found"))
    assert not subsnipe.match(fp, rec("t.example.com", ["abc.ngrok.io"]), page("hello"))


def test_html_pipe_alternatives(community):
    fp = community[0]["Ghost"]
    assert subsnipe.match(fp, rec("b.example.com", ["x.ghost.io"]), page("Failed to resolve DNS path for this host"))


def test_status_only_fingerprint(community):
    fp = community[0]["LaunchRock"]
    assert subsnipe.match(fp, rec("l.example.com", ["x.launchrock.com"]), page("", 500))
    assert not subsnipe.match(fp, rec("l.example.com", ["x.launchrock.com"]), page("", 200))


def test_ip_gated_fingerprint(community):
    fp = community[0]["SmartJobBoard"]
    body = "This job board website is either expired or its domain name is invalid."
    assert subsnipe.match(fp, rec("j.example.com", addresses=["52.16.160.97"]), page(body))
    assert not subsnipe.match(fp, rec("j.example.com", addresses=["10.0.0.1"]), page(body))


def test_entities_and_curly_quotes(community):
    fp = community[0]["Worksites"]
    r = rec("w.example.com", ["x.worksites.net"])
    assert subsnipe.match(fp, r, page("Hello! Sorry, but the website you're looking for doesn't exist."))
    assert subsnipe.match(fp, r, page("Hello! Sorry, but the website you&rsquo;re looking for doesn&rsquo;t exist."))


def test_name_gated_fingerprint(community):
    fp = community[0]["Intercom"]
    body = "Uh oh. That page doesn't exist."
    assert subsnipe.match(fp, rec("h.example.com", ["custom.intercom.help"]), page(body))
    assert not subsnipe.match(fp, rec("h.example.com", ["lb.someone-else.com"]), page(body))
    assert not subsnipe.match(fp, rec("h.example.com", addresses=["1.2.3.4"]), page(body))


def test_bundled_community_file():
    with open(subsnipe.BUNDLED_COMMUNITY, encoding="utf-8") as fh:
        doc = json.load(fh)
    assert "CC BY 4.0" in doc["license"] and len(doc["fingerprints"]) >= 40
    fps = subsnipe.load_fingerprints()
    assert len(fps) > len(subsnipe.load_fingerprints(community=None))
    assert fps[0]["source"] == "subsnipe"                  # curated entries are tried first


def test_downloaded_update_takes_priority(tmp_path, monkeypatch):
    update = tmp_path / "fingerprints-community.json"
    monkeypatch.setattr(subsnipe, "UPDATED_COMMUNITY", str(update))
    assert subsnipe.community_path() == subsnipe.BUNDLED_COMMUNITY
    subsnipe.update_community(fetcher=lambda url, **kw: json.dumps(SAMPLE))
    assert subsnipe.community_path() == str(update)
    services = {f["service"] for f in subsnipe.load_fingerprints()}
    assert "SmartJobBoard" in services and "Airee.ru" not in services     # only the update's entries


def test_update_command_writes_file(tmp_path):
    out = tmp_path / "community.json"
    total, kept, _ = subsnipe.update_community(str(out), fetcher=lambda url, **kw: json.dumps(SAMPLE))
    assert total == len(SAMPLE) and json.loads(out.read_text(encoding="utf-8"))["fingerprints"] == kept


# ---------------------------------------------------------------- DNS wire format

def test_name_roundtrip_and_compression():
    header = struct.pack(">HHHHHH", 1, 0, 0, 0, 0, 0)
    msg = header + subsnipe.encode_name("dev.example.com") + b"\x03ns1\xc0\x10"   # ns1 + pointer to example.com
    assert subsnipe.decode_name(msg, 12) == ("dev.example.com", 12 + 17)
    assert subsnipe.decode_name(msg, 29)[0] == "ns1.example.com"


# ---------------------------------------------------------------- NS delegation against a fake authoritative server

class FakeAuthority:
    """UDP DNS server on 127.0.0.1 that plays both the parent zone and the delegated nameservers."""

    def __init__(self, delegations, served):
        self.delegations, self.served = delegations, served
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                data, addr = self.sock.recvfrom(512)
            except OSError:
                return
            qid = struct.unpack(">H", data[:2])[0]
            name, end = subsnipe.decode_name(data, 12)
            qtype = struct.unpack(">H", data[end:end + 2])[0]
            question = data[12:end + 4]
            answers, authority, flags = [], [], 0x8000
            if qtype == 2 and name in self.delegations:                     # referral from the parent
                authority = [self.rr(name, 2, subsnipe.encode_name(ns)) for ns in self.delegations[name]]
            elif qtype == 6 and name in self.served:                         # an authoritative answer
                answers, flags = [self.rr(name, 6, b"\x00" * 22)], 0x8400
            elif qtype == 6 and name in self.delegations:
                flags |= 5                                                   # REFUSED: zone not served here
            else:
                flags |= 3
            reply = struct.pack(">HHHHHH", qid, flags, 1, len(answers), len(authority), 0) + question
            self.sock.sendto(reply + b"".join(answers) + b"".join(authority), addr)

    @staticmethod
    def rr(owner, rtype, rdata):
        return subsnipe.encode_name(owner) + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata

    def close(self):
        self.sock.close()


DOH = {
    ("example.com", "SOA"): (0, [(6, "ns1.parent-dns.net. hostmaster.example.com. 1 7200 900 1209600 300")]),
    ("example.com", "NS"): (0, [(2, "ns1.parent-dns.net.")]),
    ("ns1.parent-dns.net", "A"): (0, [(1, "127.0.0.1")]),
    ("ns-1.awsdns-01.org", "A"): (0, [(1, "127.0.0.1")]),
    ("ns-2.awsdns-02.net", "A"): (0, [(1, "127.0.0.1")]),
    ("ns1.expired-dns-host.com", "A"): (3, []),
}


def doh(url, headers=None, timeout=10):
    name = url.split("name=")[1].split("&")[0]
    rtype = url.split("type=")[1]
    if name.endswith(".example.com") and rtype in ("A", "AAAA", "SOA"):
        return json.dumps({"Status": 2})                                     # every subdomain fails to resolve
    status, answers = DOH.get((name, rtype), (3, []))
    return json.dumps({"Status": status, "Answer": [{"type": t, "data": d} for t, d in answers]})


@pytest.fixture()
def authority():
    server = FakeAuthority(
        delegations={"dev.example.com": ["ns-1.awsdns-01.org", "ns-2.awsdns-02.net"],
                     "good.example.com": ["ns-1.awsdns-01.org"],
                     "old.example.com": ["ns1.expired-dns-host.com"]},
        served={"good.example.com"})
    yield server
    server.close()


def run(names, port):
    resolver = subsnipe.Resolver(fetcher=doh)
    recs = subsnipe.scan(names, resolver, subsnipe.load_fingerprints(), threads=2, probe_http=False, dns_port=port)
    return {r["name"]: r for r in recs}


def test_dangling_delegation_is_found(authority):
    r = run(["dev.example.com"], authority.port)["dev.example.com"]
    assert r["finding"]["status"] == "dangling NS" and r["finding"]["service"] == "NS delegation (AWS Route 53)"
    assert r["delegation"]["nameservers"] == {"ns-1.awsdns-01.org": "REFUSED", "ns-2.awsdns-02.net": "REFUSED"}


def test_working_delegation_is_not_flagged(authority):
    r = run(["good.example.com"], authority.port)["good.example.com"]
    assert r["finding"] is None and r["delegation"]["nameservers"] == {"ns-1.awsdns-01.org": "ok"}


def test_nameserver_domain_that_does_not_exist(authority):
    r = run(["old.example.com"], authority.port)["old.example.com"]
    assert r["finding"]["status"] == "vulnerable"
    assert r["finding"]["evidence"].startswith(
        "old.example.com is delegated to ns1.expired-dns-host.com, whose domain does not exist")


def test_servfail_without_delegation_is_not_flagged(authority):
    r = run(["broken.example.com"], authority.port)["broken.example.com"]
    assert r["finding"] is None and r["delegation"] is None


def test_unreachable_nameservers_are_reported_not_guessed():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]                    # nothing answers here once the socket closes
    r = run(["dev.example.com"], dead_port)["dev.example.com"]
    assert r["finding"] is None and r["delegation"]["checked"] is False
