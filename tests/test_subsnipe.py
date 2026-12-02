import itertools
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subsnipe  # noqa: E402

FPS = subsnipe.load_fingerprints()

# A fake DNS-over-HTTPS world: name -> (Status, [(type, data), ...])
ZONE = {
    "example.com": (0, [(1, "93.184.215.14")]),
    "www.example.com": (0, [(5, "example.com."), (1, "93.184.215.14")]),
    "docs.example.com": (0, [(5, "example-org.github.io."), (1, "185.199.108.153")]),
    "shop.example.com": (0, [(5, "example-shop.myshopify.com."), (1, "23.227.38.65")]),
    "app.example.com": (3, [(5, "example-app.azurewebsites.net.")]),
    "old.example.com": (3, [(5, "gone.someservice.net.")]),
    "files.example.com": (0, [(5, "example-files.s3.amazonaws.com."), (1, "52.216.0.1")]),
    "mail.example.com": (0, [(1, "10.0.0.5")]),
}
PAGES = {
    "docs.example.com": "<title>Site not found</title> There isn't a GitHub Pages site here.",
    "shop.example.com": "<html><title>Shop</title>Welcome to our shop</html>",
    "files.example.com": "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>",
    "www.example.com": "<title>Example Domain</title>",
}


def fake_fetch(url, headers=None, timeout=10):
    name = url.split("name=")[1].split("&")[0]
    rtype = url.split("type=")[1]
    status, answers = ZONE.get(name, (3, []))
    if rtype == "AAAA":
        answers = [a for a in answers if a[0] == 5]
    return json.dumps({"Status": status, "Answer": [{"type": t, "data": d} for t, d in answers]})


def fake_http(name):
    if name in PAGES:
        return {"url": f"https://{name}/", "status": 404 if "not" in PAGES[name].lower() else 200,
                "server": "test", "title": "", "body": PAGES[name], "tls_verified": True}
    return None


@pytest.fixture()
def records():
    resolver = subsnipe.Resolver("cloudflare", fetcher=fake_fetch)
    recs = subsnipe.scan(list(ZONE), resolver, FPS, threads=4, http=fake_http)
    return {r["name"]: r for r in recs}


def test_resolver_follows_cname_chain():
    r = subsnipe.Resolver(fetcher=fake_fetch).resolve("www.example.com")
    assert r["cnames"] == ["example.com"] and r["addresses"] == ["93.184.215.14"] and not r["dangling"]


def test_resolver_flags_dangling_cname():
    r = subsnipe.Resolver(fetcher=fake_fetch).resolve("app.example.com")
    assert r["status"] == "NXDOMAIN" and r["dangling"] and r["cnames"] == ["example-app.azurewebsites.net"]


def test_github_pages_fingerprint(records):
    f = records["docs.example.com"]["finding"]
    assert f["service"] == "GitHub Pages" and f["status"] == "vulnerable"


def test_azure_nxdomain(records):
    f = records["app.example.com"]["finding"]
    assert f["service"] == "Microsoft Azure" and "NXDOMAIN" in f["evidence"]


def test_s3_no_such_bucket(records):
    assert records["files.example.com"]["finding"]["service"] == "AWS S3"


def test_unknown_dangling_cname(records):
    assert records["old.example.com"]["finding"]["status"] == "dangling CNAME"


def test_live_services_are_not_flagged(records):
    for name in ("example.com", "www.example.com", "shop.example.com", "mail.example.com"):
        assert records[name]["finding"] is None, name


def test_clean_names_filters_scope_and_wildcards():
    names = subsnipe.clean_names(["*.example.com", "a.example.com\nb.example.com", "evil.com", "notexample.com", "EXAMPLE.com."], "example.com")
    assert names == {"example.com", "a.example.com", "b.example.com"}


def test_crtsh_parser():
    payload = json.dumps([{"name_value": "*.example.com\nwww.example.com"}, {"name_value": "api.example.com"}])
    assert subsnipe.from_crtsh("example.com", fetcher=lambda url, **kw: payload) == {"example.com", "www.example.com", "api.example.com"}


def test_certspotter_parser():
    payload = json.dumps([{"dns_names": ["example.com", "*.dev.example.com", "other.org"]}])
    assert subsnipe.from_certspotter("example.com", fetcher=lambda url, **kw: payload) == {"example.com", "dev.example.com"}


def test_crtsh_reports_wildcards():
    seen = set()
    payload = json.dumps([{"name_value": "*.example.com\nexample.com"}])
    subsnipe.from_crtsh("example.com", fetcher=lambda url, **kw: payload, wildcards=seen)
    assert seen == {"*.example.com"}


def test_guesses_that_do_not_exist_are_dropped():
    resolver = subsnipe.Resolver(fetcher=fake_fetch)
    recs = subsnipe.scan(["www.example.com", "nothere.example.com"], resolver, FPS, threads=2,
                         http=fake_http, guessed={"nothere.example.com"})
    assert [r["name"] for r in recs] == ["www.example.com"]


_rotation = itertools.count()


def rotating_wildcard_fetch(url, headers=None, timeout=10):
    """Wildcard DNS behind a load balancer: each answer is the next pair of four addresses, in turn,
    so any three answers in a row cover the whole pool. (Picking the pair from the name made the
    tests flaky: three random probe names could all land on the same pair.)"""
    name = url.split("name=")[1].split("&")[0]
    if name == "real.wild.test":
        return json.dumps({"Status": 0, "Answer": [{"type": 1, "data": "198.51.100.7"}]})
    pool = ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"]
    i = next(_rotation) % 4
    return json.dumps({"Status": 0, "Answer": [{"type": 1, "data": pool[i]}, {"type": 1, "data": pool[(i + 1) % 4]}]})


def catch_all_http(name):
    if name == "app.wild.test":   # a real app on the same load balancer
        return {"status": 200, "title": "Real app", "body": "<title>Real app</title>", "url": "", "server": ""}
    if name == "real.wild.test":  # a real site on its own server
        return {"status": 200, "title": "Real site", "body": "<title>Real site</title>", "url": "", "server": ""}
    return {"status": 404, "title": "", "url": "", "server": "",
            "body": f"The deployment could not be found. DEPLOYMENT_NOT_FOUND fra1::{abs(hash(name)) % 10**8:x}-{len(name)}"}


def test_wildcard_dns_guesses_are_dropped_without_http():
    resolver = subsnipe.Resolver(fetcher=rotating_wildcard_fetch)
    signature = subsnipe.wildcard_signature(resolver, "wild.test", samples=4)
    assert signature["targets"] and signature["page"] is None
    recs = subsnipe.scan(["real.wild.test", "junk.wild.test"], resolver, FPS, threads=2, probe_http=False,
                         guessed={"real.wild.test", "junk.wild.test"}, wildcard=signature)
    assert [r["name"] for r in recs] == ["real.wild.test"]


def test_wildcard_with_rotating_ips_keeps_real_hosts_by_page():
    resolver = subsnipe.Resolver(fetcher=rotating_wildcard_fetch)
    signature = subsnipe.wildcard_signature(resolver, "wild.test", probe=catch_all_http)
    names = {"junk1.wild.test", "staging.wild.test", "app.wild.test", "real.wild.test"}
    recs = subsnipe.scan(names, resolver, FPS, threads=2, http=catch_all_http, guessed=names, wildcard=signature)
    assert [r["name"] for r in recs] == ["app.wild.test", "real.wild.test"]


def big_pool_fetch(url, headers=None, timeout=10):
    """Wildcard DNS on a pool bigger than the probes can see: the random probe names always get
    203.0.113.1, other guessed names get servers the probes never saw. old.pool.test is an
    explicit record with its own CNAME to Heroku, landing on the same pool."""
    name = url.split("name=")[1].split("&")[0]
    if url.split("type=")[1] != "A":
        return json.dumps({"Status": 0, "Answer": []})
    if name.startswith("subsnipe-"):
        answer = [{"type": 1, "data": "203.0.113.1"}]
    elif name == "real.pool.test":
        answer = [{"type": 1, "data": "198.51.100.7"}]
    elif name == "old.pool.test":
        answer = [{"type": 5, "data": "old-app.herokuapp.com."}, {"type": 1, "data": "203.0.113.1"}]
    else:
        answer = [{"type": 1, "data": f"203.0.113.{10 + sum(map(ord, name)) % 200}"}]
    return json.dumps({"Status": 0, "Answer": answer})


def heroku_catch_all_http(name):
    if name == "real.pool.test":
        return {"status": 200, "title": "Real site", "body": "<title>Real site</title>", "url": "", "server": ""}
    return {"status": 404, "title": "Heroku | No such app", "url": "", "server": "",
            "body": "<title>Heroku | No such app</title> There is no app configured at that hostname. "
                    "herokucdn.com/error-pages/no-such-app.html"}


def test_wildcard_catch_all_on_an_unseen_server_is_dropped():
    # Guessed names on servers the wildcard probes never saw, serving the wildcard's own catch-all
    # page, are the wildcard: they must not be reported as hosts.
    resolver = subsnipe.Resolver(fetcher=big_pool_fetch)
    signature = subsnipe.wildcard_signature(resolver, "pool.test", probe=heroku_catch_all_http)
    assert signature["targets"] == {"203.0.113.1"}
    names = {"junk1.pool.test", "junk2.pool.test", "staging.pool.test", "real.pool.test"}
    recs = subsnipe.scan(names, resolver, FPS, threads=2, http=heroku_catch_all_http, guessed=names,
                         wildcard=signature, check_ns=False)
    assert [r["name"] for r in recs] == ["real.pool.test"]


def test_guessed_name_with_its_own_cname_is_kept_under_a_wildcard():
    # An explicit CNAME is a real record, not the wildcard, even when it lands on the wildcard's
    # servers and serves the same page: a dangling one is exactly what SubSnipe is looking for.
    resolver = subsnipe.Resolver(fetcher=big_pool_fetch)
    signature = subsnipe.wildcard_signature(resolver, "pool.test", probe=heroku_catch_all_http)
    names = {"old.pool.test", "junk.pool.test"}
    recs = subsnipe.scan(names, resolver, FPS, threads=2, http=heroku_catch_all_http, guessed=names,
                         wildcard=signature, check_ns=False)
    assert [r["name"] for r in recs] == ["old.pool.test"]
    assert recs[0]["cnames"][0] == "old-app.herokuapp.com"
    assert recs[0]["finding"] and recs[0]["finding"]["service"] == "Heroku"


def test_wildcard_answer_rules():
    catch_all = heroku_catch_all_http("x.pool.test")
    wc = {"targets": {"203.0.113.1", "lb.example.net"}, "page": subsnipe.page_signature(catch_all)}

    def rec(addresses=(), cnames=()):
        return {"addresses": list(addresses), "cnames": list(cnames)}

    is_wc = subsnipe.is_wildcard_answer
    assert is_wc(rec(["203.0.113.99"]), catch_all, wc)                                  # unseen server, catch-all page
    assert is_wc(rec(["203.0.113.1"], ["lb.example.net"]), catch_all, wc)                # the wildcard's own CNAME
    assert not is_wc(rec(["203.0.113.1"], ["own.provider.net", "lb.example.net"]), catch_all, wc)  # its own CNAME
    assert not is_wc(rec(["203.0.113.1"]), heroku_catch_all_http("real.pool.test"), wc)  # serves something else
    assert not is_wc(rec(["203.0.113.1"]), None, wc)                                     # no page: kept, not assumed
    no_http = {"targets": wc["targets"], "page": None}
    assert is_wc(rec(["203.0.113.1"]), None, no_http)                                    # HTTP off: servers decide
    assert not is_wc(rec(["198.51.100.7"]), None, no_http)


def test_curated_fingerprint_file_is_well_formed():
    with open(subsnipe.FINGERPRINTS, encoding="utf-8") as fh:
        curated = json.load(fh)
    for fp in curated:
        assert fp["service"] and fp["cname"] and fp["status"] in ("vulnerable", "edge case")
        assert fp["fingerprint"] or fp["nxdomain"], fp["service"]


def test_every_loaded_fingerprint_can_match_something():
    for fp in FPS:
        assert fp["status"] in ("vulnerable", "edge case"), fp["service"]
        assert fp["cname"] or fp["ips"] or fp["name_token"], fp["service"]
        assert fp["nxdomain"] or fp["compiled"] or fp["http_status"], fp["service"]
