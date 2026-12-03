from app.scanner import (
    analyze_url,
    check_headers,
    check_redirects,
    grade_for,
    is_public_host,
    split_url,
)


def severities(findings):
    return {f["id"]: f["severity"] for f in findings}


# --- URL anatomy ---------------------------------------------------------

def test_split_url_parts():
    p = split_url("https://login.secure.paypa1.com/verify?acct=1")
    assert p == {
        "scheme": "https",
        "subdomain": "login.secure",
        "domain": "paypa1",
        "suffix": "com",
        "path": "/verify",
        "query": "acct=1",
    }


def test_split_url_two_part_suffix():
    p = split_url("https://www.bbc.co.uk/news")
    assert (p["subdomain"], p["domain"], p["suffix"]) == ("www", "bbc", "co.uk")


# --- phishing heuristics -------------------------------------------------

def test_clean_url_has_no_failures():
    s = severities(analyze_url("https://www.google.com/"))
    assert "fail" not in s.values()
    assert "warn" not in s.values()


def test_lookalike_brand_is_flagged():
    assert severities(analyze_url("https://paypa1.com/login"))["lookalike"] == "fail"
    assert severities(analyze_url("https://g00gle.com"))["lookalike"] == "fail"
    assert severities(analyze_url("https://arnazon.com"))["lookalike"] == "fail"


def test_real_brand_is_not_lookalike():
    assert "lookalike" not in severities(analyze_url("https://paypal.com"))


def test_brand_in_subdomain_of_other_domain():
    s = severities(analyze_url("https://paypal.com.account-check.xyz/"))
    assert s["brand-in-subdomain"] == "fail"
    assert s["risky-tld"] == "warn"


def test_ip_host_and_at_sign():
    assert severities(analyze_url("http://192.168.10.5/bank"))["ip-host"] == "fail"
    assert severities(analyze_url("https://google.com@evil.io/"))["at-sign"] == "fail"


def test_misc_warnings():
    assert severities(analyze_url("https://bit.ly/abc"))["shortener"] == "warn"
    assert severities(analyze_url("https://xn--pypal-4ve.com"))["punycode"] == "warn"
    assert severities(analyze_url("http://example.com"))["no-https"] == "warn"
    assert severities(analyze_url("https://a.b.c.d.example.com"))["deep-subdomain"] == "warn"
    assert severities(analyze_url("https://example.com/secure/login/verify"))["keywords"] == "warn"


# --- headers / redirects -------------------------------------------------

def test_headers_all_present():
    h = {
        "strict-transport-security": "max-age=63072000",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=()",
    }
    assert set(severities(check_headers(h, https=True)).values()) == {"ok"}


def test_headers_missing():
    s = severities(check_headers({}, https=True))
    assert s["hsts"] == "fail"
    assert s["csp"] == "warn"
    assert s["nosniff"] == "warn"


def test_frame_ancestors_counts_as_clickjacking_protection():
    s = severities(check_headers({"content-security-policy": "frame-ancestors 'none'"}, https=True))
    assert s["clickjacking"] == "ok"


def test_redirect_downgrade_and_hops():
    s = severities(check_redirects(["https://a.com", "http://a.com/x"]))
    assert s["downgrade"] == "fail"
    chain = ["https://a.com/1", "https://a.com/2", "https://a.com/3", "https://a.com/4", "https://a.com/5"]
    assert severities(check_redirects(chain))["hops"] == "warn"
    assert severities(check_redirects(["https://a.com", "https://b.net"]))["cross-domain"] == "warn"


# --- grading / SSRF guard ------------------------------------------------

def test_grade_thresholds():
    assert [grade_for(s) for s in (100, 90, 89, 80, 65, 50, 49, 0)] == ["A", "A", "B", "B", "C", "D", "F", "F"]


def test_private_hosts_are_blocked():
    for host in ("127.0.0.1", "localhost", "10.0.0.8", "169.254.169.254", "192.168.1.1", "::1"):
        assert not is_public_host(host), host
    assert is_public_host("8.8.8.8")


def test_rejected_certificate_is_never_safe(monkeypatch):
    from app import scanner
    monkeypatch.setattr(scanner, "probe", lambda url: {
        "reachable": False, "chain": [url], "headers": {}, "error": "x",
        "tls": {"valid": False, "error": "certificate has expired"},
    })
    r = scanner.scan("https://expired.example.com")
    assert r["grade"] in "DF" and r["verdict"] == "Risky"


def test_lookalike_detail_names_the_swap():
    detail = lambda u: next(f["detail"] for f in analyze_url(u) if f["id"] == "lookalike")
    assert "'1' instead of 'l'" in detail("https://paypa1.com")
    assert "'rn' instead of 'm'" in detail("https://arnazon.com")


def test_brand_hidden_in_hyphenated_domain():
    assert severities(analyze_url("https://paypa1-secure-login.xyz"))["lookalike"] == "fail"
    assert severities(analyze_url("https://g00gle-account.top"))["lookalike"] == "fail"
    assert severities(analyze_url("https://paypal-support.com"))["brand-in-domain"] == "warn"
    assert "brand-in-domain" not in severities(analyze_url("https://paypal.com"))


def test_real_words_near_short_brands_are_not_lookalikes():
    for url in ("https://apply.com", "https://applet.com", "https://ample.com"):
        assert "lookalike" not in severities(analyze_url(url)), url
    assert severities(analyze_url("https://githubb.com"))["lookalike"] == "fail"
    assert severities(analyze_url("https://app1e.com"))["lookalike"] == "fail"


def test_ipv6_wrapped_private_addresses_are_blocked():
    for host in ("::127.0.0.1", "64:ff9b::7f00:1", "::ffff:10.0.0.1", "2002:7f00:1::"):
        assert not is_public_host(host), host


def test_is_public_host_survives_invalid_labels():
    assert is_public_host("a" * 64 + ".com") in (True, False)


def test_probe_never_raises_on_bad_urls():
    from app.scanner import probe
    r = probe("http://⒈.com/")
    assert r["reachable"] is False
