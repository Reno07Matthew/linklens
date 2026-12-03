"""LinkLens scanner: phishing heuristics + live checks (headers, TLS, redirects)."""
import ipaddress
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

import httpx

BRANDS = (
    "google", "paypal", "apple", "microsoft", "amazon", "facebook", "instagram",
    "netflix", "github", "linkedin", "whatsapp", "outlook", "dropbox", "flipkart",
    "paytm", "sbi", "hdfcbank", "icicibank", "yahoo", "twitter",
)
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"}
RISKY_TLDS = {"zip", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "rest", "mov"}
KEYWORDS = ("login", "signin", "verify", "secure", "account", "update", "confirm", "password", "banking", "wallet")
# shortcut: small hand-picked list of two-part suffixes; use the Public Suffix List if accuracy matters.
TWO_PART_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "ac.in", "gov.in", "org.in", "net.in", "co.jp", "com.br"}
HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"))

TIMEOUT = 5.0
MAX_HOPS = 6
USER_AGENT = "LinkLens/1.0 (+security header scanner)"


def finding(id, label, severity, detail="", part=None):
    return {"id": id, "label": label, "severity": severity, "detail": detail, "part": part}


# --- URL anatomy ---------------------------------------------------------

def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_url(url):
    s = urlsplit(url)
    host = (s.hostname or "").lower()
    if _is_ip(host) or "." not in host:
        sub, domain, suffix = "", host, ""
    else:
        labels = host.split(".")
        n = 2 if ".".join(labels[-2:]) in TWO_PART_SUFFIXES and len(labels) > 2 else 1
        suffix = ".".join(labels[-n:])
        domain = labels[-n - 1]
        sub = ".".join(labels[:-n - 1])
    return {"scheme": s.scheme, "subdomain": sub, "domain": domain, "suffix": suffix, "path": s.path, "query": s.query}


def registered_domain(url):
    p = split_url(url)
    return f"{p['domain']}.{p['suffix']}" if p["suffix"] else p["domain"]


# --- phishing heuristics -------------------------------------------------

def _edit_distance(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _lookalike_of(label):
    norm = label
    for fake, real in HOMOGLYPHS:
        norm = norm.replace(fake, real)
    for brand in BRANDS:
        if label == brand:
            return None
        # Edit distance only for brands of 6+ letters: short ones collide with real words (apply ~ apple).
        if norm == brand or (len(brand) >= 6 and _edit_distance(label, brand) == 1):
            return brand
    return None


def _swap_note(label, brand):
    """Explain how `label` differs from `brand`, e.g. "'1' instead of 'l'"."""
    if len(label) == len(brand):
        pairs = dict.fromkeys((a, b) for a, b in zip(label, brand) if a != b)
    else:
        pairs = {(f, r): None for f, r in HOMOGLYPHS if f in label and r in brand and len(f) != len(r)}
    if not pairs:
        return "one letter added or removed"
    return ", ".join(f"'{a}' instead of '{b}'" for a, b in pairs)


def analyze_url(url):
    s = urlsplit(url)
    host = (s.hostname or "").lower()
    p = split_url(url)
    out = []

    if s.scheme == "https":
        out.append(finding("https", "Uses HTTPS", "ok", "The connection to this site is encrypted.", "scheme"))
    else:
        out.append(finding("no-https", "No HTTPS", "warn", "Anything you type here travels unencrypted.", "scheme"))

    if _is_ip(host):
        out.append(finding("ip-host", "Raw IP address", "fail", "Real services use domain names, not bare IP addresses.", "domain"))
    if "@" in s.netloc:
        out.append(finding("at-sign", "Hidden destination (@)", "fail",
                           f"Everything before '@' is ignored. This link really goes to {host}.", "domain"))
    if "xn--" in host:
        out.append(finding("punycode", "Unicode lookalike characters", "warn",
                           "The domain uses punycode, which can disguise letters from other alphabets.", "domain"))

    # Check the whole name and each hyphen-separated piece ("paypa1-secure-login").
    tokens = [p["domain"]] + (p["domain"].split("-") if "-" in p["domain"] else []) if p["suffix"] else []
    fake = next(((t, b) for t in tokens if (b := _lookalike_of(t))), None)
    if fake:
        token, brand = fake
        out.append(finding("lookalike", f"Imitates {brand}", "fail",
                           f"'{token}' is spelled to pass for '{brand}': {_swap_note(token, brand)}.", "domain"))
    elif used := next((t for t in tokens[1:] if t in BRANDS), None):
        out.append(finding("brand-in-domain", f"Uses the name '{used}'", "warn",
                           f"{registered_domain(url)} is not {used}'s own domain.", "domain"))

    sub_labels = [x for x in p["subdomain"].split(".") if x]
    in_sub = next((b for b in BRANDS if b in sub_labels and p["domain"] != b), None)
    if in_sub:
        out.append(finding("brand-in-subdomain", f"'{in_sub}' used as a decoy", "fail",
                           f"The real domain is {registered_domain(url)}, not {in_sub}.", "subdomain"))
    if len(sub_labels) >= 3:
        out.append(finding("deep-subdomain", "Unusually deep subdomain", "warn",
                           f"{len(sub_labels)} subdomain levels push the real domain out of view.", "subdomain"))

    if p["suffix"].split(".")[-1] in RISKY_TLDS:
        out.append(finding("risky-tld", f"High-risk ending .{p['suffix']}", "warn",
                           "This domain ending is cheap and common in phishing campaigns.", "suffix"))
    if registered_domain(url) in SHORTENERS:
        out.append(finding("shortener", "Link shortener", "warn", "The real destination is hidden behind a short link.", "domain"))

    hits = [k for k in KEYWORDS if k in (host + s.path + s.query).lower()]
    if len(hits) >= 2:
        out.append(finding("keywords", "Credential-bait words", "warn", "Contains: " + ", ".join(hits), "path"))
    if len(url) > 100:
        out.append(finding("long-url", "Very long link", "warn", f"{len(url)} characters, which can hide the real destination.", "path"))

    if not any(f["severity"] != "ok" for f in out):
        out.append(finding("clean", "No phishing patterns", "ok", "The address does not match any known trick."))
    return out


# --- live checks ---------------------------------------------------------

def check_headers(headers, https):
    h = {k.lower(): v for k, v in headers.items()}
    csp = h.get("content-security-policy", "")
    out = []
    if not https:
        out.append(finding("hsts", "Strict-Transport-Security", "fail", "Site is not served over HTTPS."))
    elif "strict-transport-security" in h:
        out.append(finding("hsts", "Strict-Transport-Security", "ok", h["strict-transport-security"]))
    else:
        out.append(finding("hsts", "Strict-Transport-Security", "fail", "Browsers may be downgraded to plain HTTP."))

    def simple(id, label, present, value, missing):
        out.append(finding(id, label, "ok", value) if present else finding(id, label, "warn", missing))

    simple("csp", "Content-Security-Policy", bool(csp), csp[:120], "No protection against injected scripts.")
    xfo = h.get("x-frame-options")
    simple("clickjacking", "Clickjacking protection", bool(xfo) or "frame-ancestors" in csp,
           xfo or "CSP frame-ancestors", "Page can be framed by another site.")
    simple("nosniff", "X-Content-Type-Options", "nosniff" in h.get("x-content-type-options", "").lower(),
           "nosniff", "Browser may guess file types.")
    simple("referrer", "Referrer-Policy", "referrer-policy" in h, h.get("referrer-policy", ""), "Full URLs may leak to other sites.")
    simple("permissions", "Permissions-Policy", "permissions-policy" in h, h.get("permissions-policy", "")[:120],
           "Camera, mic and location access are not restricted.")
    return out


def check_redirects(chain):
    out = []
    hops = len(chain) - 1
    if hops > 3:
        out.append(finding("hops", f"{hops} redirects", "warn", "Long chains are used to shake off scanners."))
    else:
        out.append(finding("hops", "No redirects" if hops == 0 else f"{hops} redirect{'s' * (hops > 1)}", "ok",
                           " → ".join(chain)))
    for a, b in zip(chain, chain[1:]):
        if a.startswith("https://") and b.startswith("http://"):
            out.append(finding("downgrade", "Drops to plain HTTP", "fail", f"{a} → {b}"))
            break
    if hops and registered_domain(chain[0]) != registered_domain(chain[-1]):
        out.append(finding("cross-domain", "Lands on a different site", "warn", f"Ends on {registered_domain(chain[-1])}"))
    return out


def check_tls(tls, https):
    if not https:
        return [finding("tls", "No certificate", "fail", "The site does not use HTTPS.")]
    if not tls.get("valid"):
        return [finding("tls", "Certificate rejected", "fail", tls.get("error", "Could not verify the certificate."))]
    days = tls["days_left"]
    sev = "warn" if days < 14 else "ok"
    return [
        finding("tls", "Valid certificate", "ok", f"Issued by {tls.get('issuer', 'unknown')}"),
        finding("tls-expiry", f"Expires in {days} days", sev, "Renew soon." if sev == "warn" else ""),
    ]


# --- network -------------------------------------------------------------

def is_public_host(host):
    """SSRF guard: only allow hosts whose every address is public internet."""
    try:
        addrs = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addrs = {ipaddress.ip_address(ai[4][0].split("%")[0]) for ai in socket.getaddrinfo(host, None)}
        except (socket.gaierror, UnicodeError):
            # Unresolvable: nothing to reach, the probe will report it as unreachable.
            return True
    return all(_embedded_v4(a).is_global and a.is_global for a in addrs)


NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _embedded_v4(addr):
    """IPv6 forms that carry an IPv4 address (mapped, 6to4, NAT64, v4-compatible) are judged by that address."""
    if addr.version == 4:
        return addr
    if addr.ipv4_mapped or addr.sixtofour:
        return addr.ipv4_mapped or addr.sixtofour
    if addr in NAT64 or int(addr) < 2 ** 32:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return addr


def _tls_info(host, port):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": e.verify_message or str(e)}
    except (OSError, ssl.SSLError, UnicodeError, ValueError) as e:
        return {"valid": False, "error": f"TLS handshake failed: {e}"}
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    return {"valid": True, "days_left": days, "issuer": issuer.get("organizationName", issuer.get("commonName", "unknown"))}


def probe(url):
    """Fetch the URL, following redirects by hand so every hop passes the SSRF guard."""
    # shortcut: DNS is resolved again by httpx after the guard (rebinding window); pin IPs if this faces untrusted users at scale.
    chain, headers, error = [url], {}, None
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, headers={"User-Agent": USER_AGENT}) as client:
            current = url
            for _ in range(MAX_HOPS):
                with client.stream("GET", current) as r:
                    headers = dict(r.headers)
                    location = r.headers.get("location") if r.is_redirect else None
                if not location:
                    break
                current = urljoin(current, location)
                if urlsplit(current).scheme not in ("http", "https") or not is_public_host(urlsplit(current).hostname or ""):
                    error = "Redirect points to a private or unsupported address; stopped following."
                    break
                chain.append(current)
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, UnicodeError) as e:
        error = f"Could not load the site ({type(e).__name__})."
        if len(chain) == 1:
            headers = None

    s = urlsplit(url)
    tls = _tls_info(s.hostname, s.port or 443) if s.scheme == "https" else {}
    return {"reachable": headers is not None, "chain": chain, "headers": headers or {}, "tls": tls, "error": error}


# --- scoring -------------------------------------------------------------

PENALTY = {"Phishing signals": {"fail": 35, "warn": 8}, "Certificate": {"fail": 40, "warn": 6}}
DEFAULT_PENALTY = {"fail": 12, "warn": 4}


def grade_for(score):
    for grade, floor in (("A", 90), ("B", 80), ("C", 65), ("D", 50)):
        if score >= floor:
            return grade
    return "F"


def scan(url):
    started = time.perf_counter()
    phishing = analyze_url(url)
    net = probe(url)
    https = urlsplit(url).scheme == "https"

    if net["reachable"]:
        headers = check_headers(net["headers"], https)
        redirects = check_redirects(net["chain"])
    else:
        headers = [finding("unreachable", "Site did not respond", "warn", net.get("error") or "")]
        redirects = [finding("unreachable", "Not checked", "info", "The site could not be loaded.")]
    if net.get("error") and net["reachable"]:
        redirects.append(finding("redirect-stopped", "Redirect blocked", "warn", net.get("error")))

    sections = [
        {"name": "Phishing signals", "checks": phishing},
        {"name": "Security headers", "checks": headers},
        {"name": "Certificate", "checks": check_tls(net["tls"], https)},
        {"name": "Redirects", "checks": redirects},
    ]
    score = 100
    for sec in sections:
        weights = PENALTY.get(sec["name"], DEFAULT_PENALTY)
        score -= sum(weights.get(c["severity"], 0) for c in sec["checks"])
    score = max(score, 0)
    grade = grade_for(score)

    if any(c["severity"] == "fail" for c in phishing):
        verdict = "Likely phishing"
    elif grade in "AB":
        verdict = "Looks safe"
    elif grade == "C":
        verdict = "Use caution"
    else:
        verdict = "Risky"

    return {
        "url": url,
        "parts": split_url(url),
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "sections": sections,
        "final_url": net["chain"][-1],
        "duration_ms": round((time.perf_counter() - started) * 1000),
        "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
