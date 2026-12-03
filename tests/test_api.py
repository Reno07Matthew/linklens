import pytest
from fastapi.testclient import TestClient

from app import main, scanner


@pytest.fixture
def client(monkeypatch):
    # Keep tests offline: fake the network part of a scan.
    def fake_probe(url):
        return {
            "reachable": True,
            "chain": [url],
            "headers": {"strict-transport-security": "max-age=1", "x-content-type-options": "nosniff"},
            "tls": {"valid": True, "days_left": 80, "issuer": "Test CA"},
        }

    monkeypatch.setattr(scanner, "probe", fake_probe)
    monkeypatch.setattr(scanner, "is_public_host", lambda h: True)
    main.history.clear()
    return TestClient(main.app)


def test_health(client):
    assert client.get("/healthz").json() == {"status": "ok"}


def test_index_served(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "LinkLens" in r.text


def test_scan_returns_report(client):
    r = client.post("/api/scan", json={"url": "paypa1.com/login"})
    assert r.status_code == 200
    body = r.json()
    assert body["url"] == "https://paypa1.com/login"
    assert body["grade"] in "ABCDF"
    assert body["verdict"] == "Likely phishing"
    assert [s["name"] for s in body["sections"]] == ["Phishing signals", "Security headers", "Certificate", "Redirects"]
    assert client.get("/api/history").json()[0]["url"] == "https://paypa1.com/login"


def test_scan_rejects_bad_scheme(client):
    assert client.post("/api/scan", json={"url": "ftp://example.com"}).status_code == 400
    assert client.post("/api/scan", json={"url": "x" * 3000}).status_code == 422


def test_scan_rejects_private_host(client, monkeypatch):
    monkeypatch.setattr(scanner, "is_public_host", lambda h: False)
    r = client.post("/api/scan", json={"url": "http://127.0.0.1:8000"})
    assert r.status_code == 400
    assert "private" in r.json()["detail"]


def test_metrics_exposed(client):
    client.post("/api/scan", json={"url": "https://example.com"})
    r = client.get("/metrics", follow_redirects=False)
    assert r.status_code == 200
    text = r.text
    assert "linklens_scans_total" in text
    assert "linklens_scan_duration_seconds" in text


def test_own_security_headers(client):
    h = client.get("/").headers
    assert "default-src 'self'" in h["content-security-policy"]
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "referrer-policy" in h and "permissions-policy" in h


@pytest.mark.parametrize("url", ["https://[::1", "example.com:99999", "example.com:abc"])
def test_malformed_links_get_400_not_500(client, url):
    assert client.post("/api/scan", json={"url": url}).status_code == 400


def test_scheme_is_normalised(client):
    assert client.post("/api/scan", json={"url": "HTTPS://Example.com/x"}).json()["url"] == "https://example.com/x"
