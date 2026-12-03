"""LinkLens API: serves the UI, runs scans, exposes Prometheus metrics."""
import os
from collections import deque
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from app import scanner

VERSION = os.getenv("APP_VERSION", "dev")
STATIC = Path(__file__).parent / "static"

SCANS = Counter("linklens_scans", "Completed scans", ["grade"])
PHISHING = Counter("linklens_phishing_flagged", "Scans whose verdict was 'Likely phishing'")
REJECTED = Counter("linklens_scans_rejected", "Scan requests refused before scanning", ["reason"])
FAILED_CHECKS = Counter("linklens_failed_checks", "Individual checks that failed", ["check"])
DURATION = Histogram("linklens_scan_duration_seconds", "Time to complete one scan",
                     buckets=(0.1, 0.25, 0.5, 1, 2, 3, 5, 8, 13))

app = FastAPI(title="LinkLens", version=VERSION)
app.mount("/static", StaticFiles(directory=STATIC), name="static")

# shortcut: history lives in each pod's memory (lost on restart, differs per replica); use Redis if it must be shared.
history = deque(maxlen=20)


SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' https://fonts.googleapis.com; "
        "font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    if request.url.path == "/docs":
        del response.headers["Content-Security-Policy"]  # Swagger UI loads its scripts from a CDN
    return response


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


def normalize(raw):
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        parts.port  # raises ValueError for ports like :abc or :99999
    except ValueError:
        REJECTED.labels("invalid").inc()
        raise HTTPException(400, "That doesn't look like a valid link. Check the address and port.")
    if parts.scheme not in ("http", "https"):
        REJECTED.labels("scheme").inc()
        raise HTTPException(400, "Only http:// and https:// links can be scanned.")
    if not parts.hostname:
        REJECTED.labels("invalid").inc()
        raise HTTPException(400, "That doesn't look like a link. Try something like example.com.")
    if not scanner.is_public_host(parts.hostname):
        REJECTED.labels("private").inc()
        raise HTTPException(400, "This link points to a private or local address, which LinkLens does not scan.")
    return urlunsplit(parts._replace(netloc=parts.netloc.lower()))  # urlsplit already lowercased the scheme


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/metrics", include_in_schema=False)
def metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/healthz")
def health():
    return {"status": "ok"}


@app.get("/api/version")
def version():
    return {"version": VERSION, "pod": os.getenv("HOSTNAME", "local")}


@app.post("/api/scan")
def scan(req: ScanRequest):
    url = normalize(req.url)
    with DURATION.time():
        report = scanner.scan(url)
    SCANS.labels(report["grade"]).inc()
    if report["verdict"] == "Likely phishing":
        PHISHING.inc()
    for sec in report["sections"]:
        for c in sec["checks"]:
            if c["severity"] == "fail":
                FAILED_CHECKS.labels(c["id"]).inc()
    history.appendleft({k: report[k] for k in ("url", "grade", "verdict", "score", "scanned_at")})
    return report


@app.get("/api/history")
def recent():
    return list(history)
