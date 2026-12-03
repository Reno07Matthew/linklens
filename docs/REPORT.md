# DevOps Mini Project: LinkLens

**End-to-end DevOps: CI/CD, Docker, Kubernetes and Monitoring**

| Student details | |
|---|---|
| **Name** | Reno Reji Matthew |
| **Class** | 5 MCA A |
| **Roll No.** | 2547145 |
| **Course** | DevOps (CIA 3) |
| **Date** | 3 December 2026 |
| **Source code** | https://github.com/Reno07Matthew/linklens |
| **Live app (local)** | http://localhost:30080 |

---

## 1. Aim

To build a small web application and take it through a complete DevOps lifecycle:

1. Write the application with automated tests.
2. Package it as a Docker image and scan the image for vulnerabilities.
3. Deploy it to a Kubernetes cluster with replicas, health checks and rolling updates.
4. Automate test → build → scan → deploy with a CI/CD pipeline.
5. Monitor it with Prometheus (metrics and alerts) and Grafana (dashboard).

## 2. About the project

**LinkLens** is a URL threat scanner. You paste a link and it checks four things:

| Check | What it looks for |
|---|---|
| Phishing signals | Lookalike brand names (`paypa1.com`, `g00gle`, `arnazon`), a brand used as a fake subdomain (`paypal.com.account-check.xyz`), raw IP addresses, `@` tricks, risky domain endings (`.xyz`, `.top`), link shorteners, words like *login* and *verify* |
| Security headers | HSTS, Content-Security-Policy, clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Certificate | Whether the HTTPS certificate is valid, who issued it, and days until it expires |
| Redirects | How many redirects, whether HTTPS drops to HTTP, whether it lands on a different site |

The result is one grade from A to F with a verdict: *Looks safe*, *Use caution*, *Risky* or *Likely phishing*.

The app runs at **http://localhost:30080** (Kubernetes NodePort). All screenshots below were taken at laptop size (1440 × 900).

![LinkLens home page](screenshots/01-ui-home.png)

*Figure 1: The home page at http://localhost:30080. Paste a link or pick one of the examples.*

![LinkLens result for a phishing-style link](screenshots/02-ui-phishing.png)

*Figure 2: Scanning `paypal.com.account-check.xyz/signin`. The address is split into parts, each suspicious part is underlined with the reason underneath, and the overall verdict is "Likely phishing" (F).*

![Detailed checks](screenshots/03-ui-phishing-checks.png)

*Figure 3: The four groups of checks for the same link, each with a short explanation.*

![LinkLens result for github.com](screenshots/04-ui-safe.png)

*Figure 4: A safe site (github.com) gets an A. Valid certificate, security headers in place, no phishing patterns.*

![Recent scans](screenshots/05-ui-recent.png)

*Figure 5: The recent-scans list. Click a link to scan it again.*

### Live example: scanning christuniversity.in

To test LinkLens on a real website, the Christ University site **https://christuniversity.in/** was scanned on 3 December 2026.

![Scan of christuniversity.in](screenshots/06-ui-christuniversity.png)

*Figure 6: christuniversity.in gets a **B (88/100), "Looks safe"**. HTTPS, no phishing patterns, and most security headers are in place.*

![Detailed checks for christuniversity.in](screenshots/07-ui-christuniversity-checks.png)

*Figure 7: All checks for christuniversity.in. The certificate and redirect checks pass. Three headers are flagged for review.*

| Check | Result | Meaning |
|---|---|---|
| HTTPS | Pass | The connection is encrypted |
| Phishing patterns | Pass | The address is the university's real domain, with no tricks |
| Strict-Transport-Security | Pass | `max-age=31536000; includeSubDomains`: browsers always use HTTPS |
| Clickjacking protection | Pass | `X-Frame-Options: SAMEORIGIN` |
| X-Content-Type-Options | Pass | `nosniff` |
| Content-Security-Policy | Warn | Not set. A CSP would limit damage from injected scripts |
| Referrer-Policy | Warn | Not set. Full page URLs may be sent to other sites |
| Permissions-Policy | Warn | Not set. Camera, microphone and location access are not restricted |
| Certificate | Pass | Valid, issued by DigiCert, Inc., 184 days until expiry |
| Redirects | Pass | None; the page loads directly over HTTPS |

**Conclusion:** the site is genuine and safe to visit. Adding the three missing headers would raise it to an A.

## 3. Tools used

| Area | Tool | Version |
|---|---|---|
| Language / framework | Python, FastAPI, Uvicorn | Python 3.13 (container), FastAPI 0.165 |
| Testing | pytest | 9.2 |
| Code security scan | Bandit | 1.9.4 |
| Container | Docker | 29.9.3 |
| Image security scan | Trivy | 0.77.0 |
| Kubernetes | kind (Kubernetes in Docker), kubectl, Kustomize | Kubernetes v1.31.0, kubectl v1.37.2 |
| CI/CD | GitHub Actions, GitHub Container Registry (GHCR) | — |
| Monitoring | Prometheus, Grafana | v3.16.0, 13.3.2 |
| Version control | Git, GitHub | — |

<div class="landscape">
<h2>4. Architecture</h2>
<img src="screenshots/00-architecture.png" alt="Architecture diagram">
<p class="cap"><em>Figure 8: Architecture of the project. Code goes from GitHub through the CI/CD pipeline into the Kubernetes cluster, where Prometheus and Grafana monitor it.</em></p>
</div>

### Components

| # | Component | Technology | What it does | Where / how to reach it |
|---|---|---|---|---|
| 1 | Source code repository | Git, GitHub | Stores the app, tests, Dockerfile, Kubernetes YAML and the pipeline. Every push starts the pipeline | https://github.com/Reno07Matthew/linklens |
| 2 | CI/CD pipeline | GitHub Actions | Runs three jobs in order: test & code scan → build, scan & push → deploy & verify. Stops at the first failure | `.github/workflows/ci-cd.yml`, the **Actions** tab on GitHub |
| 3 | Unit tests | pytest | 32 tests for URL checks, grading, SSRF guard and the API | `tests/` |
| 4 | Code security scan | Bandit | Looks for insecure Python code patterns | Pipeline job 1 |
| 5 | Container image | Docker | Packages the app with Python 3.13; runs as a non-root user with a health check | `Dockerfile` |
| 6 | Image vulnerability scan | Trivy | Blocks the pipeline if the image has a fixable HIGH or CRITICAL vulnerability | Pipeline job 2 |
| 7 | Container registry | GitHub Container Registry (GHCR) | Stores every built image, tagged by commit and version | `ghcr.io/reno07matthew/linklens` |
| 8 | Kubernetes cluster | kind (Kubernetes in Docker) | Runs all workloads on one node, `linklens-control-plane` | `kubectl get nodes` |
| 9 | Namespace `linklens` | Kubernetes Namespace | Keeps the application's resources separate | `k8s/namespace.yaml` |
| 10 | Deployment | Kubernetes Deployment | Keeps 2 copies (pods) of the app running, replaces failed pods, does zero-downtime rolling updates | `k8s/deployment.yaml` |
| 11 | Pods | FastAPI + Uvicorn | Serve the web page, the scan API, `/healthz` and `/metrics` | Inside the cluster, port 8000 |
| 12 | Service | Kubernetes NodePort Service | One stable address that spreads traffic over both pods | **http://localhost:30080** |
| 13 | Namespace `monitoring` | Kubernetes Namespace | Keeps the monitoring tools separate from the app | `k8s/namespace.yaml` |
| 14 | Prometheus | Prometheus 3.16 | Finds the app pods through the Kubernetes API, collects their metrics every 15 s, and evaluates 4 alert rules | **http://localhost:30090** |
| 15 | Alert rules | PromQL | LinkLensDown, LinkLensDegraded, PhishingSurge, SlowScans | `k8s/monitoring/prometheus.yaml` |
| 16 | Grafana | Grafana 13.3 | Dashboard with 10 panels that reads from Prometheus. Set up from files, with no manual clicks | **http://localhost:30030** |
| 17 | Websites being scanned | The internet | LinkLens pods connect to them to check headers, certificates and redirects | Outbound from the pods |

## 5. Access links

| What | URL | Notes |
|---|---|---|
| LinkLens web app | http://localhost:30080 | Main application (Kubernetes NodePort) |
| Health check | http://localhost:30080/healthz | Returns `{"status":"ok"}` |
| App version and pod | http://localhost:30080/api/version | Shows which pod answered |
| API documentation | http://localhost:30080/docs | Interactive Swagger UI |
| App metrics | http://localhost:30080/metrics | Raw Prometheus metrics |
| Prometheus | http://localhost:30090 | Targets: `/targets`, alerts: `/alerts` |
| Grafana dashboard | http://localhost:30030 | Opens the LinkLens dashboard; viewing needs no login |
| GitHub repository | https://github.com/Reno07Matthew/linklens | Source code and README |
| CI/CD runs | https://github.com/Reno07Matthew/linklens/actions | Pipeline history |
| Container image | ghcr.io/reno07matthew/linklens | Built by the pipeline |

The `localhost` links work while the kind cluster is running (`./scripts/deploy-local.sh` starts it).

## 6. Project structure

```
linklens/
├── app/
│   ├── main.py            API routes, security headers, Prometheus metrics
│   ├── scanner.py         all URL checks and the grading logic
│   └── static/            web page (index.html, style.css, app.js)
├── tests/                 32 pytest tests (no internet needed)
├── Dockerfile
├── requirements.txt       pinned runtime dependencies
├── k8s/
│   ├── kustomization.yaml one entry point: kubectl apply -k k8s/
│   ├── namespace.yaml, deployment.yaml, service.yaml
│   └── monitoring/        prometheus.yaml, grafana.yaml, linklens.json (dashboard)
├── scripts/
│   ├── kind-config.yaml   cluster with ports 30080 / 30090 / 30030 opened
│   ├── deploy-local.sh    one-command local deployment
│   ├── ci-local.sh        the same pipeline stages, run on this machine
│   └── load-test.sh       generates traffic for the dashboards
└── .github/workflows/ci-cd.yml
```

## 7. Step 1: Application and tests

The scanner logic is in `app/scanner.py`, and `app/main.py` exposes it:

| Endpoint | Purpose |
|---|---|
| `GET /` | Web page |
| `POST /api/scan` | Scan a URL, e.g. `{"url": "paypa1.com/login"}` |
| `GET /api/history` | Last 20 scans |
| `GET /healthz` | Health check, used by Docker and Kubernetes |
| `GET /metrics` | Prometheus metrics |

**Security built into the app:**

- **SSRF guard.** A scanner that fetches any URL could be abused to reach internal services. LinkLens refuses private, loopback and cloud-metadata addresses (`127.0.0.1`, `10.x`, `169.254.169.254`, …), and it checks every redirect hop the same way.
- **Its own security headers.** The app sends the same headers it checks other sites for: CSP, X-Frame-Options, nosniff, Referrer-Policy and Permissions-Policy.

**Tests.** 32 tests cover URL parsing, every phishing rule, header and redirect checks, grading, the SSRF guard (including IPv6 tricks), malformed input and the API. Network calls are replaced with fakes, so the tests run offline in under a second.

```
pytest -v
bandit -r app
```

![pytest output](screenshots/10-pytest.png)

*Figure 9: All 32 tests pass.*

![bandit output](screenshots/11-bandit.png)

*Figure 10: Bandit (a static security scanner for Python) finds no issues.*

## 8. Step 2: Docker

**Dockerfile:**

```dockerfile
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY requirements.txt .
# Patch OS packages, install deps, drop install-only tools (pip, setuptools) that Trivy flags, add a non-root user.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip install --upgrade pip && pip install -r requirements.txt \
    && pip uninstall -y setuptools wheel pip \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin linklens

COPY app ./app

ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}

USER 10001
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
```

| Line | Why |
|---|---|
| `python:3.13-slim` | Small official base image |
| `COPY requirements.txt` before `COPY app` | Dependencies are cached, so code changes rebuild in seconds |
| `apt-get upgrade`, remove pip/setuptools | Fixes the vulnerabilities Trivy found (below) |
| `USER 10001` | The app never runs as root |
| `HEALTHCHECK` | Docker reports the container as *healthy* or *unhealthy* |
| `APP_VERSION` | The running version shows in the footer and in `/api/version` |

```
docker build -t linklens:v1.2.0 --build-arg APP_VERSION=v1.2.0 .
docker run -d --name linklens-test -p 8088:8000 linklens:v1.2.0
```

![docker build](screenshots/12-docker-build.png)

*Figure 11: Building the image (209 MB).*

![docker run](screenshots/13-docker-run.png)

*Figure 12: The container is healthy and runs as user 10001 (not root). A phishing link gets an F, and a request to the cloud-metadata address is refused with HTTP 400.*

### Image vulnerability scan with Trivy

The first scan of the image found **2 HIGH vulnerabilities**: one in a Debian library (`libzstd1`) and one in `setuptools`, which pip ships with but the app never uses.

![Trivy before](screenshots/14-trivy-before.png)

*Figure 13: Trivy before hardening: 2 HIGH findings.*

The fix was two lines in the Dockerfile: patch OS packages with `apt-get upgrade`, and remove pip and setuptools from the final image. After the change Trivy reports **0** fixable HIGH or CRITICAL issues and exits with code 0. The CI pipeline uses that exit code as a gate.

![Trivy after](screenshots/15-trivy-after.png)

*Figure 14: Trivy after hardening: clean.*

## 9. Step 3: Kubernetes

A local cluster is created with **kind** (Kubernetes in Docker). `scripts/kind-config.yaml` publishes the three NodePorts on `localhost`.

```
kind create cluster --config scripts/kind-config.yaml
kind load docker-image ghcr.io/reno07matthew/linklens:latest --name linklens
kubectl apply -k k8s/
```

`scripts/deploy-local.sh` does all of the above in one command.

![kind cluster](screenshots/20-kind-cluster.png)

*Figure 15: The kind cluster and its node.*

**Manifests** (all applied together with Kustomize):

| File | Creates |
|---|---|
| `namespace.yaml` | Namespaces `linklens` and `monitoring` |
| `deployment.yaml` | LinkLens Deployment: 2 replicas, probes, limits, security context |
| `service.yaml` | NodePort Service on port 30080 |
| `monitoring/prometheus.yaml` | Prometheus with RBAC, scrape config, alert rules, Service on 30090 |
| `monitoring/grafana.yaml` | Grafana with datasource and dashboard provisioned from files, Service on 30030 |

Important parts of `deployment.yaml`:

```yaml
spec:
  replicas: 2
  strategy:
    type: RollingUpdate
    rollingUpdate: { maxUnavailable: 0, maxSurge: 1 }   # zero-downtime rollouts
  template:
    metadata:
      annotations:
        prometheus.io/scrape: "true"        # tells Prometheus to collect metrics from this pod
        prometheus.io/port: "8000"
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 10001, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: linklens
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
          resources:
            requests: { cpu: 50m, memory: 64Mi }
            limits: { cpu: 500m, memory: 256Mi }
          readinessProbe: { httpGet: { path: /healthz, port: http } }
          livenessProbe:  { httpGet: { path: /healthz, port: http } }
```

| Setting | Effect |
|---|---|
| `replicas: 2` | Two copies of the app. If one dies the other keeps serving |
| `maxUnavailable: 0` | During an update a new pod must be ready before an old one is removed |
| `readinessProbe` | Traffic only goes to pods that answer `/healthz` |
| `livenessProbe` | Kubernetes restarts a pod that stops answering |
| `securityContext` | Non-root, read-only filesystem, no Linux capabilities |
| `resources` | One pod cannot use up the whole node |

![kubectl apply](screenshots/21-kubectl-apply.png)

*Figure 16: One command applies all manifests.*

![Kubernetes resources](screenshots/22-k8s-resources.png)

*Figure 17: 2/2 LinkLens pods running, plus Prometheus and Grafana in the `monitoring` namespace.*

![Security context](screenshots/23-k8s-security.png)

*Figure 18: The security settings, resource limits and probes as Kubernetes applied them.*

## 10. Step 4: CI/CD pipeline

File: `.github/workflows/ci-cd.yml`. It runs on every push and pull request to `main`, and on version tags (`v*`).

| Job | Steps | Fails when |
|---|---|---|
| **1. Test & code scan** | Install dependencies, `pytest -v`, `bandit -r app` | Any test fails or Bandit finds an issue |
| **2. Build, scan & push** | Docker build (with layer cache) → Trivy scan → push to GitHub Container Registry, tagged `sha-<commit>`, plus `latest` for pushes to `main` or the version number (e.g. `1.2.0`) for tags | Trivy finds a fixable HIGH or CRITICAL vulnerability |
| **3. Deploy & verify** | Create a kind cluster in the runner → pull the exact image just built → `kubectl apply -k k8s/` → wait for rollout → smoke test (health, a phishing scan, SSRF guard returns 400) → check that Prometheus scrapes every replica | Rollout fails, a smoke test fails, or Prometheus does not see the pods |

Pull requests run jobs 1 and 2 without pushing anything. Only `main` and tags are pushed and deployed.

### Pipeline run

`scripts/ci-local.sh` runs the same six stages on this machine against the local cluster. The run below released **v1.1.0** while v1.0.0 was live:

![Local pipeline run](screenshots/30-pipeline-local.png)

*Figure 19: Test → Bandit → build → Trivy → rolling deploy → verify. Exit code 0.*

### Pipeline run on GitHub Actions

Pushing to GitHub started the real pipeline. The first push of `main` and the `v1.3.0` tag both passed all three jobs: the image was built, scanned, pushed to `ghcr.io/reno07matthew/linklens`, deployed to a fresh kind cluster inside the GitHub runner, and verified there.

![GitHub Actions run](screenshots/51-github-actions.png)

*Figure 20: GitHub Actions: test → build/scan/push → deploy & verify, all green (3 min 5 s).*

![GitHub Actions from the CLI](screenshots/50-github-actions-cli.png)

*Figure 21: The same runs from the `gh` CLI. The deploy job's log shows the rollout, a phishing link graded F, the SSRF guard returning 400, and Prometheus seeing both pods (`2 2`).*

![GitHub repository](screenshots/52-github-repo.png)

*Figure 22: The public GitHub repository, with the passing CI/CD badge at the top of the README.*


### Rolling update

While the pipeline deployed v1.1.0, the pod list was watched live. A new pod started and became ready (1/1) **before** an old pod was terminated, so the app never went down:

![Rolling update](screenshots/31-rollout-watch.png)

*Figure 23: Pod events during the rolling update.*

![Rollout history](screenshots/32-rollout-history.png)

*Figure 24: Rollout history and ReplicaSets. Old ReplicaSets are kept so a rollback is instant.*

### Rollback

`kubectl rollout undo` returns to the previous version, here v1.1.0 → v1.0.0:

![Rollback](screenshots/33-rollback.png)

*Figure 25: Rollback. `/api/version` confirms that v1.0.0 is serving again.*

### Self-healing

When a pod was deleted on purpose, the Deployment created a replacement within a second:

![Self-healing](screenshots/34-self-healing.png)

*Figure 26: The deleted pod was replaced automatically.*

## 11. Step 5: Monitoring

### Metrics exposed by the app (`/metrics`)

| Metric | Type | Meaning |
|---|---|---|
| `linklens_scans_total{grade}` | Counter | Completed scans, per grade A–F |
| `linklens_phishing_flagged_total` | Counter | Scans with verdict *Likely phishing* |
| `linklens_failed_checks_total{check}` | Counter | Which checks fail most often |
| `linklens_scans_rejected_total{reason}` | Counter | Refused requests (private IP, bad scheme) |
| `linklens_scan_duration_seconds` | Histogram | How long a scan takes |
| `process_resident_memory_bytes` | Gauge | Memory used by each pod |

### Prometheus

Prometheus discovers pods through the Kubernetes API and scrapes every pod that has the `prometheus.io/scrape: "true"` annotation. New pods from an update or a scale-up are picked up automatically.

**Alert rules** (`k8s/monitoring/prometheus.yaml`):

| Alert | Condition | Severity |
|---|---|---|
| LinkLensDown | No pod answers for 1 minute | critical |
| LinkLensDegraded | Fewer than 2 pods up for 2 minutes (while at least one pod still reports; zero pods is LinkLensDown) | warning |
| PhishingSurge | More than 5 phishing links per minute | warning |
| SlowScans | 95% of scans take longer than 8 s, for 5 minutes | warning |

### Generating traffic

`scripts/load-test.sh` sends 12 different links per round (safe, suspicious and phishing-style), plus 3 that must be refused. It ran 14 rounds: 168 scans returned HTTP 200 and 42 refused requests returned HTTP 400.

![Load test](screenshots/40-load-test.png)

*Figure 27: Load test output.*

![Prometheus targets](screenshots/41-prom-targets.png)

*Figure 28: Prometheus target health. Both LinkLens pods are UP.*

![Prometheus query](screenshots/43-prom-graph.png)

*Figure 29: PromQL query: scans per minute, split by grade.*

![Prometheus alerts](screenshots/42-prom-alerts.png)

*Figure 30: The load test sent many phishing links, so the PhishingSurge alert really fired.*

### Grafana dashboard

The dashboard is stored in the repository (`k8s/monitoring/linklens.json`) and loaded automatically when Grafana starts, so nothing is configured by hand.

![Grafana dashboard](screenshots/44-grafana.png)

*Figure 31: Total scans, phishing count, healthy pods, p95 scan time, scans per minute by grade, grade distribution, scan duration, most failed checks, rejected requests and memory per pod.*

### Outage drill

To prove that alerting works, the app was scaled to zero replicas. About a minute later `LinkLensDown` changed to **FIRING**. Scaling back to 2 replicas restored service.

![Outage drill](screenshots/45-outage-drill.png)

*Figure 32: Scaling to zero. The Prometheus API reports LinkLensDown as firing.*

![Alert firing](screenshots/46-alert-firing.png)

*Figure 33: LinkLensDown firing in the Prometheus UI.*

![Recovery](screenshots/47-outage-recover.png)

*Figure 34: Recovery.*

## 12. Problems found and fixed during the project

| # | Problem | How it was found | Fix |
|---|---|---|---|
| 1 | An expired certificate still got a B ("Looks safe") | Manual scan of `expired.badssl.com` | Certificate failures weigh more. A test now guards this |
| 2 | `paypa1-secure-login.xyz` was not flagged as a lookalike | Load-test results | Each hyphen-separated part of the domain is checked too |
| 3 | `/metrics` answered with a redirect to `/metrics/` | Container smoke test | Metrics served directly at `/metrics` |
| 4 | 2 HIGH vulnerabilities in the image | Trivy | OS packages patched, pip and setuptools removed |
| 5 | Pipeline's Prometheus check always failed | First pipeline run | `curl` treated `{}` in the query as a pattern. Switched to `--data-urlencode` |
| 6 | Pipeline counted old, terminated pods as "up" | Second pipeline run | Wait until exactly 2 targets exist and both are up |
| 7 | Notes in the URL breakdown overlapped | Screenshot review | Layout fixed in v1.2.0 and shipped through the pipeline |
| 8 | Malformed links (`example.com:abc`, `https://[::1`) caused HTTP 500 errors | Code review | They now return a clear HTTP 400. Tests added |
| 9 | Real words like `apply.com` were flagged as imitating *apple* | Code review | Spelling-distance rule only for brand names of 6+ letters |
| 10 | IPv6 forms such as `64:ff9b::7f00:1` could hide a private IPv4 address from the SSRF guard | Code review | The guard unwraps IPv4 addresses embedded in IPv6. Tests added. Shipped as v1.3.0 |

## 13. Result

| Requirement | Done |
|---|---|
| Application with automated tests | 32 tests, all passing |
| Docker image | Non-root, health-checked, 0 fixable HIGH/CRITICAL vulnerabilities |
| CI/CD pipeline | Test → code scan → build → image scan → push → deploy → verify, passing on GitHub Actions |
| Kubernetes deployment | 2 replicas, probes, limits, hardened security context, NodePort service |
| Zero-downtime update and rollback | Shown with v1.0.0 → v1.1.0 → v1.0.0 (rollback) → v1.1.0 → v1.2.0 → v1.3.0 |
| Self-healing | Deleted pod replaced automatically |
| Monitoring | Prometheus with pod auto-discovery and 4 alert rules, Grafana dashboard as code |
| Alerting tested | PhishingSurge fired under load; LinkLensDown fired during the outage drill |

## 14. Conclusion

The project took a working application from source code to a monitored Kubernetes deployment, with each step automated. Testing, scanning and review caught real problems: two vulnerable packages in the image, scoring bugs, crash cases, an SSRF gap, and two bugs in the pipeline's own checks. Each was fixed before it reached the running app. Kubernetes kept the app available through updates, a rollback and a deleted pod. Prometheus and Grafana showed what the app was doing and raised an alert when it went down.

## 15. How to run it

```bash
git clone https://github.com/Reno07Matthew/linklens.git && cd linklens

# run locally
python -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest -v
.venv/bin/uvicorn app.main:app --reload            # http://localhost:8000

# full stack on Kubernetes (needs Docker, kind, kubectl)
./scripts/deploy-local.sh                          # app :30080, Prometheus :30090, Grafana :30030
./scripts/load-test.sh http://localhost:30080 5    # traffic for the dashboards
./scripts/ci-local.sh                              # run the pipeline stages locally

# clean up
kind delete cluster --name linklens
```
