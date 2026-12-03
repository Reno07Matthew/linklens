# LinkLens

[![CI/CD](https://github.com/Reno07Matthew/linklens/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/Reno07Matthew/linklens/actions/workflows/ci-cd.yml)

**Check a link before you click it.** LinkLens takes a URL apart, looks for the tricks phishing pages use, and tests how well the site protects its visitors: security headers, TLS certificate and redirect chain. Each link gets one A–F grade.

![LinkLens scanning a phishing-style link](docs/screenshots/02-ui-phishing.png)

It's also an end-to-end DevOps project: tested and security-scanned in CI, shipped as a hardened container, deployed to Kubernetes, and watched by Prometheus + Grafana.

```
 git push ──► GitHub Actions ──────────────────────────────────────────────────────────┐
              test: pytest + Bandit ─► build: Docker + Trivy ─► push to GHCR ─► deploy: │
                                                                 kind cluster + smoke test
                                                                                       │
 Kubernetes  ┌─ namespace linklens ────────┐   ┌─ namespace monitoring ──────────────┐ │
             │ Deployment (2 replicas)     │◄──│ Prometheus  scrapes /metrics,       │◄┘
             │ Service NodePort :30080     │   │             evaluates alert rules   │
             └─────────────────────────────┘   │ Grafana     provisioned dashboard   │
                                               └─────────────────────────────────────┘
```

## What it checks

| Area | Checks |
|---|---|
| Phishing signals | lookalike brand names (`paypa1`, `g00gle`, `arnazon`), brand used as a subdomain decoy, raw IP hosts, `@` tricks, punycode, risky TLDs, link shorteners, credential-bait words, very long links |
| Security headers | HSTS, Content-Security-Policy, clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Certificate | valid chain, issuer, days to expiry |
| Redirects | number of hops, HTTPS → HTTP downgrades, landing on a different site |

The scanner refuses private, loopback and cloud-metadata addresses (SSRF guard), and it checks every redirect hop the same way.

## Run it

| How | Command | Open |
|---|---|---|
| Python | `pip install -r requirements-dev.txt && uvicorn app.main:app --reload` | http://localhost:8000 |
| Docker | `docker build -t linklens . && docker run -p 8000:8000 linklens` | http://localhost:8000 |
| Kubernetes (kind) | `./scripts/deploy-local.sh` | app :30080, Prometheus :30090, Grafana :30030 |

`./scripts/load-test.sh` sends a mix of safe, phishing-style and blocked links so the dashboards have something to show.

## Tests

```
pytest -v        # 32 unit + API tests, no network needed
bandit -r app    # static security scan
```

## Project layout

```
app/            FastAPI service (scanner.py = checks, main.py = API + metrics) and static UI
tests/          pytest suite
k8s/            Kustomize: namespaces, app Deployment/Service, Prometheus, Grafana + dashboard
scripts/        kind cluster config, local deploy, load test
.github/        CI/CD pipeline
docs/           lab report and screenshots
```

## API

| Method | Path | |
|---|---|---|
| POST | `/api/scan` | `{"url": "example.com"}` → full report |
| GET | `/api/history` | last 20 scans (per pod) |
| GET | `/healthz` | liveness/readiness |
| GET | `/metrics` | Prometheus metrics |
| GET | `/docs` | interactive API docs |

## Limits

- LinkLens reads the address and the site's public setup. It can't see what a page does after you log in.
- Scan history lives in each pod's memory, so it differs between replicas and resets on restart.
- The domain parser knows common two-part endings (`co.uk`, `co.in`, …) but not the full Public Suffix List.
