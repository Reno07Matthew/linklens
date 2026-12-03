# LinkLens

[![CI/CD](https://github.com/Reno07Matthew/linklens/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/Reno07Matthew/linklens/actions/workflows/ci-cd.yml)

**Check a link before you click it.**

## What is this?

LinkLens is a web app that tells you whether a link is safe to open. You paste a URL and it:

1. **Takes the address apart** (scheme, subdomain, domain, ending, path) and marks any part that looks like a phishing trick, such as `paypa1.com` pretending to be PayPal, or `paypal.com.account-check.xyz` hiding the real domain at the end.
2. **Checks the website's security setup**: HTTPS, security headers, the SSL certificate, and where the link redirects.
3. **Gives one grade from A to F** with a plain verdict: *Looks safe*, *Use caution*, *Risky* or *Likely phishing*.

![LinkLens scanning a phishing-style link](docs/screenshots/02-ui-phishing.png)

## What is it used for?

- **Everyday safety:** check a suspicious link from an email, SMS or WhatsApp message before you click it.
- **Website owners:** see which security headers or certificate settings a site is missing. For example, christuniversity.in scores a B, with three missing headers.
- **Learning DevOps:** the project is a complete, working example of CI/CD, Docker, Kubernetes and monitoring, built as an MCA DevOps mini project.

## Architecture

![LinkLens architecture](docs/screenshots/00-architecture.png)

| Part | What it does |
|---|---|
| **GitHub Actions (CI/CD)** | On every push: runs the tests and a code security scan (Bandit), builds the Docker image, scans it for vulnerabilities (Trivy), pushes it to GitHub Container Registry, then deploys it to a test Kubernetes cluster and checks that it works |
| **Docker** | Packages the app as a small, non-root container with a health check |
| **Kubernetes** | Runs 2 copies of the app behind one Service, replaces failed pods automatically, and updates with zero downtime |
| **Prometheus** | Collects the app's metrics (scans, grades, phishing count, scan time) and raises alerts, e.g. when the app is down |
| **Grafana** | Shows those metrics on a live dashboard |

**Tech stack:** Python (FastAPI) · Docker · Kubernetes (kind) · GitHub Actions · Prometheus · Grafana

## Run it

```bash
./scripts/deploy-local.sh       # needs Docker, kind and kubectl
```

| Open | URL |
|---|---|
| LinkLens app | http://localhost:30080 |
| Prometheus | http://localhost:30090 |
| Grafana | http://localhost:30030 |

Or run it without Kubernetes: `docker build -t linklens . && docker run -p 8000:8000 linklens`, then open http://localhost:8000.
