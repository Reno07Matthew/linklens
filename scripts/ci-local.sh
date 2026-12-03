#!/usr/bin/env bash
# Run the same stages as .github/workflows/ci-cd.yml on this machine, against the local kind cluster.
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/bin/python}
VERSION=$(git describe --tags --always)
IMAGE=ghcr.io/reno07matthew/linklens:$VERSION
stage() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

stage "1/6 Test: pytest"
$PY -m pytest -q

stage "2/6 Code scan: Bandit"
$PY -m bandit -q -r app && echo "Bandit: no issues"

stage "3/6 Build image $IMAGE"
docker build -q -t "$IMAGE" -t ghcr.io/reno07matthew/linklens:latest --build-arg APP_VERSION="$VERSION" .

stage "4/6 Image scan: Trivy (fails on fixable HIGH/CRITICAL)"
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache aquasec/trivy:0.77.0 \
  image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --no-progress --quiet "$IMAGE"
echo "Trivy: no fixable HIGH/CRITICAL vulnerabilities"

stage "5/6 Deploy to kind (rolling update)"
kind load docker-image "$IMAGE" --name linklens
kubectl apply -k k8s/ >/dev/null
kubectl -n linklens set image deployment/linklens linklens="$IMAGE"
kubectl -n linklens annotate deployment/linklens kubernetes.io/change-cause="deploy $VERSION" --overwrite >/dev/null
kubectl -n linklens rollout status deployment/linklens --timeout=180s

stage "6/6 Verify: smoke test + Prometheus targets"
curl -fsS http://localhost:30080/healthz; echo
curl -fsS http://localhost:30080/api/version; echo
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://localhost:30080/api/scan \
  -H 'Content-Type: application/json' -d '{"url":"http://169.254.169.254/"}')
[ "$code" = 400 ]; echo "SSRF guard OK (HTTP $code)"
want=$(kubectl -n linklens get deploy linklens -o jsonpath='{.spec.replicas}')
for i in $(seq 1 30); do
  # Old pods linger in service discovery briefly after a rollout: wait for exactly $want targets, all up.
  state=$(curl -sG http://localhost:30090/api/v1/query --data-urlencode 'query=up{job="linklens"}' \
    | $PY -c 'import json,sys; v=[r["value"][1] for r in json.load(sys.stdin)["data"]["result"]]; print(len(v), v.count("1"))' || true)
  [ "$state" = "$want $want" ] && { echo "Prometheus: $want/$want linklens targets up"; break; }
  sleep 5
done
[ "$state" = "$want $want" ]
printf '\n\033[1;32mPipeline passed: %s is live\033[0m\n' "$VERSION"
