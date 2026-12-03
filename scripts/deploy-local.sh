#!/usr/bin/env bash
# Build LinkLens, load it into a local kind cluster and deploy app + monitoring.
set -euo pipefail
cd "$(dirname "$0")/.."

IMAGE=ghcr.io/reno07matthew/linklens:latest
VERSION=${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}

if ! kind get clusters | grep -qx linklens; then
  kind create cluster --config scripts/kind-config.yaml
fi
kubectl config use-context kind-linklens

docker build -t "$IMAGE" --build-arg APP_VERSION="$VERSION" .
kind load docker-image "$IMAGE" --name linklens

kubectl apply -k k8s/
if ! kubectl -n monitoring get secret grafana-admin >/dev/null 2>&1; then
  kubectl -n monitoring create secret generic grafana-admin --from-literal=password="$(openssl rand -hex 12)"
fi
kubectl -n linklens rollout restart deployment/linklens   # pick up the freshly loaded :latest image
kubectl -n linklens rollout status deployment/linklens --timeout=180s
kubectl -n monitoring rollout status deployment/prometheus --timeout=180s
kubectl -n monitoring rollout status deployment/grafana --timeout=180s

cat <<MSG

LinkLens    http://localhost:30080
Prometheus  http://localhost:30090
Grafana     http://localhost:30030   (admin password: kubectl -n monitoring get secret grafana-admin -o jsonpath='{.data.password}' | base64 -d)
MSG
