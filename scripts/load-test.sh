#!/usr/bin/env bash
# Fire a mix of safe and phishing-style scans at LinkLens so the dashboards have data.
# Usage: scripts/load-test.sh [base-url] [rounds]
set -euo pipefail
BASE=${1:-http://localhost:30080}
ROUNDS=${2:-5}

URLS=(
  https://github.com https://www.wikipedia.org https://www.python.org http://neverssl.com
  https://bit.ly/3abc https://expired.badssl.com
  https://paypa1-secure-login.xyz/verify https://g00gle-account.top/signin
  https://paypal.com.account-check.xyz/login https://arnazon-orders.click/confirm
  http://1.1.1.1/bank/login https://google.com@evil-site.example/verify
)
REJECT=(http://127.0.0.1:8000 http://169.254.169.254/latest/meta-data ftp://files.example.com)

for round in $(seq 1 "$ROUNDS"); do
  for u in "${URLS[@]}"; do
    curl -s -o /dev/null -w "%{http_code}  $u\n" -X POST "$BASE/api/scan" \
      -H 'Content-Type: application/json' -d "{\"url\":\"$u\"}" &
  done
  for u in "${REJECT[@]}"; do
    curl -s -o /dev/null -w "%{http_code}  $u (expected 400)\n" -X POST "$BASE/api/scan" \
      -H 'Content-Type: application/json' -d "{\"url\":\"$u\"}" &
  done
  wait
  echo "--- round $round/$ROUNDS done"
done
