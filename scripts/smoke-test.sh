#!/usr/bin/env bash
# Post-deploy acceptance checks against the public endpoint (spec 9.4 / 12).
# Usage: SMOKE_INSECURE=true scripts/smoke-test.sh <host>     (SMOKE_INSECURE only for the self-signed demo certificate)
set -euo pipefail
host="${1:?host}"
opts=(--silent --show-error --max-time 15)
if [ "${SMOKE_INSECURE:-false}" = "true" ]; then
  opts+=(--insecure)
fi

echo "1. HTTPS readiness (includes database connectivity)"
curl "${opts[@]}" --fail --retry 6 --retry-delay 5 --retry-all-errors "https://${host}/readyz" > /dev/null

echo "2. Plain HTTP is redirected to HTTPS"
code="$(curl "${opts[@]}" --output /dev/null --write-out '%{http_code}' "http://${host}/")"
[ "$code" = "301" ] || { echo "expected 301 from http://, got ${code}"; exit 1; }

echo "3. Security headers present"
headers="$(curl "${opts[@]}" --head "https://${host}/")"
for h in strict-transport-security content-security-policy x-content-type-options; do
  grep -qi "^${h}:" <<< "$headers" || { echo "missing header: ${h}"; exit 1; }
done

echo "4. Protected endpoint rejects anonymous access"
code="$(curl "${opts[@]}" --output /dev/null --write-out '%{http_code}' "https://${host}/admin/users")"
[ "$code" = "401" ] || { echo "expected 401 from /admin/users, got ${code}"; exit 1; }

echo "5. API docs are not exposed"
code="$(curl "${opts[@]}" --output /dev/null --write-out '%{http_code}' "https://${host}/openapi.json")"
[ "$code" = "404" ] || { echo "expected 404 from /openapi.json, got ${code}"; exit 1; }

echo "smoke test passed"
