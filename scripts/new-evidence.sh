#!/usr/bin/env bash
# Create an evidence record for one negative test (spec 15: "All tests MUST produce documented evidence").
# Usage: scripts/new-evidence.sh N-24 "New version fails its health check"
set -euo pipefail
id="${1:?usage: $0 <N-xx> <title>}"
title="${2:?usage: $0 <N-xx> <title>}"
[[ "$id" =~ ^N-[0-9]{2}$ ]] || { echo "id must look like N-07"; exit 2; }
dir="${EVIDENCE_DIR:-evidence}/${id}"
mkdir -p "$dir"
file="${dir}/README.md"
[ ! -e "$file" ] || { echo "already exists: $file"; exit 1; }
sha="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
cat > "$file" <<TEMPLATE
# ${id} - ${title}

| | |
|---|---|
| Date (UTC) | $(date -u +%Y-%m-%dT%H:%M:%SZ) |
| Commit | ${sha} |
| Environment | staging / production / local |
| Executed by | |

## What I did
(exact commands / PR link / workflow run URL)

## Expected
(from docs/negative-tests.md)

## Actual
(paste output; save screenshots next to this file and link them)

## Result
PASS / FAIL

## Remediation (if FAIL) and re-test link
TEMPLATE
echo "created ${file}"
