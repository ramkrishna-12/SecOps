#!/usr/bin/env bash
# Run an SSM Command document on every instance tagged Environment=<env>, wait for the result,
# print the on-host output, and fail unless EVERY target succeeded.
# Usage: AWS_REGION=... [SSM_PARAMETERS="Key=Value"] scripts/ssm-run-and-wait.sh <document-name> <environment> [image-digest]
set -euo pipefail
doc="${1:?document name}"
env_name="${2:?environment}"
digest="${3:-}"
region="${AWS_REGION:?AWS_REGION must be set}"
poll="${POLL_INTERVAL:-10}"
deadline=$((SECONDS + ${DEADLINE_SECONDS:-1200}))

params=()
if [ -n "$digest" ]; then
  params=(--parameters "ImageDigest=${digest}")
elif [ -n "${SSM_PARAMETERS:-}" ]; then
  params=(--parameters "${SSM_PARAMETERS}")
fi

cmd_id="$(aws ssm send-command --region "$region" --document-name "$doc" \
  --targets "Key=tag:Environment,Values=${env_name}" "${params[@]}" \
  --max-errors 0 --timeout-seconds 900 --comment "${COMMENT:-ci}" \
  --query 'Command.CommandId' --output text)"
echo "SSM command: ${cmd_id}"

while :; do
  rows="$(aws ssm list-command-invocations --region "$region" --command-id "$cmd_id" \
    --query 'CommandInvocations[].[InstanceId,Status]' --output text)"
  if [ -n "$rows" ] && ! grep -qE 'Pending|InProgress|Delayed' <<< "$rows"; then
    break
  fi
  if [ "$SECONDS" -ge "$deadline" ]; then
    echo "::error::timed out waiting for ${doc} (no instance matched Environment=${env_name}, or it never finished)"
    exit 1
  fi
  sleep "$poll"
done

echo "---- on-host output ----"
aws ssm list-command-invocations --region "$region" --command-id "$cmd_id" --details \
  --query 'CommandInvocations[].CommandPlugins[].Output' --output text || true
echo "------------------------"

if grep -qv 'Success$' <<< "$rows"; then
  echo "::error::${doc} did not succeed on every target:"
  echo "$rows"
  exit 1
fi
echo "${doc}: success on all targets"
