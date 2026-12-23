#!/usr/bin/env bash
# ALERT DRILL (spec 13.2 / 15): perform a harmless, reversible action that SHOULD trip a specific alarm, then
# wait until the alarm reaches ALARM and record how long detection took. Run by a human admin.
#
# Usage: AWS_REGION=ap-south-1 scripts/alert-drill.sh <drill>
#   iam-policy-change      create + delete a throw-away IAM policy            -> alarm: iam-policy-changes
#   access-key-creation    create + delete a throw-away IAM user and key       -> alarm: access-key-creation
#   public-security-group  create a SG, open 8443 to 0.0.0.0/0, delete the SG -> alarms: public-security-group-ingress, security-group-changes
#   secret-read            read the staging app secret as a human (output discarded) -> alarm: unexpected-secret-read
#   unauthorized-api       12 denied sts:AssumeRole calls against the CI apply role -> alarm: unauthorized-api-calls
# Detection takes ~10 min (CloudTrail -> CloudWatch Logs -> 5-minute alarm period). Evidence is written to evidence/.
set -euo pipefail

drill="${1:?usage: $0 <iam-policy-change|access-key-creation|public-security-group|secret-read|unauthorized-api>}"
project="${PROJECT:-secure-devsecops}"
region="${AWS_REGION:?AWS_REGION must be set}"
evidence_dir="${EVIDENCE_DIR:-evidence}"
poll="${POLL_INTERVAL:-30}"
deadline_s="${DEADLINE_SECONDS:-1200}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
suffix="$(date -u +%Y%m%d%H%M%S)"
name="${project}-alert-drill-${suffix}"

cleanups=()
cleanup() {
  # Runs on EVERY exit path. It must never change the script's exit status and must tolerate "nothing to clean".
  local c
  if [ "${#cleanups[@]}" -gt 0 ]; then
    for c in "${cleanups[@]}"; do
      eval "$c" > /dev/null 2>&1 || echo "WARNING: cleanup failed: $c"
    done
  fi
  return 0
}
trap cleanup EXIT

case "$drill" in
  iam-policy-change)
    alarms=("${project}-iam-policy-changes")
    policy_arn="$(aws iam create-policy --policy-name "$name" --query Policy.Arn --output text \
      --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"ec2:DescribeRegions","Resource":"*"}]}')"
    cleanups+=("aws iam delete-policy --policy-arn '$policy_arn'")
    ;;
  access-key-creation)
    alarms=("${project}-access-key-creation")
    aws iam create-user --user-name "$name" > /dev/null
    cleanups+=("aws iam delete-user --user-name '$name'")
    key_id="$(aws iam create-access-key --user-name "$name" --query AccessKey.AccessKeyId --output text)"
    cleanups=("aws iam delete-access-key --user-name '$name' --access-key-id '$key_id'" "${cleanups[@]}")
    ;;
  public-security-group)
    alarms=("${project}-public-security-group-ingress" "${project}-security-group-changes")
    vpc_id="$(aws ec2 describe-vpcs --region "$region" --filters "Name=tag:Name,Values=${project}-vpc" --query 'Vpcs[0].VpcId' --output text)"
    sg_id="$(aws ec2 create-security-group --region "$region" --vpc-id "$vpc_id" --group-name "$name" \
      --description "alert drill - safe to delete" --query GroupId --output text)"
    cleanups+=("aws ec2 delete-security-group --region '$region' --group-id '$sg_id'")
    aws ec2 authorize-security-group-ingress --region "$region" --group-id "$sg_id" --protocol tcp --port 8443 --cidr 0.0.0.0/0 > /dev/null
    ;;
  secret-read)
    alarms=("${project}-unexpected-secret-read")
    secret_id="$(aws secretsmanager list-secrets --region "$region" --filters "Key=name,Values=${project}/staging/app-" --query 'SecretList[0].ARN' --output text)"
    aws secretsmanager get-secret-value --region "$region" --secret-id "$secret_id" --query VersionId --output text > /dev/null
    ;;
  unauthorized-api)
    alarms=("${project}-unauthorized-api-calls")
    apply_role="arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):role/${project}-ci-apply"
    for _ in $(seq 1 12); do
      aws sts assume-role --role-arn "$apply_role" --role-session-name drill > /dev/null 2>&1 || true  # denied on purpose
    done
    ;;
  *)
    echo "unknown drill: $drill"
    exit 2
    ;;
esac

started="$(date +%s)"
echo "drill '${drill}' performed; waiting for: ${alarms[*]}"
declare -A detected_at=()
while :; do
  all=1
  for a in "${alarms[@]}"; do
    if [ -z "${detected_at[$a]:-}" ]; then
      state="$(aws cloudwatch describe-alarms --region "$region" --alarm-names "$a" --query 'MetricAlarms[0].StateValue' --output text)"
      if [ "$state" = "ALARM" ]; then
        detected_at[$a]="$(( $(date +%s) - started ))"
        echo "  ALARM: $a after ${detected_at[$a]} s"
      else
        all=0
      fi
    fi
  done
  [ "$all" = 1 ] && break
  if [ $(( $(date +%s) - started )) -ge "$deadline_s" ]; then
    break
  fi
  sleep "$poll"
done

result=PASS
rows=""
for a in "${alarms[@]}"; do
  if [ -n "${detected_at[$a]:-}" ]; then
    rows+="| \`${a}\` | ALARM after ${detected_at[$a]} s |"$'\n'
  else
    rows+="| \`${a}\` | **NOT triggered within ${deadline_s} s** |"$'\n'
    result="FAIL"
  fi
done

mkdir -p "$evidence_dir"
report="${evidence_dir}/alert-drill-${drill}-${stamp}.md"
cat > "$report" <<REPORT
# Alert drill - ${drill} - ${stamp}

| Alarm | Outcome |
|---|---|
${rows}
**Result: ${result}**
Also check: the alert e-mail arrived at the subscribed address (attach a screenshot), and the alarm links to its runbook entry.
Executed by: $(aws sts get-caller-identity --query Arn --output text 2>/dev/null || echo unknown)
REPORT
echo "evidence written: ${report}"
echo "RESULT: ${result}"
[ "$result" = PASS ]
