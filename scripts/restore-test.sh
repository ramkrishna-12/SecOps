#!/usr/bin/env bash
# DISASTER-RECOVERY DRILL (spec 14): restore the database into a TEMPORARY instance, prove the copy is
# usable, measure RTO and RPO against targets, write evidence, and always delete the copy.
# Run by a human admin (it creates and deletes an RDS instance). Needs: aws CLI, python3, GNU date.
#
# Usage: AWS_REGION=ap-south-1 scripts/restore-test.sh <staging|production> [pitr|snapshot]
#   pitr (default): point-in-time restore to the latest restorable time  -> RPO is minutes
#   snapshot:       restore the newest snapshot (incl. AWS Backup ones)  -> RPO = snapshot age
#                   (caveat: the master password may have been rotated since; see docs/disaster-recovery.md)
# Targets (override with env): RPO_TARGET_SECONDS=900  RTO_TARGET_SECONDS=3600
set -euo pipefail

env_name="${1:?usage: $0 <staging|production> [pitr|snapshot]}"
mode="${2:-pitr}"
case "$env_name" in staging | production) ;; *) echo "environment must be staging or production"; exit 2 ;; esac
case "$mode" in pitr | snapshot) ;; *) echo "mode must be pitr or snapshot"; exit 2 ;; esac

project="${PROJECT:-secure-devsecops}"
region="${AWS_REGION:?AWS_REGION must be set}"
rpo_target="${RPO_TARGET_SECONDS:-900}"
rto_target="${RTO_TARGET_SECONDS:-3600}"
evidence_dir="${EVIDENCE_DIR:-evidence}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

src="${project}-${env_name}-db"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
target="${project}-${env_name}-restore-test-$(date -u +%Y%m%d%H%M%S)"
created=0

cleanup() {
  if [ "$created" = 1 ]; then
    case "$target" in
      *-restore-test-*) # safety: only ever delete instances this script named
        echo "cleanup: deleting temporary instance ${target}"
        aws rds delete-db-instance --region "$region" --db-instance-identifier "$target" \
          --skip-final-snapshot --delete-automated-backups > /dev/null \
          || echo "WARNING: could not delete ${target}; delete it manually (it costs money)"
        ;;
    esac
  fi
}
trap cleanup EXIT

q() { aws rds describe-db-instances --region "$region" --db-instance-identifier "$1" --query "$2" --output text; }

subnet_group="$(q "$src" 'DBInstances[0].DBSubnetGroup.DBSubnetGroupName')"
read -r -a sg_ids <<< "$(q "$src" 'DBInstances[0].VpcSecurityGroups[].VpcSecurityGroupId')"
instance_class="$(q "$src" 'DBInstances[0].DBInstanceClass')"
parameter_group="$(q "$src" 'DBInstances[0].DBParameterGroups[0].DBParameterGroupName')"

common=(--region "$region" --target-db-instance-identifier "$target" --db-instance-class "$instance_class"
  --db-subnet-group-name "$subnet_group" --vpc-security-group-ids "${sg_ids[@]}" --db-parameter-group-name "$parameter_group"
  --no-publicly-accessible --no-multi-az --no-deletion-protection --tags "Key=purpose,Value=restore-test")

echo "== restore test: ${src} -> ${target} (${mode})"
if [ "$mode" = pitr ]; then
  data_point="$(q "$src" 'DBInstances[0].LatestRestorableTime')"
  start="$(date +%s)"
  aws rds restore-db-instance-to-point-in-time "${common[@]}" --source-db-instance-identifier "$src" \
    --use-latest-restorable-time > /dev/null
else
  # shellcheck disable=SC2016  # the backticks are JMESPath string literals, not shell substitution
  data_point="$(aws rds describe-db-snapshots --region "$region" --db-instance-identifier "$src" \
    --query 'sort_by(DBSnapshots[?Status==`available`], &SnapshotCreateTime)[-1].SnapshotCreateTime' --output text)"
  # shellcheck disable=SC2016
  snapshot_id="$(aws rds describe-db-snapshots --region "$region" --db-instance-identifier "$src" \
    --query 'sort_by(DBSnapshots[?Status==`available`], &SnapshotCreateTime)[-1].DBSnapshotIdentifier' --output text)"
  start="$(date +%s)"
  aws rds restore-db-instance-from-db-snapshot "${common[@]}" --db-snapshot-identifier "$snapshot_id" > /dev/null
fi
created=1
data_epoch="$(date -u -d "$data_point" +%s)"

echo "waiting for the restored instance to become available..."
aws rds wait db-instance-available --region "$region" --db-instance-identifier "$target"
infra_ready="$(date +%s)"
endpoint="$(q "$target" 'DBInstances[0].Endpoint.Address')"

echo "== verifying the copy through the application host (${endpoint})"
verify_ok=1
set +e
verify_out="$(AWS_REGION="$region" SSM_PARAMETERS="RestoreHost=${endpoint}" COMMENT="restore-test ${stamp}" \
  "$here/ssm-run-and-wait.sh" "${project}-${env_name}-restore-verify" "$env_name" 2>&1)"
verify_rc=$?
set -e
echo "$verify_out"
[ "$verify_rc" = 0 ] || verify_ok=0
verified="$(date +%s)"

counts="$(printf '%s\n' "$verify_out" | sed -n 's/^.*RESTORE-VERIFY //p' | head -1)"
rto_infra=$((infra_ready - start))
rto_total=$((verified - start))
rpo_seconds=$((start - data_epoch))

result=PASS
[ "$verify_ok" = 1 ] || result="FAIL (data verification failed)"
if [ "$rto_total" -gt "$rto_target" ]; then result="FAIL (RTO ${rto_total}s > target ${rto_target}s)"; fi
if [ "$rpo_seconds" -gt "$rpo_target" ]; then result="FAIL (RPO ${rpo_seconds}s > target ${rpo_target}s)"; fi

mkdir -p "$evidence_dir"
report="${evidence_dir}/restore-test-${env_name}-${stamp}.md"
cat > "$report" <<REPORT
# Restore test - ${env_name} - ${stamp}

| Item | Value |
|---|---|
| Source instance | \`${src}\` |
| Mode | ${mode} |
| Temporary instance | \`${target}\` (deleted afterwards) |
| Newest recoverable data | $(date -u -d "@${data_epoch}" +%Y-%m-%dT%H:%M:%SZ) |
| **RPO observed** (age of newest recoverable data when the restore started) | **${rpo_seconds} s** (target ${rpo_target} s) |
| **RTO observed - database available** | **${rto_infra} s** |
| **RTO observed - restored AND verified readable** | **${rto_total} s** (target ${rto_target} s) |
| Verification output | \`${counts:-none}\` |
| **Result** | **${result}** |

Executed by: $(aws sts get-caller-identity --query Arn --output text 2>/dev/null || echo unknown)
Note: RTO here covers the database only; a full-environment rebuild is timed separately (docs/disaster-recovery.md, drill B).
REPORT
echo "evidence written: ${report}"
echo "RESULT: ${result}"
[ "$result" = PASS ]
