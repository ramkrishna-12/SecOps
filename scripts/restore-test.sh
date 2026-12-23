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