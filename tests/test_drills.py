"""scripts/alert-drill.sh and scripts/new-evidence.sh with a stubbed aws CLI."""
import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DRILL = ROOT / "scripts" / "alert-drill.sh"
EVID = ROOT / "scripts" / "new-evidence.sh"

AWS = r"""#!/bin/bash
S="$STUB_STATE"; echo "aws $*" >> "$S/calls.log"
case "$1 $2" in
  "iam create-policy") echo arn:aws:iam::123456789012:policy/drill ;;
  "iam create-access-key") echo AKIASTUBKEYID ;;
  "ec2 describe-vpcs") echo vpc-123 ;;
  "ec2 create-security-group") echo sg-999 ;;
  "ec2 authorize-security-group-ingress") [ "${FAIL_AUTHORIZE:-0}" = 1 ] && exit 1 ;;
  "secretsmanager list-secrets") echo arn:aws:secretsmanager:ap-south-1:1:secret:app-x ;;
  "secretsmanager get-secret-value") echo v1 ;;
  "sts get-caller-identity") [[ "$*" == *Account* ]] && echo 123456789012 || echo arn:aws:sts::1:assumed-role/Admin/me ;;
  "sts assume-role") exit 254 ;;
  "cloudwatch describe-alarms") cat "$S/alarm_state" ;;
esac
exit 0
"""