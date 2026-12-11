"""DR tooling (spec 14), tested with stubbed aws/docker: pass/fail logic, measurements, and cleanup guarantees."""
import os
import re
import stat
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "deploy" / "ssm" / "restore-verify.sh"
RESTORE = ROOT / "scripts" / "restore-test.sh"
REPO = "123456789012.dkr.ecr.ap-south-1.amazonaws.com/secure-devsecops/app"
DIGEST = "sha256:" + "a" * 64
iso = lambda dt: dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")

# ----------------------------------------------------------------------------- restore-verify.sh (on the host)
V_DOCKER = r"""#!/bin/bash
S="$STUB_STATE"; echo "docker $*" >> "$S/calls.log"
case "$1" in
  login) cat > /dev/null ;;
  run)
    args=("$@"); for ((i=0;i<${#args[@]};i++)); do [ "${args[$i]}" = "--env-file" ] && { cp "${args[$((i+1))]}" "$S/env.copy"; stat -c %a "${args[$((i+1))]}" > "$S/env.mode"; }; done
    echo "docker run $*" >> "$S/run.log"
    echo "RESTORE-VERIFY $STUB_VERIFY_JSON" ;;
esac
"""
V_AWS = r"""#!/bin/bash
case "$1 $2" in
  "ecr get-login-password") echo stub-token ;;
  "secretsmanager get-secret-value") echo '{"username":"appadmin","password":"db-pass-from-sm"}' ;;
esac
"""