"""Tests the on-host deploy/rollback logic with stubbed docker/aws/curl (spec 12: rollback must be tested)."""
import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "deploy" / "ssm" / "deploy-core.sh"
REPO = "123456789012.dkr.ecr.ap-south-1.amazonaws.com/secure-devsecops/app"
V1 = "sha256:" + "1" * 64
V2 = "sha256:" + "2" * 64
V3 = "sha256:" + "3" * 64

DOCKER = r"""#!/bin/bash
S="$STUB_STATE"; echo "docker $*" >> "$S/calls.log"
case "$1" in
  login) cat > /dev/null ;;
  pull) ;;
  inspect) [ -e "$S/c_$2" ] ;;
  stop) ;;
  rename) mv "$S/c_$2" "$S/c_$3" ;;
  rm) shift; [ "$1" = "-f" ] && shift; rm -f "$S/c_$1"; true ;;
  start) ;;
  logs) echo "stub container logs" ;;
  image) ;;
  run)
    [ "${FAIL_RUN:-0}" = "1" ] && exit 1
    echo "docker run $*" >> "$S/run.log"
    args=("$@"); ef=""
    for ((i=0;i<${#args[@]};i++)); do [ "${args[$i]}" = "--env-file" ] && ef="${args[$((i+1))]}"; done
    [ -n "$ef" ] && { cp "$ef" "$S/envfile.copy"; stat -c %a "$ef" > "$S/envfile.mode"; }
    echo "${args[$((${#args[@]}-1))]}" > "$S/c_app" ;;
esac
"""