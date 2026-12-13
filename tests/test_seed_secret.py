"""scripts/seed-app-secret.sh must never change what it was not asked to change (it would lock admins out of MFA)."""
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "seed-app-secret.sh"

AWS = r"""#!/bin/bash
S="$STUB_STATE"; echo "aws $*" >> "$S/calls.log"
case "$1 $2" in
  "secretsmanager list-secrets") echo arn:aws:secretsmanager:ap-south-1:1:secret:app-x ;;
  "secretsmanager get-secret-value") [ -s "$S/secret.json" ] && cat "$S/secret.json" || { echo "ResourceNotFoundException" >&2; exit 254; } ;;
  "secretsmanager put-secret-value")
    for a in "$@"; do case "$a" in file://*) cp "${a#file://}" "$S/secret.json" ;; esac; done ;;
esac
exit 0
"""