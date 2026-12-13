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


@pytest.fixture
def env(tmp_path):
    b, s = tmp_path / "bin", tmp_path / "state"
    b.mkdir(); s.mkdir()
    (b / "aws").write_text(AWS); (b / "aws").chmod(0o755 | stat.S_IEXEC)
    return {"PATH": f"{b}:{os.environ['PATH']}", "STUB_STATE": str(s), "AWS_REGION": "ap-south-1",
            "XDG_RUNTIME_DIR": str(tmp_path)}, s


def run(env, *args):
    return subprocess.run(["bash", str(SCRIPT), *args], env=env[0], capture_output=True, text=True)


def stored(env) -> dict:
    return json.loads((env[1] / "secret.json").read_text())


def test_first_seed_creates_all_three_values_with_adequate_length(env):
    r = run(env, "staging")
    assert r.returncode == 0, r.stderr
    d = stored(env)
    assert set(d) == {"jwt_secret", "mfa_secret", "admin_password"}
    assert len(d["jwt_secret"]) == 64 and len(d["mfa_secret"]) == 64 and len(d["admin_password"]) == 28
    assert d["jwt_secret"] != d["mfa_secret"] and d["jwt_secret"].isalnum()


def test_secret_values_never_appear_in_argv_or_output(env):
    r = run(env, "staging")
    d = stored(env)
    calls = (env[1] / "calls.log").read_text()
    for v in d.values():
        assert v not in calls and v not in r.stdout + r.stderr
    assert "file://" in calls  # uploaded from a file, not from the command line


def test_reseeding_is_refused_so_mfa_enrolments_survive(env):
    run(env, "staging")
    before = stored(env)
    r = run(env, "staging")
    assert r.returncode == 1 and "already seeded" in r.stderr
    assert stored(env) == before
