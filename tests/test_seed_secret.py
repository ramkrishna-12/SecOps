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


@pytest.mark.parametrize("what, field", [("jwt", "jwt_secret"), ("admin", "admin_password")])
def test_rotation_changes_only_the_named_field(env, what, field):
    run(env, "staging")
    before = stored(env)
    assert run(env, "staging", "--rotate", what).returncode == 0
    after = stored(env)
    assert after[field] != before[field]
    assert all(after[k] == before[k] for k in before if k != field)


def test_mfa_key_rotation_keeps_the_old_key_as_previous(env):
    run(env, "production")
    before = stored(env)
    assert run(env, "production", "--rotate", "mfa-key").returncode == 0
    after = stored(env)
    assert after["mfa_secret_previous"] == before["mfa_secret"] and after["mfa_secret"] != before["mfa_secret"]
    assert after["jwt_secret"] == before["jwt_secret"] and after["admin_password"] == before["admin_password"]


def test_cannot_start_a_second_mfa_rotation_before_finishing_the_first(env):
    run(env, "production")
    run(env, "production", "--rotate", "mfa-key")
    mid = stored(env)
    r = run(env, "production", "--rotate", "mfa-key")
    assert r.returncode == 1 and "finish the last rotation" in r.stderr
    assert stored(env) == mid


def test_drop_previous_completes_the_rotation(env):
    run(env, "production")
    run(env, "production", "--rotate", "mfa-key")
    assert run(env, "production", "--rotate", "drop-previous").returncode == 0
    assert "mfa_secret_previous" not in stored(env)
    assert run(env, "production", "--rotate", "drop-previous").returncode == 1  # nothing left to drop
    


def test_rotating_an_unseeded_secret_is_refused(env):
    r = run(env, "staging", "--rotate", "jwt")
    assert r.returncode == 1 and "not seeded" in r.stderr


@pytest.mark.parametrize("args", [(), ("dev",), ("staging", "--rotate", "everything"), ("staging", "--bogus")])
def test_bad_usage_is_rejected_before_any_aws_write(env, args):
    r = run(env, *args)
    assert r.returncode == 2
    calls = (env[1] / "calls.log").read_text() if (env[1] / "calls.log").exists() else ""
    assert "put-secret-value" not in calls
