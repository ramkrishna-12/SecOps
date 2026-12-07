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
AWS = r"""#!/bin/bash
case "$1 $2" in
  "ecr get-login-password") echo "stub-ecr-password" ;;
  "ssm get-parameters-by-path") printf '/p/db_host\tdb.internal\n/p/db_name\tapp\n/p/require_database\ttrue\n' ;;
  "secretsmanager get-secret-value")
    case "$*" in
      *db-secret*) echo '{"username":"appadmin","password":"db-pass-from-sm"}' ;;
      *) if [ -n "$STUB_PREVIOUS_KEY" ]; then echo '{"jwt_secret":"jwt-from-sm","mfa_secret":"mfa-from-sm","admin_password":"admin-from-sm","mfa_secret_previous":"mfa-old-from-sm"}'
         else echo '{"jwt_secret":"jwt-from-sm","mfa_secret":"mfa-from-sm","admin_password":"admin-from-sm"}'; fi ;;
    esac ;;
esac
"""
CURL = r"""#!/bin/bash
[ -e "$STUB_STATE/c_app" ] || exit 7
if [ -n "${BAD_DIGEST:-}" ] && grep -q "$BAD_DIGEST" "$STUB_STATE/c_app"; then exit 22; fi
exit 0
"""


@pytest.fixture
def env(tmp_path):
    bin_dir, state = tmp_path / "bin", tmp_path / "state"
    bin_dir.mkdir(); state.mkdir()
    for name, body in (("docker", DOCKER), ("aws", AWS), ("curl", CURL)):
        p = bin_dir / name
        p.write_text(body)
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    return {
        "PATH": f"{bin_dir}:{os.environ['PATH']}", "STUB_STATE": str(state),
        "STATE_DIR": str(tmp_path / "opt-app"), "RUN_DIR": str(tmp_path / "run-app"),
        "REPOSITORY": REPO, "REGION": "ap-south-1", "CONFIG_PATH": "/p/",
        "DB_SECRET_ARN": "arn:aws:secretsmanager:x:y:secret:db-secret", "APP_SECRET_ARN": "arn:aws:secretsmanager:x:y:secret:app",
        "LOG_GROUP": "/lg", "ENV_NAME": "staging", "HEALTH_INTERVAL": "0", "HEALTH_TRIES": "3",
    }


def deploy(env, digest, **extra):
    e = {**env, "IMAGE_DIGEST": digest, **extra}
    return subprocess.run(["bash", str(SCRIPT)], env=e, capture_output=True, text=True)


def running(env) -> str:
    return (Path(env["STUB_STATE"]) / "c_app").read_text().strip()


def state(env, name) -> str:
    return (Path(env["STATE_DIR"]) / name).read_text().strip()


def test_script_has_no_ssm_parameter_syntax_and_parses():
    assert "{{" not in SCRIPT.read_text()  # SSM would try to interpret it
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0


def test_first_deploy_runs_the_exact_digest_hardened(env):
    r = deploy(env, V1)
    assert r.returncode == 0, r.stdout + r.stderr
    assert running(env) == f"{REPO}@{V1}"
    run = (Path(env["STUB_STATE"]) / "run.log").read_text()
    for flag in ("--read-only", "--cap-drop ALL", "no-new-privileges", "--pids-limit", "--memory", "--env-file", "awslogs"):
        assert flag in run
    assert state(env, "current_digest") == V1


def test_secrets_never_appear_on_a_command_line_and_envfile_is_private_and_removed(env):
    deploy(env, V1)
    s = Path(env["STUB_STATE"])
    cmdlines = (s / "run.log").read_text() + (s / "calls.log").read_text()
    for secret in ("db-pass-from-sm", "jwt-from-sm", "mfa-from-sm", "admin-from-sm", "stub-ecr-password"):
        assert secret not in cmdlines
    content = (s / "envfile.copy").read_text()
    for line in ("DB_HOST=db.internal", "DB_USER=appadmin", "DB_PASSWORD=db-pass-from-sm", "JWT_SECRET=jwt-from-sm",
                 "MFA_ENCRYPTION_SECRET=mfa-from-sm", "ADMIN_PASSWORD=admin-from-sm", "REQUIRE_DATABASE=true"):
        assert line in content
    assert (s / "envfile.mode").read_text().strip() == "600"
    assert not (Path(env["RUN_DIR"]) / "app.env").exists()


def test_second_healthy_deploy_records_previous_version(env):
    assert deploy(env, V1).returncode == 0
    assert deploy(env, V2).returncode == 0
    assert running(env) == f"{REPO}@{V2}"
    assert state(env, "current_digest") == V2 and state(env, "previous_digest") == V1
    assert not (Path(env["STUB_STATE"]) / "c_app-previous").exists()


def test_unhealthy_deploy_rolls_back_automatically(env):
    assert deploy(env, V1).returncode == 0
    r = deploy(env, V2, BAD_DIGEST=V2)
    assert r.returncode == 1
    assert "ROLLED BACK" in r.stdout
    assert running(env) == f"{REPO}@{V1}"  # old version is serving again
    assert state(env, "current_digest") == V1  # and is still the recorded current version


def test_failing_first_deploy_has_nothing_to_roll_back_to(env):
    r = deploy(env, V1, BAD_DIGEST=V1)
    assert r.returncode == 1 and "no previous version" in r.stdout
    assert not (Path(env["STATE_DIR"]) / "current_digest").exists()


def test_container_that_cannot_even_start_is_rolled_back(env):
    assert deploy(env, V1).returncode == 0
    r = deploy(env, V2, FAIL_RUN="1")
    assert r.returncode == 1 and "ROLLED BACK" in r.stdout
    assert running(env) == f"{REPO}@{V1}"


def test_manual_rollback_swaps_back_to_previous_digest(env):
    deploy(env, V1)
    deploy(env, V2)
    prev = state(env, "previous_digest")  # the rollback document reads this file
    assert deploy(env, prev).returncode == 0
    assert running(env) == f"{REPO}@{V1}"
    assert state(env, "current_digest") == V1 and state(env, "previous_digest") == V2


@pytest.mark.parametrize("bad", ["latest", "sha256:abc", "sha256:" + "g" * 64, V1 + "; rm -rf /", "$(id)", ""])
def test_anything_but_a_sha256_digest_is_refused_before_touching_docker(env, bad):
    r = deploy(env, bad)
    assert r.returncode != 0
    assert not (Path(env["STUB_STATE"]) / "calls.log").exists()


def test_previous_mfa_key_is_passed_through_only_when_a_rotation_is_in_progress(env):
    assert deploy(env, V1).returncode == 0
    assert "MFA_ENCRYPTION_SECRET_PREVIOUS" not in (Path(env["STUB_STATE"]) / "envfile.copy").read_text()
    assert deploy(env, V2, STUB_PREVIOUS_KEY="1").returncode == 0
    content = (Path(env["STUB_STATE"]) / "envfile.copy").read_text()
    assert "MFA_ENCRYPTION_SECRET_PREVIOUS=mfa-old-from-sm" in content and "MFA_ENCRYPTION_SECRET=mfa-from-sm" in content


def test_refresh_of_the_same_digest_keeps_the_real_previous_version(env):
    deploy(env, V1)
    deploy(env, V2)                      # current V2, previous V1
    r = deploy(env, V2)                  # refresh (e.g. after a database password rotation)
    assert r.returncode == 0
    assert state(env, "current_digest") == V2
    assert state(env, "previous_digest") == V1   # NOT V2: a rollback must still go back to V1
    assert running(env) == f"{REPO}@{V2}"


def test_refresh_that_fails_rolls_back_to_the_same_version(env):
    deploy(env, V1)
    r = deploy(env, V1, BAD_DIGEST="nothing-matches")   # healthy refresh sanity
    assert r.returncode == 0
    r = deploy(env, V1, FAIL_RUN="1")                   # start failure during a refresh
    assert r.returncode == 1 and "ROLLED BACK" in r.stdout
    assert running(env) == f"{REPO}@{V1}"
