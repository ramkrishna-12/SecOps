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


@pytest.fixture
def host(tmp_path):
    b, s = tmp_path / "bin", tmp_path / "state"
    b.mkdir(); s.mkdir()
    for n, body in (("docker", V_DOCKER), ("aws", V_AWS)):
        (b / n).write_text(body); (b / n).chmod(0o755 | stat.S_IEXEC)
    opt = tmp_path / "opt"; opt.mkdir(); (opt / "current_digest").write_text(DIGEST)
    return {"PATH": f"{b}:{os.environ['PATH']}", "STUB_STATE": str(s), "STATE_DIR": str(opt), "RUN_DIR": str(tmp_path / "run"),
            "REPOSITORY": REPO, "REGION": "ap-south-1", "DB_SECRET_ARN": "arn:x:secret:db", "DB_NAME": "app",
            "STUB_VERIFY_JSON": '{"users": 3, "documents": 7, "newest_document_epoch": 1700000000}',
            "RESTORE_HOST": "restore.abc.ap-south-1.rds.amazonaws.com"}, s


def verify(host, **over):
    e, _ = host
    return subprocess.run(["bash", str(VERIFY)], env={**e, **over}, capture_output=True, text=True)

def test_verify_succeeds_and_uses_the_pinned_deployed_image(host):
    r = verify(host)
    assert r.returncode == 0 and "readable" in r.stdout
    run = (host[1] / "run.log").read_text()
    assert f"{REPO}@{DIGEST}" in run
    for flag in ("--read-only", "--cap-drop ALL", "no-new-privileges", "--rm"):
        assert flag in run


def test_verify_fails_when_the_restored_database_is_empty(host):
    r = verify(host, STUB_VERIFY_JSON='{"users": 0, "documents": 0, "newest_document_epoch": 0}')
    assert r.returncode == 4 and "NOT usable" in r.stdout
    

def test_verify_credentials_stay_off_command_lines_and_envfile_is_removed(host):
    verify(host)
    s = host[1]
    assert "db-pass-from-sm" not in (s / "calls.log").read_text() + (s / "run.log").read_text()
    content = (s / "env.copy").read_text()
    assert "DB_PASSWORD=db-pass-from-sm" in content and "DB_HOST=restore.abc" in content
    assert (s / "env.mode").read_text().strip() == "600"
    assert not (Path(host[0]["RUN_DIR"]) / "restore-verify.env").exists()


@pytest.mark.parametrize("bad", ["evil.example.com", "db; rm -rf /", "x.rds.amazonaws.com.evil.io", "$(id).rds.amazonaws.com", ""])
def test_verify_only_talks_to_rds_endpoints(host, bad):
    r = verify(host, RESTORE_HOST=bad)
    assert r.returncode != 0
    assert not (host[1] / "calls.log").exists()


def test_verify_needs_a_deployed_image(host):
    (Path(host[0]["STATE_DIR"]) / "current_digest").unlink()
    assert verify(host).returncode == 2

