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


@pytest.fixture
def env(tmp_path):
    b, s = tmp_path / "bin", tmp_path / "state"
    b.mkdir(); s.mkdir()
    (b / "aws").write_text(AWS); (b / "aws").chmod(0o755 | stat.S_IEXEC)
    (s / "alarm_state").write_text("ALARM")
    return {"PATH": f"{b}:{os.environ['PATH']}", "STUB_STATE": str(s), "AWS_REGION": "ap-south-1", "POLL_INTERVAL": "0",
            "DEADLINE_SECONDS": "1", "EVIDENCE_DIR": str(tmp_path / "evidence")}, s, tmp_path / "evidence"


def drill(env, name, **over):
    e, _, _ = env
    return subprocess.run(["bash", str(DRILL), name], env={**e, **over}, capture_output=True, text=True)


def calls(env):
    return (env[1] / "calls.log").read_text().splitlines() if (env[1] / "calls.log").exists() else []


def test_iam_drill_passes_records_evidence_and_cleans_up(env):
    r = drill(env, "iam-policy-change")
    assert r.returncode == 0, r.stdout + r.stderr
    c = "\n".join(calls(env))
    assert c.index("iam create-policy") < c.index("iam delete-policy")
    assert "RESULT: PASS" in r.stdout
    report = next(env[2].glob("alert-drill-iam-policy-change-*.md")).read_text()
    assert "iam-policy-changes" in report and "Result: PASS" in report


def test_drill_fails_when_the_alarm_never_fires_but_still_cleans_up(env):
    (env[1] / "alarm_state").write_text("OK")
    r = drill(env, "iam-policy-change")
    assert r.returncode == 1 and "RESULT: FAIL" in r.stdout
    assert "iam delete-policy" in "\n".join(calls(env))
    assert "NOT triggered" in next(env[2].glob("*.md")).read_text()


def test_access_key_drill_deletes_the_key_before_the_user(env):
    assert drill(env, "access-key-creation").returncode == 0
    c = "\n".join(calls(env))
    assert c.index("delete-access-key") < c.index("iam delete-user")


def test_public_sg_drill_opens_8443_to_the_world_then_deletes_the_group_and_watches_two_alarms(env):
    r = drill(env, "public-security-group")
    assert r.returncode == 0, r.stdout + r.stderr
    c = "\n".join(calls(env))
    assert "--port 8443 --cidr 0.0.0.0/0" in c and "delete-security-group" in c
    assert c.count("describe-alarms") >= 2
    assert "public-security-group-ingress" in c and "security-group-changes" in c


def test_cleanup_runs_even_if_the_drill_itself_breaks_midway(env):
    r = drill(env, "public-security-group", FAIL_AUTHORIZE="1")
    assert r.returncode != 0
    assert "delete-security-group --region ap-south-1 --group-id sg-999" in "\n".join(calls(env))


def test_secret_drill_never_prints_the_secret(env):
    r = drill(env, "secret-read")
    assert r.returncode == 0
    assert "get-secret-value" in "\n".join(calls(env))
    assert "--query VersionId" in "\n".join(calls(env))  # only the version id is requested, never SecretString


def test_unauthorized_api_drill_makes_twelve_denied_calls(env):
    assert drill(env, "unauthorized-api").returncode == 0
    assert sum("sts assume-role" in c for c in calls(env)) == 12


def test_unknown_drill_is_refused(env):
    r = drill(env, "format-the-disk")
    assert r.returncode == 2 and calls(env) == []


# ---------------------------------------------------------------- evidence scaffolding
def test_new_evidence_creates_a_record_and_refuses_to_overwrite(tmp_path):
    e = {**os.environ, "EVIDENCE_DIR": str(tmp_path)}
    r = subprocess.run(["bash", str(EVID), "N-24", "Health check fails"], env=e, capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0
    text = (tmp_path / "N-24" / "README.md").read_text()
    assert "N-24 - Health check fails" in text and "## Result" in text
    again = subprocess.run(["bash", str(EVID), "N-24", "x"], env=e, capture_output=True, text=True, cwd=ROOT)
    assert again.returncode == 1


@pytest.mark.parametrize("bad", ["24", "N-1", "n-24", "../../etc"])
def test_new_evidence_rejects_bad_ids(tmp_path, bad):
    e = {**os.environ, "EVIDENCE_DIR": str(tmp_path)}
    assert subprocess.run(["bash", str(EVID), bad, "t"], env=e, capture_output=True, cwd=ROOT).returncode == 2
