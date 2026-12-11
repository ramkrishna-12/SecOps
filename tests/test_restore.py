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


# ----------------------------------------------------------------------------- restore-test.sh (operator drill)
R_AWS = r"""#!/bin/bash
S="$STUB_STATE"; echo "aws $*" >> "$S/calls.log"
q=""; for ((i=1;i<=$#;i++)); do [ "${!i}" = "--query" ] && { j=$((i+1)); q="${!j}"; }; done
case "$1 $2" in
  "rds describe-db-instances")
    case "$q" in
      *DBSubnetGroupName*) echo subnet-grp ;; *VpcSecurityGroupId*) printf 'sg-111\tsg-222\n' ;;
      *DBInstanceClass*) echo db.t4g.micro ;; *DBParameterGroupName*) echo pg-name ;;
      *LatestRestorableTime*) cat "$S/latest_restorable" ;;
      *Endpoint.Address*) echo restore.abc.ap-south-1.rds.amazonaws.com ;;
    esac ;;
  "rds describe-db-snapshots")
    case "$q" in *].DBSnapshotIdentifier*) echo rds:snap-1 ;; *].SnapshotCreateTime*) cat "$S/snapshot_time" ;; esac ;;
  "rds restore-db-instance-to-point-in-time"|"rds restore-db-instance-from-db-snapshot")
    [ "${FAIL_RESTORE:-0}" = 1 ] && exit 1; echo "$*" > "$S/restore.args" ;;
  "rds wait") sleep "${WAIT_SECONDS:-0}" ;;
  "rds delete-db-instance") echo "$*" >> "$S/deletes.log" ;;
  "ssm send-command") echo cmd-1 ;;
  "ssm list-command-invocations")
    if [[ "$q" == *CommandPlugins* ]]; then echo "RESTORE-VERIFY ${STUB_VERIFY_JSON}"; else printf 'i-1\t%s\n' "${STUB_SSM_STATUS:-Success}"; fi ;;
  "sts get-caller-identity") echo arn:aws:sts::1:assumed-role/Admin/me ;;
esac
"""


@pytest.fixture
def drill(tmp_path):
    b, s = tmp_path / "bin", tmp_path / "state"
    b.mkdir(); s.mkdir()
    (b / "aws").write_text(R_AWS); (b / "aws").chmod(0o755 | stat.S_IEXEC)
    now = datetime.now(timezone.utc)
    (s / "latest_restorable").write_text(iso(now - timedelta(seconds=120)))
    (s / "snapshot_time").write_text(iso(now - timedelta(hours=3)))
    env = {"PATH": f"{b}:{os.environ['PATH']}", "STUB_STATE": str(s), "AWS_REGION": "ap-south-1", "POLL_INTERVAL": "0",
           "DEADLINE_SECONDS": "5", "EVIDENCE_DIR": str(tmp_path / "evidence"),
           "STUB_VERIFY_JSON": '{"users": 3, "documents": 7, "newest_document_epoch": 1700000000}'}
    return env, s, tmp_path / "evidence"


def run_drill(drill, *args, **over):
    env, _, _ = drill
    return subprocess.run(["bash", str(RESTORE), *args], env={**env, **over}, capture_output=True, text=True)


def deletes(drill):
    f = drill[1] / "deletes.log"
    return f.read_text().splitlines() if f.exists() else []


def test_pitr_drill_passes_writes_evidence_and_deletes_only_the_copy(drill):
    r = run_drill(drill, "production")
    assert r.returncode == 0, r.stdout + r.stderr
    report = next(drill[2].glob("restore-test-production-*.md")).read_text()
    assert "**PASS**" in report and "RPO observed" in report and "RTO observed" in report
    rpo = int(re.search(r"RPO observed.*?\*\*(\d+) s\*\*", report).group(1))
    assert 100 <= rpo <= 200  # the stub's data point was 120 s old
    args = (drill[1] / "restore.args").read_text()
    for needle in ("--use-latest-restorable-time", "--no-publicly-accessible", "subnet-grp", "sg-111", "sg-222", "--no-deletion-protection"):
        assert needle in args
    d = deletes(drill)
    assert len(d) == 1 and "-restore-test-" in d[0] and "--skip-final-snapshot" in d[0]
    assert "--db-instance-identifier secure-devsecops-production-db " not in d[0] + " "  # never the real database


def test_rpo_over_target_fails_but_still_cleans_up(drill):
    (drill[1] / "latest_restorable").write_text(iso(datetime.now(timezone.utc) - timedelta(hours=2)))
    r = run_drill(drill, "production")
    assert r.returncode == 1 and "RPO" in r.stdout and "FAIL" in r.stdout
    assert len(deletes(drill)) == 1


def test_rto_over_target_fails(drill):
    r = run_drill(drill, "staging", WAIT_SECONDS="2", RTO_TARGET_SECONDS="1")
    assert r.returncode == 1 and "RTO" in r.stdout and len(deletes(drill)) == 1


def test_failed_data_verification_fails_the_drill(drill):
    r = run_drill(drill, "production", STUB_SSM_STATUS="Failed")
    assert r.returncode == 1 and "data verification failed" in r.stdout
    assert len(deletes(drill)) == 1


def test_if_the_restore_itself_fails_nothing_is_deleted(drill):
    r = run_drill(drill, "production", FAIL_RESTORE="1")
    assert r.returncode != 0 and deletes(drill) == []


def test_snapshot_mode_uses_the_newest_snapshot_and_its_age_as_rpo(drill):
    r = run_drill(drill, "production", "snapshot", RPO_TARGET_SECONDS="999999")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "--db-snapshot-identifier rds:snap-1" in (drill[1] / "restore.args").read_text()
    report = next(drill[2].glob("restore-test-production-*.md")).read_text()
    rpo = int(re.search(r"RPO observed.*?\*\*(\d+) s\*\*", report).group(1))
    assert 3 * 3600 - 60 <= rpo <= 3 * 3600 + 60


@pytest.mark.parametrize("args", [("dev",), ("production", "magic"), ("",)])
def test_bad_arguments_are_rejected_before_any_aws_call(drill, args):
    r = run_drill(drill, *args)
    assert r.returncode != 0 and not (drill[1] / "calls.log").exists()
