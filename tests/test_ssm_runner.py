"""Tests scripts/ssm-run-and-wait.sh with a stubbed `aws` CLI."""
import os
import stat
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ssm-run-and-wait.sh"

AWS = r"""#!/bin/bash
echo "aws $*" >> "$STUB_STATE/calls.log"
case "$2" in
  send-command) echo "cmd-123" ;;
  list-command-invocations)
    if [[ "$*" == *"CommandPlugins"* ]]; then echo "on-host output: $(cat "$STUB_STATE/output")"
    else cat "$STUB_STATE/rows"; fi ;;
esac
"""


@pytest.fixture
def env(tmp_path):
    b, s = tmp_path / "bin", tmp_path / "state"
    b.mkdir(); s.mkdir()
    (b / "aws").write_text(AWS)
    (b / "aws").chmod(0o755 | stat.S_IEXEC)
    (s / "output").write_text("DEPLOYED sha256:x")
    return {"PATH": f"{b}:{os.environ['PATH']}", "STUB_STATE": str(s), "AWS_REGION": "ap-south-1",
            "POLL_INTERVAL": "0", "DEADLINE_SECONDS": "2"}, s


def run(env, rows, *args):
    e, s = env
    (s / "rows").write_text(rows)
    return subprocess.run(["bash", str(SCRIPT), *args], env=e, capture_output=True, text=True)


def test_success_on_all_targets(env):
    r = run(env, "i-1\tSuccess\n", "doc", "staging", "sha256:" + "a" * 64)
    assert r.returncode == 0 and "success on all targets" in r.stdout
    calls = (env[1] / "calls.log").read_text()
    assert "Key=tag:Environment,Values=staging" in calls and "ImageDigest=sha256:" in calls


def test_any_failed_target_fails_the_job_and_shows_output(env):
    r = run(env, "i-1\tSuccess\ni-2\tFailed\n", "doc", "staging")
    assert r.returncode == 1 and "did not succeed" in r.stdout + r.stderr and "on-host output" in r.stdout


def test_failed_deploy_is_a_failure_even_if_the_host_rolled_back(env):
    r = run(env, "i-1\tFailed\n", "doc", "production", "sha256:" + "b" * 64)
    assert r.returncode == 1


def test_no_matching_instance_times_out_instead_of_passing(env):
    r = run(env, "", "doc", "staging")
    assert r.returncode == 1 and "timed out" in r.stdout + r.stderr


def test_in_progress_never_counts_as_success(env):
    r = run(env, "i-1\tInProgress\n", "doc", "staging")
    assert r.returncode == 1


def test_rollback_document_needs_no_digest(env):
    r = run(env, "i-1\tSuccess\n", "rollback-doc", "staging")
    assert r.returncode == 0
    assert "ImageDigest" not in (env[1] / "calls.log").read_text()
