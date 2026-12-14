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