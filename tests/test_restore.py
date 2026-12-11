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