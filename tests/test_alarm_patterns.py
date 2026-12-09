"""Checks each CloudTrail alarm's filter logic against realistic CloudTrail events.

HONESTY NOTE: this uses a small evaluator I wrote for the subset of CloudWatch Logs JSON-filter syntax the
patterns use (=, !=, *, &&, ||, NOT EXISTS, [*]). It proves the *logic* (right field paths, right
exclusions); only a real `terraform apply` proves CloudWatch accepts the syntax. Assumption: a comparison
against a field that does not exist is false (including !=).
"""
import fnmatch
import re
from pathlib import Path

import hcl2
import pytest

ALARMS_TF = Path(__file__).resolve().parents[1] / "terraform" / "bootstrap" / "alarms.tf"
PROJECT, REGION = "secure-devsecops", "ap-south-1"


# ---------------------------------------------------------------- pattern loading (kept in sync with Terraform)
def load_patterns() -> dict[str, str]:
    d = hcl2.load(open(ALARMS_TF))
    loc = {}
    for blk in d["locals"]:
        loc.update(blk)
    un = lambda x: x[0] if isinstance(x, list) and x and isinstance(x[0], dict) else x
    out = {}
    for k, v in un(loc["event_groups"]).items():
        v = un(v)
        ev = v["events"][0] if isinstance(v["events"][0], list) else v["events"]
        out[k] = "{ " + " || ".join(f"($.eventName = {e})" for e in ev) + " }"
    for k, v in un(loc["pattern_filters"]).items():
        out[k] = (un(v)["pattern"].replace("${var.project}", PROJECT).replace("${var.region}", REGION).replace('\\"', '"'))
    return out


PATTERNS = load_patterns()
