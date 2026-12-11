"""Docs must not drift from the infrastructure: every alarm/detection in Terraform has a runbook entry,
every negative test has an evidence slot, and every script a doc points at exists."""
import re
from pathlib import Path

import hcl2

ROOT = Path(__file__).resolve().parents[1]


def locals_of(path: str) -> dict:
    d = hcl2.load(open(ROOT / path))
    out = {}
    for blk in d.get("locals", []):
        out.update(blk)
    return out


def keys(x):
    x = x[0] if isinstance(x, list) and x and isinstance(x[0], dict) else x
    return set(x.keys())


def alarm_names() -> set[str]:
    names = set()
    b = locals_of("terraform/bootstrap/alarms.tf")
    names |= keys(b["event_groups"]) | keys(b["pattern_filters"])
    m = locals_of("terraform/modules/app-env/monitoring.tf")
    names |= keys(m["app_filters"]) | keys(m["infra_alarms"])
    names |= keys(locals_of("terraform/bootstrap/detection.tf")["detection_rules"])
    names |= {"os-auth-failures", "app-egress-rejected"}
    return names


def runbook_anchors() -> set[str]:
    text = (ROOT / "docs/runbooks/alert-response.md").read_text()
    return set(re.findall(r"^### (\S+)$", text, flags=re.M))


def test_every_alarm_and_detection_has_a_runbook_entry():
    missing = alarm_names() - runbook_anchors()
    assert not missing, f"no runbook entry for: {sorted(missing)}"


def test_runbook_has_no_orphan_entries():
    orphans = runbook_anchors() - alarm_names()
    assert not orphans, f"runbook entries with no alarm: {sorted(orphans)}"


def test_alarm_descriptions_point_at_the_runbook():
    for f in ("terraform/bootstrap/alarms.tf", "terraform/modules/app-env/monitoring.tf", "terraform/bootstrap/detection.tf", "terraform/platform/network.tf"):
        assert "alert-response.md#" in (ROOT / f).read_text() or "runbook" in (ROOT / f).read_text().lower(), f


def test_scripts_referenced_in_docs_exist():
    referenced = set()
    for md in (ROOT / "docs").rglob("*.md"):
        referenced |= set(re.findall(r"scripts/[\w.-]+\.sh", md.read_text()))
    referenced |= set(re.findall(r"scripts/[\w.-]+\.sh", (ROOT / "README.md").read_text()))
    missing = [s for s in referenced if not (ROOT / s).exists()]
    assert not missing, missing


def test_every_negative_test_has_an_evidence_slot():
    tests = set(re.findall(r"^\| (N-\d\d) \|", (ROOT / "docs/negative-tests.md").read_text(), flags=re.M))
    index = set(re.findall(r"^\| (N-\d\d) \|", (ROOT / "evidence/INDEX.md").read_text(), flags=re.M))
    assert tests and tests == index, f"only in tests: {sorted(tests - index)}; only in index: {sorted(index - tests)}"
