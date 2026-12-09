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


# ---------------------------------------------------------------- mini evaluator
TOKEN = re.compile(r'\s*(&&|\|\||!=|=|\(|\)|\{|\}|"(?:[^"\\]|\\.)*"|\$[\w.\[\]*]+|NOT EXISTS|EXISTS|[^\s(){}=!&|]+)')


def tokenize(s):
    pos, out = 0, []
    while pos < len(s):
        m = TOKEN.match(s, pos)
        if not m:
            break
        out.append(m.group(1))
        pos = m.end()
    return out


def resolve(event, path):
    cur = [event]
    for part in path[2:].split("."):
        name, idx = (part.split("[")[0], part.split("[")[1].rstrip("]")) if "[" in part else (part, None)
        nxt = []
        for c in cur:
            if isinstance(c, dict) and name in c:
                v = c[name]
                if idx is None:
                    nxt.append(v)
                elif isinstance(v, list):
                    nxt.extend(v if idx == "*" else [v[int(idx)]] if int(idx) < len(v) else [])
        cur = nxt
    return cur


def match(value, pattern):
    return isinstance(value, str) and fnmatch.fnmatchcase(value, pattern.strip('"'))


def evaluate(pattern, event):
    toks = [t for t in tokenize(pattern) if t not in ("{", "}")]
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def eat():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def parse_or():
        v = parse_and()
        while peek() == "||":
            eat()
            r = parse_and()
            v = v or r
        return v

    def parse_and():
        v = parse_term()
        while peek() == "&&":
            eat()
            r = parse_term()
            v = v and r
        return v

    def parse_term():
        if peek() == "(":
            eat()
            v = parse_or()
            eat()  # )
            return v
        path = eat()
        op = eat()
        vals = resolve(event, path)
        if op == "NOT EXISTS":
            return not vals
        if op == "EXISTS":
            return bool(vals)
        rhs = eat()
        if op == "=":
            return any(match(v, rhs) for v in vals)
        if op == "!=":
            return any(isinstance(v, str) and not match(v, rhs) for v in vals)
        raise AssertionError(f"unsupported operator {op}")

    return parse_or()