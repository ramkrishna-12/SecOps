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


def fired(event) -> set[str]:
    return {name for name, pat in PATTERNS.items() if evaluate(pat, event)}


# ---------------------------------------------------------------- realistic events
ACCT = "123456789012"
role = lambda name, sess="session": f"arn:aws:sts::{ACCT}:assumed-role/{name}/{sess}"
HUMAN = role("AWSReservedSSO_Admin_0123456789abcdef", "ravan")
APPLY = role(f"{PROJECT}-ci-apply", "GitHubActions")
DEPLOY = role(f"{PROJECT}-ci-deploy-production", "GitHubActions")
INSTANCE = role(f"{PROJECT}-production-app", "i-0abc123def456")


def ev(name, arn=HUMAN, source="ec2.amazonaws.com", region=REGION, **extra):
    base = {"eventName": name, "eventSource": source, "awsRegion": region, "eventType": "AwsApiCall",
            "userIdentity": {"type": "AssumedRole", "arn": arn}}
    base.update(extra)
    return base


def test_all_sixteen_alarms_are_defined():
    assert len(PATTERNS) == 16


POSITIVE = [
    (ev("PutRolePolicy", source="iam.amazonaws.com"), "iam-policy-changes"),
    (ev("AttachRolePolicy", source="iam.amazonaws.com"), "iam-policy-changes"),
    (ev("CreateAccessKey", source="iam.amazonaws.com"), "access-key-creation"),
    (ev("StopLogging", source="cloudtrail.amazonaws.com"), "audit-logging-changes"),
    (ev("DeleteTrail", source="cloudtrail.amazonaws.com"), "audit-logging-changes"),
    (ev("DeleteDetector", source="guardduty.amazonaws.com"), "security-controls-disabled"),
    (ev("DisassociateWebACL", source="wafv2.amazonaws.com"), "security-controls-disabled"),
    (ev("DeleteFlowLogs"), "security-controls-disabled"),
    (ev("ScheduleKeyDeletion", source="kms.amazonaws.com"), "security-controls-disabled"),
    (ev("DeleteRecoveryPoint", source="backup.amazonaws.com"), "security-controls-disabled"),
    (ev("PutBucketPolicy", source="s3.amazonaws.com"), "s3-exposure-changes"),
    (ev("PutAccountPublicAccessBlock", source="s3.amazonaws.com"), "s3-exposure-changes"),
    (ev("RevokeSecurityGroupIngress"), "security-group-changes"),
    (ev("CreateRoute"), "network-path-changes"),
    (ev("AttachInternetGateway"), "network-path-changes"),
    (ev("CreateNatGateway"), "network-path-changes"),
    (ev("RunInstances"), "unexpected-compute-creation"),
    (ev("RunInstances", region="us-east-1"), "compute-in-unapproved-region"),
    (ev("GetSecretValue", source="secretsmanager.amazonaws.com"), "unexpected-secret-read"),
    (ev("GetSecretValue", arn=INSTANCE, source="secretsmanager.amazonaws.com", errorCode="AccessDenied"), "secret-access-denied"),
    (ev("SendCommand", source="ssm.amazonaws.com"), "unauthorized-deployment"),
    (ev("ListUsers", source="iam.amazonaws.com", errorCode="AccessDenied"), "unauthorized-api-calls"),
    (ev("RunInstances", errorCode="Client.UnauthorizedOperation"), "unauthorized-api-calls"),
    ({"eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCT}:user/bob"},
      "additionalEventData": {"MFAUsed": "No"}, "responseElements": {"ConsoleLogin": "Success"}}, "console-login-without-mfa"),
    ({"eventName": "GetCallerIdentity", "eventType": "AwsApiCall", "userIdentity": {"type": "Root", "arn": f"arn:aws:iam::{ACCT}:root"}},
     "root-account-usage"),
    (ev("AuthorizeSecurityGroupIngress", requestParameters={"ipPermissions": {"items": [
        {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}),
     "public-security-group-ingress"),
    (ev("AuthorizeSecurityGroupIngress", requestParameters={"ipPermissions": {"items": [
        {"ipProtocol": "tcp", "ipv6Ranges": {"items": [{"cidrIpv6": "::/0"}]}}]}}), "public-security-group-ingress"),
]


@pytest.mark.parametrize("event, alarm", POSITIVE)
def test_alarm_fires_on_the_event_it_is_meant_for(event, alarm):
    assert alarm in fired(event)


@pytest.mark.parametrize("event, alarm", [
    (ev("RunInstances", arn=APPLY), "unexpected-compute-creation"),                      # the approved pipeline
    (ev("RunInstances"), "compute-in-unapproved-region"),                               # right region
    (ev("GetSecretValue", arn=INSTANCE, source="secretsmanager.amazonaws.com"), "unexpected-secret-read"),  # the app itself
    (ev("SendCommand", arn=DEPLOY, source="ssm.amazonaws.com"), "unauthorized-deployment"),  # the pipeline deploy role
    (ev("SendCommand", arn=APPLY, source="ssm.amazonaws.com"), "access-key-creation"),
    (ev("AuthorizeSecurityGroupIngress", requestParameters={"ipPermissions": {"items": [
        {"ipProtocol": "tcp", "fromPort": 443, "toPort": 443, "ipRanges": {"items": [{"cidrIp": "10.20.0.0/16"}]}}]}}),
     "public-security-group-ingress"),                                                  # private CIDR is fine
    ({"eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser"}, "additionalEventData": {"MFAUsed": "Yes"},
      "responseElements": {"ConsoleLogin": "Success"}}, "console-login-without-mfa"),   # MFA used
    ({"eventName": "ConsoleLogin", "userIdentity": {"type": "IAMUser"}, "additionalEventData": {"MFAUsed": "No"},
      "responseElements": {"ConsoleLogin": "Failure"}}, "console-login-without-mfa"),   # failed login is not "login without MFA"
    ({"eventName": "AssumeRole", "eventType": "AwsServiceEvent", "userIdentity": {"type": "Root", "invokedBy": "backup.amazonaws.com"}},
     "root-account-usage"),                                                              # AWS acting on the root's behalf
])
def test_alarm_stays_quiet_on_legitimate_activity(event, alarm):
    assert alarm not in fired(event)


@pytest.mark.parametrize("name", ["DescribeInstances", "ListBuckets", "GetObject", "AssumeRoleWithWebIdentity", "PutLogEvents"])
def test_ordinary_reads_and_logins_trigger_nothing(name):
    assert fired(ev(name, arn=APPLY)) == set()


def test_every_alarm_is_exercised_by_at_least_one_positive_case():
    assert {alarm for _, alarm in POSITIVE} == set(PATTERNS)


def test_the_evaluator_itself_is_not_trivially_permissive():
    """Guards against a vacuous test-suite: the evaluator must be able to say NO."""
    assert evaluate("{ ($.eventName = Foo) }", {"eventName": "Foo"}) is True
    assert evaluate("{ ($.eventName = Foo) }", {"eventName": "Bar"}) is False
    assert evaluate('{ ($.a = "x*") && ($.b = y) }', {"a": "xyz", "b": "n"}) is False
    assert evaluate('{ ($.a = "x*") || ($.b = y) }', {"a": "q", "b": "y"}) is True
    assert evaluate('{ $.a != "x*" }', {"a": "xyz"}) is False
    assert evaluate('{ $.a != "x*" }', {}) is False                      # missing field never matches
    assert evaluate("{ $.a NOT EXISTS }", {}) is True
    assert evaluate("{ $.l[*].v = 1 }", {"l": [{"v": "2"}, {"v": "1"}]}) is True
    assert evaluate("{ $.l[*].v = 1 }", {"l": [{"v": "2"}]}) is False


def test_a_deliberately_broken_pattern_would_be_caught():
    broken = PATTERNS["unexpected-compute-creation"].replace("ci-apply", "ci-nothing")
    assert evaluate(broken, ev("RunInstances", arn=APPLY)) is True   # the exclusion no longer works...
    assert evaluate(PATTERNS["unexpected-compute-creation"], ev("RunInstances", arn=APPLY)) is False  # ...and the real one does


def test_patterns_respect_the_cloudwatch_length_limit():
    assert all(len(p) <= 1024 for p in PATTERNS.values())
