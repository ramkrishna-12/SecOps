"""Security audit events: one JSON object per line on stdout.

In AWS the container log driver ships stdout to CloudWatch Logs, where metric filters turn these events
into the alarms required by spec 13.2 (repeated failed authentication, privilege-escalation attempts...).

Rules: never log secrets (passwords, OTP codes, tokens, cookies); cap the length of every value;
json.dumps escapes control characters, so user input can never forge an extra log line.
"""
from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

MAX_VALUE_LEN = 128


class _StdoutHandler(logging.StreamHandler):
    """Always writes to the *current* sys.stdout (keeps the handler testable and container-friendly)."""

    def __init__(self) -> None:
        super().__init__()

    @property  # type: ignore[override]
    def stream(self):
        return sys.stdout

    @stream.setter
    def stream(self, _value) -> None:
        return None


_logger = logging.getLogger("security.audit")
if not _logger.handlers:
    _handler = _StdoutHandler()
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False


def _clean(value):
    if isinstance(value, str):
        return value[:MAX_VALUE_LEN]
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return str(value)[:MAX_VALUE_LEN]


def event(name: str, **fields) -> None:
    record = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": name}
    record.update({k: _clean(v) for k, v in fields.items()})
    _logger.info(json.dumps(record, separators=(",", ":"), ensure_ascii=True))
