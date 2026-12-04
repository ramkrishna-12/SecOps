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
