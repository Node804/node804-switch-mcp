"""Secret-redaction helpers for error messages and log lines.

The RPC transport uses HTTP Basic auth, so an ``Authorization: Basic ...``
header (base64 of ``user:pass``) can surface in a stringified request, and a
URL with embedded ``user:pass@`` credentials can appear in transport errors.
The SSH transport can echo a password prompt line. Every code path that turns
an exception into a log line or tool response runs it through here.
"""

from __future__ import annotations

import re
from typing import Final

REDACTED: Final = "***REDACTED***"

_BASIC_AUTH_RE: Final = re.compile(
    r"(?P<name>Authorization['\"]?\s*[:=]\s*['\"]?Basic\s+)(?P<val>[A-Za-z0-9+/=]+)",
    flags=re.IGNORECASE,
)
_URL_CREDS_RE: Final = re.compile(r"(?P<scheme>https?://)(?P<creds>[^/\s@]+:[^/\s@]+)@")
_PASSWORD_RE: Final = re.compile(
    r"(?P<name>password)(?P<sep>['\"]?\s*[:=]\s*['\"]?)(?P<val>[^\s'\"<>&,}]+)",
    flags=re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Strip Basic-auth headers, URL credentials, and passwords from a string."""
    if not text:
        return text
    text = _BASIC_AUTH_RE.sub(lambda m: f"{m.group('name')}{REDACTED}", text)
    text = _URL_CREDS_RE.sub(lambda m: f"{m.group('scheme')}{REDACTED}@", text)
    text = _PASSWORD_RE.sub(lambda m: f"{m.group('name')}{m.group('sep')}{REDACTED}", text)
    return text


def redact_exception(exc: BaseException) -> str:
    """Render an exception as a redacted string (class name when ``str`` is empty)."""
    return redact_secrets(str(exc)) or exc.__class__.__name__


__all__ = ["REDACTED", "redact_exception", "redact_secrets"]
