"""Evidence redaction.

Proof is computed on RAW responses; only the redacted copy is ever stored or
shown. This keeps tokens, cookies and card-like numbers out of reports.
"""

from __future__ import annotations

import re

from transport import Response
from models import Evidence

_SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_LONG_DIGITS = re.compile(r"\d{6,}")           # card / account-like sequences
_BEARER = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]+")


def _redact_text(text: str) -> str:
    text = _BEARER.sub("Bearer [REDACTED]", text)
    text = _EMAIL.sub("[EMAIL_REDACTED]", text)
    text = _LONG_DIGITS.sub("[DIGITS_REDACTED]", text)
    return text


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        out[k] = "[REDACTED]" if k.lower() in _SENSITIVE_HEADERS else _redact_text(v)
    return out


def to_evidence(
    label: str, resp: Response, request_headers: dict[str, str], max_body: int = 4000
) -> Evidence:
    body = _redact_text(resp.body)
    if len(body) > max_body:
        body = body[:max_body] + "\n...[TRUNCATED]"
    return Evidence(
        label=label,
        method=resp.method,
        url=resp.url,
        request_headers=_redact_headers(request_headers),
        response_status=resp.status,
        response_headers=_redact_headers(resp.headers),
        response_body=body,
        elapsed_ms=resp.elapsed_ms,
    )
