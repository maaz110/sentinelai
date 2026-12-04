"""HTTP transport abstraction.

Kept behind an interface so the engine can run against a FakeTransport offline
(for tests / demos) or a real httpx transport against an authorised target.
Every destructive capability is withheld here by default.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    url: str
    method: str


class Transport(Protocol):
    def request(
        self, method: str, url: str, headers: dict[str, str] | None = None
    ) -> Response: ...


# Only non-destructive verbs are ever allowed from the validation layer.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


class HttpxTransport:
    """Real transport. Enforces the safe-method allowlist and a per-run cap."""

    def __init__(self, timeout: float = 15.0, max_requests: int = 200) -> None:
        self._timeout = timeout
        self._max_requests = max_requests
        self._count = 0

    def request(
        self, method: str, url: str, headers: dict[str, str] | None = None
    ) -> Response:
        import time

        import httpx  # lazy import so the package loads without httpx installed

        method = method.upper()
        if method not in SAFE_METHODS:
            raise PermissionError(f"method {method} is not allowed from validation layer")
        self._count += 1
        if self._count > self._max_requests:
            raise RuntimeError("per-run request cap exceeded (safety stop)")

        start = time.perf_counter()
        resp = httpx.request(
            method, url, headers=headers or {}, timeout=self._timeout, follow_redirects=False
        )
        elapsed = (time.perf_counter() - start) * 1000.0
        return Response(
            status=resp.status_code,
            headers=dict(resp.headers),
            body=resp.text,
            elapsed_ms=round(elapsed, 2),
            url=url,
            method=method,
        )
