"""Scope enforcement interface.

NOTE: this is the lightweight hook the validation engine calls. The full
production scope guard (DNS-rebinding defence, connection-time destination
re-resolution, private-IP / metadata-endpoint blocking, IPv6 bypass checks)
lives in security/scope_guard.py and implements this same ScopeGuard protocol.
A finding that is not provably in scope is NEVER tested.
"""

from __future__ import annotations

from typing import Protocol
from urllib.parse import urlparse


class ScopeGuard(Protocol):
    def is_authorized(self, url: str) -> bool: ...


class SimpleAllowlistGuard:
    """Exact-host allowlist. Demo-grade; production guard plugs in via the same API."""

    def __init__(self, allowed_hosts: set[str]) -> None:
        self._allowed = {h.lower() for h in allowed_hosts}

    def is_authorized(self, url: str) -> bool:
        host = (urlparse(url).hostname or "").lower()
        return host in self._allowed
