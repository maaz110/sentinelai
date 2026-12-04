"""Offline demo: proves the engine passes a REAL IDOR and rejects a false positive,
with zero network access, using a FakeTransport that mimics two endpoints.

Run:  python3 demo_idor.py
Then point IdorBolaOracle at your local OWASP Juice Shop / crAPI with HttpxTransport
and a scope guard whose allowlist contains only your authorised test host.
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine import ValidationEngine          # noqa: E402
from models import Account, Finding, VulnClass  # noqa: E402
from oracle_base import OracleContext        # noqa: E402
from oracle_idor_bola import IdorBolaOracle  # noqa: E402
from scope import SimpleAllowlistGuard        # noqa: E402
from transport import Response                # noqa: E402

HOST = "https://test.local"

# Test data owned by two accounts the "researcher" controls.
ORDERS = {
    "1001": {"id": 1001, "owner": "alice", "item": "Laptop", "total": 1500, "card_last4": "4417"},
    "1002": {"id": 1002, "owner": "bob", "item": "Headphones", "total": 90, "card_last4": "8831"},
}
PROFILES = {
    "1001": {"id": 1001, "owner": "alice", "email": "alice@test.local"},
    "1002": {"id": 1002, "owner": "bob", "email": "bob@test.local"},
}
TOKENS = {"tok_A": "1001", "tok_B": "1002"}  # token -> the object id it owns


def _auth(headers):
    tok = (headers or {}).get("Authorization", "").replace("Bearer ", "")
    return TOKENS.get(tok)  # returns owner object id, or None if unauthenticated


class FakeTransport:
    """Two endpoints: /api/orders (VULNERABLE: no object-level authz) and
    /api/profile (SAFE: checks ownership)."""

    def request(self, method, url, headers=None):
        path = url[len(HOST):]
        owner_id = _auth(headers)

        def resp(status, body):
            return Response(status, {"content-type": "application/json"},
                            json.dumps(body) if body is not None else "", 3.0, url, method)

        if path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[-1]
            if owner_id is None:
                return resp(401, {"error": "unauthenticated"})
            # BUG: returns the order for ANY id as long as caller is logged in.
            return resp(200, ORDERS.get(oid, {"error": "not found"}))

        if path.startswith("/api/profile/"):
            oid = path.rsplit("/", 1)[-1]
            if owner_id is None:
                return resp(401, {"error": "unauthenticated"})
            # SAFE: you can only read your own profile.
            if oid != owner_id:
                return resp(403, {"error": "forbidden"})
            return resp(200, PROFILES.get(oid, {"error": "not found"}))

        return resp(404, {"error": "no route"})


def run():
    scope = SimpleAllowlistGuard({"test.local"})
    ctx = OracleContext(
        transport=FakeTransport(),
        scope=scope,
        accounts={
            "A": Account("A", {"Authorization": "Bearer tok_A"}, "1001"),
            "B": Account("B", {"Authorization": "Bearer tok_B"}, "1002"),
        },
    )
    engine = ValidationEngine({VulnClass.IDOR_BOLA: IdorBolaOracle()})

    cases = [
        ("VULNERABLE endpoint", "/api/orders/{id}"),
        ("SAFE endpoint", "/api/profile/{id}"),
    ]

    for label, path in cases:
        finding = Finding(
            vuln_class=VulnClass.IDOR_BOLA,
            hypothesis=f"{path} may lack object-level authorization",
            target={"url_template": f"{HOST}{path}", "method": "GET"},
        )
        engine.validate(finding, ctx)
        print(f"\n=== {label}  {path} ===")
        print(f"status     : {finding.status.value}")
        print(f"confidence : {finding.confidence}")
        for r in finding.reasons:
            print(f"  - {r}")


if __name__ == "__main__":
    run()
