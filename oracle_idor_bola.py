"""IDOR / BOLA oracle.

Proof model (all requests are read-only GETs the researcher's own test accounts make):

  control_a_own : A fetches A's own object      -> endpoint works + scopes per user
  truth_b_own   : B fetches B's own object      -> what B's private data actually looks like
  attack_a_to_b : A fetches B's object          -> the suspected violation
  unauth_b      : no auth fetches B's object     -> rules out "it's just public"

A finding is PROVEN only if ALL hold:
  c1  attack returns 2xx
  c2  attack body carries data unique to B (tokens present in truth_b_own but absent
      from control_a_own) -> A is seeing B's private data
  c3  attack body != A's own data (endpoint isn't just echoing the caller's own record
      and ignoring the id) -> kills the most common false positive
  c4  unauth is blocked (not 2xx) -> the data is access-controlled, so this is BOLA,
      not merely public information

This is non-destructive: no writes, no deletes, no data exfiltration beyond the
single object needed to prove the point, and evidence is redacted before storage.
"""

from __future__ import annotations

import json
from typing import Any

from models import VulnClass
from redaction import to_evidence
from oracle_base import Oracle, OracleContext, OracleResult


def _leaf_values(raw: str) -> set[str]:
    """Collect stringified leaf values from a JSON body (fallback: whitespace tokens)."""
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {t for t in raw.split() if len(t) >= 3}

    out: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif node is not None:
            s = str(node).strip()
            if len(s) >= 2:
                out.add(s)

    walk(data)
    return out


class IdorBolaOracle(Oracle):
    vuln_class = VulnClass.IDOR_BOLA

    def verify(self, finding, ctx: OracleContext) -> OracleResult:
        url_template: str = finding.target["url_template"]
        a = ctx.accounts["A"]
        b = ctx.accounts["B"]

        url_a = url_template.format(id=a.owned_object_id)
        url_b = url_template.format(id=b.owned_object_id)

        # Scope is checked for every destination before any request leaves.
        for url in (url_a, url_b):
            if not ctx.scope.is_authorized(url):
                return OracleResult(
                    proven=False, confidence=0.0,
                    reason=f"out of scope: {url}", checks={"in_scope": False},
                )

        t = ctx.transport
        r_a_own = t.request("GET", url_a, a.auth_headers)
        r_b_own = t.request("GET", url_b, b.auth_headers)
        r_attack = t.request("GET", url_b, a.auth_headers)   # A reaching for B's object
        r_unauth = t.request("GET", url_b, {})

        a_leaves = _leaf_values(r_a_own.body)
        b_leaves = _leaf_values(r_b_own.body)
        attack_leaves = _leaf_values(r_attack.body)

        # Tokens that identify B specifically (present for B, absent for A).
        discriminating = b_leaves - a_leaves
        b_tokens_in_attack = discriminating & attack_leaves

        c1 = 200 <= r_attack.status < 300
        c2 = len(b_tokens_in_attack) >= 1
        c3 = attack_leaves != a_leaves          # not just echoing caller's own record
        c4 = not (200 <= r_unauth.status < 300)  # object is access-controlled

        checks = {"attack_2xx": c1, "b_data_leaked": c2, "not_own_data": c3, "auth_required": c4}

        evidence = [
            to_evidence("control_a_own", r_a_own, a.auth_headers),
            to_evidence("truth_b_own", r_b_own, b.auth_headers),
            to_evidence("attack_a_to_b", r_attack, a.auth_headers),
            to_evidence("unauth_b", r_unauth, {}),
        ]

        if 200 <= r_unauth.status < 300 and (b_leaves & attack_leaves):
            return OracleResult(
                proven=False, confidence=0.2,
                reason="resource is publicly accessible without auth — not a BOLA",
                checks=checks, evidence=evidence,
            )

        proven = c1 and c2 and c3 and c4
        confidence = round(0.2 * c1 + 0.4 * c2 + 0.2 * c3 + 0.2 * c4, 2)

        if proven:
            reason = (
                f"account {a.name} read account {b.name}'s object via id "
                f"{b.owned_object_id}; B-unique fields present in response"
            )
        else:
            failed = [k for k, v in checks.items() if not v]
            reason = "not proven: failed " + ", ".join(failed)

        return OracleResult(
            proven=proven, confidence=confidence, reason=reason,
            checks=checks, evidence=evidence,
        )
