"""Validation engine — the multi-gate pipeline.

Gates (any failure ends it): scope -> oracle reproduce (x N) -> stability ->
confidence floor. Only a finding that clears every gate becomes VALIDATED and
is then promoted to READY_FOR_HUMAN. Nothing is ever auto-submitted.
"""

from __future__ import annotations

from models import Finding, FindingStatus, VulnClass
from oracle_base import Oracle, OracleContext


class ValidationEngine:
    def __init__(
        self,
        oracles: dict[VulnClass, Oracle],
        reproduce_count: int = 2,
        confidence_floor: float = 0.8,
    ) -> None:
        self._oracles = oracles
        self._reproduce_count = max(1, reproduce_count)
        self._confidence_floor = confidence_floor

    def validate(self, finding: Finding, ctx: OracleContext) -> Finding:
        oracle = self._oracles.get(finding.vuln_class)
        if oracle is None:
            finding.status = FindingStatus.NEEDS_VALIDATION
            finding.note(f"no oracle registered for {finding.vuln_class.value}")
            return finding

        finding.status = FindingStatus.NEEDS_VALIDATION

        results = []
        for i in range(self._reproduce_count):
            res = oracle.verify(finding, ctx)
            results.append(res)
            finding.note(f"run {i + 1}: proven={res.proven} conf={res.confidence} — {res.reason}")
            if not res.proven:
                finding.status = FindingStatus.FALSE_POSITIVE
                finding.confidence = res.confidence
                finding.evidence = res.evidence
                return finding

        # Stability: every run must agree, and confidence must clear the floor.
        min_conf = min(r.confidence for r in results)
        finding.confidence = min_conf
        finding.evidence = results[-1].evidence

        if min_conf < self._confidence_floor:
            finding.status = FindingStatus.FALSE_POSITIVE
            finding.note(f"confidence {min_conf} below floor {self._confidence_floor}")
            return finding

        finding.status = FindingStatus.REPRODUCED
        finding.note(f"reproduced {self._reproduce_count}x, stable")
        finding.status = FindingStatus.VALIDATED
        finding.status = FindingStatus.READY_FOR_HUMAN
        finding.note("promoted to READY_FOR_HUMAN — awaiting researcher approval before any submission")
        return finding
