"""Oracle contract.

An oracle is the only thing allowed to say "this behaviour is proven". It does
so by reproducing the behaviour with safe requests and checking a deterministic,
class-specific proof condition — not by asking an LLM.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from models import Account, Evidence, VulnClass
from scope import ScopeGuard
from transport import Transport


@dataclass
class OracleContext:
    transport: Transport
    scope: ScopeGuard
    accounts: dict[str, Account] = field(default_factory=dict)  # {"A": ..., "B": ...}


@dataclass
class OracleResult:
    proven: bool
    confidence: float          # 0..1, prioritisation signal
    reason: str                # one-line verdict
    checks: dict[str, bool] = field(default_factory=dict)
    evidence: list[Evidence] = field(default_factory=list)


class Oracle(ABC):
    vuln_class: VulnClass

    @abstractmethod
    def verify(self, finding, ctx: OracleContext) -> OracleResult:
        """Run safe, non-destructive checks and return a deterministic verdict."""
        raise NotImplementedError
