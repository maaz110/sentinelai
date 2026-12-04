"""Data models shared across the validation engine."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class VulnClass(str, Enum):
    IDOR_BOLA = "idor_bola"
    AUTH_BYPASS = "auth_bypass"
    SQLI = "sqli"
    XSS_REFLECTED = "xss_reflected"
    MISCONFIG = "misconfig"


class FindingStatus(str, Enum):
    NEW = "NEW"
    NEEDS_VALIDATION = "NEEDS_VALIDATION"
    REPRODUCED = "REPRODUCED"
    VALIDATED = "VALIDATED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    READY_FOR_HUMAN = "READY_FOR_HUMAN"


@dataclass
class Account:
    """A test account the researcher controls. Never real user credentials."""

    name: str                       # e.g. "A" / "B"
    auth_headers: dict[str, str]    # token / cookie this account authenticates with
    owned_object_id: str            # an object (order, profile...) this account owns


@dataclass
class Evidence:
    """One captured request/response pair, already redacted for storage."""

    label: str                      # "control_a_own", "attack_a_to_b", ...
    method: str
    url: str
    request_headers: dict[str, str]
    response_status: int
    response_headers: dict[str, str]
    response_body: str
    elapsed_ms: float
    captured_at: float = field(default_factory=time.time)


@dataclass
class Finding:
    """A hypothesis flowing through validation. Starts as an idea, not a fact."""

    vuln_class: VulnClass
    hypothesis: str                 # human-readable guess, e.g. "orders endpoint lacks object-level authz"
    target: dict[str, Any]          # {"url_template": "https://host/api/orders/{id}", "method": "GET"}
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    status: FindingStatus = FindingStatus.NEW
    confidence: float = 0.0         # prioritisation signal ONLY — never proof
    reasons: list[str] = field(default_factory=list)      # why it passed / failed each gate
    evidence: list[Evidence] = field(default_factory=list)

    def note(self, msg: str) -> None:
        self.reasons.append(msg)
