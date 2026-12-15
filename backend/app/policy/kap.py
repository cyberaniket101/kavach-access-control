"""KAP — KAVACH Adaptive Access Protocol (stages 0–4).

Invariants (must never be violated by any code path):
  INV-1: an AI risk score can never produce ALLOW — only raise restrictiveness.
  INV-2: an AI risk score can never override a policy DENY.
  INV-4: every decision is audited with reason codes + risk features.
(INV-3 — contract enforcement — lives in the chain layer.)
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol


class Decision(str, Enum):
    ALLOW = "ALLOW"
    STEP_UP = "STEP_UP"
    DELAY = "DELAY"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"


class OpClass(str, Enum):
    READ = "READ"
    WRITE = "WRITE"
    CONFIG = "CONFIG"
    CRITICAL_STATE = "CRITICAL_STATE"


class Band(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


DEFAULT_THRESHOLDS = (35, 65, 85)  # LOW <35, MEDIUM <65, HIGH <85, CRITICAL >=85


def band_of(score: int, thresholds: tuple[int, int, int] = DEFAULT_THRESHOLDS) -> Band:
    if score < thresholds[0]:
        return Band.LOW
    if score < thresholds[1]:
        return Band.MEDIUM
    if score < thresholds[2]:
        return Band.HIGH
    return Band.CRITICAL


# Deterministic mapping: (OpClass, Band) -> Decision
DECISION_TABLE: dict[tuple[OpClass, Band], Decision] = {
    (OpClass.READ, Band.LOW): Decision.ALLOW,
    (OpClass.READ, Band.MEDIUM): Decision.ALLOW,
    (OpClass.READ, Band.HIGH): Decision.STEP_UP,
    (OpClass.READ, Band.CRITICAL): Decision.BLOCK,
    (OpClass.WRITE, Band.LOW): Decision.ALLOW,
    (OpClass.WRITE, Band.MEDIUM): Decision.ALLOW,
    (OpClass.WRITE, Band.HIGH): Decision.STEP_UP,
    (OpClass.WRITE, Band.CRITICAL): Decision.BLOCK,
    (OpClass.CONFIG, Band.LOW): Decision.STEP_UP,      # CONFIG always requires step-up
    (OpClass.CONFIG, Band.MEDIUM): Decision.STEP_UP,
    (OpClass.CONFIG, Band.HIGH): Decision.STEP_UP,
    (OpClass.CONFIG, Band.CRITICAL): Decision.BLOCK,
    (OpClass.CRITICAL_STATE, Band.LOW): Decision.STEP_UP,   # + dual-control handled on-chain
    (OpClass.CRITICAL_STATE, Band.MEDIUM): Decision.STEP_UP,
    (OpClass.CRITICAL_STATE, Band.HIGH): Decision.STEP_UP,
    (OpClass.CRITICAL_STATE, Band.CRITICAL): Decision.BLOCK,
}


@dataclass
class Identity:
    did: str
    status: str                    # ACTIVE / SUSPENDED / REVOKED / …
    roles: list[dict[str, Any]]    # [{role, sbu, project, expiresAt}]
    is_canary: bool = False
    contractor_expiry: float | None = None
    clearance: int = 1


@dataclass
class Resource:
    resource_id: str
    sbu: int
    project: int | None
    sensitivity: int               # 1..5
    locked: bool = False
    required_roles: list[str] = field(default_factory=list)


@dataclass
class Context:
    session_valid: bool = True
    now: float = 0.0
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class RiskResult:
    score: int = 0
    top_features: list[dict[str, Any]] = field(default_factory=list)
    model_version: str = "rules-v0"


class RiskEngine(Protocol):
    def score(self, identity: Identity, action: str, resource: Resource | None, context: Context) -> RiskResult: ...


@dataclass
class KAPDecision:
    decision: Decision
    reason_codes: list[str]
    band: Band | None = None
    risk_score: int = 0
    top_features: list[dict[str, Any]] = field(default_factory=list)
    requires_mfa: bool = False
    requires_dual_control: bool = False
    policy_trace: dict[str, Any] = field(default_factory=dict)


class StaticRiskEngine:
    """Fallback risk engine (AI down): returns MEDIUM baseline."""

    def score(self, identity: Identity, action: str, resource: Resource | None, context: Context) -> RiskResult:
        return RiskResult(score=45, top_features=[{"feature": "static_baseline", "contribution": 45}], model_version="static-v0")


class KAPEngine:
    def __init__(self, risk_engine: RiskEngine | None = None):
        self.risk_engine = risk_engine or StaticRiskEngine()

    # ── stage 0: hard gates ────────────────────────────────────────
    def _stage0(self, identity: Identity, context: Context) -> list[str]:
        reasons: list[str] = []
        if not context.session_valid:
            reasons.append("session_invalid")
        if identity.status != "ACTIVE":
            reasons.append(f"identity_{identity.status.lower()}")
        if identity.contractor_expiry and context.now and identity.contractor_expiry < context.now:
            reasons.append("contractor_expired")
        return reasons

    # ── stage 1: policy (deny-by-default) ──────────────────────────
    def _stage1(self, identity: Identity, action: str, resource: Resource | None) -> list[str]:
        if resource is None:
            return []
        reasons: list[str] = []
        if resource.locked:
            reasons.append("resource_locked")
        # role & scope
        if resource.required_roles:
            if not any(
                r.get("role") in resource.required_roles
                and r.get("sbu") == resource.sbu
                and (r.get("project") in (None, 0, resource.project))
                for r in identity.roles
            ):
                reasons.append("no_scoped_role")
        # clearance
        if resource.sensitivity > identity.clearance:
            reasons.append("clearance_insufficient")
        return reasons

    def decide(
        self,
        identity: Identity,
        action: str,
        op_class: OpClass,
        resource: Resource | None,
        context: Context,
        tripwire_boost: int = 0,
    ) -> KAPDecision:
        # STAGE 0
        if identity.is_canary:
            return KAPDecision(
                decision=Decision.BLOCK,
                reason_codes=["canary_touch_critical"],
                band=Band.CRITICAL,
                risk_score=100,
                top_features=[{"feature": "canary_mesh", "contribution": 100, "reason": "canary_tripwire_touched"}],
                policy_trace={"stage": 0, "canary": True}
            )
        reasons = self._stage0(identity, context)
        if reasons:
            return KAPDecision(Decision.BLOCK, reasons, policy_trace={"stage": 0})

        # STAGE 1
        reasons = self._stage1(identity, action, resource)
        if reasons:
            return KAPDecision(Decision.BLOCK, reasons, policy_trace={"stage": 1})

        # STAGE 2 (tripwires) — computed by caller, passed as boost; BLOCK-level
        # tripwires are handled by caller before invoking decide().

        # STAGE 3: risk (advisory)
        risk = self.risk_engine.score(identity, action, resource, context)
        score = min(100, risk.score + tripwire_boost)
        band = band_of(score)

        # STAGE 4: deterministic mapping
        decision = DECISION_TABLE[(op_class, band)]

        # INV-1/INV-2 are structural: risk only selects the table row; it can never
        # turn a BLOCK into ALLOW because every row's decision is fixed policy.

        requires_mfa = decision == Decision.STEP_UP
        requires_dual_control = (
            op_class == OpClass.CRITICAL_STATE and resource is not None and resource.sensitivity >= 3
        )

        return KAPDecision(
            decision=decision,
            reason_codes=[f"policy_row_{op_class.value}_{band.value}"],
            band=band,
            risk_score=score,
            top_features=risk.top_features,
            requires_mfa=requires_mfa,
            requires_dual_control=requires_dual_control,
            policy_trace={
                "stage": 4,
                "table": f"{op_class.value}x{band.value}",
                "model_version": risk.model_version,
                "tripwire_boost": tripwire_boost,
            },
        )
