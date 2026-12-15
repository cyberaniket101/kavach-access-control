"""H4 audit chain — append-only event store with hash chaining + batch Merkle seals.

The chain lives in Postgres in production; this store keeps an in-process chain
plus the sealing logic so the full lifecycle is testable without infra. The
sealer worker anchors `merkle_root(batch)` on-chain via AuditAnchor contract.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from app.qil.ladder import audit_event_hash, merkle_proof, merkle_root


@dataclass
class AuditEvent:
    seq: int
    ts: float
    actor_did: str
    action: str
    resource: str | None
    decision: str
    reason_codes: list[str]
    risk_score: int = 0
    band: str | None = None
    context_hash: str = ""          # hash only — never raw context (privacy)
    prev_hash: str = ""
    hash: str = ""


@dataclass
class SealRecord:
    index: int
    seal: str
    prev_seal: str
    merkle_root: str
    event_count: int
    at: float


class AuditChain:
    """Thread-safe append-only chain. Tampering with any row breaks all later rows."""

    def __init__(self):
        self._pending_seal_size = 0     # size of a batch whose anchoring did not complete
        self._events: list[AuditEvent] = []
        self._seals: list[SealRecord] = []
        self._lock = threading.Lock()
        self._on_append: list[Callable[[AuditEvent], None]] = []

    # ── append ────────────────────────────────────────────────
    def append(
        self,
        *,
        actor_did: str,
        action: str,
        decision: str,
        resource: str | None = None,
        reason_codes: list[str] | None = None,
        risk_score: int = 0,
        band: str | None = None,
        context_hash: str = "",
    ) -> AuditEvent:
        with self._lock:
            prev = self._events[-1].hash if self._events else ""
            seq = len(self._events) + 1
            payload = {
                "seq": seq,
                "ts": time.time(),
                "actor": actor_did,
                "action": action,
                "resource": resource,
                "decision": decision,
                "reasons": reason_codes or [],
                "risk": risk_score,
                "band": band,
                "ctx": context_hash,
            }
            h = audit_event_hash(payload, prev)
            ev = AuditEvent(
                seq=seq, ts=payload["ts"], actor_did=actor_did, action=action,
                resource=resource, decision=decision, reason_codes=reason_codes or [],
                risk_score=risk_score, band=band, context_hash=context_hash,
                prev_hash=prev, hash=h,
            )
            self._events.append(ev)
        for cb in self._on_append:
            cb(ev)
        return ev

    # ── sealing ───────────────────────────────────────────────
    def unsealed_events(self) -> list[AuditEvent]:
        sealed = sum(s.event_count for s in self._seals)
        return self._events[sealed:]

    def seal(self, anchor_fn: Callable[[str, int], Any] | None = None) -> SealRecord | None:
        """Merkle-root the pending batch, anchor it (if anchor_fn is given), then record it.

        Anchoring comes first. If the chain refuses or cannot be reached, anchor_fn raises,
        nothing is recorded, and the next call retries the SAME batch: its root may already
        be in a transaction the chain confirms later, and a different batch boundary would
        then leave the local seals and the anchored seals out of step.
        """
        with self._lock:
            sealed = sum(s.event_count for s in self._seals)
            size = self._pending_seal_size or (len(self._events) - sealed)
            batch = self._events[sealed: sealed + size]
        if not batch:
            return None
        root = merkle_root([e.hash for e in batch])
        if anchor_fn is not None:
            self._pending_seal_size = len(batch)
            anchor_fn(root, len(batch))
        with self._lock:
            self._pending_seal_size = 0
            index = len(self._seals) + 1
            prev_seal = self._seals[-1].seal if self._seals else ""
            import hashlib

            seal = "0x" + hashlib.sha256(
                f"{prev_seal}|{root}|{len(batch)}|{time.time()}".encode()
            ).hexdigest()
            rec = SealRecord(index, seal, prev_seal, root, len(batch), time.time())
            self._seals.append(rec)
        return rec

    # ── verification / evidence ───────────────────────────────
    def verify_chain(self) -> tuple[bool, int]:
        """Recompute every hash; return (ok, first_broken_seq)."""
        prev = ""
        for ev in self._events:
            payload = {
                "seq": ev.seq, "ts": ev.ts, "actor": ev.actor_did, "action": ev.action,
                "resource": ev.resource, "decision": ev.decision, "reasons": ev.reason_codes,
                "risk": ev.risk_score, "band": ev.band, "ctx": ev.context_hash,
            }
            expected = audit_event_hash(payload, prev)
            if expected != ev.hash or ev.prev_hash != prev:
                return False, ev.seq
            prev = ev.hash
        return True, 0

    def verify_seals(self, anchored: Callable[[int], tuple[str, int] | None]) -> tuple[bool, int]:
        """Reconcile the local log with the anchored seals; return (ok, first_bad_seal_index).

        `anchored(i)` returns the (merkleRoot, eventCount) the chain holds for seal i, or None.
        Unlike verify_chain, this detects a rewrite of sealed events in which the attacker
        also recomputed every later hash: the recomputed batch root no longer matches the
        root that was anchored. Events after the last anchored seal are not covered.
        """
        cum = 0
        index = 0
        while True:
            index += 1
            rec = anchored(index)
            if rec is None:
                return True, 0
            root, count = rec
            batch = self._events[cum: cum + count]
            if len(batch) != count or merkle_root([e.hash for e in batch]).lower() != root.lower():
                return False, index
            cum += count

    def membership_proof(self, event_seq: int) -> dict | None:
        """Merkle proof bundle for one event against its sealing batch."""
        sealed_count = sum(s.event_count for s in self._seals)
        if event_seq > sealed_count:
            return None  # not yet sealed
        # find the seal containing this seq
        cum = 0
        for s in self._seals:
            if cum < event_seq <= cum + s.event_count:
                batch = self._events[cum : cum + s.event_count]
                idx = event_seq - cum - 1
                return {
                    "event_seq": event_seq,
                    "event_hash": batch[idx].hash,
                    "seal_index": s.index,
                    "merkle_root": s.merkle_root,
                    "proof": merkle_proof([e.hash for e in batch], idx),
                    "sealed_at": s.at,
                }
            cum += s.event_count
        return None

    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def seals(self) -> list[SealRecord]:
        return list(self._seals)

    def on_append(self, cb: Callable[[AuditEvent], None]) -> None:
        self._on_append.append(cb)
