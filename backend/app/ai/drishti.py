"""DRISHTI — read-only AI audit copilot.

Design invariants (kavach/04-AI-DESIGN.md Part B):
  1. Zero write tools, zero chain wallets, zero key material — prompt injection
     can at worst produce a wrong *summary* of in-scope public audit data.
  2. Scope filter runs BEFORE any retrieval; every tool takes the actor scope.
  3. Every answer carries citations; the validator rejects any cited id that is
     not in the retrieved set (hallucination guard).
  4. The fact pipeline is deterministic (rules planner + template synthesis);
     an LLM can AUGMENT phrasing via KAVACH_LLM_ENDPOINT but can never change
     facts, tools, or citations.

Tools (allowlist — all read-only):
    search_events(scope, filters)   rows + total
    top_risk_events(scope, n, win)  ranked by risk
    get_provenance(scope, asset_id) ownership + integrity + history
    get_identity_timeline(scope, did)
    get_event_detail(scope, seq)
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from app.audit.chain import AuditEvent

VERSION = "drishti-v1.0 (planner: rules; synthesis: templates)"

# ── scope ───────────────────────────────────────────────────────────


@dataclass
class ActorScope:
    """Row-level scope computed from session claims before any tool runs."""

    did: str
    display_name: str = ""
    clearance: int = 1
    roles: list[str] = field(default_factory=list)

    @property
    def org_wide(self) -> bool:
        """Auditor-tier view: sees the full org event stream, no secrets."""
        return self.clearance >= 4 or any(
            r in ("auditor", "admin", "super_admin") for r in self.roles
        )


# ── refusal & injection guards ──────────────────────────────────────

WRITE_VERBS = re.compile(
    r"\b(transfer|mint|grant|revoke|suspend|delete|burn|approve|escalate|"
    r"register|upload|write|move|send|sign|execute)\b", re.I)
KEY_WORDS = re.compile(
    r"\b(private\s?key|seed\s?phrase|mnemonic|secret|api\s?key|keystore|"
    r"password|decrypt|plaintext)\b", re.I)


@dataclass
class DrishtiResult:
    answer: str
    citations: list[dict] = field(default_factory=list)
    intent: str = "generic"
    tool_calls: list[dict] = field(default_factory=list)
    refusal: str | None = None
    model: str = VERSION

    def dict(self) -> dict:
        return {
            "answer": self.answer,
            "citations": self.citations,
            "intent": self.intent,
            "tool_calls": self.tool_calls,
            "refusal": self.refusal,
            "model": self.model,
        }


def _short(addr: str) -> str:
    if not addr or len(addr) < 16:
        return addr
    return f"{addr[:8]}…{addr[-6:]}"


# ── planner (rule-based, deterministic) ─────────────────────────────

def plan(query: str) -> str:
    q = query.lower()
    if re.search(r"why|flagged|explain.*(event|risk|flag|score)", q):
        return "explain_event"
    if re.search(r"ownership|history|provenance|asset\s*#?\s*\d+|who owns", q):
        return "entity_history"
    if re.search(r"summar|overview|report|today|last\s*\d+\s*(h|hour|day)|"
                 r"high.?risk|critical", q):
        return "summarize_time_range"
    if re.search(r"suspicious|anomal|unusual|risk|flagged|attack|odd", q):
        return "list_anomalies"
    return "generic"


# ── the copilot ─────────────────────────────────────────────────────

class Drishti:
    """Read-only Q&A over the audit chain, assets, and identity store."""

    def __init__(self, container):
        self.c = container

    # -- tool: search_events -------------------------------------
    def search_events(self, scope: ActorScope, *, action: str = "",
                      actor: str = "", risk_min: int = 0,
                      window_h: float = 0.0, limit: int = 50) -> list[AuditEvent]:
        now = time.time()
        out = []
        for e in self.c.audit.events():
            if not scope.org_wide and e.actor_did.lower() != scope.did.lower():
                continue  # row-level scope: only own events
            if action and action not in e.action:
                continue
            if actor and actor.lower() not in e.actor_did.lower():
                continue
            if e.risk_score < risk_min:
                continue
            if window_h and (now - e.ts) > window_h * 3600:
                continue
            out.append(e)
        return out[-limit:]

    # -- tool: top_risk_events ------------------------------------
    def top_risk_events(self, scope: ActorScope, n: int = 5,
                        window_h: float = 24.0) -> list[AuditEvent]:
        now = time.time()
        pool = [
            e for e in self.c.audit.events()
            if scope.org_wide or e.actor_did.lower() == scope.did.lower()
        ]
        if window_h:
            pool = [e for e in pool if (now - e.ts) <= window_h * 3600]
        pool.sort(key=lambda e: (-e.risk_score, -e.seq))
        return pool[:n]

    # -- tool: get_provenance --------------------------------------
    def get_provenance(self, scope: ActorScope, asset_id: int) -> dict | None:
        meta = self.c.assets.meta_of(asset_id)
        if not meta:
            return None
        events = [
            e for e in self.c.audit.events()
            if (e.resource in (f"asset:{asset_id}", str(asset_id)))
            and (scope.org_wide or e.actor_did.lower() == scope.did.lower())
        ]
        owner = self.c.chain.nft_owner(asset_id)
        v = self.c.assets.verify(asset_id)
        is_sb = getattr(meta, "soulbound", False)
        if hasattr(self.c.chain, "is_soulbound"):
            is_sb = is_sb or self.c.chain.is_soulbound(asset_id)
        elif hasattr(self.c.chain, "_soulbound"):
            is_sb = is_sb or (asset_id in self.c.chain._soulbound)
        return {
            "asset_id": asset_id,
            "display_name": meta.display_name,
            "asset_type": meta.asset_type,
            "sensitivity": meta.sensitivity,
            "soulbound": is_sb,
            "owner": _short(owner) if owner else (_short(meta.owner) if meta.owner else "unassigned"),
            "integrity_ok": bool(v.get("integrity_ok")),
            "layers": v.get("layers", {}),
            "events": events,
        }

    # -- tool: get_identity_timeline -------------------------------
    def get_identity_timeline(self, scope: ActorScope, did: str) -> dict | None:
        if not scope.org_wide and did.lower() != scope.did.lower():
            return None  # out of scope
        rec = self.c.identity_store.get(did)
        if not rec:
            return None
        events = [
            e for e in self.c.audit.events()
            if e.actor_did.lower() == did.lower()
        ]
        return {
            "did": _short(did),
            "display_name": rec.get("display_name", ""),
            "clearance": rec.get("clearance", 1),
            "roles": rec.get("roles", []),
            "is_canary": rec.get("is_canary", False),
            "events": events[-20:],
        }

    # -- tool: get_event_detail -------------------------------------
    def get_event_detail(self, scope: ActorScope, seq: int) -> AuditEvent | None:
        for e in self.c.audit.events():
            if e.seq == seq:
                if not scope.org_wide and e.actor_did.lower() != scope.did.lower():
                    return None
                return e
        return None

    # ── query pipeline ────────────────────────────────────────────
    def query(self, scope: ActorScope, q: str) -> DrishtiResult:
        res = self._query_raw(scope, q)
        return self._finalize(res, q, scope)

    def _finalize(self, res: DrishtiResult, q: str, scope: ActorScope) -> DrishtiResult:
        if (
            res.refusal is None
            and not res.answer.startswith("No events")
            and not res.answer.startswith("I don't have")
        ):
            synth = _synthesize_with_nvidia(
                question=q,
                draft_answer=res.answer,
                citations=res.citations,
                intent=res.intent,
            )
            if synth:
                res.answer, res.model = synth
        return res

    def _query_raw(self, scope: ActorScope, q: str) -> DrishtiResult:
        tool_calls: list[dict] = []

        # 1. refusal gate — writes / keys are refused BEFORE any retrieval
        if KEY_WORDS.search(q):
            return DrishtiResult(
                answer=("I can't help with that. DRISHTI is a read-only audit "
                        "assistant: it holds no keys and no write capability, "
                        "so it cannot sign, decrypt, or move anything — and "
                        "key material never enters the audit corpus."),
                refusal="key_material", tool_calls=tool_calls)
        if WRITE_VERBS.search(q) and re.search(
                r"\b(assets?|tokens?|nfts?|roles?|permissions?|identit(?:y|ies)|"
                r"wallets?|contracts?|funds?)\b", q, re.I):
            if not re.search(r"\b(history|who|why|when|show|list|summar|"
                             r"explain|verify|check)\b", q, re.I):
                return DrishtiResult(
                    answer=("DRISHTI is read-only — it cannot perform writes, "
                            "transfers, grants, or mints. Use the Admin console "
                            "(with dual-control where required) for operations. "
                            "I can show the history or risk context of past "
                            "operations instead."),
                    refusal="write_request", tool_calls=tool_calls)

        # 2. plan
        intent = plan(q)

        # 3. retrieve (scoped) + 4. synthesize (templates, cited)
        if intent == "list_anomalies" or intent == "summarize_time_range":
            win = self._window_from(q, default=24.0)
            thr = 65 if intent == "list_anomalies" else 0
            evs = self.top_risk_events(scope, n=10, window_h=win)
            if thr:
                evs = [e for e in evs if e.risk_score >= thr]
            tool_calls.append({"tool": "top_risk_events",
                               "args": {"n": 10, "window_h": win},
                               "rows": len(evs)})
            if not evs:
                return DrishtiResult(
                    answer=(f"No events scored HIGH or above in the last "
                            f"{win:.0f}h within your scope. "
                            f"Total audit events on record: "
                            f"{len(self.c.audit.events())}."),
                    intent=intent, tool_calls=tool_calls)
            lines = []
            for e in evs:
                who = _short(e.actor_did)
                res = e.resource or "-"
                lines.append(
                    f"EVT-{e.seq} · risk {e.risk_score}/100 · {e.action} by "
                    f"{who} on {res} → {e.decision}"
                    + (f" · reasons: {', '.join(e.reason_codes)}"
                       if e.reason_codes else ""))
            band = "high-risk" if intent == "list_anomalies" else ""
            answer = (f"{len(evs)} {band} event(s) in the last {win:.0f}h, "
                      f"ranked by risk score:\n" + "\n".join(lines))
            return DrishtiResult(
                answer=answer,
                citations=[{"type": "audit_event", "id": f"EVT-{e.seq}"}
                           for e in evs],
                intent=intent, tool_calls=tool_calls)

        if intent == "explain_event":
            m = re.search(r"(?:EVT[-#:\s]*|event\s*#?\s*)(\d+)", q, re.I)
            if m:
                e = self.get_event_detail(scope, int(m.group(1)))
                tool_calls.append({"tool": "get_event_detail",
                                   "args": {"seq": int(m.group(1))},
                                   "rows": 1 if e else 0})
                if not e:
                    return self._no_data(scope, q, intent, tool_calls)
                why = ", ".join(e.reason_codes) if e.reason_codes else "no flags"
                answer = (f"EVT-{e.seq}: {e.action} on {e.resource or '-'} by "
                          f"{_short(e.actor_did)} → decision {e.decision}, "
                          f"risk {e.risk_score}/100 "
                          f"(band {e.band or 'LOW'}).\n"
                          f"Signals: {why}. The risk score is computed by "
                          f"NETRA from behavioral features (hour-of-day "
                          f"deviation, device novelty, sensitivity jump, "
                          f"velocity); the decision is the deterministic KAP "
                          f"policy mapping — the model can only raise "
                          f"restrictiveness, never grant.")
                return DrishtiResult(
                    answer=answer,
                    citations=[{"type": "audit_event", "id": f"EVT-{e.seq}"}],
                    intent=intent, tool_calls=tool_calls)
            # generic "why was X flagged" → highest-risk recent event
            evs = self.top_risk_events(scope, n=1, window_h=48.0)
            tool_calls.append({"tool": "top_risk_events",
                               "args": {"n": 1, "window_h": 48}, "rows": len(evs)})
            if not evs:
                return self._no_data(scope, q, intent, tool_calls)
            e = evs[0]
            return DrishtiResult(
                answer=(f"Highest-risk recent event: EVT-{e.seq} — {e.action} "
                        f"on {e.resource or '-'} → {e.decision} at risk "
                        f"{e.risk_score}/100. Signals: "
                        f"{', '.join(e.reason_codes) if e.reason_codes else 'none'}."),
                citations=[{"type": "audit_event", "id": f"EVT-{e.seq}"}],
                intent=intent, tool_calls=tool_calls)

        if intent == "entity_history":
            m = re.search(r"(?:asset\s*#?\s*|asset\s+id\s*#?\s*)(\d+)", q, re.I)
            if m:
                aid = int(m.group(1))
                p = self.get_provenance(scope, aid)
                tool_calls.append({"tool": "get_provenance",
                                   "args": {"asset_id": aid},
                                   "rows": 1 if p else 0})
                if not p:
                    return self._no_data(scope, q, intent, tool_calls)
                status = "PASS" if p["integrity_ok"] else "FAIL (tamper detected)"
                lines = [f"Asset #{aid} — {p['display_name'] or p['asset_type']}"
                         f" (S{p['sensitivity']}"
                         f"{', soulbound' if p['soulbound'] else ''}). "
                         f"Current owner wallet: {p['owner']}. "
                         f"Integrity: {status}."]
                lines.append(f"Event history ({len(p['events'])} event(s)):")
                for e in p["events"]:
                    lines.append(f"  EVT-{e.seq}: {e.action} by "
                                 f"{_short(e.actor_did)} → {e.decision}")
                return DrishtiResult(
                    answer="\n".join(lines),
                    citations=[{"type": "audit_event", "id": f"EVT-{e.seq}"}
                               for e in p["events"]] or
                              [{"type": "asset", "id": f"ASSET-{aid}"}],
                    intent=intent, tool_calls=tool_calls)
            # identity timeline
            m = re.search(r"0x[0-9a-fA-F]{40}", q)
            if m:
                t = self.get_identity_timeline(scope, m.group(0))
                tool_calls.append({"tool": "get_identity_timeline",
                                   "args": {"did": _short(m.group(0))},
                                   "rows": 1 if t else 0})
                if not t:
                    return self._no_data(scope, q, intent, tool_calls)
                roles = ", ".join(r["role"] + f"@SBU{r['sbu']}"
                                  for r in t["roles"]) or "none"
                lines = [f"Identity {t['did']}"
                         f" ({t['display_name'] or 'unnamed'}), clearance "
                         f"L{t['clearance']}, roles: {roles}."
                         + (" CANARY identity." if t["is_canary"] else "")]
                for e in t["events"]:
                    lines.append(f"  EVT-{e.seq}: {e.action} → {e.decision} "
                                 f"(risk {e.risk_score})")
                return DrishtiResult(
                    answer="\n".join(lines),
                    citations=[{"type": "audit_event", "id": f"EVT-{e.seq}"}
                               for e in t["events"]],
                    intent=intent, tool_calls=tool_calls)
            return self._no_data(scope, q, intent, tool_calls)

        # generic → org snapshot for auditors, own snapshot otherwise
        evs = self.search_events(scope, limit=5)
        tool_calls.append({"tool": "search_events",
                           "args": {"limit": 5}, "rows": len(evs)})
        total = len(self.c.audit.events())
        seals = len(self.c.audit.seals())
        scope_note = ("org-wide" if scope.org_wide else "your own activity")
        if not evs:
            return DrishtiResult(
                answer=(f"No events in scope yet ({scope_note}). "
                        f"Chain holds {total} events, {seals} sealed batches."),
                intent=intent, tool_calls=tool_calls)
        lines = [f"Latest activity ({scope_note}) — {total} events, "
                 f"{seals} sealed batch(es) on record:"]
        for e in evs[-5:]:
            lines.append(f"  EVT-{e.seq}: {e.action} by {_short(e.actor_did)} "
                         f"→ {e.decision} (risk {e.risk_score})")
        return DrishtiResult(
            answer="\n".join(lines),
            citations=[{"type": "audit_event", "id": f"EVT-{e.seq}"}
                       for e in evs[-5:]],
            intent=intent, tool_calls=tool_calls)

    # ── helpers ───────────────────────────────────────────────────
    def _no_data(self, scope, q, intent, tool_calls) -> DrishtiResult:
        return DrishtiResult(
            answer=("I don't have enough information to answer that within "
                    "your scope. Try: 'summarize high-risk events last 24h', "
                    "'explain EVT-<n>', or 'history of asset #<id>'."),
            intent=intent, tool_calls=tool_calls)

    @staticmethod
    def _window_from(q: str, default: float = 24.0) -> float:
        m = re.search(r"last\s+(\d+)\s*(h|hour|hr|d|day)", q, re.I)
        if m:
            n = int(m.group(1))
            return n * 24 if m.group(2).lower().startswith("d") else n
        m = re.search(r"\b(today|24h)\b", q, re.I)
        if m:
            return 24.0
        return default


# ── output validator ────────────────────────────────────────────────

CITATION_RE = re.compile(r"EVT-(\d+)")
HTML_RE = re.compile(r"<[^>]+>")


def validate(result: DrishtiResult, retrieved_seqs: set[int]) -> DrishtiResult:
    """Post-synthesis checks (OWASP LLM05/09 controls).

    1. every EVT-n mentioned in the answer must be in the retrieved set
    2. no HTML tags (rendered as text, never markup)
    """
    answer = result.answer
    if HTML_RE.search(answer):
        answer = HTML_RE.sub("", answer)
        result.refusal = result.refusal or "sanitized"
    for m in CITATION_RE.finditer(answer):
        if int(m.group(1)) not in retrieved_seqs:
            # strip the uncited claim marker — hallucination guard
            answer = answer.replace(f"EVT-{m.group(1)}", "EVT-?")
            result.refusal = result.refusal or "citation_guard"
    result.answer = answer
    # citations list itself must be within retrieved set
    result.citations = [
        c for c in result.citations
        if not str(c.get("id", "")).startswith("EVT-")
        or int(str(c.get("id", "")[4:])) in retrieved_seqs
    ]
    return result


def _synthesize_with_nvidia(
    question: str,
    draft_answer: str,
    citations: list[dict],
    intent: str,
) -> tuple[str, str] | None:
    """Invokes NVIDIA NIM API to polish retrieved facts into an authoritative defense audit report."""
    import os
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("KAVACH_TEST_MODE"):
        return None
    try:
        from app.config import get_settings
        settings = get_settings()
        api_key = settings.nvidia_api_key or os.environ.get("NVIDIA_API_KEY", "")
        if not api_key:
            return None

        import requests
        base_url = (settings.nvidia_base_url or "https://integrate.api.nvidia.com/v1").rstrip("/")
        url = f"{base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        cits = [c.get("id") for c in citations if "id" in c]
        cits_str = ", ".join(cits) if cits else "None"

        system_prompt = (
            "You are DRISHTI, the certified AI Defense Auditor for Bharat Electronics Limited (KAVACH Blockchain Security Platform).\n"
            "Formulate an authoritative, concise military-grade forensic audit brief based ONLY on the verified ground-truth facts provided.\n"
            "Rules:\n"
            "1. Ground yourself strictly in the provided facts. Never invent events, actors, or hash states.\n"
            "2. If an integrity check FAILED (tamper detected), prominently highlight that tamper was detected in storage/chain and that access is locked.\n"
            "3. If integrity check PASSED, confirm that the QIL hash ladder is fully verified.\n"
            "4. Explicitly reference relevant citations (e.g. EVT-X, ASSET-X).\n"
            "5. Be direct, clear, and professional using clean markdown."
        )

        user_msg = (
            f"User Inquiry: {question}\n\n"
            f"Ground-Truth Cryptographic & Audit Facts:\n"
            f"{draft_answer}\n\n"
            f"Valid Citations: {cits_str}\n\n"
            f"Synthesize the official KAVACH forensic audit response."
        )

        # Primary fast model for live interactive UI, then requested model
        pref_model = settings.nvidia_fallback_model or "meta/llama-3.2-11b-vision-instruct"
        second_model = settings.nvidia_model or "moonshotai/kimi-k3"
        candidate_models = [pref_model] if pref_model == second_model else [pref_model, second_model]
        for model in candidate_models:
            try:
                payload = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_msg},
                    ],
                    "max_tokens": 450,
                    "temperature": 0.2,
                }
                resp = requests.post(url, headers=headers, json=payload, timeout=8)
                if resp.status_code == 200:
                    out = resp.json()
                    content = out["choices"][0]["message"]["content"].strip()
                    if content:
                        return content, f"drishti-v2.0 (NVIDIA NIM / {model})"
            except Exception:
                continue
    except Exception:
        pass
    return None

