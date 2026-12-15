"""Nonce store — single-use, TTL-bounded challenge nonces (KAP stage-0 prerequisite).

In-memory implementation for dev/test; Redis-backed impl swaps in behind the same
interface for production (see architecture doc — Redis holds nonces/sessions).
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass


@dataclass
class _Entry:
    address: str
    expires_at: float
    consumed: bool = False


class NonceStore:
    def __init__(self, ttl_seconds: int = 90):
        self.ttl = ttl_seconds
        self._entries: dict[str, _Entry] = {}
        self._last_cleanup = 0.0

    def issue(self, address: str) -> tuple[str, float]:
        """Issue a fresh nonce bound to a wallet address."""
        self._cleanup()
        nonce = secrets.token_urlsafe(18)
        expires_at = time.time() + self.ttl
        self._entries[nonce] = _Entry(address=address.lower(), expires_at=expires_at)
        return nonce, expires_at

    def consume(self, nonce: str, address: str) -> bool:
        """Atomically consume a nonce for the given address. True iff valid."""
        entry = self._entries.get(nonce)
        if entry is None:
            return False
        if entry.consumed:
            return False
        if time.time() > entry.expires_at:
            return False
        if entry.address != address.lower():
            return False
        entry.consumed = True
        return True

    def _cleanup(self) -> None:
        now = time.time()
        if now - self._last_cleanup < 30:
            return
        self._last_cleanup = now
        dead = [n for n, e in self._entries.items() if now > e.expires_at + 300]
        for n in dead:
            del self._entries[n]
