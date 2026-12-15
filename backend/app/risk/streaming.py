"""Live Telemetry Streaming Layer for NETRA Continuous Learning.

Supports Redis Streams (XADD, XREADGROUP) with in-memory fallback for
zero-dependency local test and demo environments.
"""
from __future__ import annotations

import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False


@dataclass
class TelemetryEvent:
    """Structured telemetry event emitted on every authorized operational action."""
    event_id: str = field(default_factory=lambda: f"tel-{uuid.uuid4().hex[:12]}")
    timestamp: float = field(default_factory=time.time)
    actor_did: str = ""
    action: str = ""
    sensitivity: int = 1
    features: List[float] = field(default_factory=list)
    flagged_as_anomaly: bool = False
    audit_hash: str = ""


class StreamingTelemetryBus:
    """Enterprise event streaming bus for behavioral telemetry."""

    def __init__(self, stream_key: str = "kavach:telemetry:stream", redis_url: Optional[str] = None):
        self.stream_key = stream_key
        self._memory_stream: List[TelemetryEvent] = []
        self._redis_client: Optional[Any] = None

        if REDIS_AVAILABLE and redis_url:
            try:
                self._redis_client = redis.from_url(redis_url, decode_responses=True)
                self._redis_client.ping()
            except Exception:
                self._redis_client = None

    def publish(self, event: TelemetryEvent) -> str:
        """Publishes an operational telemetry event to the live stream."""
        self._memory_stream.append(event)
        
        if self._redis_client:
            try:
                payload = {
                    "event_id": event.event_id,
                    "timestamp": str(event.timestamp),
                    "actor_did": event.actor_did,
                    "action": event.action,
                    "sensitivity": str(event.sensitivity),
                    "features": json.dumps(event.features),
                    "flagged_as_anomaly": "1" if event.flagged_as_anomaly else "0",
                    "audit_hash": event.audit_hash,
                }
                msg_id = self._redis_client.xadd(self.stream_key, payload)
                return str(msg_id)
            except Exception:
                pass
        return event.event_id

    def read_latest(self, count: int = 100) -> List[TelemetryEvent]:
        """Reads the latest N events from the stream."""
        return self._memory_stream[-count:]

    def clear(self):
        """Clears in-memory stream buffer."""
        self._memory_stream.clear()


# Global streaming bus singleton
telemetry_bus = StreamingTelemetryBus()
