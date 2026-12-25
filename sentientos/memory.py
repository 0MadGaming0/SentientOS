"""
memory.py  -  Governed memory separation with TTL/hash staleness & tombstones.

Separates state into 7 explicit namespaces with append-only hash-chained
audit integrity, `supersede`/`forget` tombstones, and approval gating for
user preferences.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

from sentientos.bridge import GENESIS_HASH, make_frame, sha256_hex, verify_audit_chain

MEMORY_NAMESPACES: Set[str] = {
    "working",
    "task_state",
    "episodic",
    "semantic",
    "user_preferences",
    "execution_history",
    "failure_recovery",
}


class MemoryGovernanceError(PermissionError):
    """Raised when a governed memory rule is violated."""


@dataclass
class MemoryEntry:
    namespace: str
    key: str
    value: Any
    content_hash: str
    created_at: float
    expires_at: Optional[float]
    tombstoned: bool = False
    superseded_by: Optional[str] = None
    reason: str = ""


class GovernedMemory:
    def __init__(self) -> None:
        self._store: Dict[str, Dict[str, MemoryEntry]] = {ns: {} for ns in MEMORY_NAMESPACES}
        self._audit_frames: List[Dict[str, Any]] = []
        self._last_hash = GENESIS_HASH
        self._seq = 0

    def _audit(self, event: str, actor: str, detail: str, risk: str = "LOW") -> None:
        frame = make_frame(
            "audit_frame",
            {"event": event, "actor": actor, "detail": detail, "risk": risk},
            seq=self._seq,
            prev_hash=self._last_hash,
        )
        self._audit_frames.append(frame)
        self._last_hash = frame["frame_hash"]
        self._seq += 1

    def _check_ns(self, namespace: str) -> None:
        if namespace not in MEMORY_NAMESPACES:
            raise MemoryGovernanceError(f"Unknown memory namespace: '{namespace}'")

    def put(
        self,
        namespace: str,
        key: str,
        value: Any,
        ttl_seconds: Optional[float] = None,
        user_approved: bool = False,
        actor: str = "system",
    ) -> MemoryEntry:
        self._check_ns(namespace)
        if namespace == "user_preferences" and not user_approved:
            self._audit("mem_denied", actor, f"{namespace}:{key}", risk="MED")
            raise MemoryGovernanceError("Writing to 'user_preferences' requires user_approved=True.")

        now = time.time()
        entry = MemoryEntry(
            namespace=namespace,
            key=key,
            value=value,
            content_hash=sha256_hex(value),
            created_at=now,
            expires_at=None if ttl_seconds is None else now + ttl_seconds,
        )
        self._store[namespace][key] = entry
        self._audit("mem_put", actor, f"{namespace}:{key}", risk="LOW")
        return entry

    def get(self, namespace: str, key: str, expected_hash: Optional[str] = None) -> Optional[Any]:
        self._check_ns(namespace)
        entry = self._store[namespace].get(key)
        if entry is None:
            return None
        if entry.tombstoned or entry.superseded_by is not None:
            return None
        if entry.expires_at is not None and time.time() > entry.expires_at:
            return None
        if expected_hash is not None and entry.content_hash != expected_hash:
            return None
        return entry.value

    def is_stale(self, namespace: str, key: str, expected_hash: Optional[str] = None) -> bool:
        self._check_ns(namespace)
        entry = self._store[namespace].get(key)
        if entry is None or entry.tombstoned or entry.superseded_by is not None:
            return True
        if entry.expires_at is not None and time.time() > entry.expires_at:
            return True
        if expected_hash is not None and entry.content_hash != expected_hash:
            return True
        return False

    def supersede(
        self,
        namespace: str,
        old_key: str,
        new_key: str,
        new_value: Any,
        user_approved: bool = False,
        actor: str = "system",
    ) -> MemoryEntry:
        self._check_ns(namespace)
        old = self._store[namespace].get(old_key)
        if old is None:
            raise MemoryGovernanceError(f"Cannot supersede missing key '{namespace}:{old_key}'.")
        new_entry = self.put(namespace, new_key, new_value, user_approved=user_approved, actor=actor)
        old.superseded_by = new_key
        old.reason = f"superseded_by:{new_key}"
        self._audit("mem_supersede", actor, f"{namespace}:{old_key}->{new_key}", risk="LOW")
        return new_entry

    def forget(self, namespace: str, key: str, reason: str = "forgotten", actor: str = "human") -> bool:
        self._check_ns(namespace)
        entry = self._store[namespace].get(key)
        if entry is None:
            return False
        entry.tombstoned = True
        entry.value = None
        entry.reason = reason
        self._audit("mem_forget", actor, f"{namespace}:{key}", risk="MED")
        return True

    def verify_audit_integrity(self) -> bool:
        return verify_audit_chain(self._audit_frames)

    @property
    def audit_frames(self) -> List[Dict[str, Any]]:
        return list(self._audit_frames)
