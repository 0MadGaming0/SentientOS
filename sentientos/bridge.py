"""
bridge.py  -  Versioned JSON / COM1 bridge frame contract (v1) for SentientOS.

Defines strict schemas and hash-chained audit frames connecting Track A
(Python control plane) and Track B (x86 Ring 0 COM1 telemetry).
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, Iterable, List, Optional, Set

SCHEMA_VERSION = "v1"
GENESIS_HASH = "0" * 64
COM1_PREFIX = "S1:"

VALID_RISKS: Set[str] = {"LOW", "MED", "HIGH"}
VALID_DECISIONS: Set[str] = {"PENDING", "APPROVED", "DENIED", "EXPIRED", "REVOKED"}
VALID_STEP_STATUSES: Set[str] = {"pending", "running", "done", "failed", "denied", "skipped"}
VALID_EXEC_STATUSES: Set[str] = {"ok", "error", "denied", "rolled_back"}

FRAME_REQUIRED_PAYLOAD: Dict[str, Dict[str, type]] = {
    "goal": {
        "goal_id": str,
        "goal_text": str,
        "goal_hash": str,
        "session_id": str,
    },
    "plan_step": {
        "goal_id": str,
        "step_id": int,
        "worker": str,
        "tool": str,
        "args_hash": str,
        "risk": str,
        "status": str,
    },
    "ticket_proposal": {
        "ticket_id": str,
        "goal_hash": str,
        "worker": str,
        "tool": str,
        "args_hash": str,
        "workspace_root": str,
        "risk": str,
        "nonce": str,
        "expires_at": (int, float),
        "signature": str,
    },
    "ticket_decision": {
        "ticket_id": str,
        "decision": str,
        "actor": str,
        "reason": str,
    },
    "exec_result": {
        "goal_id": str,
        "step_id": int,
        "worker": str,
        "tool": str,
        "status": str,
        "output_hash": str,
        "rollback_applied": bool,
    },
    "audit_frame": {
        "event": str,
        "actor": str,
        "detail": str,
        "risk": str,
    },
}

VALID_FRAME_TYPES: Set[str] = set(FRAME_REQUIRED_PAYLOAD.keys())
_ENVELOPE_FIELDS: Set[str] = {"version", "type", "seq", "timestamp", "payload"}
_AUDIT_EXTRA_FIELDS: Set[str] = {"prev_hash", "frame_hash"}


class BridgeSchemaError(ValueError):
    """Raised when a bridge frame fails schema or hash-chain validation."""


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: Any) -> str:
    raw = data if isinstance(data, bytes) else (
        data.encode("utf-8") if isinstance(data, str) else canonical_json(data).encode("utf-8")
    )
    return hashlib.sha256(raw).hexdigest()


def compute_audit_hash(frame: Dict[str, Any]) -> str:
    core = {
        "version": frame["version"],
        "type": frame["type"],
        "seq": frame["seq"],
        "timestamp": frame["timestamp"],
        "payload": frame["payload"],
        "prev_hash": frame["prev_hash"],
    }
    return sha256_hex(core)


def _is_valid_type(value: Any, expected: Any) -> bool:
    if expected is int:
        return isinstance(value, int) and not isinstance(value, bool)
    if expected is (int, float):
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, expected)


def make_frame(
    frame_type: str,
    payload: Dict[str, Any],
    seq: int = 0,
    prev_hash: str = GENESIS_HASH,
    timestamp: Optional[float] = None,
) -> Dict[str, Any]:
    if frame_type not in VALID_FRAME_TYPES:
        raise BridgeSchemaError(f"Unknown frame type: '{frame_type}'")

    frame: Dict[str, Any] = {
        "version": SCHEMA_VERSION,
        "type": frame_type,
        "seq": seq,
        "timestamp": time.time() if timestamp is None else float(timestamp),
        "payload": dict(payload),
    }
    if frame_type == "audit_frame":
        frame["prev_hash"] = prev_hash
        frame["frame_hash"] = compute_audit_hash(frame)

    validate_frame(frame)
    return frame


def validate_frame(frame: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(frame, dict):
        raise BridgeSchemaError("Frame must be a dict.")

    if frame.get("version") != SCHEMA_VERSION:
        raise BridgeSchemaError(f"Unsupported schema version: {frame.get('version')!r}")

    ftype = frame.get("type")
    if ftype not in VALID_FRAME_TYPES:
        raise BridgeSchemaError(f"Invalid frame type: {ftype!r}")

    expected_keys = _ENVELOPE_FIELDS | (_AUDIT_EXTRA_FIELDS if ftype == "audit_frame" else set())
    actual_keys = set(frame.keys())
    missing = expected_keys - actual_keys
    extra = actual_keys - expected_keys
    if missing:
        raise BridgeSchemaError(f"Missing envelope fields: {sorted(missing)}")
    if extra:
        raise BridgeSchemaError(f"Unexpected envelope fields: {sorted(extra)}")

    if not _is_valid_type(frame["seq"], int) or frame["seq"] < 0:
        raise BridgeSchemaError("Field 'seq' must be a non-negative int.")
    if not _is_valid_type(frame["timestamp"], (int, float)):
        raise BridgeSchemaError("Field 'timestamp' must be a number.")

    payload = frame["payload"]
    if not isinstance(payload, dict):
        raise BridgeSchemaError("Field 'payload' must be a dict.")

    spec = FRAME_REQUIRED_PAYLOAD[ftype]
    pmissing = set(spec.keys()) - set(payload.keys())
    pextra = set(payload.keys()) - set(spec.keys())
    if pmissing:
        raise BridgeSchemaError(f"Missing payload fields for '{ftype}': {sorted(pmissing)}")
    if pextra:
        raise BridgeSchemaError(f"Unexpected payload fields for '{ftype}': {sorted(pextra)}")

    for key, expected_t in spec.items():
        if not _is_valid_type(payload[key], expected_t):
            raise BridgeSchemaError(f"Payload field '{key}' has invalid type: {type(payload[key]).__name__}")

    if "risk" in payload and payload["risk"] not in VALID_RISKS:
        raise BridgeSchemaError(f"Invalid risk level: {payload['risk']!r}")
    if ftype == "plan_step" and payload["status"] not in VALID_STEP_STATUSES:
        raise BridgeSchemaError(f"Invalid step status: {payload['status']!r}")
    if ftype == "ticket_decision" and payload["decision"] not in VALID_DECISIONS:
        raise BridgeSchemaError(f"Invalid ticket decision: {payload['decision']!r}")
    if ftype == "exec_result" and payload["status"] not in VALID_EXEC_STATUSES:
        raise BridgeSchemaError(f"Invalid exec status: {payload['status']!r}")

    if ftype == "audit_frame":
        if not isinstance(frame["prev_hash"], str) or len(frame["prev_hash"]) != 64:
            raise BridgeSchemaError("audit_frame.prev_hash must be a 64-char hex string.")
        expected_hash = compute_audit_hash(frame)
        if frame["frame_hash"] != expected_hash:
            raise BridgeSchemaError("audit_frame hash mismatch (tampering detected).")

    return frame


def verify_audit_chain(frames: Iterable[Dict[str, Any]]) -> bool:
    prev = GENESIS_HASH
    expected_seq = 0
    for frame in frames:
        validate_frame(frame)
        if frame["type"] != "audit_frame":
            raise BridgeSchemaError("verify_audit_chain accepts only 'audit_frame' entries.")
        if frame["seq"] != expected_seq:
            raise BridgeSchemaError(f"Audit sequence gap: expected {expected_seq}, got {frame['seq']}.")
        if frame["prev_hash"] != prev:
            raise BridgeSchemaError("Audit chain broken: prev_hash mismatch.")
        prev = frame["frame_hash"]
        expected_seq += 1
    return True


def encode_com1_frame(frame: Dict[str, Any]) -> bytes:
    validate_frame(frame)
    return (COM1_PREFIX + canonical_json(frame) + "\n").encode("ascii")


def decode_com1_frame(line: bytes | str) -> Dict[str, Any]:
    text = line.decode("ascii") if isinstance(line, bytes) else line
    text = text.strip()
    if not text.startswith(COM1_PREFIX):
        raise BridgeSchemaError("COM1 frame missing 'S1:' prefix.")
    try:
        obj = json.loads(text[len(COM1_PREFIX):])
    except json.JSONDecodeError as exc:
        raise BridgeSchemaError(f"Invalid JSON in COM1 frame: {exc}") from exc
    return validate_frame(obj)
