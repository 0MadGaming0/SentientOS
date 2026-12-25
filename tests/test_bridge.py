import pytest

from sentientos.bridge import (
    BridgeSchemaError,
    GENESIS_HASH,
    decode_com1_frame,
    encode_com1_frame,
    make_frame,
    sha256_hex,
    validate_frame,
    verify_audit_chain,
)


def _sample_payloads():
    h = sha256_hex("goal")
    return {
        "goal": {"goal_id": "g1", "goal_text": "read notes.txt", "goal_hash": h, "session_id": "s1"},
        "plan_step": {
            "goal_id": "g1",
            "step_id": 1,
            "worker": "planner_reader",
            "tool": "read_file",
            "args_hash": sha256_hex({"path": "notes.txt"}),
            "risk": "LOW",
            "status": "pending",
        },
        "ticket_proposal": {
            "ticket_id": "t1",
            "goal_hash": h,
            "worker": "fs_worker",
            "tool": "create_file",
            "args_hash": sha256_hex({"path": "a.txt", "content": "hi"}),
            "workspace_root": "/ws",
            "risk": "MED",
            "nonce": "abc123",
            "expires_at": 1000.0,
            "signature": "sig",
        },
        "ticket_decision": {"ticket_id": "t1", "decision": "APPROVED", "actor": "human", "reason": "ok"},
        "exec_result": {
            "goal_id": "g1",
            "step_id": 1,
            "worker": "fs_worker",
            "tool": "create_file",
            "status": "ok",
            "output_hash": sha256_hex("ok"),
            "rollback_applied": False,
        },
        "audit_frame": {"event": "ticket_approved", "actor": "human", "detail": "t1", "risk": "MED"},
    }


def test_all_frame_types_roundtrip_com1():
    for idx, (ftype, payload) in enumerate(_sample_payloads().items()):
        frame = make_frame(ftype, payload, seq=idx, timestamp=100.0)
        encoded = encode_com1_frame(frame)
        assert encoded.startswith(b"S1:") and encoded.endswith(b"\n")
        assert decode_com1_frame(encoded) == frame


def test_rejects_bad_version_and_extra_field():
    frame = make_frame("goal", _sample_payloads()["goal"], seq=0, timestamp=1.0)
    frame["version"] = "v2"
    with pytest.raises(BridgeSchemaError, match="version"):
        validate_frame(frame)

    frame = make_frame("goal", _sample_payloads()["goal"], seq=0, timestamp=1.0)
    frame["extra"] = 1
    with pytest.raises(BridgeSchemaError, match="Unexpected envelope"):
        validate_frame(frame)


def test_rejects_missing_payload_field_and_bad_enum():
    bad = dict(_sample_payloads()["plan_step"])
    del bad["tool"]
    with pytest.raises(BridgeSchemaError, match="Missing payload"):
        make_frame("plan_step", bad, seq=0, timestamp=1.0)

    bad_risk = dict(_sample_payloads()["plan_step"], risk="CRITICAL")
    with pytest.raises(BridgeSchemaError, match="Invalid risk"):
        make_frame("plan_step", bad_risk, seq=0, timestamp=1.0)


def test_audit_chain_valid_and_tamper_rejected():
    f0 = make_frame("audit_frame", _sample_payloads()["audit_frame"], seq=0, prev_hash=GENESIS_HASH, timestamp=1.0)
    f1 = make_frame(
        "audit_frame",
        {"event": "exec_ok", "actor": "fs_worker", "detail": "a.txt", "risk": "MED"},
        seq=1,
        prev_hash=f0["frame_hash"],
        timestamp=2.0,
    )
    assert verify_audit_chain([f0, f1]) is True

    tampered = dict(f0, payload=dict(f0["payload"], detail="evil"))
    with pytest.raises(BridgeSchemaError, match="hash mismatch"):
        verify_audit_chain([tampered, f1])

    broken = dict(f1, prev_hash=GENESIS_HASH)
    with pytest.raises(BridgeSchemaError, match="hash mismatch|prev_hash"):
        verify_audit_chain([f0, broken])
