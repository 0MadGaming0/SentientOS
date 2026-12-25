import time
import pytest

from sentientos import security
from sentientos.lifecycle import run_closed_loop
from sentientos.memory import GovernedMemory, MemoryGovernanceError


def test_governed_memory_namespaces_ttl_hash_tombstones_and_approval():
    mem = GovernedMemory()
    assert mem.put("working", "k", {"a": 1}, ttl_seconds=0.01)
    assert mem.get("working", "k") == {"a": 1}
    assert mem.is_stale("working", "k", expected_hash="deadbeef") is True
    time.sleep(0.02)
    assert mem.get("working", "k") is None
    assert mem.is_stale("working", "k") is True

    with pytest.raises(MemoryGovernanceError, match="user_approved"):
        mem.put("user_preferences", "theme", "dark", user_approved=False)
    mem.put("user_preferences", "theme", "dark", user_approved=True)
    assert mem.get("user_preferences", "theme") == "dark"

    mem.put("semantic", "v1", "old-fact")
    mem.supersede("semantic", "v1", "v2", "new-fact")
    assert mem.get("semantic", "v1") is None
    assert mem.get("semantic", "v2") == "new-fact"

    assert mem.forget("semantic", "v2", reason="gdpr") is True
    assert mem.get("semantic", "v2") is None
    assert mem.verify_audit_integrity() is True


def test_closed_loop_read_and_write_with_rollback_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")

    mem = GovernedMemory()
    r = run_closed_loop("read notes.txt", memory=mem)
    assert r["status"] == "done"
    assert "GOAL" in r["trace"] and "LEARN" in r["trace"]

    # Denied write fails closed
    d = run_closed_loop("create file a.txt with content 'x'", memory=mem, approver=None)
    assert d["status"] == "denied"

    # Write that fails evaluation rolls back and triggers bounded RECOVER retries
    target = tmp_path / "b.txt"
    target.write_text("orig", encoding="utf-8")
    f = run_closed_loop(
        "create file b.txt with content 'bad'",
        memory=mem,
        approver=lambda _t: True,
        evaluator=lambda _r: False,
        max_retries=1,
    )
    assert f["status"] == "rolled_back"
    assert f["attempts"] == 2
    assert "RECOVER" in f["trace"]
    assert target.read_text(encoding="utf-8") == "orig"
    assert mem.verify_audit_integrity() is True
