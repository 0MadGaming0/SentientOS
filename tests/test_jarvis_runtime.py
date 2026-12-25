"""Tests for SentientOS JARVIS daemon & CLI runtime."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos.bridge import decode_com1_frame
from sentientos.cli import handle_line
from sentientos.daemon import JarvisDaemon
from sentientos.llm_router import LLMRouter
from sentientos.memory import MemoryGovernanceError


def _make_offline_daemon() -> JarvisDaemon:
    router = LLMRouter.from_env(env={})
    return JarvisDaemon(router=router)


def test_delete_requires_approval_and_blocks_traversal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
    target = tmp_path / "temp.txt"
    target.write_text("secret", encoding="utf-8")

    daemon = _make_offline_daemon()

    # Deferred without approver -> pending, file untouched
    res_pending = daemon.submit_goal("delete file temp.txt")
    assert res_pending["status"] == "pending_approval"
    assert res_pending["risk"] == "HIGH"
    assert target.exists()

    # Explicit deny -> denied, file untouched
    res_denied = daemon.submit_goal("delete file temp.txt", approver=lambda _t: False)
    assert res_denied["status"] == "denied"
    assert target.exists()

    # Path traversal blocked even if approved
    res_trav = daemon.submit_goal("delete file ../escape.txt", approver=lambda _t: True)
    assert res_trav["status"] == "denied"

    # Approved valid delete -> succeeds
    res_ok = daemon.submit_goal("delete file temp.txt", approver=lambda _t: True)
    assert res_ok["status"] == "done"
    assert not target.exists()


def test_folder_access_requires_approval_and_blocks_escape(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
    sub = tmp_path / "docs"
    sub.mkdir()
    (sub / "a.txt").write_text("ok", encoding="utf-8")

    daemon = _make_offline_daemon()

    # Denied without approval
    denied = daemon.submit_goal("access folder docs", approver=lambda _t: False)
    assert denied["status"] == "denied"

    # Traversal blocked even when approved
    esc = daemon.submit_goal("open folder ../outside", approver=lambda _t: True)
    assert esc["status"] == "denied"

    # Approved valid folder access
    ok = daemon.submit_goal("access folder docs", approver=lambda _t: True)
    assert ok["status"] == "done"
    assert ok["result"]["result"]["data"]["entries"] == ["a.txt"]


def test_failure_backtrack_fresh_ticket_and_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
    target = tmp_path / "keep.txt"
    target.write_text("original", encoding="utf-8")

    daemon = _make_offline_daemon()

    # Evaluator fails on attempt 1 (triggers rollback), passes on attempt 2 (fresh ticket)
    calls = {"n": 0}

    def flaky_eval(_res: dict) -> bool:
        calls["n"] += 1
        return calls["n"] >= 2

    res = daemon.submit_goal(
        "delete file keep.txt",
        approver=lambda _t: True,
        evaluator=flaky_eval,
        max_retries=1,
    )
    assert res["status"] == "done"
    assert res["attempts"] == 2
    assert not target.exists()
    assert daemon.memory.get("failure_recovery", f"{res['goal_id']}:1")["rollback_applied"] is True

    # Persistent failure rolls back create_file cleanly
    note = tmp_path / "rollback.txt"
    res_rb = daemon.submit_goal(
        "create file rollback.txt with content 'bad'",
        approver=lambda _t: True,
        evaluator=lambda _res: False,
        max_retries=1,
    )
    assert res_rb["status"] == "rolled_back"
    assert res_rb["attempts"] == 2
    assert not note.exists()


def test_preference_learning_approval_and_forget() -> None:
    daemon = _make_offline_daemon()

    with pytest.raises(MemoryGovernanceError):
        daemon.learn_preference("tone", "concise", user_approved=False)

    daemon.learn_preference("tone", "concise", user_approved=True)
    assert daemon.get_preference("tone") == "concise"

    assert daemon.forget_preference("tone") is True
    assert daemon.get_preference("tone") is None
    assert daemon.memory.verify_audit_integrity() is True


def test_offline_fallback_com1_telemetry_and_cli() -> None:
    daemon = _make_offline_daemon()
    st = daemon.status()
    assert all(not r["configured"] for r in st["roles"].values())

    assert handle_line(daemon, "goal help") is True
    assert handle_line(daemon, "learn mode brief") is True
    assert daemon.get_preference("mode") == "brief"
    assert handle_line(daemon, "forget mode") is True
    assert daemon.get_preference("mode") is None

    lines = daemon.com1_telemetry()
    assert len(lines) >= 1
    decoded = decode_com1_frame(lines[0])
    assert decoded["type"] == "goal"
    assert handle_line(daemon, "quit") is False
