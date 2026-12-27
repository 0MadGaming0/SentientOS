"""Tests for safe empty-directory deletion, multi-target decomposition, and partial reporting."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos import tools as tools_mod
from sentientos.agents import HybridOrchestrator, VerifierAuditorWorker
from sentientos.cli import run_hud_loop
from sentientos.daemon import JarvisDaemon, parse_privileged_commands
from sentientos.llm_router import LLMRouter
from sentientos.planner import parse_command


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", root.resolve())
    monkeypatch.setattr(tools_mod, "WORKSPACE_ROOT", root.resolve())
    return root


def _daemon() -> JarvisDaemon:
    return JarvisDaemon(router=LLMRouter.from_env(env={}))


def test_delete_empty_directory_requires_high_risk_approval(ws: Path) -> None:
    target = ws / "demo"
    target.mkdir()

    daemon = _daemon()
    pending = daemon.submit_goal("delete demo folder from workspace")
    assert pending["status"] == "pending_approval"
    assert pending["tool"] == "delete_dir"
    assert pending["risk"] == "HIGH"
    assert target.exists()

    denied = daemon.submit_goal("delete demo folder from workspace", approver=lambda _t: False)
    assert denied["status"] == "denied"
    assert target.exists()

    ok = daemon.submit_goal("delete demo folder from workspace", approver=lambda _t: True)
    assert ok["status"] == "done"
    assert not target.exists()


def test_reject_non_empty_directory(ws: Path) -> None:
    target = ws / "nonempty"
    target.mkdir()
    (target / "keep.txt").write_text("do not delete", encoding="utf-8")

    daemon = _daemon()
    res = daemon.submit_goal("delete folder nonempty", approver=lambda _t: True)
    assert res["status"] == "denied"
    assert "non-empty" in res["error"].lower()
    assert target.exists()
    assert (target / "keep.txt").exists()


def test_delete_two_directories_in_one_goal(ws: Path) -> None:
    demo = ws / "demo"
    test = ws / "test"
    demo.mkdir()
    test.mkdir()

    plan = parse_command("delete demo and test folder from workspace")
    assert plan.understood is True
    assert [(s.tool, s.params["path"]) for s in plan.steps] == [
        ("delete_dir", "demo"),
        ("delete_dir", "test"),
    ]

    cmds = parse_privileged_commands("delete demo and test folder from workspace")
    assert [(c["tool"], c["params"]["path"]) for c in cmds] == [
        ("delete_dir", "demo"),
        ("delete_dir", "test"),
    ]

    daemon = _daemon()
    res = daemon.submit_goal("delete demo and test folder from workspace", approver=lambda _t: True)
    assert res["status"] == "done"
    assert res["succeeded"] == 2
    assert res["failed"] == 0
    assert not demo.exists()
    assert not test.exists()


def test_partial_completion_when_one_directory_fails(ws: Path) -> None:
    demo = ws / "demo"
    test = ws / "test"
    demo.mkdir()
    test.mkdir()
    (test / "file.txt").write_text("busy", encoding="utf-8")

    daemon = _daemon()
    res = daemon.submit_goal("delete demo and test folder from workspace", approver=lambda _t: True)
    assert res["status"] == "partial"
    assert res["succeeded"] == 1
    assert res["failed"] == 1
    assert not demo.exists()
    assert test.exists()
    assert "non-empty" in res["error"].lower()


def test_reject_outside_traversal_and_symlink_escapes(ws: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()

    link = ws / "escape_link"
    link.symlink_to(outside, target_is_directory=True)

    daemon = _daemon()
    for bad in (
        f"delete folder {outside.as_posix()}",
        "delete folder ../outside",
        "delete folder escape_link",
        "delete folder demo on documents",
    ):
        res = daemon.submit_goal(bad, approver=lambda _t: True)
        assert res["status"] == "denied", f"Expected denied for {bad!r}, got {res}"
    assert outside.exists()


def test_directory_never_hits_extension_validation(ws: Path) -> None:
    target = ws / "noext_dir"
    target.mkdir()

    daemon = _daemon()
    res = daemon.submit_goal("delete noext_dir", approver=lambda _t: True)
    assert res["status"] == "done"
    assert not target.exists()

    # Non-empty dir must explain non-empty, never file extension error
    target2 = ws / "noext_nonempty"
    target2.mkdir()
    (target2 / "a.txt").write_text("x", encoding="utf-8")
    res2 = daemon.submit_goal("delete noext_nonempty", approver=lambda _t: True)
    assert res2["status"] == "denied"
    assert "extension" not in res2["error"].lower()
    assert "non-empty" in res2["error"].lower()


def test_approval_bound_to_exact_directory(ws: Path) -> None:
    (ws / "demo").mkdir()
    (ws / "other").mkdir()

    orch = HybridOrchestrator()
    prop = orch.propose_goal("delete demo folder from workspace")
    ticket = prop["proposals"][0]["ticket"]
    assert ticket.tool == "delete_dir"
    assert ticket.risk == "HIGH"
    orch.tickets.approve(ticket.ticket_id, actor="human")

    tampered = orch.exec_ticket(ticket.ticket_id, prop["goal_hash"], "delete_dir", {"path": "other"})
    assert tampered["status"] == "denied"
    assert "args_hash" in tampered["error"]
    assert (ws / "demo").exists()
    assert (ws / "other").exists()


def test_verifier_checks_directory_absence_independently(ws: Path) -> None:
    target = ws / "still_here"
    target.mkdir()
    verifier = VerifierAuditorWorker()
    assert verifier.verify_result("delete_dir", {"success": True, "data": {"path": "still_here", "deleted": True}}) is False
    target.rmdir()
    assert verifier.verify_result("delete_dir", {"success": True, "data": {"path": "still_here", "deleted": True}}) is True


def test_hud_handles_multi_delete_partial_without_crashing(ws: Path) -> None:
    demo = ws / "demo"
    test = ws / "test"
    demo.mkdir()
    test.mkdir()
    (test / "keep.txt").write_text("x", encoding="utf-8")

    daemon = _daemon()
    inputs = iter(["delete demo and test folder from workspace", "y", "quit"])
    outputs: list[str] = []
    rc = run_hud_loop(daemon, input_fn=lambda _p: next(inputs), output_fn=outputs.append)
    assert rc == 0
    assert not demo.exists()
    assert test.exists()
    joined = "\n".join(outputs).lower()
    assert "partial" in joined
    assert "non-empty" in joined
