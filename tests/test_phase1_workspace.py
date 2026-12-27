"""Focused Phase 1 tests: controlled workspace operations, multi-step scaffold, overwrite protection, independent verification."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos import tools as tools_mod
from sentientos.agents import VerifierAuditorWorker
from sentientos.lifecycle import run_closed_loop
from sentientos.llm_router import LLMRouter
from sentientos.memory import GovernedMemory
from sentientos.planner import parse_command
from sentientos.tools import tool_move_file


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", root.resolve())
    monkeypatch.setattr(tools_mod, "WORKSPACE_ROOT", root.resolve())
    (root / "notes.txt").write_text("alpha line", encoding="utf-8")
    return root


def test_multistep_project_scaffold_creates_and_verifies_all(ws: Path) -> None:
    goal = (
        "Create a project folder containing research, documentation and implementation folders. "
        "Add a README explaining each folder's purpose."
    )
    mem = GovernedMemory()
    res = run_closed_loop(
        goal,
        memory=mem,
        approver=lambda _t: True,
        router=LLMRouter.from_env(env={}),
    )
    assert res["status"] == "done"
    assert (ws / "project").is_dir()
    assert (ws / "project" / "research").is_dir()
    assert (ws / "project" / "documentation").is_dir()
    assert (ws / "project" / "implementation").is_dir()
    readme = ws / "project" / "README.md"
    assert readme.is_file()
    text = readme.read_text(encoding="utf-8")
    assert "research" in text and "documentation" in text and "implementation" in text
    assert mem.verify_audit_integrity() is True


def test_edit_mkdir_and_move_with_overwrite_protection(ws: Path) -> None:
    mem = GovernedMemory()
    router = LLMRouter.from_env(env={})

    # Create folder
    r_dir = run_closed_loop("create folder archive", memory=mem, approver=lambda _t: True, router=router)
    assert r_dir["status"] == "done"
    assert (ws / "archive").is_dir()

    # Edit / patch file
    r_edit = run_closed_loop(
        "edit file notes.txt replace 'alpha' with 'omega'",
        memory=mem,
        approver=lambda _t: True,
        router=router,
    )
    assert r_edit["status"] == "done"
    assert (ws / "notes.txt").read_text(encoding="utf-8") == "omega line"

    # Overwrite protection on move_file
    (ws / "archive" / "notes.txt").write_text("existing", encoding="utf-8")
    blocked = tool_move_file("notes.txt", "archive/notes.txt", overwrite=False)
    assert blocked["success"] is False
    assert "overwrite blocked" in blocked["error"]
    assert (ws / "archive" / "notes.txt").read_text(encoding="utf-8") == "existing"

    # Move to fresh destination succeeds
    r_mv = run_closed_loop(
        "move notes.txt into archive/moved_notes.txt",
        memory=mem,
        approver=lambda _t: True,
        router=router,
    )
    assert r_mv["status"] == "done"
    assert not (ws / "notes.txt").exists()
    assert (ws / "archive" / "moved_notes.txt").read_text(encoding="utf-8") == "omega line"


def test_verifier_rejects_fake_worker_success(ws: Path) -> None:
    verifier = VerifierAuditorWorker()
    # Worker falsely claims file/folder was created, but it does not exist on disk
    assert verifier.verify_result("create_file", {"success": True, "data": {"path": "ghost.txt", "bytes_written": 5}}) is False
    assert verifier.verify_result("mkdir_scope", {"success": True, "data": {"path": "ghost_dir", "created": True}}) is False
    assert verifier.verify_result("move_file", {"success": True, "data": {"src": "a.txt", "dst": "b.txt", "moved": True}}) is False


def test_hud_multistep_scaffold_approval_queue(ws: Path) -> None:
    from sentientos.cli import run_hud_loop
    from sentientos.daemon import JarvisDaemon

    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    goal = "Create a demo folder containing docs and src folders. Add a README explaining each folder's purpose."
    # 1 root mkdir + 2 sub mkdirs + 1 README create_file = 4 approvals
    inputs = iter([goal, "y", "y", "y", "y", "quit"])
    outputs = []
    rc = run_hud_loop(daemon, input_fn=lambda _p: next(inputs), output_fn=outputs.append)
    assert rc == 0
    assert (ws / "demo" / "docs").is_dir()
    assert (ws / "demo" / "src").is_dir()
    assert (ws / "demo" / "README.md").is_file()


def test_destination_resolution_rejects_external_and_scope_tampering(ws: Path) -> None:
    from sentientos.agents import HybridOrchestrator
    from sentientos.daemon import JarvisDaemon

    # 1. Default workspace allowed
    p_default = parse_command("create folder named demo")
    assert p_default.understood is True
    assert p_default.steps[0].params["path"] == "demo"

    # 2. Explicit workspace allowed
    p_ws = parse_command("create folder named demo in workspace")
    assert p_ws.understood is True
    assert p_ws.steps[0].params["path"] == "demo"

    # 3. Explicit Desktop routes to authorized Windows Desktop scope (never redirected into workspace)
    for phrase in ("create folder named demo on desktop", "create folder named demo in desktop"):
        p_desk = parse_command(phrase)
        assert p_desk.understood is True
        assert p_desk.steps[0].tool == "windows_mkdir"
        assert p_desk.steps[0].params["scope"] == "desktop"
        assert not (ws / "demo").exists()

    # 3b. Non-authorized external roots remain rejected (never redirected into workspace)
    for phrase in ("create folder named demo on documents", "create folder named demo in pictures"):
        p_ext = parse_command(phrase)
        assert p_ext.understood is False
        assert "unsupported destination" in p_ext.rejection_reason.lower()
        assert not (ws / "demo").exists()

    # 4. Approval ticket shows actual canonical destination
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    prop = daemon.submit_goal("create folder named demo in workspace")
    assert prop["status"] == "pending_approval"
    expected_canon = str((ws / "demo").resolve())
    assert expected_canon in prop["diff_preview"]
    assert prop["pending_tickets"][0]["scope"] == expected_canon

    # 5. Unauthorized absolute path blocked
    res_abs = daemon.submit_goal("create folder /tmp/evil_outside", approver=lambda _t: True)
    assert res_abs["status"] != "done"
    assert not Path("/tmp/evil_outside").exists()

    # 6. Destination scope manipulation rejected by ticket args_hash binding
    orch = HybridOrchestrator()
    prop2 = orch.propose_goal("create folder named safe_dir in workspace")
    t = prop2["proposals"][0]["ticket"]
    orch.tickets.approve(t.ticket_id, actor="human")
    tampered = orch.exec_ticket(t.ticket_id, prop2["goal_hash"], "mkdir_scope", {"path": "hijacked_dir"})
    assert tampered["status"] == "denied"
    assert "args_hash" in tampered["error"]
    assert not (ws / "hijacked_dir").exists()

