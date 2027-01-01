"""Focused security & integration tests for safe recursive workspace directory deletion."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos import tools as tools_mod
from sentientos.agents import VerifierAuditorWorker
from sentientos.daemon import JarvisDaemon
from sentientos.llm_router import LLMRouter


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "workspace"
    root.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", root.resolve())
    monkeypatch.setattr(tools_mod, "WORKSPACE_ROOT", root.resolve())
    return root


def _daemon() -> JarvisDaemon:
    return JarvisDaemon(router=LLMRouter.from_env(env={}))


def _make_nested_project(ws: Path, name: str = "Phase3Test") -> Path:
    proj = ws / name
    docs = proj / "docs"
    docs.mkdir(parents=True)
    (proj / "README.md").write_text("SentientOS Phase 3 end-to-end test", encoding="utf-8")
    (docs / "TODO.txt").write_text("1. Test planning\n2. Test execution\n3. Test verification", encoding="utf-8")
    return proj


def test_recursive_delete_nonempty_nested_requires_manifest_and_high_risk_approval(ws: Path) -> None:
    proj = _make_nested_project(ws)
    sibling = ws / "KeepMe"
    sibling.mkdir()
    (sibling / "safe.txt").write_text("stay", encoding="utf-8")

    daemon = _daemon()
    pending = daemon.submit_goal("delete folder Phase3Test from workspace")
    assert pending["status"] == "pending_approval"
    assert pending["tool"] == "delete_dir_recursive"
    assert pending["risk"] == "HIGH"
    assert "Phase3Test/README.md" in pending["diff_preview"]
    assert "Phase3Test/docs/" in pending["diff_preview"]
    assert "Phase3Test/docs/TODO.txt" in pending["diff_preview"]
    assert proj.exists()

    # Approve and execute through single-use ticket
    tid = pending["ticket_id"]
    daemon.approve(tid, actor="human")
    done = daemon.exec_pending(tid)
    assert done["status"] == "done"
    assert not proj.exists()

    # Exact deletion scope: sibling untouched
    assert sibling.is_dir()
    assert (sibling / "safe.txt").read_text(encoding="utf-8") == "stay"

    # Independent verification fails if directory still exists
    auditor = VerifierAuditorWorker()
    assert auditor.verify_result("delete_dir_recursive", {"success": True, "data": {"path": "KeepMe", "deleted": True}}) is False
    assert auditor.verify_result("delete_dir_recursive", {"success": True, "data": {"path": "Phase3Test", "deleted": True}}) is True


def test_recursive_delete_denial_and_stale_ticket_rejection(ws: Path) -> None:
    proj = _make_nested_project(ws)
    daemon = _daemon()

    p1 = daemon.submit_goal("delete folder Phase3Test recursively")
    t1 = p1["ticket_id"]
    assert p1["status"] == "pending_approval"

    # New goal invalidates previous ticket
    p2 = daemon.submit_goal("delete folder Phase3Test recursively")
    t2 = p2["ticket_id"]
    assert t1 != t2
    with pytest.raises(security.SecurityError):
        daemon.approve(t1)
    assert daemon.exec_pending(t1)["status"] == "denied"
    assert proj.exists()

    # Explicit denial leaves directory intact
    daemon.deny(t2, actor="human", reason="user_declined")
    assert proj.exists()


def test_recursive_delete_rejects_root_traversal_missing_and_symlinks(ws: Path, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("nope", encoding="utf-8")

    # Workspace root deletion rejected
    with pytest.raises(security.SecurityError, match="workspace root"):
        security.validate_delete_dir_recursive(".")
    with pytest.raises(security.SecurityError):
        security.validate_delete_dir_recursive("")

    # Path traversal rejected
    with pytest.raises(security.SecurityError):
        security.validate_delete_dir_recursive("../outside")

    # Missing target rejected
    with pytest.raises(security.SecurityError, match="not found"):
        security.validate_delete_dir_recursive("DoesNotExist")

    # Symlink root escape rejected
    root_link = ws / "escape_dir"
    root_link.symlink_to(outside, target_is_directory=True)
    daemon = _daemon()
    res_link = daemon.submit_goal("delete folder escape_dir recursively", approver=lambda _t: True)
    assert res_link["status"] == "denied"
    assert outside.exists()

    # Symlink nested inside a real folder rejected (never silently followed)
    nested = ws / "NestedWithLink"
    nested.mkdir()
    (nested / "link.txt").symlink_to(outside / "secret.txt")
    res_nested = daemon.submit_goal("delete folder NestedWithLink from workspace", approver=lambda _t: True)
    assert res_nested["status"] == "denied"
    assert (outside / "secret.txt").exists()
    assert nested.exists()


def test_manifest_hash_mismatch_prevents_silent_extra_deletion(ws: Path) -> None:
    proj = _make_nested_project(ws)
    manifest = security.validate_delete_dir_recursive("Phase3Test")
    # Simulate an extra file added after approval
    (proj / "unexpected.txt").write_text("surprise", encoding="utf-8")
    res = tools_mod.tool_delete_dir_recursive("Phase3Test", expected_manifest_hash=manifest["manifest_hash"])
    assert res["success"] is False
    assert "manifest_hash mismatch" in res["error"]
    assert proj.exists()
    assert (proj / "unexpected.txt").exists()


def test_compound_two_and_three_folder_recursive_deletion(ws: Path, tmp_path: Path) -> None:
    from sentientos.memory import MemoryGovernanceError, WorkflowMemory
    from sentientos.planner import parse_command

    p_a = _make_nested_project(ws, "Phase3Test")
    p_b = _make_nested_project(ws, "Phase3FinalCheck")
    keep = ws / "Unrelated"
    keep.mkdir()

    goal2 = "delete Phase3Test and Phase3FinalCheck folders from workspace"
    plan2 = parse_command(goal2)
    assert plan2.understood is True
    assert [(s.step_id, s.tool, s.params["path"], s.depends_on) for s in plan2.steps] == [
        (1, "delete_dir_recursive", "Phase3Test", []),
        (2, "delete_dir_recursive", "Phase3FinalCheck", [1]),
    ]

    daemon = _daemon()
    pending = daemon.submit_goal(goal2)
    assert pending["status"] == "pending_approval"
    assert len(pending["pending_tickets"]) == 2
    t1, t2 = pending["pending_tickets"][0]["ticket_id"], pending["pending_tickets"][1]["ticket_id"]
    assert t1 != t2
    assert "Phase3Test/README.md" in pending["pending_tickets"][0]["diff_preview"]
    assert "Phase3FinalCheck/README.md" in pending["pending_tickets"][1]["diff_preview"]

    # Approve first, deny second -> partial status, first deleted, second preserved
    daemon.approve(t1, actor="human")
    r1 = daemon.exec_pending(t1)
    assert r1["status"] == "done"
    assert not p_a.exists()
    assert p_b.exists()
    daemon.deny(t2, actor="human", reason="keep_second")
    assert p_b.exists()
    assert keep.is_dir()

    # WorkflowMemory refuses incomplete/partial execution
    wm = WorkflowMemory(db_path=tmp_path / "wf.db")
    with pytest.raises(MemoryGovernanceError):
        wm.save_workflow(
            goal2,
            plan2,
            {"status": "partial", "completed": 1, "total": 2, "failed": 0, "denied": 1, "blocked": 0},
            verification_passed=True,
            user_approved=True,
        )

    # Three-folder deletion with separate approvals
    a = _make_nested_project(ws, "Alpha")
    b = _make_nested_project(ws, "Beta")
    c = _make_nested_project(ws, "Gamma")
    goal3 = "delete folders Alpha, Beta and Gamma from workspace"
    plan3 = parse_command(goal3)
    assert [(s.tool, s.params["path"]) for s in plan3.steps] == [
        ("delete_dir_recursive", "Alpha"),
        ("delete_dir_recursive", "Beta"),
        ("delete_dir_recursive", "Gamma"),
    ]
    seen_tickets = []
    res3 = daemon.submit_goal(goal3, approver=lambda t: (seen_tickets.append(t.ticket_id), True)[1])
    assert res3["status"] == "done"
    assert res3["succeeded"] == 3
    assert len(set(seen_tickets)) == 3
    assert not a.exists() and not b.exists() and not c.exists()
    assert keep.is_dir()


def test_compound_delete_rejects_duplicates_overlaps_ambiguous_and_preserves_quoted_names(ws: Path) -> None:
    from sentientos.planner import extract_delete_dir_targets, parse_command

    # Quoted folder name containing "and" is preserved as ONE target
    targets = extract_delete_dir_targets('delete folders "Research and Dev" and "QA" from workspace', preserve_duplicates=True)
    assert targets == ["Research and Dev", "QA"]

    # Duplicates rejected
    dup_plan = parse_command("delete folders Alpha and Alpha from workspace")
    assert dup_plan.understood is False
    assert "duplicate" in dup_plan.rejection_reason.lower()

    # Ancestor/descendant overlap rejected
    ov_plan = parse_command("delete folders Phase3Test and Phase3Test/docs from workspace")
    assert ov_plan.understood is False
    assert "overlapping" in ov_plan.rejection_reason.lower()

    # Ambiguous target rejected
    amb_plan = parse_command("delete folders all and Beta from workspace")
    assert amb_plan.understood is False
    assert "ambiguous" in amb_plan.rejection_reason.lower()

    # Daemon also rejects duplicates/overlaps/ambiguous fail-closed
    daemon = _daemon()
    _make_nested_project(ws, "Alpha")
    _make_nested_project(ws, "Phase3Test")
    assert daemon.submit_goal("delete folders Alpha and Alpha from workspace", approver=lambda _t: True)["status"] == "denied"
    assert daemon.submit_goal("delete folders Phase3Test and Phase3Test/docs from workspace", approver=lambda _t: True)["status"] == "denied"
    assert daemon.submit_goal("delete folders everything from workspace", approver=lambda _t: True)["status"] == "denied"
    assert (ws / "Alpha").exists()
    assert (ws / "Phase3Test").exists()


def test_compound_delete_alternate_phrasings(ws: Path) -> None:
    from sentientos.planner import parse_command

    _make_nested_project(ws, "Demo")
    _make_nested_project(ws, "Test")
    _make_nested_project(ws, "ProjectA")
    _make_nested_project(ws, "ProjectB")

    p1 = parse_command("delete the folders named Demo and Test")
    assert [(s.tool, s.params["path"]) for s in p1.steps] == [
        ("delete_dir_recursive", "Demo"),
        ("delete_dir_recursive", "Test"),
    ]
    p2 = parse_command("remove ProjectA and ProjectB directories from workspace")
    assert [(s.tool, s.params["path"]) for s in p2.steps] == [
        ("delete_dir_recursive", "ProjectA"),
        ("delete_dir_recursive", "ProjectB"),
    ]

    daemon = _daemon()
    r2 = daemon.submit_goal("remove ProjectA and ProjectB directories from workspace", approver=lambda _t: True)
    assert r2["status"] == "done"
    assert not (ws / "ProjectA").exists() and not (ws / "ProjectB").exists()
    assert (ws / "Demo").exists() and (ws / "Test").exists()
