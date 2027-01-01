"""Phase 3.6 end-to-end integration tests over the complete autonomous lifecycle."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos.bridge import verify_audit_chain
from sentientos.daemon import JarvisDaemon
from sentientos.demo import (
    DEMO_GOAL,
    DEMO_README,
    DEMO_TODO,
    build_demo_project_plan,
    run_demo,
    verify_demo_filesystem,
)
from sentientos.llm_router import LLMRouter
from sentientos.memory import MemoryGovernanceError, WorkflowMemory
from sentientos.planner import TaskPlan, TaskStep, validate_plan
from sentientos.voice import VoiceAdapter, VoiceCapabilities, submit_via_voice_or_text


def test_full_demo_runner_with_explicit_approvals_and_consent():
    approved_tools = []

    def _approver(ticket):
        approved_tools.append((ticket.ticket_id, ticket.tool))
        return True

    report = run_demo(approver=_approver, consent_to_save=True, output_fn=lambda _m: None)

    assert report["scenario_a"]["status"] == "done"
    assert report["scenario_a"]["fs_verified"] is True
    assert report["scenario_a"]["saved_workflow"] is not None
    assert report["scenario_a"]["restarted_suggestions_count"] >= 1
    assert report["scenario_a"]["reuse_requires_fresh_approval"] is True
    assert len({tid for tid, _ in approved_tools}) == 4  # 4 unique mutation tickets

    assert report["scenario_b"]["status"] in ("rolled_back", "failed")
    assert report["scenario_b"]["failure_category"] == "PARTIAL_EFFECT"
    assert report["scenario_b"]["rollback_applied"] is True
    assert report["scenario_b"]["dependent_blocked"] is True

    assert report["scenario_c"]["voice_failure_cancelled"] is True
    assert report["scenario_c"]["voice_text_same_tool"] is True
    assert report["scenario_c"]["stale_ticket_blocked"] is True
    assert report["scenario_c"]["active_goal_cancelled"] is True
    assert report["scenario_c"]["tts_fallback_backend"] == "text"

    assert report["audit"]["orchestrator_chain_valid"] is True
    assert report["audit"]["memory_chain_valid"] is True


def test_demo_without_approval_never_mutates_workspace():
    report = run_demo(approver=lambda _t: False, consent_to_save=False, output_fn=lambda _m: None)
    assert report["scenario_a"]["status"] == "denied"
    assert report["scenario_a"]["fs_verified"] is False
    assert report["scenario_a"]["saved_workflow"] is None
    assert report["audit"]["orchestrator_chain_valid"] is True


def test_e2e_dag_restart_reuse_and_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = tmp_path / "ws"
    ws.mkdir()
    db = tmp_path / "wf.db"
    monkeypatch.setattr(security, "WORKSPACE_ROOT", ws)

    plan = build_demo_project_plan()
    assert validate_plan(plan) == []

    wm1 = WorkflowMemory(db_path=db)
    daemon1 = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=wm1)

    res = daemon1.orchestrator.coordinate_goal(
        goal_text=DEMO_GOAL,
        session_id="e2e-1",
        approver=lambda _t: True,
        plan=plan,
        memory=daemon1.memory,
    )
    assert res["status"] == "done"
    checks = verify_demo_filesystem(ws)
    assert all(checks.values())
    assert (ws / "DemoProject" / "README.md").read_text(encoding="utf-8") == DEMO_README
    assert (ws / "DemoProject" / "notes" / "TODO.txt").read_text(encoding="utf-8") == DEMO_TODO

    # Unapproved save rejected
    with pytest.raises(MemoryGovernanceError):
        wm1.save_workflow(DEMO_GOAL, plan, res["summary"], verification_passed=True, user_approved=False)

    saved = wm1.save_workflow(DEMO_GOAL, plan, res["summary"], verification_passed=True, user_approved=True)

    # Restart simulation
    wm2 = WorkflowMemory(db_path=db)
    daemon2 = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=wm2)
    suggestions = daemon2.suggest_workflows(
        "Create a project folder named DemoProject, create a README.md file inside it, create a notes folder, and create a TODO.txt file inside notes"
    )
    assert suggestions and suggestions[0]["workflow_id"] == saved.workflow_id

    # Reuse requires explicit approval and generates fresh tickets
    with pytest.raises(MemoryGovernanceError):
        daemon2.reuse_workflow(saved.workflow_id, user_approved=False, approver=lambda _t: True)

    reused1 = daemon2.reuse_workflow(saved.workflow_id, user_approved=True, approver=None)
    reused2 = daemon2.reuse_workflow(saved.workflow_id, user_approved=True, approver=None)
    assert reused1["status"] == "pending_approval"
    assert reused2["status"] == "pending_approval"
    assert reused1["proposals"][0]["ticket"].ticket_id != reused2["proposals"][0]["ticket"].ticket_id

    # Audit chains remain valid
    assert verify_audit_chain(daemon1.orchestrator.auditor.frames) is True
    assert daemon1.memory.verify_audit_integrity() is True
    assert daemon2.memory.verify_audit_integrity() is True


def test_e2e_failure_blocking_and_no_deletion_of_completed_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", ws)
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=WorkflowMemory(db_path=tmp_path / "wf.db"))

    plan = TaskPlan(
        command="keep first then fail second then block third",
        steps=[
            TaskStep(1, "Create keep.txt", "create_file", {"path": "keep.txt", "content": "user data"}, requires_approval=True, worker="fs_worker"),
            TaskStep(2, "Create bad.txt", "create_file", {"path": "bad.txt", "content": "bad"}, requires_approval=True, depends_on=[1], worker="fs_worker"),
            TaskStep(3, "Create blocked.txt", "create_file", {"path": "blocked.txt", "content": "never"}, requires_approval=True, depends_on=[2], worker="fs_worker"),
        ],
    )
    res = daemon.orchestrator.coordinate_goal(
        goal_text=plan.command,
        session_id="e2e-partial",
        approver=lambda _t: True,
        evaluator=lambda r: "keep.txt" in str(r.get("data", {}).get("path", "")),
        max_retries=1,
        plan=plan,
        memory=daemon.memory,
    )
    assert res["status"] == "partial"
    assert (ws / "keep.txt").is_file()       # Completed user data preserved
    assert not (ws / "bad.txt").exists()     # Failed step rolled back
    assert not (ws / "blocked.txt").exists() # Dependent step never ran
    assert res["summary"]["task_states"] == {1: "COMPLETED", 2: "FAILED", 3: "BLOCKED"}


def test_e2e_voice_text_parity_stale_ticket_and_cancellation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", ws)
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=WorkflowMemory(db_path=tmp_path / "wf.db"))

    v = submit_via_voice_or_text(daemon, "create file check.txt with content 'v'", source="voice")
    stale_tid = v["ticket_id"]
    t = submit_via_voice_or_text(daemon, "create file check.txt with content 'v'", source="text")
    assert v["tool"] == t["tool"] and v["risk"] == t["risk"]

    # Stale ticket from voice goal cannot be approved or executed after text goal supersedes it
    with pytest.raises(security.SecurityError):
        daemon.approve(stale_tid)
    assert daemon.exec_pending(stale_tid)["status"] == "denied"

    # Cancellation prevents execution of active ticket
    cancelled = daemon.cancel_active_goal()
    assert cancelled["status"] == "cancelled"
    assert daemon.exec_pending(t["ticket_id"])["status"] == "denied"
    assert not (ws / "check.txt").exists()

    # Empty voice input fails closed in headless mode
    caps = VoiceCapabilities("text", "text", False, False, False, False, True)
    va = VoiceAdapter(stt_fn=lambda: "", capabilities=caps, output_fn=lambda _m: None)
    assert va.push_to_talk(confirm_fn=lambda _t: True).cancelled is True
