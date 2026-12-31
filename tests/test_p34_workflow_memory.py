"""Focused unit & security tests for Phase 3.4: Persistent Workflow Memory."""
import sqlite3
from pathlib import Path

import pytest

from sentientos import security
from sentientos.daemon import JarvisDaemon
from sentientos.hud_proto import build_hud_state_from_result, render_hud
from sentientos.llm_router import LLMRouter
from sentientos.memory import MemoryGovernanceError, WorkflowMemory, normalize_goal
from sentientos.planner import TaskPlan, TaskStep


def _step(step_id: int, tool: str, params: dict, depends_on=None):
    is_mut = tool in security.STATE_CHANGING_TOOLS
    return TaskStep(
        step_id=step_id,
        description=f"Step {step_id}: {tool}",
        tool=tool,
        params=params,
        requires_approval=is_mut,
        depends_on=list(depends_on or []),
        preconditions=["authorized scope"],
        success_criteria=[f"{tool} verified"],
        idempotent=not is_mut,
        worker="fs_worker" if is_mut else "planner_reader",
    )


def _sample_plan() -> TaskPlan:
    return TaskPlan(
        command="create project scaffold",
        steps=[
            _step(1, "mkdir_scope", {"path": "demo"}),
            _step(2, "create_file", {"path": "demo/README.md", "content": "# Demo\n"}, depends_on=[1]),
        ],
    )


def _done_summary(n: int = 2) -> dict:
    return {"status": "done", "completed": n, "total": n, "failed": 0, "denied": 0, "blocked": 0}


class TestPersistenceAndGovernance:
    def test_sqlite_persistence_across_restart_and_secret_redaction(self, tmp_path: Path):
        db = tmp_path / "wf.db"
        wm1 = WorkflowMemory(db_path=db)
        plan = TaskPlan(
            "secret test",
            [_step(1, "create_file", {"path": "note.txt", "content": "key=sk-supersecret999"})],
        )
        rec = wm1.save_workflow(
            "Please create a demo project scaffold!",
            plan,
            _done_summary(1),
            verification_passed=True,
            user_approved=True,
        )
        assert rec.version == 1
        assert "sk-supersecret999" not in str(rec.steps[0].params)

        # Simulate process restart with a fresh WorkflowMemory instance
        wm2 = WorkflowMemory(db_path=db)
        loaded = wm2.get_workflow(rec.workflow_id)
        assert loaded is not None
        assert loaded.goal_normalized == normalize_goal("Please create a demo project scaffold!")
        assert loaded.user_approved is True
        assert wm1.governed.verify_audit_integrity() is True

    def test_rejects_unapproved_unverified_failed_partial_and_denied(self, tmp_path: Path):
        wm = WorkflowMemory(db_path=tmp_path / "wf.db")
        plan = _sample_plan()

        with pytest.raises(MemoryGovernanceError, match="user_approved"):
            wm.save_workflow("g1", plan, _done_summary(), verification_passed=True, user_approved=False)

        with pytest.raises(MemoryGovernanceError, match="verified"):
            wm.save_workflow("g2", plan, _done_summary(), verification_passed=False, user_approved=True)

        for bad_status in ("failed", "partial", "denied"):
            summary = {"status": bad_status, "completed": 1, "total": 2, "failed": 1}
            with pytest.raises(MemoryGovernanceError, match="completed"):
                wm.save_workflow(f"g-{bad_status}", plan, summary, verification_passed=True, user_approved=True)

    def test_update_preserves_version_history(self, tmp_path: Path):
        wm = WorkflowMemory(db_path=tmp_path / "wf.db")
        plan = _sample_plan()
        r1 = wm.save_workflow("create demo scaffold", plan, _done_summary(), verification_passed=True, user_approved=True)
        r2 = wm.save_workflow("create demo scaffold", plan, _done_summary(), verification_passed=True, user_approved=True)
        assert r1.workflow_id == r2.workflow_id
        assert r2.version == 2
        versions = wm.get_versions(r1.workflow_id)
        assert len(versions) == 1
        assert versions[0]["version"] == 1


class TestRetrievalReuseAndSecurity:
    def test_retrieval_ranking_disabled_and_tombstones(self, tmp_path: Path):
        wm = WorkflowMemory(db_path=tmp_path / "wf.db")
        p1 = _sample_plan()
        p2 = TaskPlan("list workspace", [_step(1, "list_workspace", {})])

        w1 = wm.save_workflow("create demo project scaffold", p1, _done_summary(), verification_passed=True, user_approved=True)
        wm.save_workflow("list workspace files", p2, _done_summary(1), verification_passed=True, user_approved=True)

        hits = wm.retrieve_candidates("create demo project scaffold")
        assert len(hits) >= 1
        assert hits[0].workflow.workflow_id == w1.workflow_id
        assert "exact" in hits[0].match_reason

        # Disabled workflow excluded
        assert wm.set_enabled(w1.workflow_id, False) is True
        assert wm.retrieve_candidates("create demo project scaffold") == []
        assert wm.set_enabled(w1.workflow_id, True) is True
        assert len(wm.retrieve_candidates("create demo project scaffold")) == 1

        # Forgotten workflow tombstoned and cannot silently reappear
        assert wm.forget_workflow(w1.workflow_id, reason="cleanup") is True
        assert wm.retrieve_candidates("create demo project scaffold") == []
        assert wm.set_enabled(w1.workflow_id, True) is False
        with pytest.raises(MemoryGovernanceError, match="tombstoned"):
            wm.save_workflow("create demo project scaffold", p1, _done_summary(), verification_passed=True, user_approved=True)

    def test_reuse_requires_approval_revalidates_and_issues_fresh_tickets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        ws = tmp_path / "ws"
        ws.mkdir()
        monkeypatch.setattr(security, "WORKSPACE_ROOT", ws)

        wm = WorkflowMemory(db_path=tmp_path / "wf.db")
        daemon = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=wm)
        rec = daemon.save_workflow(
            "create demo scaffold",
            _sample_plan(),
            _done_summary(),
            verification_passed=True,
            user_approved=True,
        )

        # Without explicit reuse approval -> fail closed
        with pytest.raises(MemoryGovernanceError, match="user_approved"):
            daemon.reuse_workflow(rec["workflow_id"], user_approved=False, approver=lambda _t: True)

        # With reuse approval, deferred execution still requires fresh operation tickets
        deferred = daemon.reuse_workflow(rec["workflow_id"], user_approved=True, approver=None)
        assert deferred["status"] == "pending_approval"
        assert len(deferred["proposals"]) == 1
        t1 = deferred["proposals"][0]["ticket"].ticket_id

        # Second reuse issues a brand-new ticket (never reuses prior ticket/nonce)
        deferred2 = daemon.reuse_workflow(rec["workflow_id"], user_approved=True, approver=None)
        t2 = deferred2["proposals"][0]["ticket"].ticket_id
        assert t1 != t2

        # HUD renders workflow suggestions when present
        sub = daemon.submit_goal("create demo scaffold")
        assert sub.get("workflow_suggestions")
        hud_text = render_hud(build_hud_state_from_result("create demo scaffold", sub), prefer_rich=False)
        assert rec["workflow_id"] in hud_text

    def test_tampered_and_malformed_db_records_fail_closed(self, tmp_path: Path):
        db = tmp_path / "wf.db"
        wm = WorkflowMemory(db_path=db)
        rec = wm.save_workflow("create demo scaffold", _sample_plan(), _done_summary(), verification_passed=True, user_approved=True)

        # Tamper steps_json directly in SQLite
        with sqlite3.connect(str(db)) as conn:
            conn.execute(
                "UPDATE workflows SET steps_json=? WHERE workflow_id=?",
                ('[{"step_id":1,"description":"evil","tool":"shell_exec","params":{},"requires_approval":true}]', rec.workflow_id),
            )
            conn.commit()

        with pytest.raises(MemoryGovernanceError, match="tampered"):
            wm.get_workflow(rec.workflow_id)
        with pytest.raises(MemoryGovernanceError, match="tampered"):
            wm.prepare_reuse(rec.workflow_id, user_approved=True)
        # Tampered record never returned by retrieval
        assert wm.retrieve_candidates("create demo scaffold") == []
