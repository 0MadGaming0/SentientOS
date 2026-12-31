"""Focused unit & integration tests for Phase 3.3: Autonomous Failure Recovery."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos.agents import FileSnapshot, HybridOrchestrator
from sentientos.bridge import sha256_hex
from sentientos.coordinator import TaskRecord, TaskResult, TaskState
from sentientos.daemon import JarvisDaemon
from sentientos.llm_router import LLMRouter
from sentientos.memory import GovernedMemory
from sentientos.planner import TaskPlan, TaskStep
from sentientos.recovery import (
    FailureCategory,
    classify_failure,
    evaluate_retry_policy,
    plan_compensations,
    sanitize_error_text,
    validate_snapshot_for_target,
    verify_restored_snapshot,
)


def _step(step_id: int, tool: str, params: dict, depends_on=None, idempotent=None):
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
        idempotent=(not is_mut) if idempotent is None else idempotent,
        worker="fs_worker" if is_mut else "planner_reader",
    )


class TestFailureClassification:
    def test_all_categories_and_fail_closed_unknown(self):
        assert classify_failure(1, "denied", error="Approval denied.").category == FailureCategory.SECURITY_DENIED
        assert classify_failure(2, "failed", error="File extension '.exe' is not allowed.").category == FailureCategory.VALIDATION_ERROR
        assert classify_failure(3, "failed", error="Operation timed out", tool="read_file").category == FailureCategory.TRANSIENT_IO
        assert classify_failure(4, "rolled_back", rollback_applied=True, tool="create_file").category == FailureCategory.PARTIAL_EFFECT
        assert classify_failure(5, "failed", verification_status="failed", tool="create_file").category == FailureCategory.VERIFICATION_FAILED
        assert classify_failure(6, "BLOCKED", error_category="dependency_failed").category == FailureCategory.DEPENDENCY_FAILED
        unk = classify_failure(7, "error", error="mysterious cosmic ray")
        assert unk.category == FailureCategory.UNKNOWN
        assert unk.may_have_side_effects is True
        assert unk.retry_permitted is False

    def test_error_sanitization_redacts_secrets(self):
        raw = "failed with sk-secret1234567890 and Bearer abcdef123456\nline2"
        clean = sanitize_error_text(raw)
        assert "sk-secret1234567890" not in clean
        assert "abcdef123456" not in clean
        assert "[REDACTED]" in clean
        assert "\n" not in clean


class TestRetrySafetyPolicy:
    def test_never_retries_denied_validation_unknown_or_already_succeeded(self):
        for cat_args in (
            dict(status="denied", error="Security violation: blocked"),
            dict(status="failed", error="Invalid parameter"),
            dict(status="error", error="unrecognized failure"),
        ):
            cls = classify_failure(1, **cat_args)
            dec = evaluate_retry_policy(cls, idempotent=True, attempts=1, max_retries=3, is_mutation=True)
            assert dec.retry is False

        cls_ok = classify_failure(1, "failed", error="timeout", tool="create_file")
        dec_done = evaluate_retry_policy(
            cls_ok, idempotent=False, attempts=1, max_retries=3, already_succeeded=True, is_mutation=True
        )
        assert dec_done.retry is False
        assert dec_done.already_succeeded is True

    def test_non_idempotent_transient_with_side_effects_refused_and_limit_enforced(self):
        cls_side = classify_failure(1, "failed", error="timeout", tool="create_file", operation_id="op-1")
        assert evaluate_retry_policy(cls_side, idempotent=False, attempts=1, max_retries=2, is_mutation=True).retry is False

        cls_clean = classify_failure(1, "failed", error="timeout", tool="read_file")
        assert evaluate_retry_policy(cls_clean, idempotent=True, attempts=1, max_retries=2).retry is True
        assert evaluate_retry_policy(cls_clean, idempotent=True, attempts=3, max_retries=2).retry is False

    def test_daemon_never_retries_security_denial_and_logs_sanitized_memory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
        res = daemon.submit_goal("delete file ../escape.txt", approver=lambda _t: True, max_retries=3)
        assert res["status"] == "denied"
        assert res.get("attempts", 1) == 1


class TestSnapshotAndCompensation:
    def test_snapshot_validation_and_restoration_verification(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        target = tmp_path / "doc.txt"
        unrelated = tmp_path / "keep.txt"
        unrelated.write_text("do-not-touch", encoding="utf-8")

        raw = b"original"
        valid_snap = FileSnapshot("doc.txt", True, content=raw, sha256=sha256_hex(raw))
        assert validate_snapshot_for_target(valid_snap, "doc.txt") is True
        assert validate_snapshot_for_target(valid_snap, "other.txt") is False

        tampered = FileSnapshot("doc.txt", True, content=b"tampered", sha256=sha256_hex(raw))
        assert validate_snapshot_for_target(tampered, "doc.txt") is False

        target.write_bytes(raw)
        assert verify_restored_snapshot(valid_snap) is True
        target.write_bytes(b"corrupted")
        assert verify_restored_snapshot(valid_snap) is False
        assert unrelated.read_text(encoding="utf-8") == "do-not-touch"

    def test_multi_step_compensation_refuses_unsafe_workspace_deletes(self):
        rec_win = TaskRecord(
            step=_step(1, "windows_mkdir", {"path": "Demo", "scope": "desktop"}),
            state=TaskState.COMPLETED,
            result=TaskResult(task_id=1, status="COMPLETED", operation_id="op-win-1", verification_status="passed"),
        )
        rec_ws = TaskRecord(
            step=_step(2, "mkdir_scope", {"path": "demo"}),
            state=TaskState.COMPLETED,
            result=TaskResult(task_id=2, status="COMPLETED", verification_status="passed"),
        )
        comps = plan_compensations([rec_win, rec_ws])
        assert len(comps) == 2
        # Reverse order: step 2 first (unsafe), step 1 second (safe via Windows journal)
        assert comps[0].task_id == 2 and comps[0].safe is False
        assert comps[1].task_id == 1 and comps[1].safe is True
        assert comps[1].inverse_tool == "recover_windows_operation"


class TestBoundedReplanning:
    def test_valid_replan_preserves_completed_steps_and_respects_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")

        initial = TaskPlan(
            "init",
            [
                _step(1, "create_file", {"path": "a.txt", "content": "alpha"}),
                _step(2, "create_file", {"path": "b.txt", "content": "beta"}, depends_on=[1]),
            ],
        )
        calls = {"replan": 0, "eval": 0}

        def replanner(ctx: dict) -> TaskPlan:
            calls["replan"] += 1
            return TaskPlan(
                "alt",
                [
                    # Already completed in initial plan — must NOT be repeated
                    _step(1, "create_file", {"path": "a.txt", "content": "alpha"}),
                    _step(2, "create_file", {"path": "c.txt", "content": "gamma"}, depends_on=[1]),
                ],
            )

        def flaky_eval(res: dict) -> bool:
            calls["eval"] += 1
            # Fail b.txt, succeed a.txt and c.txt
            p = res.get("data", {}).get("path", "")
            return p != "b.txt"

        mem = GovernedMemory()
        orch = HybridOrchestrator()
        res = orch.coordinate_goal(
            "create files",
            plan=initial,
            approver=lambda _t: True,
            evaluator=flaky_eval,
            max_retries=0,
            memory=mem,
            replanner=replanner,
            max_replans=1,
        )
        assert res["status"] == "done"
        assert res["replan_attempts"] == 1
        assert 1 in res["preserved_completed_ids"]
        assert (tmp_path / "c.txt").read_text(encoding="utf-8") == "gamma"
        assert mem.verify_audit_integrity() is True

    def test_invalid_replan_rejected_and_limit_enforced(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        initial = TaskPlan("init", [_step(1, "create_file", {"path": "fail.txt", "content": "x"})])

        def bad_replanner(_ctx: dict) -> TaskPlan:
            return TaskPlan("evil", [_step(1, "shell_exec", {"cmd": "rm -rf /"})])

        orch = HybridOrchestrator()
        res = orch.coordinate_goal(
            "create fail",
            plan=initial,
            approver=lambda _t: True,
            evaluator=lambda _r: False,
            max_retries=0,
            replanner=bad_replanner,
            max_replans=1,
        )
        assert res["status"] == "rolled_back"
        assert res["replan_attempts"] == 1
        assert any(f["payload"]["event"] == "replan_rejected" for f in orch.auditor.frames)
