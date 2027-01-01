"""
demo.py  -  Reproducible Phase 3.6 End-to-End Autonomous System Demonstration.

Usage:
    python3 -m sentientos.demo

Runs strictly inside a temporary isolated workspace and temporary SQLite database.
Never modifies real Desktop, Downloads, or repository workspace files.
"""
from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sentientos import security
from sentientos.bridge import verify_audit_chain
from sentientos.daemon import JarvisDaemon
from sentientos.hud_proto import build_hud_state_from_result, render_hud_ansi
from sentientos.llm_router import LLMRouter
from sentientos.memory import MemoryGovernanceError, WorkflowMemory
from sentientos.planner import TaskPlan, TaskStep, validate_plan
from sentientos.voice import VoiceAdapter, VoiceCapabilities, submit_via_voice_or_text

DEMO_GOAL = (
    "Create a project folder named DemoProject, create a README.md file inside it "
    "with a project description, create a notes folder, and create a TODO.txt file "
    "inside notes with three example tasks."
)

DEMO_README = "# DemoProject\n\nAutonomous workspace scaffold created and verified by SentientOS.\n"
DEMO_TODO = (
    "1. Review generated project structure\n"
    "2. Add module documentation\n"
    "3. Run automated verification suite\n"
)


def build_demo_project_plan() -> TaskPlan:
    """Build the validated multi-step DAG for the Phase 3.6 demonstration goal."""
    return TaskPlan(
        command=DEMO_GOAL,
        goal_summary="Scaffold DemoProject with README.md, notes/, and notes/TODO.txt",
        source="deterministic",
        steps=[
            TaskStep(
                step_id=1,
                description="Validate workspace scope for DemoProject/README.md",
                tool="security_check",
                params={"path": "DemoProject/README.md", "mode": "write", "content": DEMO_README},
                requires_approval=False,
                depends_on=[],
                preconditions=["workspace root configured"],
                success_criteria=["DemoProject/README.md path allowed by Security Gateway"],
                idempotent=True,
                worker="planner_reader",
            ),
            TaskStep(
                step_id=2,
                description="Create folder DemoProject",
                tool="mkdir_scope",
                params={"path": "DemoProject"},
                requires_approval=True,
                depends_on=[1],
                preconditions=["security check passed", "human approval ticket"],
                success_criteria=["DemoProject directory exists"],
                idempotent=False,
                worker="fs_worker",
            ),
            TaskStep(
                step_id=3,
                description="Create DemoProject/README.md",
                tool="create_file",
                params={"path": "DemoProject/README.md", "content": DEMO_README},
                requires_approval=True,
                depends_on=[2],
                preconditions=["DemoProject exists", "human approval ticket"],
                success_criteria=["DemoProject/README.md exists with description"],
                idempotent=False,
                worker="fs_worker",
            ),
            TaskStep(
                step_id=4,
                description="Create folder DemoProject/notes",
                tool="mkdir_scope",
                params={"path": "DemoProject/notes"},
                requires_approval=True,
                depends_on=[2],
                preconditions=["DemoProject exists", "human approval ticket"],
                success_criteria=["DemoProject/notes directory exists"],
                idempotent=False,
                worker="fs_worker",
            ),
            TaskStep(
                step_id=5,
                description="Create DemoProject/notes/TODO.txt",
                tool="create_file",
                params={"path": "DemoProject/notes/TODO.txt", "content": DEMO_TODO},
                requires_approval=True,
                depends_on=[4],
                preconditions=["DemoProject/notes exists", "human approval ticket"],
                success_criteria=["DemoProject/notes/TODO.txt exists with three tasks"],
                idempotent=False,
                worker="fs_worker",
            ),
        ],
    )


def verify_demo_filesystem(workspace: Path) -> Dict[str, bool]:
    """Independently inspect actual filesystem state (never trust worker claims)."""
    proj = workspace / "DemoProject"
    readme = proj / "README.md"
    notes = proj / "notes"
    todo = notes / "TODO.txt"
    return {
        "project_dir_exists": proj.is_dir(),
        "readme_exists": readme.is_file(),
        "readme_content_ok": readme.is_file() and readme.read_text(encoding="utf-8") == DEMO_README,
        "notes_dir_exists": notes.is_dir(),
        "todo_exists": todo.is_file(),
        "todo_content_ok": todo.is_file() and todo.read_text(encoding="utf-8") == DEMO_TODO,
    }


def _offline_voice_caps() -> VoiceCapabilities:
    return VoiceCapabilities(
        stt_backend="text",
        tts_backend="text",
        has_speech_recognition=False,
        has_whisper_cli=False,
        has_pyttsx3=False,
        has_espeak=False,
        headless_fallback=True,
    )


def _prompt_demo_approval(
    ticket: Any,
    interactive: bool,
    input_fn: Callable[[str], str],
    output_fn: Callable[[str], None],
) -> bool:
    output_fn(
        f"  [APPROVAL POINT] ticket={ticket.ticket_id} tool={ticket.tool} "
        f"risk={ticket.risk} worker={ticket.worker}"
    )
    if not interactive:
        return False
    reply = input_fn("  Approve this operation? [y/N]: ").strip().lower()
    return reply in ("y", "yes")


def run_demo(
    *,
    approver: Optional[Callable[[Any], bool]] = None,
    consent_to_save: bool = False,
    interactive: bool = False,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
    keep_temp: bool = False,
) -> Dict[str, Any]:
    """
    Execute the complete Phase 3.6 end-to-end demonstration in an isolated
    temporary workspace and temporary SQLite database.

    Mutations are NEVER silently approved: callers must supply an explicit
    `approver` callback or run with `interactive=True`.
    """
    orig_ws = security.WORKSPACE_ROOT
    tmp_ctx = tempfile.TemporaryDirectory(prefix="sentientos_p36_") if not keep_temp else None
    base_dir = Path(tmp_ctx.name) if tmp_ctx is not None else Path(tempfile.mkdtemp(prefix="sentientos_p36_"))
    ws = base_dir / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    db_path = base_dir / "demo_workflows.db"

    security.WORKSPACE_ROOT = ws
    try:
        output_fn("=== SentientOS Phase 3.6: End-to-End Autonomous System Demo ===")
        output_fn(f"Isolated Workspace : {ws}")
        output_fn(f"Temporary SQLite DB: {db_path}")

        wm1 = WorkflowMemory(db_path=db_path)
        daemon = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=wm1)

        # ── Scenario A: Full E2E Lifecycle ───────────────────────────────────
        plan = build_demo_project_plan()
        plan_errors = validate_plan(plan)
        if plan_errors:
            return {"status": "failed", "reason": "; ".join(plan_errors)}

        effective_approver = approver or (
            lambda t: _prompt_demo_approval(t, interactive=interactive, input_fn=input_fn, output_fn=output_fn)
        )
        output_fn("\n[Scenario A] GOAL -> PLAN -> DECOMPOSE -> ALLOCATE -> SECURE -> EXECUTE -> EVALUATE")
        coord_res = daemon.orchestrator.coordinate_goal(
            goal_text=DEMO_GOAL,
            session_id="demo-p36",
            approver=effective_approver,
            plan=plan,
            memory=daemon.memory,
        )
        fs_checks = verify_demo_filesystem(ws)
        all_fs_ok = all(fs_checks.values())
        hud_main = render_hud_ansi(build_hud_state_from_result(DEMO_GOAL, coord_res, input_mode="text"))
        output_fn(hud_main)
        output_fn(f"Independent FS Verification: {fs_checks}")

        saved_wf: Optional[Dict[str, Any]] = None
        restarted_matches: List[Dict[str, Any]] = []
        reuse_deferred: Optional[Dict[str, Any]] = None
        if coord_res["status"] == "done" and all_fs_ok and consent_to_save:
            wf_rec = wm1.save_workflow(
                DEMO_GOAL,
                plan,
                coord_res["summary"],
                verification_passed=True,
                user_approved=True,
                actor="human",
            )
            saved_wf = wf_rec.to_summary_dict()
            # Simulate full repository/daemon restart over same SQLite DB
            wm2 = WorkflowMemory(db_path=db_path)
            daemon2 = JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=wm2)
            restarted_matches = daemon2.suggest_workflows(
                "Create a project folder named DemoProject, create a README.md file inside it, create a notes folder, and create a TODO.txt file inside notes"
            )
            if restarted_matches:
                reuse_deferred = daemon2.reuse_workflow(
                    wf_rec.workflow_id,
                    user_approved=True,
                    approver=None,
                    actor="human",
                )

        # ── Scenario B: Controlled Failure & Recovery (simulated evaluator) ──
        output_fn("\n[Scenario B] Controlled Failure, Classification, Blocking & Recovery")
        fail_plan = TaskPlan(
            command="create failing artifact then dependent file",
            steps=[
                TaskStep(
                    step_id=1,
                    description="Create artifact (simulated verification failure)",
                    tool="create_file",
                    params={"path": "fail_stage/first.txt", "content": "temp"},
                    requires_approval=True,
                    depends_on=[],
                    worker="fs_worker",
                ),
                TaskStep(
                    step_id=2,
                    description="Dependent file (must stay BLOCKED)",
                    tool="create_file",
                    params={"path": "fail_stage/second.txt", "content": "never"},
                    requires_approval=True,
                    depends_on=[1],
                    worker="fs_worker",
                ),
            ],
        )
        fail_res = daemon.orchestrator.coordinate_goal(
            goal_text=fail_plan.command,
            session_id="demo-p36-fail",
            approver=lambda _t: True,
            evaluator=lambda _r: False,  # Simulated external verification failure
            max_retries=1,
            plan=fail_plan,
            memory=daemon.memory,
        )
        fail_summary = fail_res.get("summary", {})
        output_fn(
            f"Failure Status: {fail_res['status']} | "
            f"Classification: {fail_res.get('failure_classification', {}).get('category', 'none')} | "
            f"Task States: {fail_summary.get('task_states', {})}"
        )

        # ── Scenario C: Unified Voice & Text Parity + Approval Security ──────
        output_fn("\n[Scenario C] Unified Voice/Text Pipeline & Stale Ticket Rejection")
        voice_adapter = VoiceAdapter(
            stt_fn=lambda: "",
            capabilities=_offline_voice_caps(),
            output_fn=output_fn,
        )
        voice_fail = voice_adapter.push_to_talk(confirm_fn=lambda _t: True)
        v_sub = submit_via_voice_or_text(daemon, "create file parity_demo.txt with content 'ok'", source="voice")
        stale_tid = v_sub["ticket_id"]
        t_sub = submit_via_voice_or_text(daemon, "create file parity_demo.txt with content 'ok'", source="text")
        stale_blocked = False
        try:
            daemon.approve(stale_tid)
        except security.SecurityError:
            stale_blocked = True
        cancelled = daemon.cancel_active_goal()
        spoken = voice_adapter.speak_event("task_completed")

        audit_valid = verify_audit_chain(daemon.orchestrator.auditor.frames)
        mem_audit_valid = daemon.memory.verify_audit_integrity()

        report = {
            "workspace": str(ws),
            "db_path": str(db_path),
            "scenario_a": {
                "status": coord_res["status"],
                "summary": coord_res.get("summary"),
                "trace": coord_res.get("trace"),
                "fs_verified": all_fs_ok,
                "fs_checks": fs_checks,
                "saved_workflow": saved_wf,
                "restarted_suggestions_count": len(restarted_matches),
                "reuse_requires_fresh_approval": bool(reuse_deferred and reuse_deferred.get("status") == "pending_approval"),
            },
            "scenario_b": {
                "status": fail_res["status"],
                "failure_category": fail_res.get("failure_classification", {}).get("category"),
                "rollback_applied": bool(fail_res.get("result", {}).get("rollback_applied")),
                "dependent_blocked": fail_summary.get("task_states", {}).get(2) == "BLOCKED",
                "task_states": fail_summary.get("task_states"),
            },
            "scenario_c": {
                "voice_failure_cancelled": voice_fail.cancelled and not voice_fail.confirmed,
                "voice_text_same_tool": v_sub["tool"] == t_sub["tool"],
                "stale_ticket_blocked": stale_blocked,
                "active_goal_cancelled": cancelled["status"] == "cancelled",
                "tts_fallback_backend": spoken["backend"],
            },
            "audit": {
                "orchestrator_chain_valid": audit_valid,
                "memory_chain_valid": mem_audit_valid,
            },
        }
        output_fn("\n=== Demo Report Summary ===")
        output_fn(f"Scenario A status      : {report['scenario_a']['status']} (fs_verified={all_fs_ok})")
        output_fn(f"Scenario B status      : {report['scenario_b']['status']} (dep_blocked={report['scenario_b']['dependent_blocked']})")
        output_fn(f"Scenario C stale_block : {stale_blocked} (cancelled={cancelled['status']})")
        output_fn(f"Audit chains valid     : orchestrator={audit_valid}, memory={mem_audit_valid}")
        return report
    finally:
        security.WORKSPACE_ROOT = orig_ws
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def main() -> int:
    run_demo(interactive=True, consent_to_save=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
