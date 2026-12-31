"""
lifecycle.py  -  Closed-loop goal execution lifecycle for SentientOS.

Stages: GOAL -> PLAN -> DECOMPOSE -> ALLOCATE -> SECURE -> EXECUTE ->
        OBSERVE -> EVALUATE -> RECOVER -> LEARN
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from sentientos.agents import HybridOrchestrator
from sentientos.bridge import sha256_hex
from sentientos.llm_router import LLMRouter
from sentientos.memory import GovernedMemory

STAGES = (
    "GOAL",
    "PLAN",
    "DECOMPOSE",
    "ALLOCATE",
    "SECURE",
    "EXECUTE",
    "OBSERVE",
    "EVALUATE",
    "RECOVER",
    "LEARN",
)


def run_closed_loop(
    goal_text: str,
    orchestrator: Optional[HybridOrchestrator] = None,
    memory: Optional[GovernedMemory] = None,
    approver: Optional[Callable[[Any], bool]] = None,
    evaluator: Optional[Callable[[Dict[str, Any]], bool]] = None,
    max_retries: int = 1,
    session_id: str = "s1",
    router: Optional[LLMRouter] = None,
) -> Dict[str, Any]:
    orch = orchestrator or HybridOrchestrator(router=router)
    mem = memory or GovernedMemory()
    goal_hash = sha256_hex(goal_text)
    goal_id = f"g-{goal_hash[:8]}"
    trace: List[str] = []

    # GOAL
    trace.append("GOAL")
    mem.put("working", "current_goal", {"goal_id": goal_id, "goal_text": goal_text})
    mem.put("task_state", goal_id, "GOAL")

    # PLAN & DECOMPOSE
    trace.append("PLAN")
    plan = orch.reader.plan(goal_text)
    if not plan.understood or not plan.steps:
        trace.extend(["EVALUATE", "LEARN"])
        mem.put("task_state", goal_id, "failed")
        mem.put("episodic", f"{goal_id}:reject", {"goal": goal_text, "reason": plan.rejection_reason})
        return {"goal_id": goal_id, "status": "failed", "trace": trace, "reason": plan.rejection_reason}

    # DECOMPOSE & ALLOCATE via unified DependencyCoordinator
    trace.append("DECOMPOSE")
    mem.put("task_state", goal_id, "DECOMPOSE")

    # Fail-closed default approver for batch closed-loop mode
    effective_approver = approver if approver is not None else (lambda _ticket: False)
    coord_res = orch.coordinate_goal(
        goal_text=goal_text,
        session_id=session_id,
        approver=effective_approver,
        evaluator=evaluator,
        max_retries=max_retries,
        plan=plan,
    )
    trace.extend(coord_res.get("trace", []))
    trace.append("LEARN")

    final_status = coord_res["status"]
    total_attempts = int(coord_res.get("attempts", 0))
    step_results = coord_res.get("steps", [])

    # Record recovery events in governed memory
    for sr in step_results:
        ex = sr.get("exec", {})
        if ex.get("status") in ("rolled_back", "failed", "error"):
            mem.put("failure_recovery", f"{goal_id}:{sr['step_id']}", {
                "status": ex.get("status"),
                "rollback_applied": bool(ex.get("rollback_applied", False)),
            })
    if final_status == "denied":
        mem.put("failure_recovery", goal_id, {"reason": "denied", "recovered": False})

    mem.put("task_state", goal_id, final_status)
    mem.put("execution_history", goal_id, {"status": final_status, "attempts": total_attempts, "steps": len(step_results)})
    mem.put("episodic", goal_id, {"goal": goal_text, "status": final_status, "attempts": total_attempts})

    out: Dict[str, Any] = {
        "goal_id": goal_id,
        "status": final_status,
        "attempts": total_attempts,
        "trace": trace,
        "result": coord_res.get("result") or coord_res,
        "steps": step_results,
        "summary": coord_res.get("summary"),
        "coordinator": coord_res.get("coordinator"),
    }
    if coord_res.get("ticket_id"):
        out["ticket_id"] = coord_res["ticket_id"]
    if coord_res.get("reason"):
        out["reason"] = coord_res["reason"]
    return out
