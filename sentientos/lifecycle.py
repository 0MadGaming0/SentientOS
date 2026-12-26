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

    trace.append("DECOMPOSE")
    mem.put("task_state", goal_id, "DECOMPOSE")

    # ALLOCATE
    trace.append("ALLOCATE")
    prop = orch.propose_goal(goal_text, session_id=session_id)

    # Read-only path
    if prop["status"] != "pending_approval":
        trace.extend(["SECURE", "EXECUTE", "OBSERVE", "EVALUATE", "LEARN"])
        ok = prop["status"] == "done" and (True if evaluator is None else bool(evaluator(prop)))
        final_status = "done" if ok else "failed"
        mem.put("task_state", goal_id, final_status)
        mem.put("execution_history", goal_id, {"status": final_status, "mode": "read"})
        mem.put("episodic", goal_id, {"goal": goal_text, "status": final_status})
        return {"goal_id": goal_id, "status": final_status, "trace": trace, "result": prop}

    # State-changing path: SECURE -> EXECUTE -> OBSERVE -> EVALUATE -> (RECOVER) -> LEARN
    trace.append("SECURE")
    proposals = prop["proposals"]
    if not proposals:
        trace.extend(["EVALUATE", "LEARN"])
        return {"goal_id": goal_id, "status": "failed", "trace": trace, "reason": "No executable proposals."}

    # Fail-closed approval check for every proposed step before mutating state
    for item in proposals:
        ticket = item["ticket"]
        approved = False if approver is None else bool(approver(ticket))
        if not approved:
            for p_rem in proposals:
                if p_rem["ticket"].state == "PENDING":
                    orch.tickets.deny(p_rem["ticket"].ticket_id, actor="policy", reason="not_approved")
            trace.extend(["EVALUATE", "LEARN"])
            mem.put("task_state", goal_id, "denied")
            mem.put("failure_recovery", goal_id, {"reason": "denied", "recovered": False})
            return {"goal_id": goal_id, "status": "denied", "trace": trace, "ticket_id": ticket.ticket_id}
        orch.tickets.approve(ticket.ticket_id, actor="human")

    step_results: List[Dict[str, Any]] = []
    total_attempts = 0
    last_exec: Dict[str, Any] = {}
    overall_status = "done"

    for item in proposals:
        step = item["step"]
        ticket = item["ticket"]
        attempts = 0
        last_exec = {}
        while attempts <= max_retries:
            attempts += 1
            total_attempts += 1
            trace.append("EXECUTE")
            if attempts > 1:
                # Re-issue a fresh approved ticket for retry (never replay consumed nonce)
                retry_t = orch.tickets.propose(goal_hash, orch.writer.name, step.tool, step.params)
                orch.tickets.approve(retry_t.ticket_id, actor="human", reason=f"retry-{attempts}")
                tid = retry_t.ticket_id
            else:
                tid = ticket.ticket_id

            last_exec = orch.exec_ticket(
                ticket_id=tid,
                goal_hash=goal_hash,
                tool=step.tool,
                params=step.params,
                evaluator=evaluator,
            )
            trace.append("OBSERVE")
            trace.append("EVALUATE")
            if last_exec["status"] == "ok":
                break
            trace.append("RECOVER")
            mem.put("failure_recovery", f"{goal_id}:{step.step_id}:{attempts}", {
                "status": last_exec["status"],
                "rollback_applied": last_exec.get("rollback_applied", False),
            })

        step_results.append({"step_id": step.step_id, "tool": step.tool, "exec": last_exec})
        if last_exec.get("status") != "ok":
            overall_status = last_exec.get("status", "failed")
            break

    trace.append("LEARN")
    final_status = overall_status
    mem.put("task_state", goal_id, final_status)
    mem.put("execution_history", goal_id, {"status": final_status, "attempts": total_attempts, "steps": len(step_results)})
    mem.put("episodic", goal_id, {"goal": goal_text, "status": final_status, "attempts": total_attempts})
    return {
        "goal_id": goal_id,
        "status": final_status,
        "attempts": total_attempts,
        "trace": trace,
        "result": last_exec,
        "steps": step_results,
    }
