"""
daemon.py  -  JARVIS-style OS daemon runtime for SentientOS.

Composes HybridOrchestrator, GovernedMemory, LLMRouter (3-model .env fallback),
and versioned COM1 bridge framing. Enforces fail-closed HMAC/nonce approval
tickets for mutations, delete, and folder access, with mid/post-task
verification, error backtracking, fresh-ticket retry, and rollback snapshots.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sentientos import security
from sentientos.agents import (
    FileSnapshot,
    HybridOrchestrator,
    restore_snapshot,
    snapshot_file,
)
from sentientos.bridge import encode_com1_frame, make_frame, sha256_hex, verify_audit_chain
from sentientos.lifecycle import run_closed_loop
from sentientos.llm_router import LLMRouter
from sentientos.memory import GovernedMemory

_DELETE_RE = re.compile(r"^(?:delete|remove|rm)\s+(?:file\s+)?(.+?)\s*$", re.I)
_FOLDER_RE = re.compile(r"^(?:open|access|list)\s+(?:folder|dir|directory)\s+(.+?)\s*$", re.I)


def parse_privileged_command(goal_text: str) -> Optional[Dict[str, Any]]:
    """Detect HIGH-risk privileged operations (delete_file / folder_access)."""
    text = goal_text.strip()
    m_del = _DELETE_RE.match(text)
    if m_del:
        raw_path = m_del.group(1).strip().strip("'\"")
        return {"tool": "delete_file", "params": {"path": raw_path}, "risk": "HIGH"}
    m_dir = _FOLDER_RE.match(text)
    if m_dir:
        raw_path = m_dir.group(1).strip().strip("'\"")
        return {"tool": "folder_access", "params": {"path": raw_path}, "risk": "HIGH"}
    return None


class JarvisDaemon:
    """Headless JARVIS-style control-plane daemon over Track A modules."""

    def __init__(
        self,
        orchestrator: Optional[HybridOrchestrator] = None,
        memory: Optional[GovernedMemory] = None,
        router: Optional[LLMRouter] = None,
    ) -> None:
        self.router = router or LLMRouter.from_env()
        self.orchestrator = orchestrator or HybridOrchestrator(router=self.router)
        self.memory = memory or GovernedMemory()
        self._pending: Dict[str, Dict[str, Any]] = {}
        self.bridge_frames: List[Dict[str, Any]] = []

    def _emit_frame(self, frame_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        frame = make_frame(frame_type, payload, seq=len(self.bridge_frames))
        self.bridge_frames.append(frame)
        return frame

    def _emit_ticket_proposal(self, ticket: Any) -> None:
        self._emit_frame(
            "ticket_proposal",
            {
                "ticket_id": ticket.ticket_id,
                "goal_hash": ticket.goal_hash,
                "worker": ticket.worker,
                "tool": ticket.tool,
                "args_hash": ticket.args_hash,
                "workspace_root": ticket.workspace_root,
                "risk": ticket.risk,
                "nonce": ticket.nonce,
                "expires_at": ticket.expires_at,
                "signature": ticket.signature,
            },
        )

    def submit_goal(
        self,
        goal_text: str,
        session_id: str = "cli",
        approver: Optional[Callable[[Any], bool]] = None,
        evaluator: Optional[Callable[[Dict[str, Any]], bool]] = None,
        max_retries: int = 1,
    ) -> Dict[str, Any]:
        """Submit a natural-language goal through the governed daemon loop."""
        goal_hash = sha256_hex(goal_text)
        goal_id = f"g-{goal_hash[:8]}"
        self._emit_frame(
            "goal",
            {
                "goal_id": goal_id,
                "goal_text": goal_text,
                "goal_hash": goal_hash,
                "session_id": session_id,
            },
        )

        # Privileged HIGH-risk path: delete_file / folder_access
        priv = parse_privileged_command(goal_text)
        if priv is not None:
            return self._handle_privileged_goal(
                goal_id=goal_id,
                goal_hash=goal_hash,
                goal_text=goal_text,
                tool=priv["tool"],
                params=priv["params"],
                approver=approver,
                evaluator=evaluator,
                max_retries=max_retries,
            )

        # Standard Track A closed-loop path
        if approver is None:
            # Interactive/deferred mode: propose without auto-approving mutations
            prop = self.orchestrator.propose_goal(goal_text, session_id=session_id)
            if prop["status"] == "pending_approval":
                proposal = prop["proposals"][0]
                ticket = proposal["ticket"]
                step = proposal["step"]
                self._pending[ticket.ticket_id] = {
                    "goal_id": goal_id,
                    "goal_hash": goal_hash,
                    "goal_text": goal_text,
                    "tool": step.tool,
                    "params": dict(step.params),
                    "worker": self.orchestrator.writer.name,
                    "ticket": ticket,
                    "diff_preview": proposal["diff_preview"],
                }
                self._emit_ticket_proposal(ticket)
                self.memory.put("task_state", goal_id, "pending_approval")
                return {
                    "goal_id": goal_id,
                    "status": "pending_approval",
                    "ticket_id": ticket.ticket_id,
                    "risk": ticket.risk,
                    "tool": step.tool,
                    "diff_preview": proposal["diff_preview"],
                }
            self.memory.put("task_state", goal_id, prop["status"])
            self.memory.put("episodic", goal_id, {"goal": goal_text, "status": prop["status"]})
            return prop

        result = run_closed_loop(
            goal_text=goal_text,
            orchestrator=self.orchestrator,
            memory=self.memory,
            approver=approver,
            evaluator=evaluator,
            max_retries=max_retries,
            session_id=session_id,
            router=self.router,
        )
        return result

    def _handle_privileged_goal(
        self,
        goal_id: str,
        goal_hash: str,
        goal_text: str,
        tool: str,
        params: Dict[str, Any],
        approver: Optional[Callable[[Any], bool]],
        evaluator: Optional[Callable[[Dict[str, Any]], bool]],
        max_retries: int,
    ) -> Dict[str, Any]:
        worker = self.orchestrator.writer.name
        ticket = self.orchestrator.tickets.propose(
            goal_hash=goal_hash,
            worker=worker,
            tool=tool,
            params=params,
            risk="HIGH",
        )
        self._emit_ticket_proposal(ticket)
        self.orchestrator.auditor.record("ticket_proposed", worker, ticket.ticket_id, risk="HIGH")
        self._pending[ticket.ticket_id] = {
            "goal_id": goal_id,
            "goal_hash": goal_hash,
            "goal_text": goal_text,
            "tool": tool,
            "params": dict(params),
            "worker": worker,
            "ticket": ticket,
            "diff_preview": f"HIGH-RISK {tool}: {params}",
        }
        self.memory.put("task_state", goal_id, "pending_approval")

        if approver is None:
            return {
                "goal_id": goal_id,
                "status": "pending_approval",
                "ticket_id": ticket.ticket_id,
                "risk": "HIGH",
                "tool": tool,
                "params": dict(params),
            }

        if not bool(approver(ticket)):
            self.deny(ticket.ticket_id, actor="policy", reason="not_approved")
            return {
                "goal_id": goal_id,
                "status": "denied",
                "ticket_id": ticket.ticket_id,
                "risk": "HIGH",
                "tool": tool,
            }

        self.approve(ticket.ticket_id, actor="human", reason="approved")
        return self.exec_pending(ticket.ticket_id, evaluator=evaluator, max_retries=max_retries)

    def approve(self, ticket_id: str, actor: str = "human", reason: str = "approved") -> Dict[str, Any]:
        t = self.orchestrator.tickets.approve(ticket_id, actor=actor, reason=reason)
        self._emit_frame(
            "ticket_decision",
            {"ticket_id": t.ticket_id, "decision": "APPROVED", "actor": actor, "reason": reason},
        )
        self.orchestrator.auditor.record("ticket_approved", actor, ticket_id, risk=t.risk)
        return {"ticket_id": t.ticket_id, "state": t.state, "risk": t.risk}

    def deny(self, ticket_id: str, actor: str = "human", reason: str = "denied") -> Dict[str, Any]:
        t = self.orchestrator.tickets.deny(ticket_id, actor=actor, reason=reason)
        self._pending.pop(ticket_id, None)
        self._emit_frame(
            "ticket_decision",
            {"ticket_id": t.ticket_id, "decision": "DENIED", "actor": actor, "reason": reason},
        )
        self.orchestrator.auditor.record("ticket_denied", actor, ticket_id, risk=t.risk)
        return {"ticket_id": t.ticket_id, "state": t.state, "risk": t.risk}

    def _exec_privileged_once(
        self,
        ticket_id: str,
        goal_hash: str,
        worker: str,
        tool: str,
        params: Dict[str, Any],
        evaluator: Optional[Callable[[Dict[str, Any]], bool]],
    ) -> Dict[str, Any]:
        # Fail-closed capability ticket verification (single-use HMAC + nonce)
        try:
            self.orchestrator.tickets.verify_and_consume(
                ticket_id=ticket_id,
                goal_hash=goal_hash,
                worker=worker,
                tool=tool,
                params=params,
            )
        except security.SecurityError as exc:
            self.orchestrator.auditor.record("exec_denied", worker, f"{ticket_id}: {exc}", risk="HIGH")
            return {"status": "denied", "error": str(exc), "rollback_applied": False}

        rel_path = params.get("path", "")
        if tool == "delete_file":
            try:
                resolved = security._resolve_safe(rel_path, check_extension=True, for_write=True)
                snap = snapshot_file(rel_path)
            except security.SecurityError as exc:
                self.orchestrator.auditor.record("exec_denied", worker, f"{ticket_id}: {exc}", risk="HIGH")
                return {"status": "denied", "error": str(exc), "rollback_applied": False}

            if not resolved.exists() or not resolved.is_file():
                res = {"success": False, "data": None, "error": f"File not found: '{rel_path}'"}
                self.orchestrator.auditor.record("exec_failed", worker, ticket_id, risk="HIGH")
                return {"status": "error", "result": res, "rollback_applied": False}

            resolved.unlink()
            res = {"success": True, "data": {"deleted": rel_path}, "error": None}
            ok = True if evaluator is None else bool(evaluator(res))
            if not ok:
                restore_snapshot(snap)
                self.orchestrator.auditor.record("exec_rolled_back", worker, ticket_id, risk="HIGH")
                return {"status": "rolled_back", "result": res, "rollback_applied": snap.existed}
            self.orchestrator.auditor.record("exec_ok", worker, ticket_id, risk="HIGH")
            return {"status": "ok", "result": res, "rollback_applied": False}

        if tool == "folder_access":
            try:
                target = Path(rel_path)
                if target.is_absolute() or ".." in target.parts:
                    raise security.SecurityError(f"Blocked folder traversal/absolute path: '{rel_path}'")
                ws = security.WORKSPACE_ROOT.resolve()
                resolved = (ws / rel_path).resolve()
                resolved.relative_to(ws)
                if not resolved.exists() or not resolved.is_dir():
                    res = {"success": False, "data": None, "error": f"Folder not found: '{rel_path}'"}
                    return {"status": "error", "result": res, "rollback_applied": False}
                entries = sorted(p.name for p in resolved.iterdir() if not p.is_symlink())
                res = {"success": True, "data": {"folder": rel_path, "entries": entries}, "error": None}
            except (security.SecurityError, ValueError) as exc:
                self.orchestrator.auditor.record("exec_denied", worker, f"{ticket_id}: {exc}", risk="HIGH")
                return {"status": "denied", "error": str(exc), "rollback_applied": False}

            ok = True if evaluator is None else bool(evaluator(res))
            if not ok:
                self.orchestrator.auditor.record("exec_rolled_back", worker, ticket_id, risk="HIGH")
                return {"status": "rolled_back", "result": res, "rollback_applied": False}
            self.orchestrator.auditor.record("exec_ok", worker, ticket_id, risk="HIGH")
            return {"status": "ok", "result": res, "rollback_applied": False}

        return {"status": "denied", "error": f"Unsupported privileged tool: {tool}", "rollback_applied": False}

    def exec_pending(
        self,
        ticket_id: str,
        evaluator: Optional[Callable[[Dict[str, Any]], bool]] = None,
        max_retries: int = 1,
    ) -> Dict[str, Any]:
        """Execute an approved ticket with verification, backtracking, fresh-ticket retry, and rollback."""
        entry = self._pending.get(ticket_id)
        if entry is None:
            return {"status": "denied", "error": f"Fail-closed: unknown pending ticket '{ticket_id}'", "rollback_applied": False}

        goal_id = entry["goal_id"]
        goal_hash = entry["goal_hash"]
        tool = entry["tool"]
        params = entry["params"]
        worker = entry["worker"]
        is_privileged = tool in ("delete_file", "folder_access")

        attempts = 0
        last_exec: Dict[str, Any] = {}
        while attempts <= max_retries:
            attempts += 1
            if attempts > 1:
                # Error backtracking: issue a fresh approved ticket instead of replaying a consumed nonce
                retry_t = self.orchestrator.tickets.propose(
                    goal_hash=goal_hash,
                    worker=worker,
                    tool=tool,
                    params=params,
                    risk="HIGH" if is_privileged else None,
                )
                self.orchestrator.tickets.approve(retry_t.ticket_id, actor="human", reason=f"retry-{attempts}")
                tid = retry_t.ticket_id
            else:
                tid = ticket_id

            if is_privileged:
                last_exec = self._exec_privileged_once(tid, goal_hash, worker, tool, params, evaluator)
            else:
                last_exec = self.orchestrator.exec_ticket(
                    ticket_id=tid,
                    goal_hash=goal_hash,
                    tool=tool,
                    params=params,
                    evaluator=evaluator,
                )

            if last_exec["status"] == "ok":
                break
            if last_exec["status"] == "denied":
                # Do not retry security/approval denials
                break

            self.memory.put(
                "failure_recovery",
                f"{goal_id}:{attempts}",
                {"status": last_exec["status"], "rollback_applied": last_exec.get("rollback_applied", False)},
            )

        self._pending.pop(ticket_id, None)
        final_status = "done" if last_exec.get("status") == "ok" else last_exec.get("status", "failed")
        self._emit_frame(
            "exec_result",
            {
                "goal_id": goal_id,
                "step_id": 1,
                "worker": worker,
                "tool": tool,
                "status": "ok" if final_status == "done" else ("denied" if final_status == "denied" else ("rolled_back" if final_status == "rolled_back" else "error")),
                "output_hash": sha256_hex(last_exec.get("result", last_exec.get("error", ""))),
                "rollback_applied": bool(last_exec.get("rollback_applied", False)),
            },
        )
        self.memory.put("task_state", goal_id, final_status)
        self.memory.put("execution_history", goal_id, {"status": final_status, "attempts": attempts})
        self.memory.put("episodic", goal_id, {"goal": entry["goal_text"], "status": final_status, "attempts": attempts})
        return {
            "goal_id": goal_id,
            "status": final_status,
            "attempts": attempts,
            "result": last_exec,
        }

    # ── Governed preferences ─────────────────────────────────────────────────

    def learn_preference(
        self,
        key: str,
        value: Any,
        user_approved: bool = False,
        actor: str = "human",
    ) -> Dict[str, Any]:
        entry = self.memory.put(
            "user_preferences",
            key,
            value,
            user_approved=user_approved,
            actor=actor,
        )
        return {"key": key, "value": entry.value, "content_hash": entry.content_hash}

    def forget_preference(self, key: str, reason: str = "user_requested", actor: str = "human") -> bool:
        return self.memory.forget("user_preferences", key, reason=reason, actor=actor)

    def get_preference(self, key: str) -> Any:
        return self.memory.get("user_preferences", key)

    # ── Status & COM1 telemetry ──────────────────────────────────────────────

    def com1_telemetry(self) -> List[str]:
        return [encode_com1_frame(f).decode("ascii").strip() for f in self.bridge_frames]

    def status(self) -> Dict[str, Any]:
        return {
            "roles": self.router.role_status(),
            "pending_tickets": sorted(self._pending.keys()),
            "bridge_frames": len(self.bridge_frames),
            "memory_audit_valid": self.memory.verify_audit_integrity(),
            "orchestrator_audit_valid": verify_audit_chain(self.orchestrator.auditor.frames),
        }
