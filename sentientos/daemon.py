"""
daemon.py  -  JARVIS-style OS daemon runtime for SentientOS.

Composes HybridOrchestrator, GovernedMemory, LLMRouter (3-model .env fallback),
and versioned COM1 bridge framing. Enforces fail-closed HMAC/nonce approval
tickets for mutations, delete, and folder access, with mid/post-task
verification, error backtracking, fresh-ticket retry, and rollback snapshots.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from sentientos import security
from sentientos import windows_adapter
from sentientos.agents import (
    FileSnapshot,
    HybridOrchestrator,
    restore_snapshot,
    snapshot_file,
)
from sentientos.bridge import encode_com1_frame, make_frame, sha256_hex, verify_audit_chain
from sentientos.coordinator import DependencyCoordinator, TaskResult, TaskState
from sentientos.lifecycle import run_closed_loop
from sentientos.llm_router import LLMRouter
from sentientos.memory import GovernedMemory, WorkflowMemory
from sentientos.planner import (
    _detect_external_destination,
    _extract_windows_delete_targets,
    extract_delete_dir_targets,
    validate_delete_dir_target_list,
)
from sentientos.recovery import (
    classify_failure,
    evaluate_retry_policy,
    record_recovery_memory,
    sanitize_error_text,
)
from sentientos.voice import parse_bound_confirmation


@dataclass
class InteractionState:
    """Shared voice/text interaction snapshot isolated per goal submission."""

    epoch: int = 0
    goal_id: str = ""
    goal_text: str = ""
    input_mode: str = "text"
    voice_transcript: str = ""
    status: str = "ready"
    task_ids: List[int] = field(default_factory=list)
    pending_ticket_ids: List[str] = field(default_factory=list)
    verification_status: str = "pending"
    recovery_status: str = "none"
    workflow_suggestions: List[Dict[str, Any]] = field(default_factory=list)
    cancelled: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "epoch": self.epoch,
            "goal_id": self.goal_id,
            "goal_text": self.goal_text,
            "input_mode": self.input_mode,
            "voice_transcript": self.voice_transcript,
            "status": self.status,
            "task_ids": list(self.task_ids),
            "pending_ticket_ids": list(self.pending_ticket_ids),
            "verification_status": self.verification_status,
            "recovery_status": self.recovery_status,
            "workflow_suggestions": list(self.workflow_suggestions),
            "cancelled": self.cancelled,
        }

_DELETE_RE = re.compile(r"^(?:delete|remove|rm)\s+(?:(file)\s+)?(.+?)\s*$", re.I)
_DELETE_DIR_RE = re.compile(
    r"^(?:please\s+)?(?:rmdir|remove\s+(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?)\b|"
    r"(?:delete|remove|rm)\s+(?!file\b).+\b(?:folders?|directories?|dirs?)\b|"
    r"(?:delete|remove|rm)\s+(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?)\b)",
    re.I,
)
_FOLDER_RE = re.compile(r"^(?:open|access|list)\s+(?:folder|dir|directory)\s+(.+?)\s*$", re.I)


def _looks_like_workspace_dir(raw_path: str) -> bool:
    """Best-effort check whether an untyped delete target refers to a directory."""
    if not raw_path or any(c in raw_path for c in ("\0", "\\")) or raw_path.startswith("/"):
        return False
    if ".." in raw_path.split("/"):
        return False
    try:
        target = security.WORKSPACE_ROOT.resolve() / raw_path
        return target.is_dir() or (target.is_symlink() and target.resolve().is_dir())
    except OSError:
        return False


def parse_privileged_commands(goal_text: str) -> List[Dict[str, Any]]:
    """Detect one or more HIGH-risk privileged operations (delete_dir / delete_file / windows_delete_* / folder_access)."""
    text = goal_text.strip()
    if _DELETE_DIR_RE.match(text):
        ext_dest = _detect_external_destination(text)
        if ext_dest in ("desktop", "downloads"):
            try:
                ops = _extract_windows_delete_targets(text)
            except ValueError as exc:
                return [{
                    "tool": "windows_delete_dir",
                    "params": {"path": "", "scope": ext_dest},
                    "risk": "HIGH",
                    "error": str(exc),
                }]
            if not ops:
                return [{
                    "tool": "windows_delete_dir",
                    "params": {"path": "", "scope": ext_dest},
                    "risk": "HIGH",
                    "error": f"Please specify one or more {ext_dest.title()} targets to delete.",
                }]
            if len(ops) == 1 and ops[0]["tool"] == "windows_delete_dir" and not re.search(r'\bempty\b', text, re.I):
                return [{
                    "tool": "windows_delete_tree",
                    "params": {"path": ops[0]["path"], "scope": ext_dest},
                    "risk": "HIGH",
                }]
            return [
                {"tool": op["tool"], "params": {"path": op["path"], "scope": ext_dest}, "risk": "HIGH"}
                for op in ops
            ]
        if ext_dest is not None:
            return [{
                "tool": "delete_dir",
                "params": {"path": ""},
                "risk": "HIGH",
                "error": f"Unsupported destination '{ext_dest}': deletion is restricted to the workspace and authorized Windows roots (desktop, downloads).",
            }]
        explicit_recursive = bool(re.search(r'\b(?:recursively|recursive|non-empty|with\s+its\s+contents|tree)\b', text, re.I))
        explicit_plural = bool(re.search(r'\b(?:folders|directories|dirs)\b', text, re.I))
        explicit_empty = bool(re.search(r'\bempty\b', text, re.I))
        clean_dir_text = re.sub(r'\b(?:recursively|recursive|with\s+its\s+contents)\b', '', text, flags=re.I).strip()
        try:
            targets = extract_delete_dir_targets(clean_dir_text, preserve_duplicates=True)
        except ValueError as exc:
            return [{"tool": "delete_dir_recursive", "params": {"path": ""}, "risk": "HIGH", "error": str(exc)}]
        if not targets:
            return [{
                "tool": "delete_dir",
                "params": {"path": ""},
                "risk": "HIGH",
                "error": "Please specify one or more directory names to delete.",
            }]
        list_err = validate_delete_dir_target_list(targets)
        if list_err:
            return [{
                "tool": "delete_dir_recursive" if (explicit_recursive or explicit_plural) else "delete_dir",
                "params": {"path": targets[0]},
                "risk": "HIGH",
                "error": list_err,
            }]
        if len(targets) == 1 and not explicit_empty:
            explicit_workspace = bool(re.search(r'\b(?:from|in|inside)\s+(?:the\s+|my\s+)?workspace\b', text, re.I))
            is_nonempty = False
            if explicit_workspace and not explicit_recursive:
                try:
                    cand = security.validate_delete_dir(targets[0], require_exists=True, require_empty=False)
                    is_nonempty = any(cand.iterdir())
                except security.SecurityError:
                    is_nonempty = False
            if explicit_recursive or is_nonempty:
                return [{"tool": "delete_dir_recursive", "params": {"path": targets[0]}, "risk": "HIGH"}]
        if len(targets) > 1 and not explicit_empty and (explicit_recursive or explicit_plural):
            return [
                {"tool": "delete_dir_recursive", "params": {"path": target}, "risk": "HIGH"}
                for target in targets
            ]
        return [
            {"tool": "delete_dir", "params": {"path": target}, "risk": "HIGH"}
            for target in targets
        ]

    m_del = _DELETE_RE.match(text)
    if m_del:
        explicit_file = m_del.group(1) is not None
        raw_path = m_del.group(2).strip().strip("'\"")
        ext_dest = _detect_external_destination(text)
        if ext_dest in ("desktop", "downloads"):
            try:
                ops = _extract_windows_delete_targets(text)
            except ValueError as exc:
                return [{
                    "tool": "windows_delete_file",
                    "params": {"path": "", "scope": ext_dest},
                    "risk": "HIGH",
                    "error": str(exc),
                }]
            if not ops:
                return [{
                    "tool": "windows_delete_file",
                    "params": {"path": "", "scope": ext_dest},
                    "risk": "HIGH",
                    "error": f"Please specify one or more {ext_dest.title()} targets to delete.",
                }]
            if len(ops) == 1 and ops[0]["tool"] == "windows_delete_dir" and not re.search(r'\bempty\b', text, re.I):
                return [{
                    "tool": "windows_delete_tree",
                    "params": {"path": ops[0]["path"], "scope": ext_dest},
                    "risk": "HIGH",
                }]
            return [
                {"tool": op["tool"], "params": {"path": op["path"], "scope": ext_dest}, "risk": "HIGH"}
                for op in ops
            ]
        if ext_dest is not None:
            return [{
                "tool": "delete_file",
                "params": {"path": ""},
                "risk": "HIGH",
                "error": f"Unsupported destination '{ext_dest}': deletion is restricted to the workspace and authorized Windows roots (desktop, downloads).",
            }]
        if not explicit_file and _looks_like_workspace_dir(raw_path):
            return [{"tool": "delete_dir", "params": {"path": raw_path}, "risk": "HIGH"}]
        return [{"tool": "delete_file", "params": {"path": raw_path}, "risk": "HIGH"}]

    m_dir = _FOLDER_RE.match(text)
    if m_dir:
        raw_path = m_dir.group(1).strip().strip("'\"")
        return [{"tool": "folder_access", "params": {"path": raw_path}, "risk": "HIGH"}]
    return []


def parse_privileged_command(goal_text: str) -> Optional[Dict[str, Any]]:
    """Detect a single HIGH-risk privileged operation (backward-compatible)."""
    cmds = parse_privileged_commands(goal_text)
    return cmds[0] if cmds else None


class JarvisDaemon:
    """Headless JARVIS-style control-plane daemon over Track A modules."""

    def __init__(
        self,
        orchestrator: Optional[HybridOrchestrator] = None,
        memory: Optional[GovernedMemory] = None,
        router: Optional[LLMRouter] = None,
        workflows: Optional[WorkflowMemory] = None,
    ) -> None:
        self.router = router or LLMRouter.from_env()
        self.orchestrator = orchestrator or HybridOrchestrator(router=self.router)
        self.memory = memory or GovernedMemory()
        self.workflows = workflows or WorkflowMemory(governed_memory=self.memory)
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._coordinators: Dict[str, DependencyCoordinator] = {}
        self._state_lock = threading.Lock()
        self._interaction = InteractionState()
        self.bridge_frames: List[Dict[str, Any]] = []

    def get_interaction_state(self) -> Dict[str, Any]:
        with self._state_lock:
            return self._interaction.to_dict()

    def _invalidate_stale_pending_tickets(
        self,
        active_goal_id: str,
        active_epoch: Optional[int] = None,
        reason: str = "superseded_by_new_goal",
    ) -> List[str]:
        """Invalidate pending tickets belonging to any previous goal or interaction epoch."""
        stale_ids = [
            tid for tid, entry in list(self._pending.items())
            if entry.get("goal_id") != active_goal_id
            or (active_epoch is not None and entry.get("epoch") != active_epoch)
        ]
        invalidated: List[str] = []
        for tid in stale_ids:
            self._pending.pop(tid, None)
            try:
                self.orchestrator.tickets.deny(tid, actor="policy", reason=reason)
            except security.SecurityError:
                pass
            invalidated.append(tid)
        if invalidated:
            self.orchestrator.auditor.record(
                "stale_tickets_invalidated",
                "policy",
                f"new_goal={active_goal_id}:epoch={active_epoch}:invalidated={invalidated}",
                risk="MED",
            )
        return invalidated

    def _begin_interaction(
        self,
        goal_id: str,
        goal_text: str,
        input_mode: str,
        voice_transcript: str,
        session_id: str = "cli",
    ) -> int:
        with self._state_lock:
            next_epoch = self._interaction.epoch + 1
            self._interaction = InteractionState(
                epoch=next_epoch,
                goal_id=goal_id,
                goal_text=goal_text,
                input_mode=input_mode if input_mode in ("text", "voice") else "text",
                voice_transcript=voice_transcript if input_mode == "voice" else "",
                status="planning",
            )
        # Invalidate any leftover pending tickets from a previous goal or epoch
        # (even if the new goal text is identical to the previous one).
        self._invalidate_stale_pending_tickets(goal_id, active_epoch=next_epoch)
        return next_epoch

    def _update_interaction_from_result(
        self,
        epoch: int,
        result: Dict[str, Any],
        suggestions: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        with self._state_lock:
            if self._interaction.epoch != epoch:
                return
            status = str(result.get("status", "unknown"))
            self._interaction.status = status
            summary = result.get("summary")
            if isinstance(summary, dict) and isinstance(summary.get("task_states"), dict):
                self._interaction.task_ids = sorted(int(k) for k in summary["task_states"].keys())
            pending_tickets = result.get("pending_tickets") or []
            if pending_tickets:
                self._interaction.pending_ticket_ids = [
                    str(t["ticket_id"]) for t in pending_tickets if isinstance(t, dict) and t.get("ticket_id")
                ]
            elif status == "pending_approval" and result.get("ticket_id"):
                self._interaction.pending_ticket_ids = [str(result["ticket_id"])]
            else:
                self._interaction.pending_ticket_ids = []
            self._interaction.verification_status = (
                "passed" if status == "done" else ("pending" if status == "pending_approval" else "failed")
            )
            fc = result.get("failure_classification")
            if isinstance(fc, dict) and fc.get("category"):
                self._interaction.recovery_status = str(fc["category"])
            elif status == "rolled_back":
                self._interaction.recovery_status = "rolled_back"
            if suggestions is not None:
                self._interaction.workflow_suggestions = list(suggestions)

    def cancel_active_goal(self, reason: str = "user_cancelled", actor: str = "human") -> Dict[str, Any]:
        """Cancel the active goal and deny its pending tickets so nothing runs silently."""
        denied_ids: List[str] = []
        completed_task_ids: List[int] = []
        with self._state_lock:
            active_goal_id = self._interaction.goal_id
            active_status = self._interaction.status
            if active_status == "done":
                return {
                    "goal_id": active_goal_id,
                    "status": "already_completed",
                    "denied_tickets": [],
                    "completed_tasks": list(self._interaction.task_ids),
                    "partial_side_effects": bool(self._interaction.task_ids),
                    "message": "Goal already completed before cancellation was requested.",
                }
            coord = self._coordinators.get(active_goal_id)
            if coord is not None:
                summary = coord.summary()
                completed_task_ids = list(summary.get("completed_ids", []))
            self._interaction.cancelled = True
            self._interaction.status = "cancelled"
            self._interaction.pending_ticket_ids = []
            to_cancel = [
                tid for tid, entry in self._pending.items()
                if entry.get("goal_id") == active_goal_id
            ]
        for tid in to_cancel:
            try:
                self.orchestrator.tickets.deny(tid, actor=actor, reason=reason)
            except security.SecurityError:
                pass
            self._pending.pop(tid, None)
            denied_ids.append(tid)
        self.orchestrator.auditor.record(
            "goal_cancelled",
            actor,
            f"{active_goal_id}:denied={denied_ids}:completed={completed_task_ids}",
            risk="LOW",
        )
        return {
            "goal_id": active_goal_id,
            "status": "cancelled",
            "denied_tickets": denied_ids,
            "completed_tasks": completed_task_ids,
            "partial_side_effects": len(completed_task_ids) > 0,
        }

    def confirm_pending_voice(
        self,
        ticket_id: str,
        utterance: str,
        *,
        expected_tool: str = "",
        expected_target: str = "",
        actor: str = "human",
    ) -> Dict[str, Any]:
        """
        Validate a bound voice confirmation against a specific pending ticket.
        Rejects ambiguous ('yes'), stale, expired, replayed, or mismatched utterances.
        """
        entry = self._pending.get(ticket_id)
        if not entry:
            raise security.SecurityError(f"Unknown or stale pending ticket: '{ticket_id}'.")

        with self._state_lock:
            active_goal_id = self._interaction.goal_id
            active_cancelled = self._interaction.cancelled
        if active_goal_id and entry.get("goal_id") != active_goal_id:
            self._pending.pop(ticket_id, None)
            raise security.SecurityError(f"Stale ticket '{ticket_id}' does not belong to active goal.")
        if active_cancelled:
            self._pending.pop(ticket_id, None)
            raise security.SecurityError(f"Ticket '{ticket_id}' belongs to a cancelled goal.")

        ticket = entry["ticket"]
        if ticket.state != "PENDING":
            raise security.SecurityError(f"Ticket '{ticket_id}' is not pending (state={ticket.state}).")
        if time.time() > ticket.expires_at:
            ticket.state = "EXPIRED"
            self._pending.pop(ticket_id, None)
            raise security.SecurityError(f"Ticket '{ticket_id}' has expired.")

        tool = expected_tool or str(entry.get("tool", ""))
        params = entry.get("params") or {}
        target = expected_target or str(params.get("path") or params.get("dst") or "")

        ok, action_or_reason = parse_bound_confirmation(
            utterance=utterance,
            expected_ticket_id=ticket_id,
            expected_tool=tool,
            expected_target=target,
        )
        if not ok:
            self.orchestrator.auditor.record(
                "voice_confirm_rejected", actor, f"{ticket_id}:{action_or_reason}", risk="MED"
            )
            raise security.SecurityError(f"Voice confirmation rejected ({action_or_reason}) for '{ticket_id}'.")

        if action_or_reason == "approve":
            return self.approve(ticket_id, actor=actor, reason="voice_bound_confirmed")
        return self.deny(ticket_id, actor=actor, reason="voice_bound_denied")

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
        input_mode: str = "text",
        voice_transcript: str = "",
    ) -> Dict[str, Any]:
        """Submit a natural-language goal through the governed daemon loop."""
        goal_hash = sha256_hex(goal_text)
        goal_id = f"g-{goal_hash[:8]}"
        epoch = self._begin_interaction(
            goal_id=goal_id,
            goal_text=goal_text,
            input_mode=input_mode,
            voice_transcript=voice_transcript or (goal_text if input_mode == "voice" else ""),
        )
        self._emit_frame(
            "goal",
            {
                "goal_id": goal_id,
                "goal_text": goal_text,
                "goal_hash": goal_hash,
                "session_id": session_id,
            },
        )

        # Privileged HIGH-risk path: delete_dir / delete_file / folder_access
        priv_cmds = parse_privileged_commands(goal_text)
        if priv_cmds:
            priv_res = self._handle_privileged_goals(
                goal_id=goal_id,
                goal_hash=goal_hash,
                goal_text=goal_text,
                commands=priv_cmds,
                approver=approver,
                evaluator=evaluator,
                max_retries=max_retries,
            )
            self._update_interaction_from_result(epoch, priv_res, suggestions=[])
            return priv_res

        # Standard Track A closed-loop path (unified DependencyCoordinator)
        if approver is None:
            suggestions = self.suggest_workflows(goal_text)
            # Interactive/deferred mode: run READY reads and propose only READY mutations
            prop = self.orchestrator.coordinate_goal(goal_text, session_id=session_id, approver=None)
            coord = prop.get("coordinator")
            if isinstance(coord, DependencyCoordinator):
                self._coordinators[goal_id] = coord
            if prop["status"] == "pending_approval":
                pending_items: List[Dict[str, Any]] = []
                for proposal in prop["proposals"]:
                    ticket = proposal["ticket"]
                    step = proposal["step"]
                    self._pending[ticket.ticket_id] = {
                        "goal_id": goal_id,
                        "goal_hash": goal_hash,
                        "goal_text": goal_text,
                        "session_id": session_id,
                        "epoch": epoch,
                        "tool": step.tool,
                        "params": dict(step.params),
                        "worker": self.orchestrator.writer.name,
                        "ticket": ticket,
                        "diff_preview": proposal["diff_preview"],
                        "step_id": step.step_id,
                    }
                    self._emit_ticket_proposal(ticket)
                    rel_target = step.params.get("path") or step.params.get("dst") or ""
                    if step.tool in ("windows_mkdir", "windows_create_file", "windows_move_file"):
                        canon_scope = f"Windows {str(step.params.get('scope', 'desktop')).title()}"
                    else:
                        canon_scope = (
                            str((security.WORKSPACE_ROOT.resolve() / rel_target).resolve())
                            if rel_target and not str(rel_target).startswith(("/", "\\")) and ".." not in str(rel_target)
                            else f"workspace ({rel_target or 'root'})"
                        )
                    pending_items.append({
                        "ticket_id": ticket.ticket_id,
                        "step_id": step.step_id,
                        "risk": ticket.risk,
                        "tool": step.tool,
                        "description": step.description,
                        "scope": canon_scope,
                        "diff_preview": proposal["diff_preview"],
                    })
                first = pending_items[0]
                self.memory.put("task_state", goal_id, "pending_approval")
                out_pending: Dict[str, Any] = {
                    "goal_id": goal_id,
                    "status": "pending_approval",
                    "ticket_id": first["ticket_id"],
                    "risk": first["risk"],
                    "tool": first["tool"],
                    "scope": first["scope"],
                    "diff_preview": first["diff_preview"],
                    "pending_tickets": pending_items,
                    "summary": prop.get("summary"),
                }
                if suggestions:
                    out_pending["workflow_suggestions"] = suggestions
                self._update_interaction_from_result(epoch, out_pending, suggestions=suggestions)
                return out_pending
            self.memory.put("task_state", goal_id, prop["status"])
            self.memory.put("episodic", goal_id, {"goal": goal_text, "status": prop["status"]})
            if suggestions:
                prop["workflow_suggestions"] = suggestions
            self._update_interaction_from_result(epoch, prop, suggestions=suggestions)
            return prop

        suggestions = self.suggest_workflows(goal_text)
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
        if suggestions:
            result["workflow_suggestions"] = suggestions
        self._update_interaction_from_result(epoch, result, suggestions=suggestions)
        return result

    def _precheck_privileged(self, tool: str, params: Dict[str, Any]) -> Optional[str]:
        """Fail invalid directory/Windows deletion targets before execution."""
        if tool == "delete_dir":
            try:
                security.validate_delete_dir(
                    params.get("path", ""),
                    require_exists=True,
                    require_empty=True,
                )
            except security.SecurityError as exc:
                return str(exc)
        elif tool == "delete_dir_recursive":
            try:
                security.validate_delete_dir_recursive(
                    str(params.get("path", "")),
                    require_exists=True,
                )
            except security.SecurityError as exc:
                return str(exc)
        elif tool == "windows_delete_dir":
            try:
                windows_adapter.validate_windows_delete_dir(
                    str(params.get("path", "")),
                    scope=str(params.get("scope", "desktop")),
                )
            except security.SecurityError as exc:
                return str(exc)
        elif tool == "windows_delete_file":
            try:
                windows_adapter.validate_windows_delete_file(
                    str(params.get("path", "")),
                    scope=str(params.get("scope", "desktop")),
                )
            except security.SecurityError as exc:
                return str(exc)
        elif tool == "windows_delete_tree":
            try:
                windows_adapter.validate_windows_delete_tree(
                    str(params.get("path", "")),
                    scope=str(params.get("scope", "desktop")),
                )
            except security.SecurityError as exc:
                return str(exc)
        return None

    def _canon_scope(self, tool: str, params: Dict[str, Any]) -> str:
        rel = str(params.get("path") or params.get("dst") or "")
        if tool in ("windows_delete_dir", "windows_delete_file", "windows_delete_tree"):
            scope_label = f"Windows {str(params.get('scope', 'desktop')).title()}"
            return f"{scope_label}/{rel}" if rel else scope_label
        if rel and not rel.startswith(("/", "\\")) and ".." not in rel.split("/"):
            return str((security.WORKSPACE_ROOT.resolve() / rel).resolve())
        return f"workspace ({rel or tool})"

    def _handle_privileged_goals(
        self,
        goal_id: str,
        goal_hash: str,
        goal_text: str,
        commands: List[Dict[str, Any]],
        approver: Optional[Callable[[Any], bool]],
        evaluator: Optional[Callable[[Dict[str, Any]], bool]],
        max_retries: int,
    ) -> Dict[str, Any]:
        worker = self.orchestrator.writer.name
        multi = len(commands) > 1
        pending_items: List[Dict[str, Any]] = []
        rejected_items: List[Dict[str, Any]] = []
        tickets_to_run: List[tuple[Dict[str, Any], Any]] = []

        for cmd in commands:
            tool = cmd["tool"]
            params = dict(cmd["params"])
            err = cmd.get("error") or self._precheck_privileged(tool, params)
            if err:
                self.orchestrator.auditor.record("exec_denied", worker, f"{tool}({params}): {err}", risk="HIGH")
                rejected_items.append({
                    "tool": tool,
                    "params": params,
                    "status": "denied",
                    "error": err,
                })
                continue

            manifest_preview = None
            if tool == "delete_dir_recursive":
                try:
                    manifest = security.validate_delete_dir_recursive(
                        str(params.get("path", "")),
                        require_exists=True,
                    )
                except security.SecurityError as exc:
                    self.orchestrator.auditor.record("exec_denied", worker, f"{tool}({params}): {exc}", risk="HIGH")
                    rejected_items.append({"tool": tool, "params": params, "status": "denied", "error": str(exc)})
                    continue
                params["manifest_hash"] = manifest["manifest_hash"]
                preview_lines = [
                    f"DRY-RUN delete_dir_recursive: remove '{manifest['resolved']}' "
                    f"(entries={manifest['total_entries']}, manifest_hash={manifest['manifest_hash'][:12]}...)"
                ]
                for d in manifest["dirs"][:20]:
                    preview_lines.append(f"  [dir]  {d}/")
                for f in manifest["files"][:20]:
                    preview_lines.append(f"  [file] {f}")
                manifest_preview = "\n".join(preview_lines)
            elif tool == "windows_delete_tree":
                try:
                    manifest = windows_adapter.scan_windows_tree(
                        str(params.get("path", "")),
                        scope=str(params.get("scope", "desktop")),
                    )
                except security.SecurityError as exc:
                    self.orchestrator.auditor.record("exec_denied", worker, f"{tool}({params}): {exc}", risk="HIGH")
                    rejected_items.append({"tool": tool, "params": params, "status": "denied", "error": str(exc)})
                    continue
                params["manifest_hash"] = manifest["manifest_hash"]
                manifest_preview = windows_adapter.format_delete_tree_preview(manifest)

            ticket = self.orchestrator.tickets.propose(
                goal_hash=goal_hash,
                worker=worker,
                tool=tool,
                params=params,
                risk="HIGH",
            )
            self._emit_ticket_proposal(ticket)
            self.orchestrator.auditor.record("ticket_proposed", worker, ticket.ticket_id, risk="HIGH")
            scope = self._canon_scope(tool, params)
            preview = manifest_preview or f"HIGH-RISK {tool}: {scope}"
            if tool in ("delete_dir", "windows_delete_dir"):
                preview += " (empty directory only)"
            self._pending[ticket.ticket_id] = {
                "goal_id": goal_id,
                "goal_hash": goal_hash,
                "goal_text": goal_text,
                "epoch": self._interaction.epoch,
                "tool": tool,
                "params": params,
                "worker": worker,
                "ticket": ticket,
                "diff_preview": preview,
            }
            pending_items.append({
                "ticket_id": ticket.ticket_id,
                "risk": "HIGH",
                "tool": tool,
                "params": params,
                "scope": scope,
                "diff_preview": preview,
            })
            tickets_to_run.append((cmd, ticket))

        # Dependency fail-closed for Windows deletion: if any child/target failed precheck,
        # never propose or request approval for a dependent directory deletion.
        has_win_delete = any(c["tool"] in ("windows_delete_dir", "windows_delete_file", "windows_delete_tree") for c in commands)
        if has_win_delete and rejected_items:
            for item in pending_items:
                tid = item["ticket_id"]
                self.orchestrator.tickets.deny(tid, actor="policy", reason="precheck_rejected")
                self._pending.pop(tid, None)
            pending_items.clear()
            tickets_to_run.clear()

        if not pending_items:
            first_rej = rejected_items[0]
            self.memory.put("task_state", goal_id, "denied")
            if not multi:
                return {
                    "goal_id": goal_id,
                    "status": "denied",
                    "risk": "HIGH",
                    "tool": first_rej["tool"],
                    "params": first_rej["params"],
                    "error": first_rej["error"],
                }
            return {
                "goal_id": goal_id,
                "status": "denied",
                "error": "; ".join(r["error"] for r in rejected_items),
                "results": rejected_items,
                "succeeded": 0,
                "failed": len(rejected_items),
                "denied": len(rejected_items),
                "total": len(commands),
            }

        self.memory.put("task_state", goal_id, "pending_approval")
        if approver is None:
            first = pending_items[0]
            out: Dict[str, Any] = {
                "goal_id": goal_id,
                "status": "pending_approval",
                "ticket_id": first["ticket_id"],
                "risk": "HIGH",
                "tool": first["tool"],
                "params": dict(first["params"]),
                "scope": first["scope"],
                "diff_preview": first["diff_preview"],
                "pending_tickets": pending_items,
            }
            if rejected_items:
                out["rejected_tasks"] = rejected_items
            return out

        if not multi:
            cmd, ticket = tickets_to_run[0]
            if not bool(approver(ticket)):
                self.deny(ticket.ticket_id, actor="policy", reason="not_approved")
                return {
                    "goal_id": goal_id,
                    "status": "denied",
                    "ticket_id": ticket.ticket_id,
                    "risk": "HIGH",
                    "tool": cmd["tool"],
                }
            self.approve(ticket.ticket_id, actor="human", reason="approved")
            return self.exec_pending(ticket.ticket_id, evaluator=evaluator, max_retries=max_retries)

        results: List[Dict[str, Any]] = list(rejected_items)
        for cmd, ticket in tickets_to_run:
            if not bool(approver(ticket)):
                self.deny(ticket.ticket_id, actor="policy", reason="not_approved")
                results.append({
                    "ticket_id": ticket.ticket_id,
                    "tool": cmd["tool"],
                    "params": dict(cmd["params"]),
                    "status": "denied",
                    "error": "Approval denied by user.",
                })
                continue
            self.approve(ticket.ticket_id, actor="human", reason="approved")
            exec_res = self.exec_pending(ticket.ticket_id, evaluator=evaluator, max_retries=max_retries)
            err_msg = None
            inner = exec_res.get("result")
            if exec_res.get("status") != "done" and isinstance(inner, dict):
                err_msg = inner.get("error") or (
                    inner.get("result", {}).get("error") if isinstance(inner.get("result"), dict) else None
                )
            results.append({
                "ticket_id": ticket.ticket_id,
                "tool": cmd["tool"],
                "params": dict(cmd["params"]),
                "status": exec_res.get("status", "failed"),
                "result": exec_res,
                "error": err_msg,
            })

        succeeded = sum(1 for r in results if r["status"] == "done")
        denied = sum(1 for r in results if r["status"] == "denied")
        failed = len(results) - succeeded
        if succeeded == len(results):
            agg_status = "done"
        elif succeeded > 0:
            agg_status = "partial"
        elif denied == len(results):
            agg_status = "denied"
        else:
            agg_status = "failed"

        self.memory.put("task_state", goal_id, agg_status)
        errors = [r["error"] for r in results if r.get("error")]
        return {
            "goal_id": goal_id,
            "status": agg_status,
            "results": results,
            "succeeded": succeeded,
            "failed": failed,
            "denied": denied,
            "total": len(results),
            "error": "; ".join(errors) if errors else None,
        }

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
        return self._handle_privileged_goals(
            goal_id=goal_id,
            goal_hash=goal_hash,
            goal_text=goal_text,
            commands=[{"tool": tool, "params": params, "risk": "HIGH"}],
            approver=approver,
            evaluator=evaluator,
            max_retries=max_retries,
        )

    def approve(self, ticket_id: str, actor: str = "human", reason: str = "approved") -> Dict[str, Any]:
        entry = self._pending.get(ticket_id)
        if entry is not None:
            with self._state_lock:
                active_goal_id = self._interaction.goal_id
                active_epoch = self._interaction.epoch
                active_cancelled = self._interaction.cancelled
            if active_goal_id and (
                entry.get("goal_id") != active_goal_id
                or ("epoch" in entry and entry.get("epoch") != active_epoch)
            ):
                self._pending.pop(ticket_id, None)
                raise security.SecurityError(f"Stale ticket '{ticket_id}' does not belong to active goal.")
            if active_cancelled:
                self._pending.pop(ticket_id, None)
                raise security.SecurityError(f"Ticket '{ticket_id}' belongs to a cancelled goal.")
        t = self.orchestrator.tickets.approve(ticket_id, actor=actor, reason=reason)
        self._emit_frame(
            "ticket_decision",
            {"ticket_id": t.ticket_id, "decision": "APPROVED", "actor": actor, "reason": reason},
        )
        self.orchestrator.auditor.record("ticket_approved", actor, ticket_id, risk=t.risk)
        return {"ticket_id": t.ticket_id, "state": t.state, "risk": t.risk}

    def deny(self, ticket_id: str, actor: str = "human", reason: str = "denied") -> Dict[str, Any]:
        t = self.orchestrator.tickets.deny(ticket_id, actor=actor, reason=reason)
        entry = self._pending.pop(ticket_id, None)
        if entry is not None:
            coord = self._coordinators.get(entry.get("goal_id", ""))
            step_id = entry.get("step_id")
            if coord is not None and isinstance(step_id, int):
                rec = coord.get(step_id)
                if rec.state == TaskState.AWAITING_APPROVAL:
                    coord.transition(
                        step_id,
                        TaskState.DENIED,
                        result=TaskResult(
                            task_id=step_id,
                            status=TaskState.DENIED.value,
                            verification_status="skipped",
                            error_category="approval_denied",
                            error=reason,
                        ),
                    )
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

        # Route all state-changing privileged tools through security.authorize_tool_invocation()
        # as the second independent Security Gateway gate (after CapabilityTicketStore).
        if tool in security.STATE_CHANGING_TOOLS:
            try:
                gw_token = security.create_approval_ticket(
                    session_id="daemon",
                    task_id=goal_hash[:12],
                    step_id=1,
                    action=tool,
                    params=params,
                )
                security.authorize_tool_invocation(
                    tool_name=tool,
                    params=params,
                    session_id="daemon",
                    approval_token=gw_token,
                )
            except security.SecurityError as exc:
                self.orchestrator.auditor.record("exec_denied", worker, f"{ticket_id}: {exc}", risk="HIGH")
                return {"status": "denied", "error": str(exc), "rollback_applied": False}

        rel_path = params.get("path", "")
        if tool == "delete_dir":
            try:
                resolved = security.validate_delete_dir(rel_path, require_exists=True, require_empty=True)
            except security.SecurityError as exc:
                self.orchestrator.auditor.record("exec_denied", worker, f"{ticket_id}: {exc}", risk="HIGH")
                return {"status": "denied", "error": str(exc), "rollback_applied": False}

            try:
                resolved.rmdir()
            except OSError as exc:
                res = {"success": False, "data": None, "error": f"OS error deleting '{rel_path}': {exc}"}
                self.orchestrator.auditor.record("exec_failed", worker, ticket_id, risk="HIGH")
                return {"status": "error", "result": res, "rollback_applied": False}

            if resolved.exists():
                res = {"success": False, "data": None, "error": f"Verification failed: directory still exists: '{rel_path}'"}
                self.orchestrator.auditor.record("exec_failed", worker, ticket_id, risk="HIGH")
                return {"status": "error", "result": res, "rollback_applied": False}

            res = {"success": True, "data": {"path": rel_path, "deleted": True}, "error": None}
            ok = True if evaluator is None else bool(evaluator(res))
            if not ok:
                self.orchestrator.auditor.record("exec_rolled_back", worker, ticket_id, risk="HIGH")
                return {"status": "rolled_back", "result": res, "rollback_applied": False}
            self.orchestrator.auditor.record("exec_ok", worker, ticket_id, risk="HIGH")
            return {"status": "ok", "result": res, "rollback_applied": False}

        if tool == "delete_dir_recursive":
            from sentientos.tools import tool_delete_dir_recursive
            res = tool_delete_dir_recursive(rel_path, expected_manifest_hash=str(params.get("manifest_hash", "")))
            if not res.get("success"):
                self.orchestrator.auditor.record("exec_failed", worker, f"{ticket_id}: {res.get('error', '')}", risk="HIGH")
                return {"status": "error", "error": str(res.get("error", "")), "result": res, "rollback_applied": False}
            verified = self.orchestrator.auditor.verify_result("delete_dir_recursive", res)
            if not verified:
                self.orchestrator.auditor.record("exec_failed", worker, f"{ticket_id}: verification failed", risk="HIGH")
                return {
                    "status": "error",
                    "error": f"Independent verification failed for delete_dir_recursive: '{rel_path}'",
                    "result": res,
                    "rollback_applied": False,
                }
            ok = True if evaluator is None else bool(evaluator(res))
            if not ok:
                self.orchestrator.auditor.record("exec_rolled_back", worker, ticket_id, risk="HIGH")
                return {"status": "rolled_back", "result": res, "rollback_applied": False}
            self.orchestrator.auditor.record("exec_ok", worker, ticket_id, risk="HIGH")
            return {"status": "ok", "result": res, "rollback_applied": False}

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

        if tool in ("windows_delete_dir", "windows_delete_file", "windows_delete_tree"):
            scope = str(params.get("scope", "desktop"))
            if tool == "windows_delete_dir":
                res = windows_adapter.windows_delete_dir(rel_path, scope=scope)
            elif tool == "windows_delete_tree":
                res = windows_adapter.windows_delete_tree(
                    rel_path,
                    expected_manifest_hash=str(params.get("manifest_hash", "")),
                    scope=scope,
                )
            else:
                res = windows_adapter.windows_delete_file(rel_path, scope=scope)
            if not res.get("success"):
                err = str(res.get("error", f"{tool} failed"))
                status_out = "denied" if err.startswith("Security violation:") else "error"
                self.orchestrator.auditor.record("exec_failed", worker, f"{ticket_id}: {err}", risk="HIGH")
                return {"status": status_out, "error": err, "result": res, "rollback_applied": False}
            verified = windows_adapter.verify_windows_result(tool, res)
            if not verified:
                self.orchestrator.auditor.record("exec_failed", worker, f"{ticket_id}: verification failed", risk="HIGH")
                return {
                    "status": "error",
                    "error": f"Independent verification failed for {tool}: '{rel_path}'",
                    "result": res,
                    "rollback_applied": False,
                }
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

        with self._state_lock:
            active_goal_id = self._interaction.goal_id
            active_epoch = self._interaction.epoch
            active_cancelled = self._interaction.cancelled
        if active_goal_id and (
            entry.get("goal_id") != active_goal_id
            or ("epoch" in entry and entry.get("epoch") != active_epoch)
        ):
            self._pending.pop(ticket_id, None)
            return {
                "status": "denied",
                "error": f"Fail-closed: stale ticket '{ticket_id}' does not belong to active goal.",
                "rollback_applied": False,
            }
        if active_cancelled:
            self._pending.pop(ticket_id, None)
            return {
                "status": "denied",
                "error": f"Fail-closed: ticket '{ticket_id}' belongs to a cancelled goal.",
                "rollback_applied": False,
            }

        goal_id = entry["goal_id"]
        goal_hash = entry["goal_hash"]
        tool = entry["tool"]
        params = entry["params"]
        worker = entry["worker"]
        is_privileged = tool in ("delete_file", "delete_dir", "delete_dir_recursive", "windows_delete_file", "windows_delete_dir", "windows_delete_tree", "folder_access")

        attempts = 0
        last_exec: Dict[str, Any] = {}
        last_classification = None
        last_decision = None
        step_id = entry.get("step_id")
        eff_step_id = step_id if isinstance(step_id, int) else 1
        while True:
            attempts += 1
            if attempts > 1:
                # Error backtracking: issue a fresh policy-scoped ticket instead of
                # replaying a consumed nonce or spoofing actor='human'.
                retry_t = self.orchestrator.tickets.propose(
                    goal_hash=goal_hash,
                    worker=worker,
                    tool=tool,
                    params=params,
                    risk="HIGH" if is_privileged else None,
                )
                self.orchestrator.tickets.approve(retry_t.ticket_id, actor="policy", reason=f"bounded-retry-{attempts}")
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

            err_msg = str(
                last_exec.get("error")
                or (last_exec.get("result", {}).get("error") if isinstance(last_exec.get("result"), dict) else "")
            )
            rb_applied = bool(last_exec.get("rollback_applied", False))
            rb_verified = bool(last_exec.get("rollback_verified", rb_applied))
            cls = classify_failure(
                eff_step_id,
                str(last_exec.get("status", "failed")),
                error=err_msg,
                rollback_applied=rb_applied,
                verification_status="failed" if last_exec["status"] != "denied" else "",
                tool=tool,
            )
            decision = evaluate_retry_policy(
                cls,
                idempotent=False,
                attempts=attempts,
                max_retries=max_retries,
                already_succeeded=False,
                recovery_verified=rb_verified,
                is_mutation=tool in security.STATE_CHANGING_TOOLS,
            )
            last_classification = cls.to_dict()
            last_decision = decision.to_dict()
            record_recovery_memory(
                self.memory,
                key=f"{goal_id}:{attempts}",
                classification=cls,
                decision=decision,
                attempts=attempts,
                recovery_succeeded=rb_applied,
                verification_status="passed" if rb_verified else "failed",
            )
            if not decision.retry:
                break

        self._pending.pop(ticket_id, None)
        final_status = "done" if last_exec.get("status") == "ok" else last_exec.get("status", "failed")
        next_pending: List[Dict[str, Any]] = []
        coord = self._coordinators.get(goal_id)
        step_id = entry.get("step_id")
        if coord is not None and isinstance(step_id, int):
            rec = coord.get(step_id)
            if rec.state == TaskState.AWAITING_APPROVAL:
                if final_status == "denied":
                    coord.transition(
                        step_id,
                        TaskState.DENIED,
                        result=TaskResult(
                            task_id=step_id,
                            status=TaskState.DENIED.value,
                            verification_status="skipped",
                            error_category="security_denied",
                            error=str(last_exec.get("error", "")),
                            attempts=attempts,
                        ),
                    )
                else:
                    coord.transition(step_id, TaskState.RUNNING)
                    coord.transition(step_id, TaskState.VERIFYING)
                    if final_status == "done":
                        raw_inner = last_exec.get("result")
                        coord.transition(
                            step_id,
                            TaskState.COMPLETED,
                            result=TaskResult(
                                task_id=step_id,
                                status=TaskState.COMPLETED.value,
                                output=raw_inner.get("data") if isinstance(raw_inner, dict) else None,
                                verification_status="passed",
                                operation_id=str(raw_inner.get("operation_id") or "") if isinstance(raw_inner, dict) else "",
                                attempts=attempts,
                            ),
                        )
                    else:
                        coord.transition(
                            step_id,
                            TaskState.FAILED,
                            result=TaskResult(
                                task_id=step_id,
                                status=TaskState.FAILED.value,
                                verification_status="failed",
                                error_category=str(final_status),
                                error=str(last_exec.get("error", "")),
                                rollback_applied=bool(last_exec.get("rollback_applied", False)),
                                attempts=attempts,
                            ),
                        )
            # Advance any newly READY read-only checks and propose tickets only for
            # newly READY dependent mutations (never pre-approve an entire DAG).
            while True:
                ready_list = coord.ready_tasks()
                if not ready_list:
                    break
                progressed_read = False
                for ready_rec in ready_list:
                    r_step = ready_rec.step
                    if r_step.tool == "human_approval":
                        coord.transition(r_step.step_id, TaskState.RUNNING)
                        coord.transition(r_step.step_id, TaskState.VERIFYING)
                        coord.transition(
                            r_step.step_id,
                            TaskState.COMPLETED,
                            result=TaskResult(
                                task_id=r_step.step_id,
                                status=TaskState.COMPLETED.value,
                                output={"placeholder": True},
                                verification_status="passed",
                                attempts=1,
                            ),
                        )
                        progressed_read = True
                        break
                    if r_step.tool in security.STATE_CHANGING_TOOLS:
                        proposal = self.orchestrator._propose_ticket_for_step(goal_hash, r_step)
                        r_ticket = proposal["ticket"]
                        ready_rec.ticket_id = r_ticket.ticket_id
                        coord.transition(r_step.step_id, TaskState.AWAITING_APPROVAL)
                        self._pending[r_ticket.ticket_id] = {
                            "goal_id": goal_id,
                            "goal_hash": goal_hash,
                            "goal_text": entry["goal_text"],
                            "tool": r_step.tool,
                            "params": dict(r_step.params),
                            "worker": self.orchestrator.writer.name,
                            "ticket": r_ticket,
                            "diff_preview": proposal["diff_preview"],
                            "step_id": r_step.step_id,
                        }
                        self._emit_ticket_proposal(r_ticket)
                        next_pending.append({
                            "ticket_id": r_ticket.ticket_id,
                            "step_id": r_step.step_id,
                            "risk": r_ticket.risk,
                            "tool": r_step.tool,
                            "description": r_step.description,
                            "diff_preview": proposal["diff_preview"],
                        })
                    else:
                        coord.transition(r_step.step_id, TaskState.RUNNING)
                        r_res = self.orchestrator.reader.execute_read(r_step.tool, r_step.params)
                        coord.transition(r_step.step_id, TaskState.VERIFYING)
                        ver = self.orchestrator.auditor.verify_step(r_step, r_res)
                        if ver.passed:
                            coord.transition(
                                r_step.step_id,
                                TaskState.COMPLETED,
                                result=TaskResult(
                                    task_id=r_step.step_id,
                                    status=TaskState.COMPLETED.value,
                                    output=r_res.get("data"),
                                    verification_status="passed",
                                    attempts=1,
                                ),
                            )
                        else:
                            coord.transition(
                                r_step.step_id,
                                TaskState.FAILED,
                                result=TaskResult(
                                    task_id=r_step.step_id,
                                    status=TaskState.FAILED.value,
                                    verification_status="failed",
                                    error_category="read_verification_failed",
                                    error=ver.reason,
                                    attempts=1,
                                ),
                            )
                        progressed_read = True
                        break
                if not progressed_read:
                    break
        raw_result = last_exec.get("result", last_exec.get("error", ""))
        hashable_result = (
            {k: v for k, v in raw_result.items() if k != "snapshot"}
            if isinstance(raw_result, dict)
            else raw_result
        )
        self._emit_frame(
            "exec_result",
            {
                "goal_id": goal_id,
                "step_id": step_id if isinstance(step_id, int) else 1,
                "worker": worker,
                "tool": tool,
                "status": "ok" if final_status == "done" else ("denied" if final_status == "denied" else ("rolled_back" if final_status == "rolled_back" else "error")),
                "output_hash": sha256_hex(hashable_result),
                "rollback_applied": bool(last_exec.get("rollback_applied", False)),
            },
        )
        self.memory.put("task_state", goal_id, final_status)
        self.memory.put("execution_history", goal_id, {"status": final_status, "attempts": attempts})
        self.memory.put("episodic", goal_id, {"goal": entry["goal_text"], "status": final_status, "attempts": attempts})
        out: Dict[str, Any] = {
            "goal_id": goal_id,
            "status": final_status,
            "attempts": attempts,
            "result": last_exec,
        }
        if next_pending:
            out["next_pending_tickets"] = next_pending
        if coord is not None:
            out["summary"] = coord.summary()
        if last_classification is not None:
            out["failure_classification"] = last_classification
        if last_decision is not None:
            out["recovery_decision"] = last_decision
        return out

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

    # ── User-controlled persistent workflow memory (P3.4) ────────────────────

    def suggest_workflows(self, goal_text: str, max_results: int = 3) -> List[Dict[str, Any]]:
        return [m.to_suggestion_dict() for m in self.workflows.retrieve_candidates(goal_text, max_results=max_results)]

    def save_workflow(
        self,
        goal_text: str,
        plan: Any,
        coord_summary: Dict[str, Any],
        *,
        verification_passed: bool,
        user_approved: bool,
        actor: str = "human",
    ) -> Dict[str, Any]:
        rec = self.workflows.save_workflow(
            goal_text,
            plan,
            coord_summary,
            verification_passed=verification_passed,
            user_approved=user_approved,
            actor=actor,
        )
        return rec.to_summary_dict()

    def list_workflows(self, include_disabled: bool = True, include_forgotten: bool = False) -> List[Dict[str, Any]]:
        return [
            wf.to_summary_dict()
            for wf in self.workflows.list_workflows(
                include_disabled=include_disabled,
                include_forgotten=include_forgotten,
            )
        ]

    def set_workflow_enabled(self, workflow_id: str, enabled: bool, actor: str = "human") -> bool:
        return self.workflows.set_enabled(workflow_id, enabled, actor=actor)

    def forget_workflow(self, workflow_id: str, reason: str = "user_requested", actor: str = "human") -> bool:
        return self.workflows.forget_workflow(workflow_id, reason=reason, actor=actor)

    def reuse_workflow(
        self,
        workflow_id: str,
        *,
        user_approved: bool,
        session_id: str = "cli",
        approver: Optional[Callable[[Any], bool]] = None,
        evaluator: Optional[Callable[[Dict[str, Any]], bool]] = None,
        max_retries: int = 1,
        actor: str = "human",
    ) -> Dict[str, Any]:
        """Revalidate and execute a saved workflow using fresh approval tickets."""
        plan = self.workflows.prepare_reuse(workflow_id, user_approved=user_approved, actor=actor)
        return self.orchestrator.coordinate_goal(
            goal_text=plan.command,
            session_id=session_id,
            approver=approver,
            evaluator=evaluator,
            max_retries=max_retries,
            plan=plan,
            memory=self.memory,
        )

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
