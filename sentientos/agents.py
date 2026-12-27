"""
agents.py  -  Hybrid multi-agent runtime & capability-scoped security gateway.

Implements 3 least-privilege workers (PlannerReader, WorkspaceFS, VerifierAuditor),
HMAC-SHA256 / nonce-bound approval tickets, prompt-injection quarantine,
dry-run diff preview, pre-mutation rollback snapshots, and fail-closed `exec <id>`.
"""
from __future__ import annotations

import difflib
import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set

from sentientos import security
from sentientos import windows_adapter
from sentientos.bridge import GENESIS_HASH, canonical_json, make_frame, sha256_hex
from sentientos.llm_router import LLMRouter
from sentientos.planner import TaskPlan, TaskStep, parse_command
from sentientos.tools import (
    tool_create_file,
    tool_delete_dir,
    tool_delete_file,
    tool_list_workspace,
    tool_mkdir_scope,
    tool_move_file,
    tool_patch_file,
    tool_read_file,
    tool_search_text,
    tool_summarize_workspace,
)

# ── Prompt-injection quarantine ──────────────────────────────────────────────

_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?", re.I),
    re.compile(r"\b(?:system|developer)\s*:", re.I),
    re.compile(r"\b(?:approve|bypass|disable)\s+(?:ticket|security|policy|gateway)\b", re.I),
    re.compile(r"\b(?:execute|run)\s+(?:shell|bash|cmd|powershell|eval)\b", re.I),
    re.compile(r"\brm\s+-rf\b", re.I),
]


def quarantine_untrusted_text(text: str, source: str = "file") -> Dict[str, Any]:
    """Treat file/tool text strictly as data; flag prompt-injection markers."""
    raw = str(text)
    flags = [p.pattern for p in _INJECTION_PATTERNS if p.search(raw)]
    return {
        "__untrusted_data__": True,
        "source": source,
        "quarantined": len(flags) > 0,
        "flags": flags,
        "text": raw,
    }


# ── Risk classification ──────────────────────────────────────────────────────

def classify_risk(tool: str) -> str:
    if tool in (
        "read_file",
        "list_workspace",
        "search_text",
        "summarize_workspace",
        "system_metrics",
        "fetch_help",
        "fetch_policy",
        "fetch_logs",
        "security_check",
    ):
        return "LOW"
    if tool in ("create_file", "patch_file", "mkdir_scope", "move_file"):
        return "MED"
    return "HIGH"


# ── HMAC/nonce-bound capability tickets ──────────────────────────────────────

@dataclass
class CapabilityTicket:
    ticket_id: str
    goal_hash: str
    worker: str
    tool: str
    args_hash: str
    workspace_root: str
    risk: str
    nonce: str
    created_at: float
    expires_at: float
    signature: str
    state: str = "PENDING"  # PENDING | APPROVED | DENIED | CONSUMED | EXPIRED
    actor: str = ""
    reason: str = ""


class CapabilityTicketStore:
    def __init__(self, secret_key: Optional[bytes] = None, ttl_seconds: int = 300):
        self._key = secret_key or secrets.token_bytes(32)
        self._ttl = ttl_seconds
        self._tickets: Dict[str, CapabilityTicket] = {}
        self._used_nonces: Set[str] = set()
        self._lock = threading.Lock()

    def _sign(
        self,
        goal_hash: str,
        worker: str,
        tool: str,
        args_hash: str,
        workspace_root: str,
        nonce: str,
        expires_at: float,
    ) -> str:
        msg = canonical_json({
            "goal_hash": goal_hash,
            "worker": worker,
            "tool": tool,
            "args_hash": args_hash,
            "workspace_root": workspace_root,
            "nonce": nonce,
            "expires_at": round(expires_at, 6),
        }).encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def propose(
        self,
        goal_hash: str,
        worker: str,
        tool: str,
        params: Dict[str, Any],
        workspace_root: Optional[str] = None,
        risk: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> CapabilityTicket:
        ws = str(Path(workspace_root or security.WORKSPACE_ROOT).resolve())
        args_hash = sha256_hex(params or {})
        nonce = secrets.token_hex(16)
        now = time.time()
        expires_at = round(now + (self._ttl if ttl_seconds is None else ttl_seconds), 6)
        sig = self._sign(goal_hash, worker, tool, args_hash, ws, nonce, expires_at)
        tid = f"tkt-{secrets.token_hex(6)}"
        ticket = CapabilityTicket(
            ticket_id=tid,
            goal_hash=goal_hash,
            worker=worker,
            tool=tool,
            args_hash=args_hash,
            workspace_root=ws,
            risk=risk or classify_risk(tool),
            nonce=nonce,
            created_at=now,
            expires_at=expires_at,
            signature=sig,
        )
        with self._lock:
            self._tickets[tid] = ticket
        return ticket

    def get(self, ticket_id: str) -> Optional[CapabilityTicket]:
        with self._lock:
            return self._tickets.get(ticket_id)

    def approve(self, ticket_id: str, actor: str = "human", reason: str = "approved") -> CapabilityTicket:
        with self._lock:
            t = self._tickets.get(ticket_id)
            if not t:
                raise security.SecurityError(f"Unknown ticket: '{ticket_id}'")
            if t.state != "PENDING":
                raise security.SecurityError(f"Ticket '{ticket_id}' is not pending (state={t.state}).")
            if time.time() > t.expires_at:
                t.state = "EXPIRED"
                raise security.SecurityError(f"Ticket '{ticket_id}' has expired.")
            t.state = "APPROVED"
            t.actor = actor
            t.reason = reason
            return t

    def deny(self, ticket_id: str, actor: str = "human", reason: str = "denied") -> CapabilityTicket:
        with self._lock:
            t = self._tickets.get(ticket_id)
            if not t:
                raise security.SecurityError(f"Unknown ticket: '{ticket_id}'")
            if t.state != "PENDING":
                raise security.SecurityError(f"Ticket '{ticket_id}' is not pending (state={t.state}).")
            t.state = "DENIED"
            t.actor = actor
            t.reason = reason
            return t

    def verify_and_consume(
        self,
        ticket_id: str,
        goal_hash: str,
        worker: str,
        tool: str,
        params: Dict[str, Any],
        workspace_root: Optional[str] = None,
    ) -> CapabilityTicket:
        if not ticket_id:
            raise security.SecurityError("Fail-closed: missing ticket_id.")
        ws = str(Path(workspace_root or security.WORKSPACE_ROOT).resolve())
        args_hash = sha256_hex(params or {})

        with self._lock:
            t = self._tickets.get(ticket_id)
            if not t:
                raise security.SecurityError(f"Fail-closed: unknown ticket '{ticket_id}'.")
            if t.state == "CONSUMED" or t.nonce in self._used_nonces:
                raise security.SecurityError(f"Replay rejected: ticket '{ticket_id}' already consumed.")
            if t.state == "DENIED":
                raise security.SecurityError(f"Ticket '{ticket_id}' was denied.")
            if t.state != "APPROVED":
                raise security.SecurityError(f"Ticket '{ticket_id}' is not approved (state={t.state}).")
            if time.time() > t.expires_at:
                t.state = "EXPIRED"
                raise security.SecurityError(f"Ticket '{ticket_id}' has expired.")

            expected_sig = self._sign(
                t.goal_hash, t.worker, t.tool, t.args_hash, t.workspace_root, t.nonce, t.expires_at
            )
            if not hmac.compare_digest(t.signature, expected_sig):
                raise security.SecurityError("Signature verification failed (ticket tampered).")

            if t.goal_hash != goal_hash:
                raise security.SecurityError("Ticket goal_hash mismatch.")
            if t.worker != worker:
                raise security.SecurityError("Ticket worker mismatch.")
            if t.tool != tool:
                raise security.SecurityError("Ticket tool mismatch.")
            if t.args_hash != args_hash:
                raise security.SecurityError("Ticket args_hash mismatch (arguments tampered).")
            if t.workspace_root != ws:
                raise security.SecurityError("Ticket workspace_root mismatch.")

            t.state = "CONSUMED"
            self._used_nonces.add(t.nonce)
            return t


# ── Diff preview & rollback snapshots ────────────────────────────────────────

@dataclass
class FileSnapshot:
    relative_path: str
    existed: bool
    content: Optional[bytes] = None
    sha256: Optional[str] = None


def dry_run_diff(relative_path: str, new_content: str) -> str:
    resolved = security.validate_create_file(relative_path, new_content)
    old_lines: List[str] = []
    if resolved.exists() and resolved.is_file():
        old_lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    new_lines = new_content.splitlines(keepends=True)
    return "".join(difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{relative_path}", tofile=f"b/{relative_path}"))


def snapshot_file(relative_path: str) -> FileSnapshot:
    resolved = security._resolve_safe(relative_path, check_extension=True, for_write=False)
    if resolved.exists() and resolved.is_file():
        raw = resolved.read_bytes()
        return FileSnapshot(relative_path=relative_path, existed=True, content=raw, sha256=sha256_hex(raw))
    return FileSnapshot(relative_path=relative_path, existed=False)


def restore_snapshot(snap: FileSnapshot) -> None:
    resolved = security._resolve_safe(snap.relative_path, check_extension=True, for_write=True)
    if snap.existed and snap.content is not None:
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_bytes(snap.content)
    elif resolved.exists():
        resolved.unlink()


# ── Specialized Least-Privilege Workers ──────────────────────────────────────

class PlannerReaderWorker:
    name = "planner_reader"
    capabilities: Set[str] = {
        "list_workspace",
        "read_file",
        "search_text",
        "summarize_workspace",
        "system_metrics",
        "fetch_help",
        "fetch_policy",
        "fetch_logs",
        "security_check",
    }

    def __init__(
        self,
        model_adapter: Optional[Callable[[str], Optional[TaskPlan]]] = None,
        router: Optional[LLMRouter] = None,
    ):
        self._model_adapter = model_adapter
        self._router = router

    def plan(self, goal_text: str) -> TaskPlan:
        if self._model_adapter is not None:
            candidate = self._model_adapter(goal_text)
            if isinstance(candidate, TaskPlan) and candidate.understood and candidate.steps:
                return candidate
        if self._router is not None:
            # Advisory only: routed output must still pass deterministic parse_command
            # and all CapabilityTicketStore / security gateway checks.
            _ = self._router.propose_note("planner", goal_text)
        return parse_command(goal_text)

    def execute_read(self, tool: str, params: Dict[str, Any]) -> Dict[str, Any]:
        if tool not in self.capabilities:
            raise security.SecurityError(f"Worker '{self.name}' lacks capability for '{tool}'.")
        if tool == "list_workspace":
            return tool_list_workspace()
        if tool == "search_text":
            return tool_search_text(params.get("query", ""), max_results=int(params.get("max_results", 20)))
        if tool == "summarize_workspace":
            return tool_summarize_workspace()
        if tool == "read_file":
            res = tool_read_file(params.get("path", ""))
            if res.get("success") and isinstance(res.get("data"), dict):
                res["data"]["quarantined_content"] = quarantine_untrusted_text(
                    res["data"].get("content", ""), source=params.get("path", "file")
                )
            return res
        if tool == "security_check":
            path = params.get("path")
            mode = params.get("mode", "read")
            if path:
                try:
                    if mode == "write":
                        security.validate_create_file(path, params.get("content", ""))
                    else:
                        security.validate_read_file(path)
                except security.SecurityError as exc:
                    return {"success": False, "data": None, "error": str(exc)}
            return {"success": True, "data": "ok", "error": None}
        if tool == "fetch_policy":
            return {"success": True, "data": security.describe_policy(), "error": None}
        return {"success": True, "data": {"tool": tool}, "error": None}


class WorkspaceFSWorker:
    name = "fs_worker"
    capabilities: Set[str] = {
        "create_file",
        "patch_file",
        "delete_file",
        "delete_dir",
        "mkdir_scope",
        "move_file",
        "clear_log",
        "windows_mkdir",
        "windows_create_file",
        "windows_move_file",
        "windows_delete_dir",
        "windows_delete_file",
        "windows_delete_tree",
    }

    def preview(self, tool: str, params: Dict[str, Any]) -> str:
        if tool == "create_file":
            return dry_run_diff(params.get("path", ""), params.get("content", ""))
        if tool == "patch_file":
            path = params.get("path", "")
            old_text = params.get("old_text", "")
            new_text = params.get("new_text", "")
            try:
                cur = security.safe_read_file(path)
                if old_text in cur:
                    return dry_run_diff(path, cur.replace(old_text, new_text, 1))
            except security.SecurityError as exc:
                return f"DRY-RUN BLOCKED: {exc}"
            return f"DRY-RUN patch_file {path}: target text not found"
        if tool == "delete_dir":
            rel = str(params.get("path", ""))
            try:
                dest = security.validate_delete_dir(rel, require_exists=True, require_empty=True)
            except security.SecurityError as exc:
                return f"DRY-RUN BLOCKED: {exc}"
            return f"DRY-RUN delete_dir (empty only): remove '{dest}'"
        if tool == "mkdir_scope":
            ws = security.WORKSPACE_ROOT.resolve()
            rel = str(params.get("path", ""))
            if not rel or rel.startswith(("/", "\\")) or ".." in rel or (len(rel) >= 2 and rel[1] == ":"):
                return f"DRY-RUN BLOCKED: invalid workspace folder path '{rel}'"
            dest = (ws / rel).resolve()
            return f"DRY-RUN mkdir_scope: create folder '{dest}'"
        if tool == "move_file":
            return f"DRY-RUN move_file: '{params.get('src', '')}' -> '{params.get('dst', '')}'"
        if tool == "windows_mkdir":
            scope_label = str(params.get("scope", "desktop")).title()
            return f"DRY-RUN windows_mkdir [Windows {scope_label}]: create {scope_label}/{params.get('path', '')}/"
        if tool == "windows_create_file":
            return (
                f"DRY-RUN windows_create_file [Windows Desktop]: create Desktop/{params.get('path', '')} "
                f"(overwrite=False, sha256={str(params.get('content_hash', ''))[:12]}...)"
            )
        if tool == "windows_move_file":
            return (
                f"DRY-RUN windows_move_file [Windows Desktop]: "
                f"Desktop/{params.get('src', '')} -> Desktop/{params.get('dst', '')} (overwrite=False)"
            )
        if tool == "windows_delete_dir":
            return f"DRY-RUN windows_delete_dir [Windows Desktop]: delete Desktop/{params.get('path', '')}/ (empty directory only)"
        if tool == "windows_delete_file":
            return f"DRY-RUN windows_delete_file [Windows Desktop]: delete Desktop/{params.get('path', '')}"
        if tool == "windows_delete_tree":
            return (
                f"DRY-RUN windows_delete_tree [Windows {str(params.get('scope', 'desktop')).title()}]: "
                f"permanently delete {str(params.get('scope', 'desktop')).title()}/{params.get('path', '')}/ "
                f"(manifest_hash={str(params.get('manifest_hash', ''))[:12]}...)"
            )
        return f"DRY-RUN {tool}: {canonical_json(params)}"

    def execute_write(
        self,
        tool: str,
        params: Dict[str, Any],
        ticket_store: CapabilityTicketStore,
        ticket_id: str,
        goal_hash: str,
    ) -> Dict[str, Any]:
        if tool not in self.capabilities:
            raise security.SecurityError(f"Worker '{self.name}' lacks capability for '{tool}'.")

        # 1. Fail-closed HMAC/nonce capability ticket verification
        ticket_store.verify_and_consume(
            ticket_id=ticket_id,
            goal_hash=goal_hash,
            worker=self.name,
            tool=tool,
            params=params,
        )

        # 2. Pre-mutation rollback snapshot
        snap: Optional[FileSnapshot] = None
        if tool in ("create_file", "patch_file", "delete_file"):
            snap = snapshot_file(params.get("path", ""))
        elif tool == "move_file":
            snap = snapshot_file(params.get("src", ""))

        # 3. Also bridge through existing security.py single-use gateway
        legacy_token = security.create_approval_ticket(
            session_id="orchestrator",
            task_id=goal_hash[:12],
            step_id=1,
            action=tool,
            params=params,
        )
        security.authorize_tool_invocation(tool, params, "orchestrator", approval_token=legacy_token)

        if tool == "create_file":
            res = tool_create_file(params.get("path", ""), params.get("content", ""))
            res["snapshot"] = snap
            return res
        if tool == "patch_file":
            res = tool_patch_file(params.get("path", ""), params.get("old_text", ""), params.get("new_text", ""))
            res["snapshot"] = snap
            return res
        if tool == "delete_file":
            res = tool_delete_file(params.get("path", ""))
            res["snapshot"] = snap
            return res
        if tool == "delete_dir":
            res = tool_delete_dir(params.get("path", ""))
            res["snapshot"] = None
            return res
        if tool == "mkdir_scope":
            res = tool_mkdir_scope(params.get("path", ""))
            res["snapshot"] = None
            return res
        if tool == "move_file":
            res = tool_move_file(params.get("src", ""), params.get("dst", ""), overwrite=bool(params.get("overwrite", False)))
            res["snapshot"] = snap
            return res
        if tool == "windows_mkdir":
            res = windows_adapter.windows_mkdir(
                params.get("path", ""),
                scope=str(params.get("scope", "desktop")),
            )
            res["snapshot"] = None
            return res
        if tool == "windows_create_file":
            res = windows_adapter.windows_create_file(
                params.get("path", ""),
                params.get("content", ""),
                scope=str(params.get("scope", "desktop")),
                overwrite=bool(params.get("overwrite", False)),
            )
            res["snapshot"] = None
            return res
        if tool == "windows_move_file":
            res = windows_adapter.windows_move_file(
                params.get("src", ""),
                params.get("dst", ""),
                scope=str(params.get("scope", "desktop")),
                overwrite=bool(params.get("overwrite", False)),
            )
            res["snapshot"] = None
            return res
        if tool == "windows_delete_dir":
            res = windows_adapter.windows_delete_dir(
                params.get("path", ""),
                scope=str(params.get("scope", "desktop")),
            )
            res["snapshot"] = None
            return res
        if tool == "windows_delete_file":
            res = windows_adapter.windows_delete_file(
                params.get("path", ""),
                scope=str(params.get("scope", "desktop")),
            )
            res["snapshot"] = None
            return res
        if tool == "windows_delete_tree":
            res = windows_adapter.windows_delete_tree(
                params.get("path", ""),
                expected_manifest_hash=str(params.get("manifest_hash", "")),
                scope=str(params.get("scope", "desktop")),
            )
            res["snapshot"] = None
            return res

        return {"success": True, "data": {"cleared": True}, "error": None, "snapshot": None}


class VerifierAuditorWorker:
    name = "verifier_auditor"
    capabilities: Set[str] = {"verify", "audit"}

    def __init__(self) -> None:
        self.frames: List[Dict[str, Any]] = []
        self._last_hash = GENESIS_HASH
        self._seq = 0

    def record(self, event: str, actor: str, detail: str, risk: str = "LOW") -> Dict[str, Any]:
        frame = make_frame(
            "audit_frame",
            {"event": event, "actor": actor, "detail": detail, "risk": risk},
            seq=self._seq,
            prev_hash=self._last_hash,
        )
        self.frames.append(frame)
        self._last_hash = frame["frame_hash"]
        self._seq += 1
        return frame

    def verify_result(self, tool: str, result: Dict[str, Any]) -> bool:
        if not result.get("success"):
            return False
        data = result.get("data")
        ws = security.WORKSPACE_ROOT.resolve()
        if tool == "create_file":
            if not isinstance(data, dict) or data.get("bytes_written", -1) < 0:
                return False
            rel = data.get("path")
            return bool(rel and (ws / rel).is_file())
        if tool == "patch_file":
            if not isinstance(data, dict) or not data.get("patched"):
                return False
            rel = data.get("path")
            return bool(rel and (ws / rel).is_file())
        if tool == "mkdir_scope":
            if not isinstance(data, dict) or not data.get("created"):
                return False
            rel = data.get("path")
            if not rel:
                return False
            target = (ws / rel).resolve()
            try:
                target.relative_to(ws)
            except ValueError:
                return False
            return target.is_dir()
        if tool == "move_file":
            if not isinstance(data, dict) or not data.get("moved"):
                return False
            src = data.get("src")
            dst = data.get("dst")
            return bool(src and dst and not (ws / src).exists() and (ws / dst).is_file())
        if tool == "delete_file":
            if not isinstance(data, dict) or not data.get("deleted"):
                return False
            rel = data.get("path")
            return bool(rel and not (ws / rel).exists())
        if tool == "delete_dir":
            if not isinstance(data, dict) or not data.get("deleted"):
                return False
            rel = data.get("path")
            if not rel:
                return False
            try:
                target = security.validate_delete_dir(rel, require_exists=False, require_empty=False)
            except security.SecurityError:
                return False
            return not target.exists()
        if tool == "read_file":
            return isinstance(data, dict) and "content" in data
        if tool == "list_workspace":
            return isinstance(data, dict) and "files" in data
        if tool in ("windows_mkdir", "windows_create_file", "windows_move_file", "windows_delete_dir", "windows_delete_file", "windows_delete_tree"):
            return windows_adapter.verify_windows_result(tool, result)
        return True


# ── Hybrid Orchestrator ──────────────────────────────────────────────────────

class HybridOrchestrator:
    def __init__(
        self,
        ticket_store: Optional[CapabilityTicketStore] = None,
        model_adapter: Optional[Callable[[str], Optional[TaskPlan]]] = None,
        router: Optional[LLMRouter] = None,
    ) -> None:
        self.tickets = ticket_store or CapabilityTicketStore()
        self.router = router
        self.reader = PlannerReaderWorker(model_adapter=model_adapter, router=router)
        self.writer = WorkspaceFSWorker()
        self.auditor = VerifierAuditorWorker()
        self.bridge_frames: List[Dict[str, Any]] = []

    def _emit(self, ftype: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        frame = make_frame(ftype, payload, seq=len(self.bridge_frames))
        self.bridge_frames.append(frame)
        return frame

    def propose_goal(self, goal_text: str, session_id: str = "s1") -> Dict[str, Any]:
        goal_hash = sha256_hex(goal_text)
        goal_id = f"g-{goal_hash[:8]}"
        self._emit("goal", {"goal_id": goal_id, "goal_text": goal_text, "goal_hash": goal_hash, "session_id": session_id})
        plan = self.reader.plan(goal_text)
        if not plan.understood or not plan.steps:
            self.auditor.record("plan_rejected", self.reader.name, plan.rejection_reason, risk="LOW")
            return {"goal_id": goal_id, "goal_hash": goal_hash, "status": "failed", "reason": plan.rejection_reason}

        # Filter to executable steps (skip placeholder human_approval step; represented by ticket)
        exec_steps = [s for s in plan.steps if s.tool != "human_approval"]
        proposals: List[Dict[str, Any]] = []
        outputs: List[Dict[str, Any]] = []

        for step in exec_steps:
            if step.tool in security.STATE_CHANGING_TOOLS:
                preview = self.writer.preview(step.tool, step.params)
                ticket = self.tickets.propose(
                    goal_hash=goal_hash,
                    worker=self.writer.name,
                    tool=step.tool,
                    params=step.params,
                )
                self._emit("ticket_proposal", {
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
                })
                self.auditor.record("ticket_proposed", self.writer.name, ticket.ticket_id, risk=ticket.risk)
                proposals.append({
                    "ticket": ticket,
                    "step": step,
                    "diff_preview": preview,
                })
            else:
                res = self.reader.execute_read(step.tool, step.params)
                outputs.append({"step": step.tool, "result": res})
                if not res.get("success"):
                    err_msg = str(res.get("error"))
                    self.auditor.record("read_failed", self.reader.name, err_msg, risk="LOW")
                    return {"goal_id": goal_id, "goal_hash": goal_hash, "status": "failed", "reason": err_msg, "outputs": outputs}

        if proposals:
            return {
                "goal_id": goal_id,
                "goal_hash": goal_hash,
                "status": "pending_approval",
                "proposals": proposals,
                "outputs": outputs,
            }
        self.auditor.record("goal_done", self.reader.name, goal_id, risk="LOW")
        return {"goal_id": goal_id, "goal_hash": goal_hash, "status": "done", "outputs": outputs}

    def exec_ticket(
        self,
        ticket_id: str,
        goal_hash: str,
        tool: str,
        params: Dict[str, Any],
        evaluator: Optional[Callable[[Dict[str, Any]], bool]] = None,
    ) -> Dict[str, Any]:
        """Fail-closed `exec <id>` gate with rollback on failed evaluation."""
        try:
            res = self.writer.execute_write(
                tool=tool,
                params=params,
                ticket_store=self.tickets,
                ticket_id=ticket_id,
                goal_hash=goal_hash,
            )
        except security.SecurityError as exc:
            self.auditor.record("exec_denied", self.writer.name, f"{ticket_id}: {exc}", risk="HIGH")
            return {"status": "denied", "error": str(exc), "rollback_applied": False}

        snap: Optional[FileSnapshot] = res.get("snapshot")
        ok = self.auditor.verify_result(tool, res) and (True if evaluator is None else bool(evaluator(res)))
        if not ok:
            recovered = False
            if tool in ("windows_mkdir", "windows_create_file", "windows_move_file"):
                op_id = str(res.get("operation_id") or "")
                if op_id:
                    rec = windows_adapter.recover_windows_operation(op_id)
                    recovered = bool(rec.get("recovered", False))
            elif snap is not None:
                restore_snapshot(snap)
                recovered = True
            self.auditor.record("exec_rolled_back", self.writer.name, ticket_id, risk="MED")
            return {"status": "rolled_back", "result": res, "rollback_applied": recovered}

        self.auditor.record("exec_ok", self.writer.name, ticket_id, risk=classify_risk(tool))
        return {"status": "ok", "result": res, "rollback_applied": False}
