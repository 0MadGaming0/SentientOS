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
from sentientos.coordinator import (
    DependencyCoordinator,
    TaskRecord,
    TaskResult,
    TaskState,
    VerificationResult,
    to_bridge_step_status,
)
from sentientos.llm_router import LLMRouter
from sentientos.recovery import (
    FailureCategory,
    classify_failure,
    evaluate_retry_policy,
    plan_compensations,
    record_recovery_memory,
    sanitize_error_text,
    validate_snapshot_for_target,
    verify_restored_snapshot,
)
from sentientos.planner import (
    PlanValidationError,
    TaskPlan,
    TaskStep,
    build_planning_prompt,
    parse_command,
    parse_llm_plan_response,
    validate_plan,
)
from sentientos.tools import (
    tool_create_file,
    tool_delete_dir,
    tool_delete_dir_recursive,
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
                if not validate_plan(candidate):
                    return candidate

        if self._router is not None:
            # Advisory only: LLM JSON output is untrusted and must pass strict
            # schema, DAG, allowlist, worker, and scope validation before use.
            res = self._router.complete(
                "planner",
                build_planning_prompt(goal_text),
                fallback=None,
            )
            if not res.get("used_fallback") and str(res.get("text", "")).strip():
                try:
                    return parse_llm_plan_response(str(res["text"]), goal_text)
                except PlanValidationError:
                    pass

        fallback_plan = parse_command(goal_text)
        if fallback_plan.understood and fallback_plan.steps:
            errors = validate_plan(fallback_plan)
            if errors:
                return TaskPlan(
                    command=fallback_plan.command,
                    steps=[],
                    understood=False,
                    rejection_reason="Plan validation failed: " + "; ".join(errors),
                    source="deterministic",
                )
        return fallback_plan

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
        "delete_dir_recursive",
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
        if tool == "delete_dir_recursive":
            rel = str(params.get("path", ""))
            try:
                manifest = security.validate_delete_dir_recursive(rel, require_exists=True)
            except security.SecurityError as exc:
                return f"DRY-RUN BLOCKED: {exc}"
            lines = [
                f"DRY-RUN delete_dir_recursive: remove '{manifest['resolved']}' "
                f"(entries={manifest['total_entries']}, manifest_hash={manifest['manifest_hash'][:12]}...)"
            ]
            for d in manifest["dirs"][:20]:
                lines.append(f"  [dir]  {d}/")
            for f in manifest["files"][:20]:
                lines.append(f"  [file] {f}")
            return "\n".join(lines)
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
        if tool == "delete_dir_recursive":
            res = tool_delete_dir_recursive(
                params.get("path", ""),
                expected_manifest_hash=str(params.get("manifest_hash", "")),
            )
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
        if tool == "delete_dir_recursive":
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

    def verify_step(self, step: TaskStep, result: Dict[str, Any]) -> VerificationResult:
        """Independently inspect actual state and return a structured VerificationResult."""
        if not isinstance(result, dict):
            return VerificationResult(passed=False, reason="Result must be a dict.", inspected=False)
        if not result.get("success"):
            return VerificationResult(
                passed=False,
                reason=str(result.get("error") or f"Tool '{step.tool}' reported failure."),
                inspected=False,
            )
        passed = self.verify_result(step.tool, result)
        if not passed:
            return VerificationResult(
                passed=False,
                reason=f"Independent state inspection failed for '{step.tool}'.",
                inspected=True,
            )
        return VerificationResult(
            passed=True,
            reason=f"Independent verification passed for '{step.tool}'.",
            inspected=True,
        )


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

    def emit_plan_step(self, goal_id: str, record: TaskRecord) -> Dict[str, Any]:
        """Emit a schema-validated bridge plan_step frame for a coordinator task event."""
        step = record.step
        worker = step.worker or (
            self.writer.name if step.tool in security.STATE_CHANGING_TOOLS else self.reader.name
        )
        frame = self._emit(
            "plan_step",
            {
                "goal_id": goal_id,
                "step_id": step.step_id,
                "worker": worker,
                "tool": step.tool,
                "args_hash": sha256_hex(step.params or {}),
                "risk": classify_risk(step.tool),
                "status": to_bridge_step_status(record.state),
            },
        )
        self.auditor.record(
            "plan_step",
            worker,
            f"{goal_id}#s{step.step_id}:{record.state.value} deps={record.depends_on}",
            risk=classify_risk(step.tool),
        )
        return frame

    def create_coordinator(
        self,
        goal_text: str,
        plan: Optional[TaskPlan] = None,
        session_id: str = "s1",
    ) -> tuple[str, str, Optional[TaskPlan], Optional[DependencyCoordinator], str]:
        """Validate a plan and construct a DependencyCoordinator bound to this orchestrator."""
        goal_hash = sha256_hex(goal_text)
        goal_id = f"g-{goal_hash[:8]}"
        self._emit("goal", {"goal_id": goal_id, "goal_text": goal_text, "goal_hash": goal_hash, "session_id": session_id})

        resolved_plan = plan if plan is not None else self.reader.plan(goal_text)
        if not resolved_plan.understood or not resolved_plan.steps:
            self.auditor.record("plan_rejected", self.reader.name, resolved_plan.rejection_reason, risk="LOW")
            return goal_id, goal_hash, resolved_plan, None, resolved_plan.rejection_reason

        validation_errors = validate_plan(resolved_plan)
        if validation_errors:
            reason = "Plan validation failed: " + "; ".join(validation_errors)
            self.auditor.record("plan_rejected", self.reader.name, reason, risk="MED")
            return goal_id, goal_hash, resolved_plan, None, reason

        coord = DependencyCoordinator(
            plan=resolved_plan,
            goal_id=goal_id,
            goal_hash=goal_hash,
            emit_step_fn=self.emit_plan_step,
        )
        return goal_id, goal_hash, resolved_plan, coord, ""

    def _propose_ticket_for_step(self, goal_hash: str, step: TaskStep) -> Dict[str, Any]:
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
        return {"ticket": ticket, "step": step, "diff_preview": preview}

    def _check_already_succeeded(self, tool: str, params: Dict[str, Any]) -> bool:
        """Best-effort independent state inspection before retrying a mutation."""
        if tool == "create_file":
            rel = str(params.get("path", ""))
            content = str(params.get("content", ""))
            try:
                resolved = security.validate_read_file(rel)
                return resolved.read_text(encoding="utf-8", errors="replace") == content
            except security.SecurityError:
                return False
        if tool == "mkdir_scope":
            rel = str(params.get("path", ""))
            if not rel or rel.startswith(("/", "\\")) or ".." in rel.split("/"):
                return False
            return (security.WORKSPACE_ROOT.resolve() / rel).is_dir()
        if tool == "delete_file":
            rel = str(params.get("path", ""))
            if not rel or rel.startswith(("/", "\\")) or ".." in rel.split("/"):
                return False
            return not (security.WORKSPACE_ROOT.resolve() / rel).exists()
        if tool == "delete_dir":
            rel = str(params.get("path", ""))
            if not rel or rel.startswith(("/", "\\")) or ".." in rel.split("/"):
                return False
            return not (security.WORKSPACE_ROOT.resolve() / rel).exists()
        return False

    def coordinate_goal(
        self,
        goal_text: str,
        session_id: str = "s1",
        approver: Optional[Callable[[Any], bool]] = None,
        evaluator: Optional[Callable[[Dict[str, Any]], bool]] = None,
        max_retries: int = 1,
        plan: Optional[TaskPlan] = None,
        memory: Optional[Any] = None,
        replanner: Optional[Callable[[Dict[str, Any]], Optional[TaskPlan]]] = None,
        max_replans: int = 1,
    ) -> Dict[str, Any]:
        """
        Execute a validated DAG sequentially in topological order with
        classified failure recovery and bounded autonomous replanning.

        - Interactive mode (approver=None): runs READY read-only tasks, proposes
          tickets only for currently READY state-changing tasks, and pauses.
        - Batch mode (approver provided): approves/denies each READY mutation
          individually, never retries denials, and never spoofs actor='human' on retries.
        """
        goal_id, goal_hash, resolved_plan, coord, err = self.create_coordinator(
            goal_text=goal_text, plan=plan, session_id=session_id
        )
        if coord is None:
            return {"goal_id": goal_id, "goal_hash": goal_hash, "status": "failed", "reason": err}

        trace: List[str] = ["ALLOCATE"]
        outputs: List[Dict[str, Any]] = []
        proposals: List[Dict[str, Any]] = []
        step_results: List[Dict[str, Any]] = []
        total_attempts = 0
        last_exec: Dict[str, Any] = {}
        last_classification: Optional[Dict[str, Any]] = None
        last_decision: Optional[Dict[str, Any]] = None
        first_denied_ticket_id = ""
        replan_attempts = 0

        # Skip placeholder human_approval step cleanly by auto-completing it once dependencies are ready
        while True:
            rec = coord.next_ready()
            if rec is None:
                break
            step = rec.step

            if step.tool == "human_approval":
                coord.transition(step.step_id, TaskState.RUNNING)
                coord.transition(step.step_id, TaskState.VERIFYING)
                coord.transition(
                    step.step_id,
                    TaskState.COMPLETED,
                    result=TaskResult(
                        task_id=step.step_id,
                        status=TaskState.COMPLETED.value,
                        output={"placeholder": True},
                        verification_status="passed",
                        attempts=1,
                    ),
                )
                continue

            if step.tool in security.STATE_CHANGING_TOOLS:
                if "SECURE" not in trace:
                    trace.append("SECURE")
                proposal = self._propose_ticket_for_step(goal_hash, step)
                ticket = proposal["ticket"]
                rec.ticket_id = ticket.ticket_id
                coord.transition(step.step_id, TaskState.AWAITING_APPROVAL)

                if approver is None:
                    proposals.append(proposal)
                    continue

                if not bool(approver(ticket)):
                    self.tickets.deny(ticket.ticket_id, actor="policy", reason="not_approved")
                    self.auditor.record("ticket_denied", "policy", ticket.ticket_id, risk=ticket.risk)
                    cls = classify_failure(
                        step.step_id,
                        "denied",
                        error="Approval denied.",
                        tool=step.tool,
                        error_category="approval_denied",
                    )
                    last_classification = cls.to_dict()
                    coord.transition(
                        step.step_id,
                        TaskState.DENIED,
                        result=TaskResult(
                            task_id=step.step_id,
                            status=TaskState.DENIED.value,
                            verification_status="skipped",
                            error_category=cls.category.value,
                            error="Approval denied.",
                            attempts=0,
                        ),
                    )
                    if not first_denied_ticket_id:
                        first_denied_ticket_id = ticket.ticket_id
                    step_results.append({
                        "step_id": step.step_id,
                        "tool": step.tool,
                        "exec": {"status": "denied", "error": "Approval denied.", "rollback_applied": False},
                    })
                    continue

                self.tickets.approve(ticket.ticket_id, actor="human", reason="approved")
                attempts = 0
                while True:
                    attempts += 1
                    total_attempts += 1
                    trace.append("EXECUTE")
                    if attempts == 1:
                        coord.transition(step.step_id, TaskState.RUNNING)
                        tid = ticket.ticket_id
                    else:
                        coord.requeue_for_retry(step.step_id, reason=f"bounded-retry-{attempts}")
                        coord.transition(step.step_id, TaskState.AWAITING_APPROVAL)
                        retry_t = self.tickets.propose(goal_hash, self.writer.name, step.tool, step.params)
                        self.tickets.approve(retry_t.ticket_id, actor="policy", reason=f"bounded-retry-{attempts}")
                        rec.ticket_id = retry_t.ticket_id
                        coord.transition(step.step_id, TaskState.RUNNING)
                        tid = retry_t.ticket_id

                    last_exec = self.exec_ticket(
                        ticket_id=tid,
                        goal_hash=goal_hash,
                        tool=step.tool,
                        params=step.params,
                        evaluator=evaluator,
                    )
                    trace.extend(["OBSERVE", "EVALUATE"])
                    if last_exec["status"] == "denied":
                        cls = classify_failure(
                            step.step_id,
                            "denied",
                            error=str(last_exec.get("error", "")),
                            tool=step.tool,
                            error_category="security_denied",
                        )
                        last_classification = cls.to_dict()
                        coord.transition(
                            step.step_id,
                            TaskState.DENIED,
                            result=TaskResult(
                                task_id=step.step_id,
                                status=TaskState.DENIED.value,
                                verification_status="skipped",
                                error_category=cls.category.value,
                                error=str(last_exec.get("error", "")),
                                attempts=attempts,
                            ),
                        )
                        break

                    coord.transition(step.step_id, TaskState.VERIFYING)
                    if last_exec["status"] == "ok":
                        op_id = ""
                        if isinstance(last_exec.get("result"), dict):
                            op_id = str(last_exec["result"].get("operation_id") or "")
                        coord.transition(
                            step.step_id,
                            TaskState.COMPLETED,
                            result=TaskResult(
                                task_id=step.step_id,
                                status=TaskState.COMPLETED.value,
                                output=last_exec.get("result", {}).get("data") if isinstance(last_exec.get("result"), dict) else None,
                                verification_status="passed",
                                operation_id=op_id,
                                attempts=attempts,
                            ),
                        )
                        break

                    trace.append("RECOVER")
                    err_msg = str(
                        last_exec.get("error")
                        or (last_exec.get("result", {}).get("error") if isinstance(last_exec.get("result"), dict) else "")
                    )
                    rb_applied = bool(last_exec.get("rollback_applied", False))
                    rb_verified = bool(last_exec.get("rollback_verified", rb_applied))
                    cls = classify_failure(
                        step.step_id,
                        str(last_exec.get("status", "failed")),
                        error=err_msg,
                        rollback_applied=rb_applied,
                        verification_status="failed",
                        tool=step.tool,
                    )
                    already_ok = False
                    if cls.category in (FailureCategory.TRANSIENT_IO, FailureCategory.VERIFICATION_FAILED) and not rb_applied:
                        already_ok = self._check_already_succeeded(step.tool, step.params)
                    decision = evaluate_retry_policy(
                        cls,
                        idempotent=step.idempotent,
                        attempts=attempts,
                        max_retries=max_retries,
                        already_succeeded=already_ok,
                        recovery_verified=rb_verified,
                        is_mutation=True,
                    )
                    last_classification = cls.to_dict()
                    last_decision = decision.to_dict()
                    record_recovery_memory(
                        memory,
                        key=f"{goal_id}:{step.step_id}:{attempts}",
                        classification=cls,
                        decision=decision,
                        attempts=attempts,
                        recovery_succeeded=rb_verified,
                        verification_status="passed" if rb_verified else "failed",
                    )

                    if decision.retry:
                        self.auditor.record(
                            "step_retry_scheduled",
                            self.writer.name,
                            f"{goal_id}#s{step.step_id}:attempt={attempts}:{cls.category.value}",
                            risk=classify_risk(step.tool),
                        )
                        continue

                    coord.transition(
                        step.step_id,
                        TaskState.FAILED,
                        result=TaskResult(
                            task_id=step.step_id,
                            status=TaskState.FAILED.value,
                            verification_status="failed",
                            error_category=cls.category.value,
                            error=sanitize_error_text(err_msg),
                            rollback_applied=rb_applied,
                            attempts=attempts,
                        ),
                    )
                    break

                step_results.append({"step_id": step.step_id, "tool": step.tool, "exec": last_exec})
            else:
                # Read-only step
                coord.transition(step.step_id, TaskState.RUNNING)
                res = self.reader.execute_read(step.tool, step.params)
                outputs.append({"step": step.tool, "result": res})
                coord.transition(step.step_id, TaskState.VERIFYING)
                ver = self.auditor.verify_step(step, res)
                if not ver.passed:
                    self.auditor.record("read_failed", self.reader.name, ver.reason, risk="LOW")
                    cls = classify_failure(
                        step.step_id,
                        "failed",
                        error=ver.reason,
                        verification_status="failed",
                        tool=step.tool,
                    )
                    last_classification = cls.to_dict()
                    coord.transition(
                        step.step_id,
                        TaskState.FAILED,
                        result=TaskResult(
                            task_id=step.step_id,
                            status=TaskState.FAILED.value,
                            verification_status="failed",
                            error_category=cls.category.value,
                            error=sanitize_error_text(ver.reason),
                            attempts=1,
                        ),
                    )
                    step_results.append({"step_id": step.step_id, "tool": step.tool, "exec": {"status": "failed", "error": ver.reason}})
                    continue

                coord.transition(
                    step.step_id,
                    TaskState.COMPLETED,
                    result=TaskResult(
                        task_id=step.step_id,
                        status=TaskState.COMPLETED.value,
                        output=res.get("data"),
                        verification_status="passed",
                        attempts=1,
                    ),
                )
                step_results.append({"step_id": step.step_id, "tool": step.tool, "exec": {"status": "ok", "result": res}})

        summary = coord.summary()
        status = summary["status"]

        # Compute compensating recovery metadata for completed steps on failure/partial
        completed_records = [coord.get(sid) for sid in summary["completed_ids"]]
        compensations = (
            plan_compensations(completed_records)
            if status in ("failed", "partial") and completed_records
            else []
        )

        # Bounded autonomous replanning on recoverable failure (never on SECURITY_DENIED)
        if (
            approver is not None
            and replanner is not None
            and replan_attempts < max_replans
            and status in ("failed", "partial")
            and last_classification is not None
            and last_classification.get("category") != FailureCategory.SECURITY_DENIED.value
        ):
            replan_attempts += 1
            trace.append("REPLAN")
            context = {
                "goal_text": goal_text,
                "goal_id": goal_id,
                "completed_ids": list(summary["completed_ids"]),
                "failed_ids": list(summary["failed_ids"]),
                "failure_classification": last_classification,
                "plan": resolved_plan,
            }
            alt_plan = replanner(context)
            if isinstance(alt_plan, TaskPlan) and not validate_plan(alt_plan):
                completed_keys = {
                    (coord.get(sid).step.tool, canonical_json(coord.get(sid).step.params))
                    for sid in summary["completed_ids"]
                }
                remaining_steps = [
                    s for s in alt_plan.steps
                    if (s.tool, canonical_json(s.params)) not in completed_keys
                ]
                if remaining_steps:
                    # Remap dependencies referencing skipped already-completed steps
                    kept_ids = {s.step_id for s in remaining_steps}
                    patched_steps = [
                        TaskStep(
                            step_id=s.step_id,
                            description=s.description,
                            tool=s.tool,
                            params=dict(s.params),
                            requires_approval=s.requires_approval,
                            depends_on=[d for d in s.depends_on if d in kept_ids],
                            preconditions=list(s.preconditions),
                            success_criteria=list(s.success_criteria),
                            idempotent=s.idempotent,
                            worker=s.worker,
                        )
                        for s in remaining_steps
                    ]
                    trimmed_plan = TaskPlan(
                        command=alt_plan.command,
                        steps=patched_steps,
                        understood=True,
                        goal_summary=alt_plan.goal_summary,
                        source=alt_plan.source,
                    )
                    if not validate_plan(trimmed_plan):
                        replan_res = self.coordinate_goal(
                            goal_text=goal_text,
                            session_id=session_id,
                            approver=approver,
                            evaluator=evaluator,
                            max_retries=max_retries,
                            plan=trimmed_plan,
                            memory=memory,
                            replanner=replanner,
                            max_replans=max_replans - replan_attempts,
                        )
                        replan_res["replan_attempts"] = replan_attempts + int(replan_res.get("replan_attempts", 0))
                        replan_res["preserved_completed_ids"] = list(summary["completed_ids"])
                        return replan_res
            else:
                self.auditor.record("replan_rejected", self.reader.name, f"{goal_id}: invalid replacement plan", risk="MED")

        if status == "done":
            self.auditor.record("goal_done", self.reader.name, goal_id, risk="LOW")
        substantive_completed = [
            sid for sid in summary["completed_ids"]
            if coord.get(sid).step.tool not in ("security_check", "human_approval")
        ]
        if status == "failed" and last_exec.get("status") == "rolled_back" and not substantive_completed:
            status = "rolled_back"

        out: Dict[str, Any] = {
            "goal_id": goal_id,
            "goal_hash": goal_hash,
            "status": status,
            "outputs": outputs,
            "proposals": proposals,
            "steps": step_results,
            "summary": summary,
            "coordinator": coord,
            "trace": trace,
            "attempts": total_attempts,
            "result": last_exec,
            "replan_attempts": replan_attempts,
        }
        if last_classification is not None:
            out["failure_classification"] = last_classification
        if last_decision is not None:
            out["recovery_decision"] = last_decision
        if compensations:
            out["compensations"] = [
                {
                    "task_id": c.task_id,
                    "tool": c.tool,
                    "operation_id": c.operation_id,
                    "safe": c.safe,
                    "reason": c.reason,
                    "inverse_tool": c.inverse_tool,
                }
                for c in compensations
            ]
        if first_denied_ticket_id:
            out["ticket_id"] = first_denied_ticket_id
        if status == "failed" and not proposals and step_results:
            out["reason"] = str(step_results[-1]["exec"].get("error", ""))
        return out

    def propose_goal(self, goal_text: str, session_id: str = "s1") -> Dict[str, Any]:
        goal_hash = sha256_hex(goal_text)
        goal_id = f"g-{goal_hash[:8]}"
        self._emit("goal", {"goal_id": goal_id, "goal_text": goal_text, "goal_hash": goal_hash, "session_id": session_id})
        plan = self.reader.plan(goal_text)
        if not plan.understood or not plan.steps:
            self.auditor.record("plan_rejected", self.reader.name, plan.rejection_reason, risk="LOW")
            return {"goal_id": goal_id, "goal_hash": goal_hash, "status": "failed", "reason": plan.rejection_reason}

        validation_errors = validate_plan(plan)
        if validation_errors:
            reason = "Plan validation failed: " + "; ".join(validation_errors)
            self.auditor.record("plan_rejected", self.reader.name, reason, risk="MED")
            return {"goal_id": goal_id, "goal_hash": goal_hash, "status": "failed", "reason": reason}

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
            rollback_verified = False
            if tool in ("windows_mkdir", "windows_create_file", "windows_move_file"):
                op_id = str(res.get("operation_id") or "")
                if op_id:
                    rec = windows_adapter.recover_windows_operation(op_id, scope=str(params.get("scope", "desktop")))
                    recovered = bool(rec.get("recovered", False))
                    rollback_verified = bool(rec.get("verified", recovered))
            elif snap is not None:
                target_path = str(params.get("src", "") if tool == "move_file" else params.get("path", ""))
                if validate_snapshot_for_target(snap, target_path):
                    restore_snapshot(snap)
                    recovered = True
                    rollback_verified = verify_restored_snapshot(snap)
                else:
                    self.auditor.record("snapshot_invalid", self.writer.name, ticket_id, risk="HIGH")
            self.auditor.record(
                "exec_rolled_back",
                self.writer.name,
                f"{ticket_id}:applied={recovered}:verified={rollback_verified}",
                risk="MED",
            )
            return {
                "status": "rolled_back",
                "result": res,
                "rollback_applied": recovered,
                "rollback_verified": rollback_verified,
            }

        self.auditor.record("exec_ok", self.writer.name, ticket_id, risk=classify_risk(tool))
        return {"status": "ok", "result": res, "rollback_applied": False}
