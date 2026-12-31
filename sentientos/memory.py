"""
memory.py  -  Governed memory separation with TTL/hash staleness & tombstones.

Separates state into 7 explicit namespaces with append-only hash-chained
audit integrity, `supersede`/`forget` tombstones, and approval gating for
user preferences.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from sentientos import database, security
from sentientos.bridge import GENESIS_HASH, make_frame, sha256_hex, verify_audit_chain
from sentientos.planner import TaskPlan, TaskStep, validate_plan
from sentientos.recovery import sanitize_error_text

MEMORY_NAMESPACES: Set[str] = {
    "working",
    "task_state",
    "episodic",
    "semantic",
    "user_preferences",
    "execution_history",
    "failure_recovery",
}


class MemoryGovernanceError(PermissionError):
    """Raised when a governed memory rule is violated."""


@dataclass
class MemoryEntry:
    namespace: str
    key: str
    value: Any
    content_hash: str
    created_at: float
    expires_at: Optional[float]
    tombstoned: bool = False
    superseded_by: Optional[str] = None
    reason: str = ""


class GovernedMemory:
    def __init__(self) -> None:
        self._store: Dict[str, Dict[str, MemoryEntry]] = {ns: {} for ns in MEMORY_NAMESPACES}
        self._audit_frames: List[Dict[str, Any]] = []
        self._last_hash = GENESIS_HASH
        self._seq = 0

    def _audit(self, event: str, actor: str, detail: str, risk: str = "LOW") -> None:
        frame = make_frame(
            "audit_frame",
            {"event": event, "actor": actor, "detail": detail, "risk": risk},
            seq=self._seq,
            prev_hash=self._last_hash,
        )
        self._audit_frames.append(frame)
        self._last_hash = frame["frame_hash"]
        self._seq += 1

    def _check_ns(self, namespace: str) -> None:
        if namespace not in MEMORY_NAMESPACES:
            raise MemoryGovernanceError(f"Unknown memory namespace: '{namespace}'")

    def put(
        self,
        namespace: str,
        key: str,
        value: Any,
        ttl_seconds: Optional[float] = None,
        user_approved: bool = False,
        actor: str = "system",
    ) -> MemoryEntry:
        self._check_ns(namespace)
        if namespace == "user_preferences" and not user_approved:
            self._audit("mem_denied", actor, f"{namespace}:{key}", risk="MED")
            raise MemoryGovernanceError("Writing to 'user_preferences' requires user_approved=True.")

        now = time.time()
        entry = MemoryEntry(
            namespace=namespace,
            key=key,
            value=value,
            content_hash=sha256_hex(value),
            created_at=now,
            expires_at=None if ttl_seconds is None else now + ttl_seconds,
        )
        self._store[namespace][key] = entry
        self._audit("mem_put", actor, f"{namespace}:{key}", risk="LOW")
        return entry

    def get(self, namespace: str, key: str, expected_hash: Optional[str] = None) -> Optional[Any]:
        self._check_ns(namespace)
        entry = self._store[namespace].get(key)
        if entry is None:
            return None
        if entry.tombstoned or entry.superseded_by is not None:
            return None
        if entry.expires_at is not None and time.time() > entry.expires_at:
            return None
        if expected_hash is not None and entry.content_hash != expected_hash:
            return None
        return entry.value

    def is_stale(self, namespace: str, key: str, expected_hash: Optional[str] = None) -> bool:
        self._check_ns(namespace)
        entry = self._store[namespace].get(key)
        if entry is None or entry.tombstoned or entry.superseded_by is not None:
            return True
        if entry.expires_at is not None and time.time() > entry.expires_at:
            return True
        if expected_hash is not None and entry.content_hash != expected_hash:
            return True
        return False

    def supersede(
        self,
        namespace: str,
        old_key: str,
        new_key: str,
        new_value: Any,
        user_approved: bool = False,
        actor: str = "system",
    ) -> MemoryEntry:
        self._check_ns(namespace)
        old = self._store[namespace].get(old_key)
        if old is None:
            raise MemoryGovernanceError(f"Cannot supersede missing key '{namespace}:{old_key}'.")
        new_entry = self.put(namespace, new_key, new_value, user_approved=user_approved, actor=actor)
        old.superseded_by = new_key
        old.reason = f"superseded_by:{new_key}"
        self._audit("mem_supersede", actor, f"{namespace}:{old_key}->{new_key}", risk="LOW")
        return new_entry

    def forget(self, namespace: str, key: str, reason: str = "forgotten", actor: str = "human") -> bool:
        self._check_ns(namespace)
        entry = self._store[namespace].get(key)
        if entry is None:
            return False
        entry.tombstoned = True
        entry.value = None
        entry.reason = reason
        self._audit("mem_forget", actor, f"{namespace}:{key}", risk="MED")
        return True

    def verify_audit_integrity(self) -> bool:
        return verify_audit_chain(self._audit_frames)

    @property
    def audit_frames(self) -> List[Dict[str, Any]]:
        return list(self._audit_frames)


# ── Phase 3.4: Persistent, User-Controlled Workflow Memory ───────────────────

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_POLITE_PREFIX_RE = re.compile(r"^(?:please|can you|could you|would you)\s+", re.I)
_SENSITIVE_PARAM_KEYS = {"api_key", "token", "secret", "password", "authorization"}
_MAX_TEMPLATE_CONTENT_LEN = 2000


def normalize_goal(text: str) -> str:
    """Deterministically normalize a natural-language goal for workflow matching."""
    cleaned = str(text or "").strip().lower()
    cleaned = _POLITE_PREFIX_RE.sub("", cleaned)
    cleaned = re.sub(r"[\.!\?]+$", "", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _goal_tokens(text: str) -> Set[str]:
    stop = {"a", "an", "the", "to", "in", "on", "of", "for", "and", "with", "my", "inside", "named", "called"}
    return {t for t in _TOKEN_RE.findall(normalize_goal(text)) if t not in stop}


def _sanitize_step_params(params: Dict[str, Any]) -> Dict[str, Any]:
    """Strip credentials/secrets and bound text payloads before SQLite storage."""
    clean: Dict[str, Any] = {}
    for key, val in (params or {}).items():
        if str(key).lower() in _SENSITIVE_PARAM_KEYS:
            continue
        if isinstance(val, str):
            redacted = sanitize_error_text(val, max_len=_MAX_TEMPLATE_CONTENT_LEN)
            clean[key] = redacted
        elif isinstance(val, (int, float, bool)):
            clean[key] = val
    return clean


def _serialize_steps(steps: List[TaskStep]) -> List[Dict[str, Any]]:
    serialized: List[Dict[str, Any]] = []
    for s in steps:
        serialized.append({
            "step_id": int(s.step_id),
            "description": sanitize_error_text(s.description, max_len=300),
            "tool": str(s.tool),
            "params": _sanitize_step_params(s.params),
            "requires_approval": bool(s.requires_approval),
            "depends_on": [int(d) for d in (s.depends_on or [])],
            "preconditions": [sanitize_error_text(p, max_len=200) for p in (s.preconditions or [])],
            "success_criteria": [sanitize_error_text(c, max_len=200) for c in (s.success_criteria or [])],
            "idempotent": bool(s.idempotent),
            "worker": str(s.worker or ("fs_worker" if s.tool in security.STATE_CHANGING_TOOLS else "planner_reader")),
        })
    return serialized


def _deserialize_steps(raw_steps: Any) -> List[TaskStep]:
    if not isinstance(raw_steps, list):
        raise MemoryGovernanceError("Malformed workflow steps: expected list.")
    steps: List[TaskStep] = []
    for idx, item in enumerate(raw_steps, start=1):
        if not isinstance(item, dict):
            raise MemoryGovernanceError(f"Malformed workflow step[{idx}]: expected object.")
        try:
            steps.append(
                TaskStep(
                    step_id=item["step_id"],
                    description=item["description"],
                    tool=item["tool"],
                    params=item["params"],
                    requires_approval=item["requires_approval"],
                    status="pending",
                    depends_on=list(item.get("depends_on", [])),
                    preconditions=list(item.get("preconditions", [])),
                    success_criteria=list(item.get("success_criteria", [])),
                    idempotent=bool(item.get("idempotent", False)),
                    worker=str(item.get("worker", "")),
                )
            )
        except KeyError as exc:
            raise MemoryGovernanceError(f"Malformed workflow step[{idx}]: missing key {exc}.") from exc
    return steps


def _extract_scopes(steps: List[TaskStep]) -> List[str]:
    scopes: Set[str] = set()
    for s in steps:
        if s.tool.startswith("windows_"):
            sc = str(s.params.get("scope", "")).strip().lower()
            if sc:
                scopes.add(sc)
        elif s.tool in security.ALLOWED_TOOLS:
            scopes.add("workspace")
    return sorted(scopes)


def _compute_workflow_hash(
    workflow_id: str,
    goal_normalized: str,
    steps_json: str,
    tools_json: str,
    scopes_json: str,
    verification_json: str,
    version: int,
    status: str,
    user_approved: int,
) -> str:
    return sha256_hex({
        "workflow_id": workflow_id,
        "goal_normalized": goal_normalized,
        "steps_json": steps_json,
        "tools_json": tools_json,
        "scopes_json": scopes_json,
        "verification_json": verification_json,
        "version": version,
        "status": status,
        "user_approved": user_approved,
    })


@dataclass
class WorkflowRecord:
    workflow_id: str
    goal_original: str
    goal_normalized: str
    steps: List[TaskStep]
    tools: List[str]
    scopes: List[str]
    verification: Dict[str, Any]
    created_at: str
    last_used_at: Optional[str]
    version: int
    status: str  # active | disabled | forgotten
    user_approved: bool
    content_hash: str
    tombstone_reason: str = ""

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "goal_original": self.goal_original,
            "goal_normalized": self.goal_normalized,
            "tools": list(self.tools),
            "scopes": list(self.scopes),
            "step_count": len(self.steps),
            "mutations": [s.tool for s in self.steps if s.tool in security.STATE_CHANGING_TOOLS],
            "version": self.version,
            "status": self.status,
            "user_approved": self.user_approved,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
            "requires_fresh_approval": any(s.tool in security.STATE_CHANGING_TOOLS for s in self.steps),
        }


@dataclass
class WorkflowMatch:
    workflow: WorkflowRecord
    score: float
    match_reason: str

    def to_suggestion_dict(self) -> Dict[str, Any]:
        data = self.workflow.to_summary_dict()
        data["score"] = round(self.score, 3)
        data["match_reason"] = self.match_reason
        data["steps"] = [
            {
                "step_id": s.step_id,
                "description": s.description,
                "tool": s.tool,
                "depends_on": list(s.depends_on),
                "requires_approval": s.requires_approval,
            }
            for s in self.workflow.steps
        ]
        return data


class WorkflowMemory:
    """SQLite-backed, user-controlled reusable workflow memory."""

    def __init__(
        self,
        db_path: Optional[Path | str] = None,
        governed_memory: Optional[GovernedMemory] = None,
    ) -> None:
        self._db_path = Path(db_path) if db_path is not None else database.DB_PATH
        self.governed = governed_memory or GovernedMemory()
        self._ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self) -> None:
        with self._connect() as conn:
            database._create_schema(conn)

    def _row_to_record(self, row: sqlite3.Row, *, verify_integrity: bool = True) -> WorkflowRecord:
        expected = _compute_workflow_hash(
            row["workflow_id"],
            row["goal_normalized"],
            row["steps_json"],
            row["tools_json"],
            row["scopes_json"],
            row["verification_json"],
            int(row["version"]),
            row["status"],
            int(row["user_approved"]),
        )
        if verify_integrity and expected != row["content_hash"]:
            raise MemoryGovernanceError(f"Workflow '{row['workflow_id']}' failed integrity verification (tampered).")

        try:
            raw_steps = json.loads(row["steps_json"])
            tools = json.loads(row["tools_json"])
            scopes = json.loads(row["scopes_json"])
            verification = json.loads(row["verification_json"])
        except json.JSONDecodeError as exc:
            raise MemoryGovernanceError(f"Malformed JSON in workflow '{row['workflow_id']}'.") from exc

        steps = _deserialize_steps(raw_steps) if row["status"] != "forgotten" else []
        return WorkflowRecord(
            workflow_id=row["workflow_id"],
            goal_original=row["goal_original"],
            goal_normalized=row["goal_normalized"],
            steps=steps,
            tools=list(tools) if isinstance(tools, list) else [],
            scopes=list(scopes) if isinstance(scopes, list) else [],
            verification=verification if isinstance(verification, dict) else {},
            created_at=row["created_at"],
            last_used_at=row["last_used_at"],
            version=int(row["version"]),
            status=row["status"],
            user_approved=bool(row["user_approved"]),
            content_hash=row["content_hash"],
            tombstone_reason=row["tombstone_reason"] or "",
        )

    def save_workflow(
        self,
        goal_text: str,
        plan: TaskPlan,
        coord_summary: Dict[str, Any],
        *,
        verification_passed: bool,
        user_approved: bool,
        actor: str = "human",
    ) -> WorkflowRecord:
        """Save a verified, user-approved successful workflow to SQLite."""
        if not user_approved:
            self.governed._audit("wf_save_denied", actor, "missing user approval", risk="MED")
            raise MemoryGovernanceError("Saving a reusable workflow requires user_approved=True.")
        if not verification_passed:
            self.governed._audit("wf_save_denied", actor, "unverified workflow", risk="MED")
            raise MemoryGovernanceError("Only independently verified workflows can be saved.")
        if not isinstance(coord_summary, dict) or coord_summary.get("status") != "done":
            raise MemoryGovernanceError("Only fully completed workflows (status='done') can be saved.")
        if any(coord_summary.get(k, 0) for k in ("failed", "denied", "blocked")):
            raise MemoryGovernanceError("Failed, denied, or blocked workflows cannot be saved.")

        errors = validate_plan(plan)
        if errors:
            raise MemoryGovernanceError("Cannot save invalid workflow plan: " + "; ".join(errors))

        norm_goal = normalize_goal(goal_text)
        if not norm_goal:
            raise MemoryGovernanceError("Goal text cannot be empty.")

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        serialized_steps = _serialize_steps(plan.steps)
        tools = sorted({s.tool for s in plan.steps})
        scopes = _extract_scopes(plan.steps)
        verification = {
            "verified": True,
            "completed": int(coord_summary.get("completed", len(plan.steps))),
            "total": int(coord_summary.get("total", len(plan.steps))),
        }

        steps_json = json.dumps(serialized_steps, sort_keys=True)
        tools_json = json.dumps(tools, sort_keys=True)
        scopes_json = json.dumps(scopes, sort_keys=True)
        verification_json = json.dumps(verification, sort_keys=True)

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT * FROM workflows WHERE goal_normalized = ? ORDER BY version DESC LIMIT 1",
                (norm_goal,),
            ).fetchone()

            if existing is not None:
                if existing["status"] == "forgotten":
                    raise MemoryGovernanceError(
                        f"Workflow for '{norm_goal}' was forgotten (tombstoned) and will not silently reappear."
                    )
                wf_id = existing["workflow_id"]
                new_version = int(existing["version"]) + 1
                conn.execute(
                    "INSERT INTO workflow_versions (workflow_id, version, goal_normalized, steps_json, verification_json, content_hash, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        wf_id,
                        int(existing["version"]),
                        existing["goal_normalized"],
                        existing["steps_json"],
                        existing["verification_json"],
                        existing["content_hash"],
                        existing["created_at"],
                    ),
                )
                content_hash = _compute_workflow_hash(
                    wf_id, norm_goal, steps_json, tools_json, scopes_json, verification_json, new_version, "active", 1
                )
                conn.execute(
                    "UPDATE workflows SET goal_original=?, steps_json=?, tools_json=?, scopes_json=?, "
                    "verification_json=?, version=?, status='active', user_approved=1, content_hash=? "
                    "WHERE workflow_id=?",
                    (
                        sanitize_error_text(goal_text, max_len=300),
                        steps_json,
                        tools_json,
                        scopes_json,
                        verification_json,
                        new_version,
                        content_hash,
                        wf_id,
                    ),
                )
                conn.commit()
                self.governed._audit("wf_updated", actor, f"{wf_id}:v{new_version}", risk="LOW")
            else:
                wf_id = f"wf-{sha256_hex(norm_goal)[:12]}"
                new_version = 1
                content_hash = _compute_workflow_hash(
                    wf_id, norm_goal, steps_json, tools_json, scopes_json, verification_json, new_version, "active", 1
                )
                conn.execute(
                    "INSERT INTO workflows (workflow_id, goal_original, goal_normalized, steps_json, tools_json, scopes_json, "
                    "verification_json, created_at, last_used_at, version, status, user_approved, content_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, 'active', 1, ?)",
                    (
                        wf_id,
                        sanitize_error_text(goal_text, max_len=300),
                        norm_goal,
                        steps_json,
                        tools_json,
                        scopes_json,
                        verification_json,
                        now,
                        new_version,
                        content_hash,
                    ),
                )
                conn.commit()
                self.governed._audit("wf_saved", actor, f"{wf_id}:v{new_version}", risk="LOW")

            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (wf_id,)).fetchone()
            return self._row_to_record(row)

    def get_workflow(self, workflow_id: str) -> Optional[WorkflowRecord]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id,)).fetchone()
        if row is None:
            return None
        return self._row_to_record(row)

    def list_workflows(self, include_disabled: bool = True, include_forgotten: bool = False) -> List[WorkflowRecord]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM workflows ORDER BY created_at DESC").fetchall()
        out: List[WorkflowRecord] = []
        for row in rows:
            if row["status"] == "forgotten" and not include_forgotten:
                continue
            if row["status"] == "disabled" and not include_disabled:
                continue
            try:
                rec = self._row_to_record(row)
            except MemoryGovernanceError:
                continue
            out.append(rec)
        return out

    def set_enabled(self, workflow_id: str, enabled: bool, actor: str = "human") -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id,)).fetchone()
            if row is None or row["status"] == "forgotten":
                return False
            new_status = "active" if enabled else "disabled"
            new_hash = _compute_workflow_hash(
                row["workflow_id"],
                row["goal_normalized"],
                row["steps_json"],
                row["tools_json"],
                row["scopes_json"],
                row["verification_json"],
                int(row["version"]),
                new_status,
                int(row["user_approved"]),
            )
            conn.execute(
                "UPDATE workflows SET status=?, content_hash=? WHERE workflow_id=?",
                (new_status, new_hash, workflow_id),
            )
            conn.commit()
        self.governed._audit("wf_enabled" if enabled else "wf_disabled", actor, workflow_id, risk="LOW")
        return True

    def forget_workflow(self, workflow_id: str, reason: str = "user_requested", actor: str = "human") -> bool:
        """Tombstone a workflow and clear its serialized steps so it cannot reappear."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id,)).fetchone()
            if row is None:
                return False
            empty_steps = "[]"
            new_hash = _compute_workflow_hash(
                row["workflow_id"],
                row["goal_normalized"],
                empty_steps,
                row["tools_json"],
                row["scopes_json"],
                row["verification_json"],
                int(row["version"]),
                "forgotten",
                0,
            )
            conn.execute(
                "UPDATE workflows SET status='forgotten', user_approved=0, steps_json=?, tombstone_reason=?, content_hash=? "
                "WHERE workflow_id=?",
                (empty_steps, sanitize_error_text(reason, max_len=200), new_hash, workflow_id),
            )
            conn.commit()
        self.governed._audit("wf_forgotten", actor, workflow_id, risk="MED")
        return True

    def get_versions(self, workflow_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT workflow_id, version, goal_normalized, verification_json, content_hash, created_at "
                "FROM workflow_versions WHERE workflow_id = ? ORDER BY version DESC",
                (workflow_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def retrieve_candidates(
        self,
        goal_text: str,
        *,
        max_results: int = 3,
        min_score: float = 0.35,
    ) -> List[WorkflowMatch]:
        """Deterministically retrieve and rank safe, active, verified workflows."""
        norm = normalize_goal(goal_text)
        if not norm:
            return []
        q_tokens = _goal_tokens(norm)
        matches: List[WorkflowMatch] = []

        for wf in self.list_workflows(include_disabled=False, include_forgotten=False):
            if not wf.user_approved or not wf.verification.get("verified"):
                continue
            plan = TaskPlan(command=wf.goal_original, steps=wf.steps, understood=True, source="workflow_memory")
            if validate_plan(plan):
                continue

            wf_tokens = _goal_tokens(wf.goal_normalized)
            if not q_tokens or not wf_tokens:
                jaccard = 1.0 if norm == wf.goal_normalized else 0.0
            else:
                jaccard = len(q_tokens & wf_tokens) / len(q_tokens | wf_tokens)

            exact_bonus = 0.25 if norm == wf.goal_normalized else (0.12 if norm in wf.goal_normalized or wf.goal_normalized in norm else 0.0)
            score = min(1.0, jaccard * 0.75 + exact_bonus)
            if score < min_score:
                continue

            shared = sorted(q_tokens & wf_tokens)
            reason = (
                "exact goal match"
                if norm == wf.goal_normalized
                else f"matching terms: {', '.join(shared[:5]) or norm} (tools: {', '.join(wf.tools)})"
            )
            matches.append(WorkflowMatch(workflow=wf, score=score, match_reason=reason))

        matches.sort(key=lambda m: (m.score, m.workflow.version), reverse=True)
        return matches[:max_results]

    def prepare_reuse(
        self,
        workflow_id: str,
        *,
        user_approved: bool,
        actor: str = "human",
    ) -> TaskPlan:
        """
        Revalidate and return a fresh executable TaskPlan for an approved reuse.
        Previous workflow approval never authorizes future execution.
        """
        if not user_approved:
            self.governed._audit("wf_reuse_denied", actor, workflow_id, risk="MED")
            raise MemoryGovernanceError("Reusing a saved workflow requires explicit user_approved=True.")

        wf = self.get_workflow(workflow_id)
        if wf is None:
            raise MemoryGovernanceError(f"Unknown workflow: '{workflow_id}'.")
        if wf.status != "active":
            raise MemoryGovernanceError(f"Workflow '{workflow_id}' is not active (status={wf.status}).")
        if not wf.user_approved or not wf.verification.get("verified"):
            raise MemoryGovernanceError(f"Workflow '{workflow_id}' is not approved and verified.")

        fresh_steps = [
            TaskStep(
                step_id=s.step_id,
                description=s.description,
                tool=s.tool,
                params=dict(s.params),
                requires_approval=s.requires_approval,
                status="pending",
                depends_on=list(s.depends_on),
                preconditions=list(s.preconditions),
                success_criteria=list(s.success_criteria),
                idempotent=s.idempotent,
                worker=s.worker,
            )
            for s in wf.steps
        ]
        plan = TaskPlan(
            command=wf.goal_original,
            steps=fresh_steps,
            understood=True,
            goal_summary=f"Reused workflow {wf.workflow_id} (v{wf.version})",
            source="workflow_memory",
        )
        errors = validate_plan(plan)
        if errors:
            self.governed._audit("wf_reuse_rejected", actor, f"{workflow_id}: invalid", risk="HIGH")
            raise MemoryGovernanceError("Stored workflow failed current policy validation: " + "; ".join(errors))

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._connect() as conn:
            conn.execute("UPDATE workflows SET last_used_at=? WHERE workflow_id=?", (now, workflow_id))
            conn.commit()
        self.governed._audit("wf_reused", actor, f"{workflow_id}:v{wf.version}", risk="LOW")
        return plan
