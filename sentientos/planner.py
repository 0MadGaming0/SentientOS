"""
planner.py  -  Rule-based natural-language command planner for SentientOS.

Converts user text commands into structured task plans.
No LLM / API required - pure keyword matching and pattern rules.
"""
import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from sentientos import security


@dataclass
class TaskStep:
    step_id: int
    description: str
    tool: str                      # e.g. "list_workspace", "read_file", "create_file"
    params: dict = field(default_factory=dict)
    requires_approval: bool = False
    status: str = "pending"        # pending | running | done | failed | denied | skipped
    depends_on: list[int] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    success_criteria: list[str] = field(default_factory=list)
    idempotent: bool = False
    worker: str = ""


@dataclass
class TaskPlan:
    command: str
    steps: list
    understood: bool = True
    rejection_reason: str = ""
    goal_summary: str = ""
    source: str = "deterministic"  # deterministic | llm | model_adapter


class PlanValidationError(ValueError):
    """Raised when a TaskPlan fails structural or security validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors) if self.errors else "Invalid task plan.")


VALID_WORKERS: set[str] = {"planner_reader", "fs_worker", "verifier_auditor"}

TOOL_REQUIRED_PARAMS: dict[str, set[str]] = {
    "read_file": {"path"},
    "create_file": {"path", "content"},
    "patch_file": {"path", "old_text", "new_text"},
    "delete_file": {"path"},
    "delete_dir": {"path"},
    "mkdir_scope": {"path"},
    "move_file": {"src", "dst"},
    "windows_mkdir": {"path", "scope"},
    "windows_create_file": {"path", "content", "scope"},
    "windows_move_file": {"src", "dst", "scope"},
    "windows_delete_dir": {"path", "scope"},
    "windows_delete_file": {"path", "scope"},
    "windows_delete_tree": {"path", "scope"},
    "search_text": {"query"},
}

TOOL_PARAM_TYPES: dict[str, dict[str, type]] = {
    "read_file": {"path": str},
    "create_file": {"path": str, "content": str},
    "patch_file": {"path": str, "old_text": str, "new_text": str},
    "delete_file": {"path": str},
    "delete_dir": {"path": str},
    "mkdir_scope": {"path": str},
    "move_file": {"src": str, "dst": str, "overwrite": bool},
    "windows_mkdir": {"path": str, "scope": str},
    "windows_create_file": {"path": str, "content": str, "content_hash": str, "scope": str, "overwrite": bool},
    "windows_move_file": {"src": str, "dst": str, "scope": str, "overwrite": bool},
    "windows_delete_dir": {"path": str, "scope": str},
    "windows_delete_file": {"path": str, "scope": str},
    "windows_delete_tree": {"path": str, "scope": str, "manifest_hash": str},
    "search_text": {"query": str, "max_results": int},
    "fetch_logs": {"limit": int},
    "clear_log": {"action": str, "keep": int},
    "security_check": {"path": str, "mode": str, "content": str},
    "human_approval": {"path": str, "content": str, "action": str},
}

_WINDOWS_TOOLS: set[str] = {
    "windows_mkdir",
    "windows_create_file",
    "windows_move_file",
    "windows_delete_dir",
    "windows_delete_file",
    "windows_delete_tree",
}


def _default_worker_for_tool(tool: str) -> str:
    return "fs_worker" if tool in security.STATE_CHANGING_TOOLS else "planner_reader"


def _is_valid_param_type(value: Any, expected: type) -> bool:
    if expected is int:
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, expected)


def _detect_cycle(step_deps: dict[int, list[int]]) -> bool:
    """Return True if the directed dependency graph contains a cycle."""
    # 0 = unvisited, 1 = visiting, 2 = visited
    state: dict[int, int] = {sid: 0 for sid in step_deps}

    def dfs(node: int) -> bool:
        state[node] = 1
        for dep in step_deps.get(node, []):
            if dep not in state:
                continue
            if state[dep] == 1:
                return True
            if state[dep] == 0 and dfs(dep):
                return True
        state[node] = 2
        return False

    return any(state[sid] == 0 and dfs(sid) for sid in step_deps)


def validate_plan(plan: TaskPlan, require_safety_metadata: bool = False) -> list[str]:
    """
    Strictly validate a TaskPlan structure, DAG, tool schemas, worker roles,
    approval requirements, and authorized scopes.

    Returns an empty list if valid, otherwise a list of validation error strings.
    Never modifies the plan or drops unsafe steps.
    """
    errors: list[str] = []
    if not isinstance(plan, TaskPlan):
        return ["Plan must be a TaskPlan instance."]
    if not plan.understood:
        return [plan.rejection_reason or "Plan was not understood."]
    if not isinstance(plan.steps, list) or not plan.steps:
        return ["Plan must contain at least one step."]

    from sentientos import windows_adapter

    authorized_win_roots = {
        k for k, allowed in windows_adapter.AUTHORIZED_WINDOWS_ROOTS.items() if allowed
    }

    seen_ids: set[int] = set()
    step_deps: dict[int, list[int]] = {}

    for idx, step in enumerate(plan.steps, start=1):
        prefix = f"Step[{idx}]"
        if not isinstance(step, TaskStep):
            errors.append(f"{prefix}: must be a TaskStep instance.")
            continue

        sid = step.step_id
        if not isinstance(sid, int) or isinstance(sid, bool) or sid <= 0:
            errors.append(f"{prefix}: step_id must be a positive integer.")
            continue
        prefix = f"Step {sid}"
        if sid in seen_ids:
            errors.append(f"{prefix}: duplicate step_id {sid}.")
            continue
        seen_ids.add(sid)

        if not isinstance(step.description, str) or not step.description.strip():
            errors.append(f"{prefix}: description must be a non-empty string.")

        tool = step.tool
        if not isinstance(tool, str) or tool not in security.ALLOWED_TOOLS:
            errors.append(f"{prefix}: tool '{tool}' is not in the security allowlist.")
            continue

        params = step.params
        if not isinstance(params, dict):
            errors.append(f"{prefix}: params must be a dict.")
        else:
            allowed_keys = security.TOOL_PARAM_SCHEMAS.get(tool, set())
            unexpected = sorted(set(params.keys()) - allowed_keys)
            if unexpected:
                errors.append(f"{prefix}: unexpected parameters {unexpected} for tool '{tool}'.")

            required = TOOL_REQUIRED_PARAMS.get(tool, set())
            missing = sorted(required - set(params.keys()))
            if missing:
                errors.append(f"{prefix}: missing required parameters {missing} for tool '{tool}'.")

            type_spec = TOOL_PARAM_TYPES.get(tool, {})
            for key, val in params.items():
                expected_t = type_spec.get(key)
                if expected_t is not None and not _is_valid_param_type(val, expected_t):
                    errors.append(
                        f"{prefix}: parameter '{key}' for tool '{tool}' must be {expected_t.__name__}, got {type(val).__name__}."
                    )

            if tool in _WINDOWS_TOOLS and "scope" in params and isinstance(params["scope"], str):
                scope = params["scope"].strip().lower()
                if scope not in authorized_win_roots:
                    errors.append(
                        f"{prefix}: unauthorized Windows scope '{params['scope']}' for tool '{tool}'."
                    )

        if not isinstance(step.requires_approval, bool):
            errors.append(f"{prefix}: requires_approval must be a boolean.")
        elif tool in security.STATE_CHANGING_TOOLS and not step.requires_approval:
            errors.append(f"{prefix}: state-changing tool '{tool}' must have requires_approval=True.")

        if not isinstance(step.idempotent, bool):
            errors.append(f"{prefix}: idempotent must be a boolean.")

        if not isinstance(step.preconditions, list) or not all(isinstance(p, str) for p in step.preconditions):
            errors.append(f"{prefix}: preconditions must be a list of strings.")

        if not isinstance(step.success_criteria, list) or not all(isinstance(c, str) for c in step.success_criteria):
            errors.append(f"{prefix}: success_criteria must be a list of strings.")

        worker = step.worker
        if not isinstance(worker, str):
            errors.append(f"{prefix}: worker must be a string.")
        elif not worker:
            if require_safety_metadata:
                errors.append(f"{prefix}: missing required worker assignment.")
        elif worker not in VALID_WORKERS:
            errors.append(f"{prefix}: invalid worker '{worker}'.")
        elif worker == "planner_reader" and tool in security.STATE_CHANGING_TOOLS:
            errors.append(f"{prefix}: worker 'planner_reader' cannot execute state-changing tool '{tool}'.")
        elif worker == "fs_worker" and tool not in security.STATE_CHANGING_TOOLS:
            errors.append(f"{prefix}: worker 'fs_worker' cannot execute non-mutation tool '{tool}'.")
        elif worker == "verifier_auditor":
            errors.append(f"{prefix}: worker 'verifier_auditor' cannot be assigned tool execution step '{tool}'.")

        deps = step.depends_on
        if not isinstance(deps, list) or not all(isinstance(d, int) and not isinstance(d, bool) for d in deps):
            errors.append(f"{prefix}: depends_on must be a list of integer step IDs.")
            step_deps[sid] = []
        else:
            step_deps[sid] = list(deps)

    for sid, deps in step_deps.items():
        for dep in deps:
            if dep == sid:
                errors.append(f"Step {sid}: self-dependency is not allowed.")
            elif dep not in seen_ids:
                errors.append(f"Step {sid}: depends_on references missing step_id {dep}.")

    if not errors and _detect_cycle(step_deps):
        errors.append("Plan dependency graph contains a circular dependency.")

    return errors


def _enrich_deterministic_plan(plan: TaskPlan) -> TaskPlan:
    """Populate P3.1 metadata fields on rule-based TaskPlan without altering legacy semantics."""
    if not plan.understood or not plan.steps:
        return plan
    if not plan.goal_summary:
        plan.goal_summary = plan.command
    plan.source = "deterministic"

    read_idempotent = security.READ_ONLY_TOOLS - {"human_approval"}
    last_check_by_path: dict[str, int] = {}
    for step in plan.steps:
        path = step.params.get("path") if isinstance(step.params, dict) else None
        if step.tool == "security_check" and isinstance(path, str) and path:
            last_check_by_path[path] = step.step_id
        elif isinstance(path, str) and path in last_check_by_path:
            check_id = last_check_by_path[path]
            if check_id != step.step_id and check_id not in step.depends_on:
                step.depends_on.append(check_id)
        if not step.worker:
            step.worker = _default_worker_for_tool(step.tool)
        if not step.idempotent and step.tool in read_idempotent:
            step.idempotent = True
        if not step.preconditions:
            if step.tool in security.STATE_CHANGING_TOOLS:
                step.preconditions = ["valid authorized scope", "human approval ticket"]
            else:
                step.preconditions = ["valid authorized scope"]
        if not step.success_criteria:
            step.success_criteria = [f"{step.tool} completes with verified result"]
    return plan


def build_planning_prompt(goal_text: str) -> str:
    """Build a constrained prompt asking the planner LLM for a strict JSON TaskPlan."""
    allowed_tools = sorted(security.ALLOWED_TOOLS)
    return (
        "You are a read-only planning assistant for SentientOS. "
        "Output ONLY a single JSON object (no prose) describing a safe task plan.\n"
        "Required top-level keys: goal_summary (string), tasks (non-empty array).\n"
        "Each task object MUST have ALL of these keys:\n"
        "  step_id (positive int, unique), description (string), tool (string), params (object),\n"
        "  depends_on (array of int), preconditions (array of string), success_criteria (array of string),\n"
        "  idempotent (bool), worker ('planner_reader' or 'fs_worker'), requires_approval (bool).\n"
        "Security rules:\n"
        f"- Allowed tools ONLY: {allowed_tools}\n"
        "- State-changing tools MUST use worker='fs_worker' and requires_approval=true.\n"
        "- Read-only tools MUST use worker='planner_reader'.\n"
        "- Windows tools must use scope 'desktop' or 'downloads'. Never redirect Desktop to workspace.\n"
        "- Do not include shell commands, eval, or code execution.\n"
        f"Goal: {goal_text}"
    )


def parse_llm_plan_response(raw_text: str, goal_text: str) -> TaskPlan:
    """
    Parse untrusted LLM JSON output into a TaskPlan and run strict validation.
    Raises PlanValidationError on any schema, type, or safety violation.
    """
    if not isinstance(raw_text, str) or not raw_text.strip():
        raise PlanValidationError(["LLM returned an empty planning response."])

    cleaned = raw_text.strip()
    fence = re.match(r"^```(?:json)?\s*\n(.*?)\n```$", cleaned, re.S | re.I)
    if fence:
        cleaned = fence.group(1).strip()

    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise PlanValidationError([f"Malformed JSON in LLM plan: {exc.msg}"]) from exc

    if not isinstance(data, dict):
        raise PlanValidationError(["LLM plan JSON must be an object."])

    goal_summary = data.get("goal_summary", "")
    if not isinstance(goal_summary, str):
        raise PlanValidationError(["LLM plan field 'goal_summary' must be a string."])

    raw_tasks = data.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise PlanValidationError(["LLM plan field 'tasks' must be a non-empty list."])

    required_keys = {
        "step_id",
        "description",
        "tool",
        "params",
        "depends_on",
        "preconditions",
        "success_criteria",
        "idempotent",
        "worker",
        "requires_approval",
    }

    steps: list[TaskStep] = []
    for idx, item in enumerate(raw_tasks, start=1):
        if not isinstance(item, dict):
            raise PlanValidationError([f"Task[{idx}] must be a JSON object."])
        missing = sorted(required_keys - set(item.keys()))
        if missing:
            raise PlanValidationError([f"Task[{idx}] missing required keys: {missing}."])
        steps.append(
            TaskStep(
                step_id=item["step_id"],
                description=item["description"],
                tool=item["tool"],
                params=item["params"],
                requires_approval=item["requires_approval"],
                depends_on=item["depends_on"],
                preconditions=item["preconditions"],
                success_criteria=item["success_criteria"],
                idempotent=item["idempotent"],
                worker=item["worker"],
            )
        )

    plan = TaskPlan(
        command=goal_text.strip() or goal_summary.strip(),
        steps=steps,
        understood=True,
        goal_summary=goal_summary.strip(),
        source="llm",
    )
    errors = validate_plan(plan, require_safety_metadata=True)
    if errors:
        raise PlanValidationError(errors)
    return plan


# ── Intent patterns ──────────────────────────────────────────────────────────
# Ordered carefully so specific commands (like status, policy, help, clear_log)
# and explicit file operations (create_file, read_file) take precedence over
# generic file listing and summary queries.
_PATTERNS = [
    # 0. Compound Windows Desktop folder + file creation
    (re.compile(r'\b(?:create|make)\b.*\b(?:folder|directory|dir)\b.*\bdesktop\b.*\band\b.*\b(?:create|make|write)\b', re.I), "windows_desktop_folder_and_file"),
    # 1. System status, dashboard, health, info
    (re.compile(r'\b(status|dashboard|health|info)\b', re.I), "system_status"),
    # 2. Multi-step project scaffold (folder containing subfolders + README)
    (re.compile(r'\b(create|make|set\s*up|setup)\b.*\bfolder\b.*\bcontaining\b', re.I), "project_scaffold"),
    # 3. Create folder / directory (supports both "create folder X" and "create X folder")
    (re.compile(r'^\s*(?:please\s+)?(?:mkdir|(?:create|make)\s+(?:a\s+)?(?:new\s+)?(?:(?:folder|directory|dir)\b|["\']?[\w\-. ]+["\']?\s+(?:folder|directory|dir)\b))', re.I), "mkdir_scope"),
    # 3b. Delete empty folder(s) / directory(ies)
    (re.compile(r'^\s*(?:please\s+)?(?:rmdir|remove\s+(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?)\b|(?:delete|remove|rm)\s+.+\b(?:folders?|directories?|dirs?)\b|(?:delete|remove|rm)\s+(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?)\b)', re.I), "delete_dir"),
    # 4. Move / organize file within workspace
    (re.compile(r'^\s*(?:please\s+)?(?:move|organize|rename)\b.+\b(?:to|into)\b', re.I), "move_file"),
    # 5. Edit / patch file
    (re.compile(r'^\s*(?:please\s+)?(?:edit|patch|update)\b.*\bfile\b.*\breplace\b', re.I), "patch_file"),
    # 6. Search text in workspace
    (re.compile(r'^\s*(?:please\s+)?search\b', re.I), "search_text"),
    # 7. Help, commands reference
    (re.compile(r'\b(help|commands|demo|what can)\b', re.I), "show_help"),
    # 8. Security policy, rules, permissions
    (re.compile(r'\b(security|policy|rules|permissions)\b', re.I), "show_policy"),
    # 9. Clear/trim activity log
    (re.compile(r'\b(clear|clean|reset)\b.*\blog\b', re.I), "clear_log"),
    # 10. Create/write/make file
    (re.compile(r'\b(create|make|write|new)\b.*file\b', re.I), "create_file"),
    # 11. Read/open/view/cat file
    (re.compile(r'\b(read|open|view|cat)\b', re.I), "read_file"),
    (re.compile(r'\bshow\b\s+.*(?:\.\w+|["\'])', re.I), "read_file"),
    # 12. List workspace files / workspace summary (specific list/summary requests)
    (re.compile(r'\b(list|ls)\b.*\b(files?|workspace|folders?|dirs?)\b', re.I), "list_files"),
    (re.compile(r'^\s*ls\s*$', re.I), "list_files"),
    (re.compile(r'\bshow\s+(?:all\s+)?(?:files?|workspace|folders?|dirs?)\b', re.I), "list_files"),
    (re.compile(r'\b(?:workspace|folder)\s+(?:summary|overview|files?|contents?)\b', re.I), "list_files"),
    (re.compile(r'\b(?:summary|overview)\s+of\s+(?:the\s+)?workspace\b', re.I), "list_files"),
    (re.compile(r'^\s*(workspace|summary|overview)\s*$', re.I), "list_files"),
]


def _extract_read_filename(text: str) -> Optional[str]:
    """
    Extract the filename from a read/open/view/cat/show command.
    Handles quotes (e.g. read "my notes.txt"), unquoted files with spaces,
    nested paths, trailing prepositional workspace phrases, and path traversal attempts.
    """
    text = text.strip()
    if not text:
        return None

    # 1. Look for explicit quotes after verb: read "my notes.txt" or read 'my notes.txt'
    m_quoted = re.search(r'\b(?:read|open|view|cat|show)\b.*?["\']([^"\']+)["\']', text, re.I)
    if m_quoted:
        return m_quoted.group(1).strip()

    # 2. Extract string after the command verb
    m_verb = re.search(
        r'\b(?:read|open|view|cat|show)\s+(?:the\s+)?(?:file\s+)?(.+)',
        text,
        re.I
    )
    if m_verb:
        candidate = m_verb.group(1).strip()
        # Remove trailing punctuation (., !, ?)
        candidate = re.sub(r'[\.!\?]+$', '', candidate).strip()
        # Remove trailing prepositional phrases specifying workspace location
        candidate = re.sub(
            r'\s+(?:from|in|of|inside|at)\s+(?:my\s+|the\s+)?workspace\s*$',
            '',
            candidate,
            flags=re.I
        ).strip()
        # Remove trailing conversational words like "please"
        candidate = re.sub(r'\s+please\s*$', '', candidate, flags=re.I).strip()
        candidate = candidate.strip('"\'')
        if candidate:
            return candidate

    # 3. Fallback: check if entire string contains a filename match
    m_fallback = re.search(r'["\']?([\w\-./\\]+\.\w+)["\']?', text)
    if m_fallback:
        return m_fallback.group(1).strip()

    return None


def _extract_create_filename(text: str) -> Optional[str]:
    """Extract filename for file creation requests."""
    # Prefix before content/text clause
    prefix = re.split(
        r'\b(?:with\s+(?:exactly\s+)?(?:the\s+)?(?:content|text)|content:|text:)',
        text,
        flags=re.I,
    )[0]
    # Check for quotes in prefix: create file "my file.txt"
    m_quote = re.search(r'["\']([^"\']+)["\']', prefix)
    if m_quote:
        return m_quote.group(1).strip()
    # Strip leading verb + file + optional named/called keyword
    cleaned = re.sub(
        r'^\s*(?:please\s+)?(?:create|make|write|new)\s+(?:a\s+)?(?:new\s+)?file\s+(?:(?:named|called)\s+)?',
        '',
        prefix,
        flags=re.I,
    ).strip()
    # Strip trailing punctuation and workspace location phrases
    cleaned = re.sub(r'[\.!\?]+$', '', cleaned).strip()
    cleaned = re.sub(
        r'\s+(?:in|into|inside|to|at)\s+(?:my\s+|the\s+)?workspace\s*$',
        '',
        cleaned,
        flags=re.I,
    ).strip()
    if cleaned:
        m = re.match(r'^[^\s]+', cleaned)
        return m.group(0).strip() if m else cleaned
    return None


def _extract_filename(text: str) -> Optional[str]:
    """General filename extractor (backward-compatible)."""
    return _extract_read_filename(text)


def _extract_content(text: str) -> str:
    """Extract quoted content or text after 'with [exactly] [the] content/text'."""
    # Quoted block
    m = re.search(r'["\'](.+?)["\']', text, re.S)
    if m:
        return m.group(1)
    # After 'with [exactly] [the] content/text' or 'content:' / 'text:'
    m = re.search(
        r'\b(?:with\s+(?:exactly\s+)?(?:the\s+)?(?:content|text)\s+|(?:content|text)\s*:\s*)(.*)',
        text,
        re.I | re.S,
    )
    if m:
        extracted = m.group(1).strip()
        # Strip a single trailing sentence period for unquoted prose commands
        if extracted.endswith(".") and not extracted.endswith(".."):
            extracted = extracted[:-1].rstrip()
        return extracted
    return "Hello from SentientOS!"


def _make_plan_list_files() -> TaskPlan:
    return TaskPlan(
        command="list_files",
        steps=[
            TaskStep(1, "Validate workspace access", "security_check"),
            TaskStep(2, "List workspace files", "list_workspace"),
        ],
    )


def _make_plan_read_file(filename: Optional[str]) -> TaskPlan:
    if not filename:
        return TaskPlan(
            command="read_file",
            steps=[],
            understood=False,
            rejection_reason="Please specify a filename to read (e.g., 'read notes.txt')."
        )
    return TaskPlan(
        command="read_file",
        steps=[
            TaskStep(1, f"Validate path: {filename}", "security_check",
                     {"path": filename, "mode": "read"}),
            TaskStep(2, f"Read file: {filename}", "read_file",
                     {"path": filename}),
        ],
    )


def _make_plan_create_file(filename: Optional[str], content: str) -> TaskPlan:
    fname = filename or "new_file.txt"
    return TaskPlan(
        command="create_file",
        steps=[
            TaskStep(1, f"Validate path & content for: {fname}", "security_check",
                     {"path": fname, "content": content, "mode": "write"}),
            TaskStep(2, f"Request human approval to create: {fname}",
                     "human_approval",
                     {"path": fname, "content": content},
                     requires_approval=True),
            TaskStep(3, f"Write file: {fname}", "create_file",
                     {"path": fname, "content": content},
                     requires_approval=True),
        ],
    )


def _make_plan_system_status() -> TaskPlan:
    return TaskPlan(
        command="system_status",
        steps=[
            TaskStep(1, "Gather system metrics", "system_metrics"),
            TaskStep(2, "Gather workspace summary", "list_workspace"),
            TaskStep(3, "Retrieve recent activity", "fetch_logs"),
        ],
    )


def _make_plan_show_help() -> TaskPlan:
    return TaskPlan(
        command="show_help",
        steps=[
            TaskStep(1, "Retrieve demo commands list", "fetch_help"),
        ],
    )


def _make_plan_show_policy() -> TaskPlan:
    return TaskPlan(
        command="show_policy",
        steps=[
            TaskStep(1, "Load security policy description", "fetch_policy"),
        ],
    )


def _make_plan_clear_log() -> TaskPlan:
    return TaskPlan(
        command="clear_log",
        steps=[
            TaskStep(1, "Request approval to trim old log entries",
                     "human_approval",
                     {"action": "clear_old_logs"},
                     requires_approval=True),
            TaskStep(2, "Trim activity log (keep last 200 entries)", "clear_log",
                     {"action": "clear_old_logs"},
                     requires_approval=True),
        ],
    )


def _make_plan_unknown(command: str) -> TaskPlan:
    return TaskPlan(
        command=command,
        steps=[],
        understood=False,
        rejection_reason=(
            "Command not recognised. Try: 'list files', 'read notes.txt', "
            "'create file report.txt', 'show status', or 'help'."
        ),
    )


_EXTERNAL_DEST_RE = re.compile(
    r'\b(?:from|in|on|into|inside|to|at)\s+(?:my\s+|the\s+|windows\s+)?(desktop|documents|downloads|pictures|videos|music|home)\b'
    r'|\b(desktop|downloads)[\\/]',
    re.I,
)


def _detect_external_destination(text: str) -> Optional[str]:
    """Return external destination label if user explicitly targets outside workspace."""
    m = _EXTERNAL_DEST_RE.search(text)
    if m:
        return (m.group(1) or m.group(2)).lower()
    return None


def _detect_external_destinations(text: str) -> list[str]:
    """Return all unique external destinations mentioned in order."""
    dests: list[str] = []
    seen: set[str] = set()
    for m in _EXTERNAL_DEST_RE.finditer(text):
        d = (m.group(1) or m.group(2)).lower()
        if d not in seen:
            seen.add(d)
            dests.append(d)
    return dests


def extract_delete_dir_targets(text: str) -> list[str]:
    """Extract one or more directory targets from a delete-folder command."""
    body = text.strip().rstrip(".!?")
    body = re.sub(
        r'^\s*(?:please\s+)?(?:rmdir|delete|remove|rm)\s+',
        '',
        body,
        flags=re.I,
    ).strip()
    body = re.sub(
        r'\s+(?:from|in|on|of|inside|at)\s+(?:my\s+|the\s+|windows\s+)?(?:workspace|desktop|documents|downloads|pictures|videos|music|home)\s*$',
        '',
        body,
        flags=re.I,
    ).strip()
    body = re.sub(r'\b(?:empty\s+)?(?:folders?|directories?|dirs?)\b', '', body, flags=re.I).strip()
    body = re.sub(r'^(?:the|named|called)\s+', '', body, flags=re.I).strip()

    raw_parts = re.split(r'\s*,\s*|\s+\band\b\s+', body, flags=re.I)
    targets: list[str] = []
    seen: set[str] = set()
    for part in raw_parts:
        item = part.strip().strip("'\"")
        item = re.sub(r'^(?:the|named|called)\s+', '', item, flags=re.I).strip()
        if not item:
            continue
        if item not in seen:
            seen.add(item)
            targets.append(item)
    return targets


def _extract_windows_delete_targets(text: str) -> list[dict]:
    """
    Parse one or more Windows Desktop deletion targets using structured clause
    extraction (never ad-hoc whole-string stripping). Derives file extensions
    strictly from the basename and orders files before directories.
    """
    body = text.strip().rstrip(".!?")
    raw_parts = re.split(r'\s*,\s*|\s+\band\b\s+', body, flags=re.I)
    parsed: list[dict] = []
    seen: set[tuple[str, str]] = set()
    last_dir: Optional[str] = None

    _BAD_REMNANT = re.compile(r'\b(?:delete|remove|rmdir|inside|then|also|from)\b', re.I)

    for part in raw_parts:
        clause = part.strip()
        if not clause:
            continue

        # 1. Strip per-clause connectors and action verb
        clause = re.sub(r'^(?:then|also|please)\s+', '', clause, flags=re.I).strip()
        clause = re.sub(r'^(?:delete|remove|rm|rmdir)\s+', '', clause, flags=re.I).strip()
        clause = re.sub(r'^(?:the\s+)?', '', clause, flags=re.I).strip()

        # 2. Detect explicit kind before stripping labels
        explicit_file = bool(re.search(r'^\s*(?:the\s+)?file\b|\bfile\s+(?:named|called)?\b', clause, re.I))
        explicit_dir = bool(re.search(r'^\s*(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?)\b', clause, re.I))

        # 3. Handle explicit Desktop/... or Downloads/... path prefix
        m_abs_desk = re.search(r'\b(?:desktop|downloads)[\\/]([^\s"\']+)', clause, re.I)
        if m_abs_desk:
            rel_path = m_abs_desk.group(1).replace("\\", "/").strip("/")
            if not rel_path:
                raise ValueError(f"Malformed Desktop path in clause: '{part.strip()}'")
            basename = rel_path.rsplit("/", 1)[-1]
            has_ext = bool(re.search(r'\.[A-Za-z0-9]{1,8}$', basename))
            is_file = explicit_file or (has_ext and not explicit_dir)
            if explicit_file and not is_file:
                is_file = True
            tool = "windows_delete_file" if is_file else "windows_delete_dir"
            label = "file" if is_file else "empty directory"
            if not is_file:
                last_dir = rel_path
            key = (tool, rel_path.lower())
            if key not in seen:
                seen.add(key)
                parsed.append({"tool": tool, "path": rel_path, "label": label})
            continue

        # 4. Extract named container folder qualifier:
        #    - "inside folder Test" / "in the folder Test" / "from my desktop folder Test"
        parent_dir: Optional[str] = None
        inside_ref = False
        m_container = re.search(
            r'\b(?:inside|in|under|from)\s+(?:my\s+|the\s+|windows\s+)?(?:(?:desktop|downloads)\s+)?'
            r'(?:folder|directory|dir)\s+(?:named\s+|called\s+)?["\']?([^\s"\']+)["\']?',
            clause,
            re.I,
        )
        if m_container:
            parent_dir = m_container.group(1).strip().strip("'\"")
            clause = (clause[:m_container.start()] + " " + clause[m_container.end():]).strip()
            # Re-evaluate explicit_dir strictly against the remaining target clause
            explicit_dir = bool(re.search(r'^\s*(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?)\b', clause, re.I))
        elif re.search(r'\b(?:inside|in)\s+(?:it|that\s+folder|the\s+folder|the\s+directory|there)\b', clause, re.I):
            inside_ref = True
            clause = re.sub(
                r'\b(?:inside|in)\s+(?:it|that\s+folder|the\s+folder|the\s+directory|there)\b',
                '',
                clause,
                flags=re.I,
            ).strip()

        # 5. Strip Desktop/Downloads destination phrase anywhere in clause
        clause = re.sub(
            r'\b(?:from|in|on|of|inside|at)\s+(?:my\s+|the\s+|windows\s+)?(?:desktop|downloads)(?:\s+folder)?\b',
            '',
            clause,
            flags=re.I,
        ).strip()

        # 6. Strip leading/trailing kind and naming labels
        clause = re.sub(r'^(?:the\s+)?(?:empty\s+)?(?:folders?|directories?|dirs?|file)\s+', '', clause, flags=re.I).strip()
        clause = re.sub(r'^(?:the\s+)?empty\s+', '', clause, flags=re.I).strip()
        clause = re.sub(r'^(?:named|called)\s+', '', clause, flags=re.I).strip()
        clause = re.sub(r'\s+(?:empty\s+)?(?:folders?|directories?|dirs?|files?)\s*$', '', clause, flags=re.I).strip()
        clause = clause.strip().strip("'\"").strip()

        if not clause:
            continue

        # Reject malformed/unparsed leftover command prose before approval
        if _BAD_REMNANT.search(clause):
            raise ValueError(f"Ambiguous deletion target: '{part.strip()}'")

        if parent_dir:
            target = f"{parent_dir}/{clause}"
        elif inside_ref:
            if not last_dir:
                raise ValueError(f"Ambiguous relative deletion target: '{part.strip()}'")
            target = f"{last_dir}/{clause}"
        else:
            target = clause

        # Derive extension strictly from basename
        basename = target.rsplit("/", 1)[-1]
        has_ext = bool(re.search(r'\.[A-Za-z0-9]{1,8}$', basename))
        is_file = explicit_file or (has_ext and not explicit_dir)

        if is_file:
            tool = "windows_delete_file"
            label = "file"
        else:
            tool = "windows_delete_dir"
            label = "empty directory"
            last_dir = target

        key = (tool, target.lower())
        if key not in seen:
            seen.add(key)
            parsed.append({"tool": tool, "path": target, "label": label})

    # Dependency-aware ordering: delete files before directories
    files = [item for item in parsed if item["tool"] == "windows_delete_file"]
    dirs = [item for item in parsed if item["tool"] == "windows_delete_dir"]
    return files + dirs


def _make_plan_delete_dir(text: str) -> TaskPlan:
    ext_dest = _detect_external_destination(text)
    if ext_dest in ("desktop", "downloads"):
        try:
            ops = _extract_windows_delete_targets(text)
        except ValueError as exc:
            return TaskPlan(
                command="windows_delete",
                steps=[],
                understood=False,
                rejection_reason=str(exc),
            )
        if not ops:
            return TaskPlan(
                command="windows_delete_dir",
                steps=[],
                understood=False,
                rejection_reason=f"Please specify one or more {ext_dest.title()} targets to delete.",
            )
        steps = [
            TaskStep(
                i,
                f"Delete {ext_dest.title()} {op['label']}: {op['path']}",
                op["tool"],
                {"path": op["path"], "scope": ext_dest},
                requires_approval=True,
            )
            for i, op in enumerate(ops, start=1)
        ]
        return TaskPlan(command="windows_delete", steps=steps)
    if ext_dest is not None:
        return TaskPlan(
            command="delete_dir",
            steps=[],
            understood=False,
            rejection_reason=(
                f"Unsupported destination '{ext_dest}': deletion is restricted to the workspace and authorized Windows roots (desktop, downloads)."
            ),
        )
    targets = extract_delete_dir_targets(text)
    if not targets:
        return TaskPlan(
            command="delete_dir",
            steps=[],
            understood=False,
            rejection_reason="Please specify one or more directory names to delete.",
        )
    steps = [
        TaskStep(
            i,
            f"Delete empty directory: {target}",
            "delete_dir",
            {"path": target},
            requires_approval=True,
        )
        for i, target in enumerate(targets, start=1)
    ]
    return TaskPlan(command="delete_dir", steps=steps)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_plan_windows_desktop_folder_and_file(text: str) -> TaskPlan:
    m_folder = re.search(
        r'\b(?:folder|directory|dir)\s+(?:named\s+|called\s+)?["\']?(.+?)["\']?\s+(?:on|in|into|inside|at)\s+(?:my\s+|the\s+|windows\s+)?desktop\b',
        text,
        re.I,
    )
    m_file = re.search(
        r'\band\s+(?:(?:inside|in)\s+(?:it|the\s+folder|that\s+folder|the\s+directory|there)\s+|there\s+)?'
        r'(?:create|make|write)\s+(?:a\s+)?(?:file\s+)?(?:named\s+|called\s+)?["\']?([^\s"\']+\.[A-Za-z0-9]+)["\']?'
        r'(?:\s+(?:inside|in)\s+(?:it|the\s+folder|that\s+folder|the\s+directory))?'
        r'(?:\s+with\s+(?:the\s+)?(?:content|text)\s+|\s+with\s+)(.+?)\s*$',
        text,
        re.I,
    )
    if not m_folder or not m_file:
        return _make_plan_unknown(text)
    folder = m_folder.group(1).strip().strip("'\"").rstrip(".!?")
    filename = m_file.group(1).strip().strip("'\"")
    raw_content = m_file.group(2).strip()
    if (raw_content.startswith('"') and raw_content.endswith('"')) or (
        raw_content.startswith("'") and raw_content.endswith("'")
    ):
        content = raw_content[1:-1]
    elif raw_content.endswith(".") and not raw_content.endswith(".."):
        content = raw_content[:-1].rstrip()
    else:
        content = raw_content
    file_rel = f"{folder}/{filename}"
    return TaskPlan(
        command="windows_desktop_folder_and_file",
        steps=[
            TaskStep(
                1,
                f"Create Desktop/{folder}/",
                "windows_mkdir",
                {"path": folder, "scope": "desktop"},
                requires_approval=True,
            ),
            TaskStep(
                2,
                f"Create Desktop/{file_rel}",
                "windows_create_file",
                {
                    "path": file_rel,
                    "content": content,
                    "content_hash": _sha256_text(content),
                    "scope": "desktop",
                    "overwrite": False,
                },
                requires_approval=True,
                depends_on=[1],
            ),
        ],
    )


def _make_plan_mkdir_scope(text: str) -> TaskPlan:
    ext_dests = _detect_external_destinations(text)
    if ext_dests:
        authorized = {"desktop", "downloads"}
        unauthorized = [d for d in ext_dests if d not in authorized]
        if unauthorized:
            return TaskPlan(
                command="mkdir_scope",
                steps=[],
                understood=False,
                rejection_reason=(
                    f"Unsupported destination '{unauthorized[0]}': external destination is not authorized. "
                    "Refusing to redirect external requests into workspace."
                ),
            )
        m_desk = re.search(
            r'(?:mkdir|folder|directory|dir)\s+(?:named\s+|called\s+)?["\']?(.+?)["\']?\s+(?:on|in|into|inside|at)\s+(?:my\s+|the\s+|windows\s+)?(?:desktop|downloads)\b',
            text,
            re.I,
        )
        if not m_desk:
            m_desk = re.search(
                r'(?:create|make)\s+(?:a\s+)?(?:new\s+)?["\']?(.+?)["\']?\s+(?:folder|directory|dir)\s+(?:on|in|into|inside|at)\s+(?:my\s+|the\s+|windows\s+)?(?:desktop|downloads)\b',
                text,
                re.I,
            )
        if not m_desk:
            return _make_plan_unknown(text)
        folder = m_desk.group(1).strip().strip("'\"").rstrip(".!?")
        steps = [
            TaskStep(
                i,
                f"Create {dest.title()}/{folder}/",
                "windows_mkdir",
                {"path": folder, "scope": dest},
                requires_approval=True,
            )
            for i, dest in enumerate(ext_dests, start=1)
        ]
        return TaskPlan(command="windows_mkdir", steps=steps)
    m = re.search(
        r'(?:mkdir|folder|directory|dir)\s+(?:named\s+|called\s+)?["\']?([^\s"\']+)["\']?',
        text,
        re.I,
    )
    if not m:
        return _make_plan_unknown(text)
    folder = m.group(1).rstrip(".!?")
    return TaskPlan(
        command="mkdir_scope",
        steps=[
            TaskStep(1, f"Create folder: {folder}", "mkdir_scope", {"path": folder}, requires_approval=True),
        ],
    )


def _make_plan_move_file(text: str) -> TaskPlan:
    ext_dest = _detect_external_destination(text)
    if ext_dest == "desktop":
        m_desk = re.search(
            r'(?:move|organize|rename)\s+(?:file\s+)?["\']?([^\s"\']+)["\']?\s+(?:to|into)\s+["\']?([^\s"\']+)["\']?',
            text,
            re.I,
        )
        if not m_desk:
            return _make_plan_unknown(text)
        src = m_desk.group(1).rstrip(".!?")
        dst = m_desk.group(2).rstrip(".!?")
        return TaskPlan(
            command="windows_move_file",
            steps=[
                TaskStep(
                    1,
                    f"Move Desktop/{src} -> Desktop/{dst}",
                    "windows_move_file",
                    {"src": src, "dst": dst, "scope": "desktop", "overwrite": False},
                    requires_approval=True,
                ),
            ],
        )
    if ext_dest is not None:
        return TaskPlan(
            command="move_file",
            steps=[],
            understood=False,
            rejection_reason=(
                f"Unsupported destination '{ext_dest}': external destination is not authorized."
            ),
        )
    m = re.search(
        r'(?:move|organize|rename)\s+(?:file\s+)?["\']?([^\s"\']+)["\']?\s+(?:to|into)\s+["\']?([^\s"\']+)["\']?',
        text,
        re.I,
    )
    if not m:
        return _make_plan_unknown(text)
    src = m.group(1).rstrip(".!?")
    dst = m.group(2).rstrip(".!?")
    return TaskPlan(
        command="move_file",
        steps=[
            TaskStep(1, f"Move {src} -> {dst}", "move_file", {"src": src, "dst": dst, "overwrite": False}, requires_approval=True),
        ],
    )


def _make_plan_patch_file(text: str) -> TaskPlan:
    m = re.search(
        r'file\s+(?:named\s+|called\s+)?["\']?([^\s"\']+)["\']?\s+replace\s+["\']([^"\']+)["\']\s+with\s+["\']([^"\']*)["\']',
        text,
        re.I,
    )
    if not m:
        return _make_plan_unknown(text)
    path, old_text, new_text = m.group(1), m.group(2), m.group(3)
    return TaskPlan(
        command="patch_file",
        steps=[
            TaskStep(1, f"Validate patch target: {path}", "security_check", {"path": path, "mode": "read"}),
            TaskStep(2, f"Patch file: {path}", "patch_file", {"path": path, "old_text": old_text, "new_text": new_text}, requires_approval=True),
        ],
    )


def _make_plan_search_text(text: str) -> TaskPlan:
    m = re.search(r'search\s+(?:for\s+)?["\']?(.+?)["\']?\s*$', text, re.I)
    query = m.group(1).strip().strip("'\"") if m else ""
    if not query:
        return _make_plan_unknown(text)
    return TaskPlan(
        command="search_text",
        steps=[
            TaskStep(1, f"Search workspace for: {query}", "search_text", {"query": query}),
        ],
    )


def _make_plan_project_scaffold(text: str) -> TaskPlan:
    # Extract base folder name (e.g. "project" from "Create a project folder containing ...")
    m_base = re.search(r'(?:create|make|set\s*up|setup)\s+(?:a\s+|the\s+)?(?:folder\s+(?:named|called)\s+)?([\w-]+)(?:\s+folder)?\s+containing\b', text, re.I)
    base = m_base.group(1).strip() if m_base else "project"

    # Extract subfolder list between "containing" and "folders"/"."
    m_list = re.search(r'\bcontaining\s+([^\.\n]+?)(?:\s+folders?\b|\.|\s+and\s+add\b|$)', text, re.I)
    raw_items = m_list.group(1) if m_list else "research, documentation, implementation"
    subfolders = [
        part.strip().strip("'\"")
        for part in re.split(r',|\band\b', raw_items, flags=re.I)
        if part.strip()
    ]
    if not subfolders:
        subfolders = ["research", "documentation", "implementation"]

    steps = []
    step_id = 1
    root_step_id = step_id
    steps.append(TaskStep(step_id, f"Create root folder: {base}", "mkdir_scope", {"path": base}, requires_approval=True))
    step_id += 1
    for sub in subfolders:
        steps.append(TaskStep(step_id, f"Create subfolder: {base}/{sub}", "mkdir_scope", {"path": f"{base}/{sub}"}, requires_approval=True, depends_on=[root_step_id]))
        step_id += 1

    if re.search(r'\breadme\b', text, re.I):
        lines = [f"# {base}", "", "Folder structure:", ""]
        for sub in subfolders:
            lines.append(f"- `{sub}/`: {sub.capitalize()} materials and working files.")
        readme_content = "\n".join(lines) + "\n"
        readme_path = f"{base}/README.md"
        check_step_id = step_id
        steps.append(TaskStep(step_id, f"Validate README path: {readme_path}", "security_check", {"path": readme_path, "content": readme_content, "mode": "write"}, depends_on=[root_step_id]))
        step_id += 1
        steps.append(TaskStep(step_id, f"Create README: {readme_path}", "create_file", {"path": readme_path, "content": readme_content}, requires_approval=True, depends_on=[root_step_id, check_step_id]))

    return TaskPlan(command="project_scaffold", steps=steps)


# ── Public API ───────────────────────────────────────────────────────────────

def parse_command(text: str) -> TaskPlan:
    """
    Parse a natural-language command and return a TaskPlan.
    Matching is rule-based (regex) — no LLM or external service used.
    """
    text = text.strip()
    if not text:
        return _make_plan_unknown("")

    for pattern, handler in _PATTERNS:
        if pattern.search(text):
            plan: Optional[TaskPlan] = None
            if handler == "windows_desktop_folder_and_file":
                plan = _make_plan_windows_desktop_folder_and_file(text)
            elif handler == "list_files":
                plan = _make_plan_list_files()
            elif handler == "read_file":
                fname = _extract_read_filename(text)
                plan = _make_plan_read_file(fname)
            elif handler == "create_file":
                ext_dest = _detect_external_destination(text)
                if ext_dest == "desktop":
                    m_df = re.search(
                        r'(?:file\s+)?(?:named\s+|called\s+)?["\']?([^\s"\']+\.[A-Za-z0-9]+)["\']?',
                        text,
                        re.I,
                    )
                    fname = m_df.group(1).strip() if m_df else "new_file.txt"
                    content = _extract_content(text)
                    plan = TaskPlan(
                        command="windows_create_file",
                        steps=[
                            TaskStep(
                                1,
                                f"Create Desktop/{fname}",
                                "windows_create_file",
                                {
                                    "path": fname,
                                    "content": content,
                                    "content_hash": _sha256_text(content),
                                    "scope": "desktop",
                                    "overwrite": False,
                                },
                                requires_approval=True,
                            ),
                        ],
                    )
                elif ext_dest is not None:
                    plan = TaskPlan(
                        command="create_file",
                        steps=[],
                        understood=False,
                        rejection_reason=(
                            f"Unsupported destination '{ext_dest}': external destination is not authorized."
                        ),
                    )
                else:
                    fname = _extract_create_filename(text)
                    content = _extract_content(text)
                    plan = _make_plan_create_file(fname, content)
            elif handler == "mkdir_scope":
                plan = _make_plan_mkdir_scope(text)
            elif handler == "delete_dir":
                plan = _make_plan_delete_dir(text)
            elif handler == "move_file":
                plan = _make_plan_move_file(text)
            elif handler == "patch_file":
                plan = _make_plan_patch_file(text)
            elif handler == "search_text":
                plan = _make_plan_search_text(text)
            elif handler == "project_scaffold":
                plan = _make_plan_project_scaffold(text)
            elif handler == "system_status":
                plan = _make_plan_system_status()
            elif handler == "show_help":
                plan = _make_plan_show_help()
            elif handler == "show_policy":
                plan = _make_plan_show_policy()
            elif handler == "clear_log":
                plan = _make_plan_clear_log()
            if plan is not None:
                return _enrich_deterministic_plan(plan)

    return _make_plan_unknown(text)


DEMO_COMMANDS = [
    "list workspace files",
    "read notes.txt",
    "read readme.md",
    "create file hello.txt with content 'Hello, SentientOS!'",
    "show system status",
    "show security policy",
    "help",
]