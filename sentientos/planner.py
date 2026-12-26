"""
planner.py  -  Rule-based natural-language command planner for SentientOS.

Converts user text commands into structured task plans.
No LLM / API required - pure keyword matching and pattern rules.
"""
import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class TaskStep:
    step_id: int
    description: str
    tool: str                      # e.g. "list_workspace", "read_file", "create_file"
    params: dict = field(default_factory=dict)
    requires_approval: bool = False
    status: str = "pending"        # pending | running | done | failed | denied | skipped


@dataclass
class TaskPlan:
    command: str
    steps: list
    understood: bool = True
    rejection_reason: str = ""


# ── Intent patterns ──────────────────────────────────────────────────────────
# Ordered carefully so specific commands (like status, policy, help, clear_log)
# and explicit file operations (create_file, read_file) take precedence over
# generic file listing and summary queries.
_PATTERNS = [
    # 1. System status, dashboard, health, info
    (re.compile(r'\b(status|dashboard|health|info)\b', re.I), "system_status"),
    # 2. Multi-step project scaffold (folder containing subfolders + README)
    (re.compile(r'\b(create|make|set\s*up|setup)\b.*\bfolder\b.*\bcontaining\b', re.I), "project_scaffold"),
    # 3. Create folder / directory
    (re.compile(r'^\s*(?:please\s+)?(?:mkdir|create\s+(?:a\s+)?(?:new\s+)?(?:folder|directory|dir))\b', re.I), "mkdir_scope"),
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
    r'\b(?:in|on|into|inside|to|at)\s+(?:my\s+|the\s+|windows\s+)?(desktop|documents|downloads|pictures|videos|music|home)\b',
    re.I,
)


def _detect_external_destination(text: str) -> Optional[str]:
    """Return external destination label if user explicitly targets outside workspace."""
    m = _EXTERNAL_DEST_RE.search(text)
    if m:
        return m.group(1).lower()
    return None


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
        r'\s+(?:from|in|of|inside|at)\s+(?:my\s+|the\s+)?workspace\s*$',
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


def _make_plan_delete_dir(text: str) -> TaskPlan:
    ext_dest = _detect_external_destination(text)
    if ext_dest is not None:
        return TaskPlan(
            command="delete_dir",
            steps=[],
            understood=False,
            rejection_reason=(
                f"Unsupported destination '{ext_dest}': deletion is restricted to the workspace."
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


def _make_plan_mkdir_scope(text: str) -> TaskPlan:
    ext_dest = _detect_external_destination(text)
    if ext_dest is not None:
        return TaskPlan(
            command="mkdir_scope",
            steps=[],
            understood=False,
            rejection_reason=(
                f"Unsupported destination '{ext_dest}': Phase 1 is restricted to the workspace. "
                "Refusing to redirect external requests into workspace."
            ),
        )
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
    steps.append(TaskStep(step_id, f"Create root folder: {base}", "mkdir_scope", {"path": base}, requires_approval=True))
    step_id += 1
    for sub in subfolders:
        steps.append(TaskStep(step_id, f"Create subfolder: {base}/{sub}", "mkdir_scope", {"path": f"{base}/{sub}"}, requires_approval=True))
        step_id += 1

    if re.search(r'\breadme\b', text, re.I):
        lines = [f"# {base}", "", "Folder structure:", ""]
        for sub in subfolders:
            lines.append(f"- `{sub}/`: {sub.capitalize()} materials and working files.")
        readme_content = "\n".join(lines) + "\n"
        readme_path = f"{base}/README.md"
        steps.append(TaskStep(step_id, f"Validate README path: {readme_path}", "security_check", {"path": readme_path, "content": readme_content, "mode": "write"}))
        step_id += 1
        steps.append(TaskStep(step_id, f"Create README: {readme_path}", "create_file", {"path": readme_path, "content": readme_content}, requires_approval=True))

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
            if handler == "list_files":
                return _make_plan_list_files()
            elif handler == "read_file":
                fname = _extract_read_filename(text)
                return _make_plan_read_file(fname)
            elif handler == "create_file":
                fname = _extract_create_filename(text)
                content = _extract_content(text)
                return _make_plan_create_file(fname, content)
            elif handler == "mkdir_scope":
                return _make_plan_mkdir_scope(text)
            elif handler == "delete_dir":
                return _make_plan_delete_dir(text)
            elif handler == "move_file":
                return _make_plan_move_file(text)
            elif handler == "patch_file":
                return _make_plan_patch_file(text)
            elif handler == "search_text":
                return _make_plan_search_text(text)
            elif handler == "project_scaffold":
                return _make_plan_project_scaffold(text)
            elif handler == "system_status":
                return _make_plan_system_status()
            elif handler == "show_help":
                return _make_plan_show_help()
            elif handler == "show_policy":
                return _make_plan_show_policy()
            elif handler == "clear_log":
                return _make_plan_clear_log()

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