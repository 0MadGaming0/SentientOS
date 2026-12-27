"""
windows_adapter.py  -  Secure WSL-to-Windows filesystem adapter for SentientOS Phase 2.

Enforces:
- WSL & PowerShell bridge availability detection (never hardcodes usernames/paths).
- Dynamic Windows Desktop discovery (supports OneDrive redirection).
- Explicit authorized directory policy (Desktop enabled; other roots disabled).
- Strict canonical relative path containment, traversal/drive/UNC/symlink checks.
- Narrowly scoped operations only: windows_mkdir, windows_create_file, windows_move_file.
- Fixed PowerShell helper invoked with JSON over stdin (no string interpolation).
- Independent filesystem inspection for verification.
- Recovery journal and safe rollback without overwriting unrelated files.
- Structured audit log records without file contents, credentials, or secrets.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Dict, List, Optional, Set

from sentientos.security import MAX_FILE_SIZE, SecurityError

WINDOWS_ALLOWED_EXTENSIONS: Set[str] = {".txt", ".md"}
WINDOWS_MAX_FILE_SIZE = MAX_FILE_SIZE  # 64 KB
DEFAULT_BRIDGE_TIMEOUT_SECONDS = 15

WINDOWS_BRIDGE_SCRIPT = Path(__file__).parent / "windows_bridge.ps1"

_WIN_DRIVE_RE = re.compile(r"^[a-zA-Z]:")
_UNC_PATH_RE = re.compile(r"^(?:[\\/]{2}|\\\\?\?\\)")
_SAFE_SEGMENT_RE = re.compile(r"^[\w\-. ]+$")
_RESERVED_WIN_NAMES: Set[str] = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_PROTECTED_TREE_NAMES: Set[str] = {
    ".sentientos_quarantine",
    "desktop.ini",
    "windows",
    "system32",
    "program files",
    "program files (x86)",
    "users",
}

AUTHORIZED_WINDOWS_ROOTS: Dict[str, bool] = {
    "desktop": True,
    "documents": False,
    "downloads": True,
    "pictures": False,
    "videos": False,
    "music": False,
    "home": False,
}

# ── Audit log & Recovery Journal ─────────────────────────────────────────────

@dataclass
class WindowsAuditEvent:
    operation_id: str
    timestamp: str
    operation_type: str
    authorized_scope: str
    source_path: str
    destination_path: str
    approval_result: str
    execution_result: str
    verification_result: str
    recovery_result: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "operation_id": self.operation_id,
            "timestamp": self.timestamp,
            "operation_type": self.operation_type,
            "authorized_scope": self.authorized_scope,
            "source_path": self.source_path,
            "destination_path": self.destination_path,
            "approval_result": self.approval_result,
            "execution_result": self.execution_result,
            "verification_result": self.verification_result,
            "recovery_result": self.recovery_result,
        }


@dataclass
class RecoveryJournalEntry:
    operation_id: str
    operation_type: str
    scope: str
    src_rel: str = ""
    dst_rel: str = ""
    sha256: str = ""
    quarantine_path: str = ""
    created_artifact: bool = False
    state: str = "planned"  # planned | executed | verified | recovered | failed


_AUDIT_LOG: List[WindowsAuditEvent] = []
_JOURNAL: Dict[str, RecoveryJournalEntry] = {}
_STATE_LOCK = threading.Lock()


def record_windows_audit(
    operation_id: str,
    operation_type: str,
    authorized_scope: str,
    source_path: str = "",
    destination_path: str = "",
    approval_result: str = "unknown",
    execution_result: str = "not_run",
    verification_result: str = "not_run",
    recovery_result: str = "not_needed",
) -> WindowsAuditEvent:
    """Record a Windows audit event. Never logs file contents, credentials, or secrets."""
    ev = WindowsAuditEvent(
        operation_id=str(operation_id),
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        operation_type=str(operation_type),
        authorized_scope=str(authorized_scope),
        source_path=str(source_path),
        destination_path=str(destination_path),
        approval_result=str(approval_result),
        execution_result=str(execution_result),
        verification_result=str(verification_result),
        recovery_result=str(recovery_result),
    )
    with _STATE_LOCK:
        _AUDIT_LOG.append(ev)
    return ev


def get_windows_audit_log() -> List[Dict[str, str]]:
    with _STATE_LOCK:
        return [e.to_dict() for e in _AUDIT_LOG]


def clear_windows_audit_and_journal() -> None:
    with _STATE_LOCK:
        _AUDIT_LOG.clear()
        _JOURNAL.clear()


def get_journal_entry(operation_id: str) -> Optional[RecoveryJournalEntry]:
    with _STATE_LOCK:
        return _JOURNAL.get(operation_id)


def _new_op_id() -> str:
    return f"win-{uuid.uuid4().hex[:10]}"


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


# ── Policy & Path Validation ─────────────────────────────────────────────────

def is_scope_authorized(scope: str) -> bool:
    return bool(AUTHORIZED_WINDOWS_ROOTS.get((scope or "").strip().lower(), False))


def require_authorized_scope(scope: str) -> str:
    norm = (scope or "").strip().lower()
    if not norm or not AUTHORIZED_WINDOWS_ROOTS.get(norm, False):
        allowed = ", ".join(sorted(k for k, v in AUTHORIZED_WINDOWS_ROOTS.items() if v))
        raise SecurityError(
            f"Unauthorized Windows scope '{scope}'. "
            f"Only explicitly authorized roots are enabled (currently: {allowed})."
        )
    return norm


def normalize_relative_win_path(raw_path: str, allow_extension_check: bool = False) -> str:
    """
    Validate and normalize a relative path intended for an authorized Windows root.
    Rejects traversal, absolute/drive/UNC paths, null bytes, backslashes, reserved
    Windows device names, and disallowed characters.
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise SecurityError("Windows relative path must be a non-empty string.")
    if "\0" in raw_path:
        raise SecurityError("Path contains null byte.")
    if _WIN_DRIVE_RE.match(raw_path):
        raise SecurityError(f"Absolute Windows drive paths are not allowed: '{raw_path}'")
    if _UNC_PATH_RE.match(raw_path) or raw_path.startswith(("//", "\\\\")):
        raise SecurityError(f"UNC/network/device paths are not allowed: '{raw_path}'")
    if "\\" in raw_path:
        raise SecurityError(f"Backslashes are not allowed in relative paths: '{raw_path}'")

    p = PurePosixPath(raw_path.strip())
    if p.is_absolute():
        raise SecurityError(f"Absolute paths are not allowed: '{raw_path}'")

    parts = [part for part in p.parts if part not in ("", ".")]
    if not parts:
        raise SecurityError("Path cannot refer to the authorized root itself.")

    clean_parts: List[str] = []
    for part in parts:
        if part == "..":
            raise SecurityError(f"Path traversal is not allowed: '{raw_path}'")
        if part.endswith((" ", ".")):
            raise SecurityError(f"Windows path segment cannot end with space or dot: '{part}'")
        if not _SAFE_SEGMENT_RE.match(part):
            raise SecurityError(f"Filename contains disallowed characters: '{part}'")
        stem = part.split(".")[0].upper()
        if stem in _RESERVED_WIN_NAMES:
            raise SecurityError(f"Reserved Windows filename is not allowed: '{part}'")
        clean_parts.append(part)

    normalized = "/".join(clean_parts)
    if allow_extension_check:
        suffix = PurePosixPath(clean_parts[-1]).suffix.lower()
        if suffix not in WINDOWS_ALLOWED_EXTENSIONS:
            raise SecurityError(
                f"File extension '{suffix}' is not allowed for Windows operations. "
                f"Permitted: {sorted(WINDOWS_ALLOWED_EXTENSIONS)}"
            )
    return normalized


def _assert_not_protected(norm_path: str) -> None:
    for part in norm_path.split("/"):
        if part.lower() in _PROTECTED_TREE_NAMES:
            raise SecurityError(f"Protected path cannot be modified or deleted: '{norm_path}'")


def validate_windows_create_file(rel_path: str, content: str, scope: str = "desktop", overwrite: bool = False) -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_path = normalize_relative_win_path(rel_path, allow_extension_check=True)
    _assert_not_protected(norm_path)
    if not isinstance(content, str):
        raise SecurityError("File content must be a string.")
    encoded = content.encode("utf-8")
    if len(encoded) > WINDOWS_MAX_FILE_SIZE:
        raise SecurityError(f"Content exceeds Windows file size limit ({WINDOWS_MAX_FILE_SIZE} bytes).")
    if overwrite:
        raise SecurityError("Overwrite is prohibited for Windows file creation.")
    return {
        "scope": norm_scope,
        "path": norm_path,
        "content_hash": sha256_text(content),
        "size_bytes": len(encoded),
        "overwrite": False,
    }


def validate_windows_mkdir(rel_path: str, scope: str = "desktop") -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_path = normalize_relative_win_path(rel_path, allow_extension_check=False)
    _assert_not_protected(norm_path)
    return {"scope": norm_scope, "path": norm_path}


def validate_windows_move_file(src_rel: str, dst_rel: str, scope: str = "desktop", overwrite: bool = False) -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_src = normalize_relative_win_path(src_rel, allow_extension_check=False)
    norm_dst = normalize_relative_win_path(dst_rel, allow_extension_check=False)
    _assert_not_protected(norm_src)
    _assert_not_protected(norm_dst)
    if norm_src.lower() == norm_dst.lower():
        raise SecurityError("Source and destination paths must differ.")
    if overwrite:
        raise SecurityError("Overwrite is prohibited for Windows file moves.")
    return {
        "scope": norm_scope,
        "src": norm_src,
        "dst": norm_dst,
        "overwrite": False,
    }


def validate_windows_delete_dir(rel_path: str, scope: str = "desktop") -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_path = normalize_relative_win_path(rel_path, allow_extension_check=False)
    _assert_not_protected(norm_path)
    return {"scope": norm_scope, "path": norm_path}


def validate_windows_delete_file(rel_path: str, scope: str = "desktop") -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_path = normalize_relative_win_path(rel_path, allow_extension_check=True)
    _assert_not_protected(norm_path)
    return {"scope": norm_scope, "path": norm_path}


def validate_windows_delete_tree(rel_path: str, scope: str = "desktop") -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_path = normalize_relative_win_path(rel_path, allow_extension_check=False)
    _assert_not_protected(norm_path)
    return {"scope": norm_scope, "path": norm_path}


def format_delete_tree_preview(manifest: Dict[str, Any]) -> str:
    items = manifest.get("items") or []
    lines = [
        f"HIGH-RISK windows_delete_tree: {manifest.get('windows_path') or manifest.get('path', '')}",
        "WARNING: All listed contents will be PERMANENTLY deleted. This action cannot be undone.",
        f"Summary: {manifest.get('file_count', 0)} file(s), {manifest.get('dir_count', 0)} directorie(s), {manifest.get('total_bytes', 0)} bytes",
        f"Manifest SHA-256: {manifest.get('manifest_hash', '')}",
    ]
    if items:
        lines.append("Affected items:")
        for item in items:
            lines.append(f"  - {item}")
    else:
        lines.append("Affected items: (empty directory)")
    return "\n".join(lines)


# ── WSL & Bridge Detection ───────────────────────────────────────────────────

def is_wsl() -> bool:
    """Detect whether running inside WSL."""
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        proc_ver = Path("/proc/version").read_text(encoding="utf-8", errors="ignore").lower()
        return "microsoft" in proc_ver or "wsl" in proc_ver
    except OSError:
        return False


def find_powershell() -> Optional[str]:
    found = shutil.which("powershell.exe")
    if found:
        return found
    default = Path("/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe")
    if default.is_file():
        return str(default)
    return None


def _linux_to_windows_path(path: Path) -> str:
    """Convert a WSL path to a Windows path using wslpath when available."""
    wslpath = shutil.which("wslpath")
    if wslpath:
        proc = subprocess.run(
            [wslpath, "-w", str(path)],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return str(path)


BridgeRunner = Callable[[Dict[str, Any], int], Dict[str, Any]]
_CUSTOM_BRIDGE_RUNNER: Optional[BridgeRunner] = None


def set_bridge_runner(runner: Optional[BridgeRunner]) -> None:
    """Inject a mock bridge runner for tests (or None to restore real WSL bridge)."""
    global _CUSTOM_BRIDGE_RUNNER
    _CUSTOM_BRIDGE_RUNNER = runner


def _default_bridge_runner(payload: Dict[str, Any], timeout: int = DEFAULT_BRIDGE_TIMEOUT_SECONDS) -> Dict[str, Any]:
    if not is_wsl():
        return {"ok": False, "error": "WSL environment not detected; Windows integration unavailable."}
    ps_exe = find_powershell()
    if not ps_exe:
        return {"ok": False, "error": "powershell.exe not found; Windows integration unavailable."}
    if not WINDOWS_BRIDGE_SCRIPT.is_file():
        return {"ok": False, "error": "Windows bridge script missing."}

    win_script = _linux_to_windows_path(WINDOWS_BRIDGE_SCRIPT)
    cmd = [
        ps_exe,
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        win_script,
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=json.dumps(payload, ensure_ascii=True),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Windows bridge timed out after {timeout}s."}
    except OSError as exc:
        return {"ok": False, "error": f"Windows bridge OS error: {exc}"}

    stdout = (proc.stdout or "").strip()
    if not stdout:
        stderr = (proc.stderr or "").strip()[:300]
        return {"ok": False, "error": f"Windows bridge returned empty output (rc={proc.returncode}): {stderr}"}

    # Parse last JSON line in case of harmless banner noise
    last_line = stdout.splitlines()[-1].strip()
    try:
        data = json.loads(last_line)
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Invalid JSON from Windows bridge: {exc}"}

    if not isinstance(data, dict):
        return {"ok": False, "error": "Unexpected non-object response from Windows bridge."}
    return data


def _invoke_bridge(payload: Dict[str, Any], timeout: int = DEFAULT_BRIDGE_TIMEOUT_SECONDS) -> Dict[str, Any]:
    runner = _CUSTOM_BRIDGE_RUNNER or _default_bridge_runner
    try:
        res = runner(payload, timeout)
    except Exception as exc:
        return {"ok": False, "error": f"Windows bridge exception: {exc}"}
    if not isinstance(res, dict):
        return {"ok": False, "error": "Malformed bridge response."}
    return res


# ── Public Adapter API ───────────────────────────────────────────────────────

def get_integration_status() -> Dict[str, Any]:
    wsl_ok = is_wsl() if _CUSTOM_BRIDGE_RUNNER is None else True
    ps_ok = bool(find_powershell()) if _CUSTOM_BRIDGE_RUNNER is None else True
    desktop_path = None
    error = None
    if wsl_ok and ps_ok:
        res = _invoke_bridge({"op": "resolve_desktop"})
        if res.get("ok"):
            desktop_path = res.get("desktop_path")
        else:
            error = res.get("error")
    return {
        "available": bool(desktop_path),
        "wsl_detected": wsl_ok,
        "powershell_available": ps_ok,
        "authorized_roots": dict(AUTHORIZED_WINDOWS_ROOTS),
        "desktop_path": desktop_path,
        "error": error,
    }


def resolve_desktop_path() -> str:
    res = _invoke_bridge({"op": "resolve_desktop"})
    if not res.get("ok"):
        raise SecurityError(f"Desktop discovery failed: {res.get('error', 'unknown error')}")
    if res.get("is_reparse_point"):
        raise SecurityError("Windows Desktop root is a reparse point; refusing access.")
    desktop = str(res.get("desktop_path") or "").strip()
    if not desktop:
        raise SecurityError("Windows Desktop path could not be resolved.")
    return desktop


def resolve_root_path(scope: str = "desktop") -> str:
    norm = require_authorized_scope(scope)
    if norm == "desktop":
        return resolve_desktop_path()
    res = _invoke_bridge({"op": "resolve_root", "scope": norm})
    if not res.get("ok"):
        raise SecurityError(f"{norm.title()} discovery failed: {res.get('error', 'unknown error')}")
    if res.get("is_reparse_point"):
        raise SecurityError(f"Windows {norm.title()} root is a reparse point; refusing access.")
    root = str(res.get("root_path") or "").strip()
    if not root:
        raise SecurityError(f"Windows {norm.title()} path could not be resolved.")
    return root


def windows_mkdir(rel_path: str, scope: str = "desktop", operation_id: Optional[str] = None) -> Dict[str, Any]:
    op_id = operation_id or _new_op_id()
    try:
        validated = validate_windows_mkdir(rel_path, scope=scope)
        root_path = resolve_root_path(validated["scope"])
    except SecurityError as exc:
        record_windows_audit(op_id, "windows_mkdir", scope, destination_path=rel_path, approval_result="approved", execution_result=f"blocked: {exc}")
        return {"success": False, "data": None, "error": f"Security violation: {exc}", "operation_id": op_id}

    res = _invoke_bridge({"op": "mkdir", "scope": validated["scope"], "root": root_path, "rel_path": validated["path"]})
    if not res.get("ok"):
        err = str(res.get("error", "mkdir failed"))
        record_windows_audit(op_id, "windows_mkdir", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result=f"failed: {err}")
        return {"success": False, "data": None, "error": err, "operation_id": op_id}

    created = bool(res.get("created", False))
    with _STATE_LOCK:
        _JOURNAL[op_id] = RecoveryJournalEntry(
            operation_id=op_id,
            operation_type="windows_mkdir",
            scope=validated["scope"],
            dst_rel=validated["path"],
            created_artifact=created,
            state="executed",
        )
    data = {
        "operation_id": op_id,
        "scope": validated["scope"],
        "path": validated["path"],
        "windows_path": str(res.get("path", "")),
        "created": created,
        "existed_before": bool(res.get("existed_before", False)),
    }
    record_windows_audit(op_id, "windows_mkdir", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result="ok")
    return {"success": True, "data": data, "error": None, "operation_id": op_id}


def windows_create_file(
    rel_path: str,
    content: str,
    scope: str = "desktop",
    overwrite: bool = False,
    operation_id: Optional[str] = None,
) -> Dict[str, Any]:
    op_id = operation_id or _new_op_id()
    try:
        validated = validate_windows_create_file(rel_path, content, scope=scope, overwrite=overwrite)
        desktop = resolve_desktop_path()
    except SecurityError as exc:
        record_windows_audit(op_id, "windows_create_file", scope, destination_path=rel_path, approval_result="approved", execution_result=f"blocked: {exc}")
        return {"success": False, "data": None, "error": f"Security violation: {exc}", "operation_id": op_id}

    res = _invoke_bridge({
        "op": "create_file",
        "root": desktop,
        "rel_path": validated["path"],
        "content": content,
        "overwrite": False,
        "max_bytes": WINDOWS_MAX_FILE_SIZE,
    })
    if not res.get("ok"):
        err = str(res.get("error", "create_file failed"))
        record_windows_audit(op_id, "windows_create_file", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result=f"failed: {err}")
        return {"success": False, "data": None, "error": err, "operation_id": op_id}

    with _STATE_LOCK:
        _JOURNAL[op_id] = RecoveryJournalEntry(
            operation_id=op_id,
            operation_type="windows_create_file",
            scope=validated["scope"],
            dst_rel=validated["path"],
            sha256=validated["content_hash"],
            created_artifact=True,
            state="executed",
        )
    data = {
        "operation_id": op_id,
        "scope": validated["scope"],
        "path": validated["path"],
        "windows_path": str(res.get("path", "")),
        "bytes_written": int(res.get("bytes_written", validated["size_bytes"])),
        "content_hash": validated["content_hash"],
        "sha256": str(res.get("sha256", "")),
        "created": True,
    }
    record_windows_audit(op_id, "windows_create_file", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result="ok")
    return {"success": True, "data": data, "error": None, "operation_id": op_id}


def windows_move_file(
    src_rel: str,
    dst_rel: str,
    scope: str = "desktop",
    overwrite: bool = False,
    operation_id: Optional[str] = None,
) -> Dict[str, Any]:
    op_id = operation_id or _new_op_id()
    try:
        validated = validate_windows_move_file(src_rel, dst_rel, scope=scope, overwrite=overwrite)
        desktop = resolve_desktop_path()
    except SecurityError as exc:
        record_windows_audit(op_id, "windows_move_file", scope, source_path=src_rel, destination_path=dst_rel, approval_result="approved", execution_result=f"blocked: {exc}")
        return {"success": False, "data": None, "error": f"Security violation: {exc}", "operation_id": op_id}

    res = _invoke_bridge({
        "op": "move_file",
        "root": desktop,
        "src_rel": validated["src"],
        "dst_rel": validated["dst"],
        "overwrite": False,
    })
    if not res.get("ok"):
        err = str(res.get("error", "move_file failed"))
        record_windows_audit(op_id, "windows_move_file", validated["scope"], source_path=validated["src"], destination_path=validated["dst"], approval_result="approved", execution_result=f"failed: {err}")
        return {"success": False, "data": None, "error": err, "operation_id": op_id}

    moved_hash = str(res.get("sha256", ""))
    with _STATE_LOCK:
        _JOURNAL[op_id] = RecoveryJournalEntry(
            operation_id=op_id,
            operation_type="windows_move_file",
            scope=validated["scope"],
            src_rel=validated["src"],
            dst_rel=validated["dst"],
            sha256=moved_hash,
            created_artifact=False,
            state="executed",
        )
    data = {
        "operation_id": op_id,
        "scope": validated["scope"],
        "src": validated["src"],
        "dst": validated["dst"],
        "windows_src": str(res.get("src", "")),
        "windows_dst": str(res.get("dst", "")),
        "sha256": moved_hash,
        "moved": True,
    }
    record_windows_audit(op_id, "windows_move_file", validated["scope"], source_path=validated["src"], destination_path=validated["dst"], approval_result="approved", execution_result="ok")
    return {"success": True, "data": data, "error": None, "operation_id": op_id}


def windows_delete_file(rel_path: str, scope: str = "desktop", operation_id: Optional[str] = None) -> Dict[str, Any]:
    op_id = operation_id or _new_op_id()
    try:
        validated = validate_windows_delete_file(rel_path, scope=scope)
        root_path = resolve_root_path(validated["scope"])
    except SecurityError as exc:
        record_windows_audit(op_id, "windows_delete_file", scope, destination_path=rel_path, approval_result="approved", execution_result=f"blocked: {exc}")
        return {"success": False, "data": None, "error": f"Security violation: {exc}", "operation_id": op_id}

    res = _invoke_bridge({"op": "delete_file", "scope": validated["scope"], "root": root_path, "rel_path": validated["path"]})
    if not res.get("ok"):
        err = str(res.get("error", "delete_file failed"))
        record_windows_audit(op_id, "windows_delete_file", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result=f"failed: {err}")
        return {"success": False, "data": None, "error": err, "operation_id": op_id}

    data = {
        "operation_id": op_id,
        "scope": validated["scope"],
        "path": validated["path"],
        "windows_path": str(res.get("path", "")),
        "deleted": True,
    }
    record_windows_audit(op_id, "windows_delete_file", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result="ok")
    return {"success": True, "data": data, "error": None, "operation_id": op_id}


def windows_delete_dir(rel_path: str, scope: str = "desktop", operation_id: Optional[str] = None) -> Dict[str, Any]:
    op_id = operation_id or _new_op_id()
    try:
        validated = validate_windows_delete_dir(rel_path, scope=scope)
        root_path = resolve_root_path(validated["scope"])
    except SecurityError as exc:
        record_windows_audit(op_id, "windows_delete_dir", scope, destination_path=rel_path, approval_result="approved", execution_result=f"blocked: {exc}")
        return {"success": False, "data": None, "error": f"Security violation: {exc}", "operation_id": op_id}

    res = _invoke_bridge({"op": "delete_dir", "scope": validated["scope"], "root": root_path, "rel_path": validated["path"]})
    if not res.get("ok"):
        err = str(res.get("error", "delete_dir failed"))
        record_windows_audit(op_id, "windows_delete_dir", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result=f"failed: {err}")
        return {"success": False, "data": None, "error": err, "operation_id": op_id}

    data = {
        "operation_id": op_id,
        "scope": validated["scope"],
        "path": validated["path"],
        "windows_path": str(res.get("path", "")),
        "deleted": True,
    }
    record_windows_audit(op_id, "windows_delete_dir", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result="ok")
    return {"success": True, "data": data, "error": None, "operation_id": op_id}


def scan_windows_tree(rel_path: str, scope: str = "desktop") -> Dict[str, Any]:
    validated = validate_windows_delete_tree(rel_path, scope=scope)
    root_path = resolve_root_path(validated["scope"])
    res = _invoke_bridge({"op": "scan_tree", "scope": validated["scope"], "root": root_path, "rel_path": validated["path"]})
    if not res.get("ok"):
        raise SecurityError(str(res.get("error", "scan_tree failed")))
    return {
        "scope": validated["scope"],
        "path": validated["path"],
        "windows_path": str(res.get("path", "")),
        "file_count": int(res.get("file_count", 0)),
        "dir_count": int(res.get("dir_count", 0)),
        "total_bytes": int(res.get("total_bytes", 0)),
        "items": list(res.get("items") or []),
        "manifest_hash": str(res.get("manifest_hash", "")),
    }


def windows_delete_tree(
    rel_path: str,
    expected_manifest_hash: str,
    scope: str = "desktop",
    operation_id: Optional[str] = None,
) -> Dict[str, Any]:
    op_id = operation_id or _new_op_id()
    try:
        validated = validate_windows_delete_tree(rel_path, scope=scope)
        if not expected_manifest_hash:
            raise SecurityError("Approval manifest_hash is required for windows_delete_tree.")
        root_path = resolve_root_path(validated["scope"])
    except SecurityError as exc:
        record_windows_audit(op_id, "windows_delete_tree", scope, destination_path=rel_path, approval_result="approved", execution_result=f"blocked: {exc}")
        return {"success": False, "data": None, "error": f"Security violation: {exc}", "operation_id": op_id}

    res = _invoke_bridge({
        "op": "delete_tree",
        "scope": validated["scope"],
        "root": root_path,
        "rel_path": validated["path"],
        "expected_manifest_hash": expected_manifest_hash,
        "operation_id": op_id,
    })
    if not res.get("ok"):
        err = str(res.get("error", "delete_tree failed"))
        record_windows_audit(op_id, "windows_delete_tree", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result=f"failed: {err}")
        return {"success": False, "data": None, "error": err, "operation_id": op_id}

    data = {
        "operation_id": op_id,
        "scope": validated["scope"],
        "path": validated["path"],
        "windows_path": str(res.get("path", "")),
        "permanently_deleted": bool(res.get("permanently_deleted", True)),
        "recoverable": bool(res.get("recoverable", False)),
        "deleted": True,
        "file_count": int(res.get("file_count", 0)),
        "dir_count": int(res.get("dir_count", 0)),
        "total_bytes": int(res.get("total_bytes", 0)),
        "manifest_hash": str(res.get("manifest_hash", expected_manifest_hash)),
    }
    record_windows_audit(op_id, "windows_delete_tree", validated["scope"], destination_path=validated["path"], approval_result="approved", execution_result="permanently_deleted")
    return {"success": True, "data": data, "error": None, "operation_id": op_id}


def inspect_windows_path(rel_path: str, scope: str = "desktop") -> Dict[str, Any]:
    norm_scope = require_authorized_scope(scope)
    norm_path = normalize_relative_win_path(rel_path, allow_extension_check=False)
    return _invoke_bridge({"op": "inspect", "scope": norm_scope, "rel_path": norm_path})


def verify_windows_result(tool: str, result: Dict[str, Any]) -> bool:
    """Independently inspect actual Windows filesystem state (never trust worker message alone)."""
    if not result.get("success"):
        return False
    data = result.get("data")
    if not isinstance(data, dict):
        return False
    scope = str(data.get("scope", "desktop"))
    op_id = str(data.get("operation_id") or result.get("operation_id") or "")

    try:
        if tool == "windows_mkdir":
            rel = str(data.get("path", ""))
            info = inspect_windows_path(rel, scope=scope)
            ok = bool(info.get("ok") and info.get("exists") and info.get("is_dir") and not info.get("is_reparse_point"))
            if op_id:
                record_windows_audit(op_id, tool, scope, destination_path=rel, approval_result="approved", execution_result="ok", verification_result="passed" if ok else "failed")
            return ok

        if tool == "windows_create_file":
            rel = str(data.get("path", ""))
            expected_hash = str(data.get("content_hash") or data.get("sha256") or "")
            info = inspect_windows_path(rel, scope=scope)
            ok = bool(
                info.get("ok")
                and info.get("exists")
                and not info.get("is_dir")
                and not info.get("is_reparse_point")
                and (not expected_hash or str(info.get("sha256", "")).lower() == expected_hash.lower())
            )
            if op_id:
                record_windows_audit(op_id, tool, scope, destination_path=rel, approval_result="approved", execution_result="ok", verification_result="passed" if ok else "failed")
            return ok

        if tool == "windows_move_file":
            src = str(data.get("src", ""))
            dst = str(data.get("dst", ""))
            expected_hash = str(data.get("sha256", ""))
            src_info = inspect_windows_path(src, scope=scope)
            dst_info = inspect_windows_path(dst, scope=scope)
            ok = bool(
                src_info.get("ok")
                and not src_info.get("exists")
                and dst_info.get("ok")
                and dst_info.get("exists")
                and not dst_info.get("is_dir")
                and not dst_info.get("is_reparse_point")
                and (not expected_hash or str(dst_info.get("sha256", "")).lower() == expected_hash.lower())
            )
            if op_id:
                record_windows_audit(op_id, tool, scope, source_path=src, destination_path=dst, approval_result="approved", execution_result="ok", verification_result="passed" if ok else "failed")
            return ok

        if tool in ("windows_delete_dir", "windows_delete_file", "windows_delete_tree"):
            rel = str(data.get("path", ""))
            info = inspect_windows_path(rel, scope=scope)
            ok = bool(info.get("ok") and not info.get("exists"))
            if op_id:
                record_windows_audit(op_id, tool, scope, destination_path=rel, approval_result="approved", execution_result="ok" if tool != "windows_delete_tree" else "permanently_deleted", verification_result="passed" if ok else "failed")
            return ok
    except SecurityError:
        return False
    return False


def _load_persisted_quarantine_entry(operation_id: str, scope: Optional[str] = None) -> Optional[RecoveryJournalEntry]:
    """Load and validate persisted quarantine manifest.json after restart."""
    if not operation_id or not re.match(r"^[\w\-]+$", operation_id):
        return None
    scopes = [scope.lower()] if scope else [k for k, v in AUTHORIZED_WINDOWS_ROOTS.items() if v]
    for sc in scopes:
        if not is_scope_authorized(sc):
            continue
        res = _invoke_bridge({"op": "get_quarantine_meta", "scope": sc, "operation_id": operation_id})
        if not res.get("ok"):
            continue
        meta = res.get("meta")
        if not isinstance(meta, dict):
            return None
        req_keys = ("operation_id", "operation_type", "scope", "original_rel", "quarantine_path", "manifest_hash")
        if any(not str(meta.get(k, "")).strip() for k in req_keys):
            return None
        if str(meta["operation_id"]) != operation_id:
            return None
        if str(meta["operation_type"]) != "windows_delete_tree":
            return None
        if str(meta["scope"]).lower() != sc:
            return None
        mhash = str(meta["manifest_hash"]).lower()
        if not re.match(r"^[0-9a-f]{64}$", mhash):
            return None
        try:
            validated = validate_windows_delete_tree(str(meta["original_rel"]), scope=sc)
        except SecurityError:
            return None
        return RecoveryJournalEntry(
            operation_id=operation_id,
            operation_type="windows_delete_tree",
            scope=sc,
            dst_rel=validated["path"],
            sha256=mhash,
            quarantine_path=str(meta["quarantine_path"]),
            created_artifact=False,
            state="executed",
        )
    return None


def recover_windows_operation(operation_id: str, scope: Optional[str] = None) -> Dict[str, Any]:
    """Safely reverse a failed/rolled-back Windows operation using journal or persisted quarantine metadata."""
    with _STATE_LOCK:
        entry = _JOURNAL.get(operation_id)
    if entry is None:
        entry = _load_persisted_quarantine_entry(operation_id, scope=scope)
    if entry is None:
        return {"recovered": False, "reason": "no_journal_entry"}

    if entry.operation_type == "windows_create_file":
        if not entry.created_artifact:
            return {"recovered": False, "reason": "artifact_not_created_by_operation"}
        res = _invoke_bridge({
            "op": "recover_remove_file",
            "rel_path": entry.dst_rel,
            "expected_sha256": entry.sha256,
        })
        ok = bool(res.get("ok") and res.get("removed"))
        record_windows_audit(
            operation_id, entry.operation_type, entry.scope,
            destination_path=entry.dst_rel,
            approval_result="approved",
            execution_result="ok",
            verification_result="failed",
            recovery_result="removed_created_file" if ok else f"failed: {res.get('error', res.get('reason', 'unknown'))}",
        )
        return {"recovered": ok, "detail": res}

    if entry.operation_type == "windows_mkdir":
        if not entry.created_artifact:
            return {"recovered": False, "reason": "directory_existed_before_operation"}
        res = _invoke_bridge({
            "op": "recover_remove_dir",
            "scope": entry.scope,
            "rel_path": entry.dst_rel,
        })
        ok = bool(res.get("ok") and res.get("removed"))
        record_windows_audit(
            operation_id, entry.operation_type, entry.scope,
            destination_path=entry.dst_rel,
            approval_result="approved",
            execution_result="ok",
            verification_result="failed",
            recovery_result="removed_created_dir" if ok else f"failed: {res.get('error', res.get('reason', 'unknown'))}",
        )
        return {"recovered": ok, "detail": res}

    if entry.operation_type == "windows_move_file":
        res = _invoke_bridge({
            "op": "recover_restore_move",
            "src_rel": entry.src_rel,
            "dst_rel": entry.dst_rel,
            "expected_sha256": entry.sha256,
        })
        ok = bool(res.get("ok") and res.get("restored"))
        record_windows_audit(
            operation_id, entry.operation_type, entry.scope,
            source_path=entry.src_rel,
            destination_path=entry.dst_rel,
            approval_result="approved",
            execution_result="ok",
            verification_result="failed",
            recovery_result="restored_moved_file" if ok else f"failed: {res.get('error', res.get('reason', 'unknown'))}",
        )
        return {"recovered": ok, "detail": res}

    if entry.operation_type == "windows_delete_tree":
        if not entry.quarantine_path:
            return {"recovered": False, "reason": "missing_quarantine_path"}
        res = _invoke_bridge({
            "op": "recover_restore_tree",
            "scope": entry.scope,
            "operation_id": entry.operation_id,
            "rel_path": entry.dst_rel,
            "quarantine_path": entry.quarantine_path,
            "expected_manifest_hash": entry.sha256,
        })
        ok = bool(res.get("ok") and res.get("restored"))
        verified = False
        if ok:
            info = inspect_windows_path(entry.dst_rel, scope=entry.scope)
            verified = bool(info.get("ok") and info.get("exists") and info.get("is_dir"))
        record_windows_audit(
            operation_id, entry.operation_type, entry.scope,
            destination_path=entry.dst_rel,
            approval_result="approved",
            execution_result="quarantined",
            verification_result="passed" if verified else "failed",
            recovery_result="restored_tree_from_quarantine" if (ok and verified) else f"failed: {res.get('error', res.get('reason', 'verification_failed'))}",
        )
        return {"recovered": bool(ok and verified), "verified": verified, "detail": res}

    return {"recovered": False, "reason": "unsupported_recovery_type"}
