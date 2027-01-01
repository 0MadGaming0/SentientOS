"""
tools.py  -  Restricted workspace tools for SentientOS.
"""
from pathlib import Path
from sentientos import security
from sentientos.security import (
    SecurityError,
    WORKSPACE_ROOT,
    ALLOWED_EXTENSIONS,
    MAX_FILE_SIZE,
    validate_list_workspace,
    validate_read_file,
    validate_create_file,
    safe_read_file,
    safe_create_file,
)


def _ok(data) -> dict:
    return {"success": True, "data": data, "error": None}


def _err(msg: str) -> dict:
    return {"success": False, "data": None, "error": msg}


def _validate_scope_dir(relative_path: str) -> Path:
    """Validate a directory path stays strictly inside WORKSPACE_ROOT."""
    if not isinstance(relative_path, str) or not relative_path.strip():
        raise SecurityError("Directory path must be a non-empty string.")
    if "\0" in relative_path or "\\" in relative_path:
        raise SecurityError(f"Disallowed characters in directory path: '{relative_path}'")
    if relative_path.startswith(("/", "//")) or (len(relative_path) >= 2 and relative_path[1] == ":"):
        raise SecurityError(f"Absolute or drive paths are not allowed: '{relative_path}'")
    parts = [p for p in relative_path.split("/") if p]
    if any(p == ".." for p in parts):
        raise SecurityError(f"Path traversal is not allowed: '{relative_path}'")
    ws_root = security.WORKSPACE_ROOT.resolve()
    target = ws_root.joinpath(*parts)
    if target.is_symlink():
        raise SecurityError(f"Symlink directories are not allowed: '{relative_path}'")
    resolved = target.resolve()
    try:
        resolved.relative_to(ws_root)
    except ValueError:
        raise SecurityError(f"Directory escapes the workspace sandbox: '{relative_path}'")
    return resolved


def tool_list_workspace() -> dict:
    try:
        workspace = validate_list_workspace()
        files = []
        for p in sorted(workspace.iterdir()):
            if p.is_file() and not p.is_symlink():
                # Enforce supported text extension visibility
                if p.suffix.lower() in ALLOWED_EXTENSIONS:
                    stat = p.stat()
                    files.append({"name": p.name, "size_bytes": stat.st_size, "modified": stat.st_mtime})
        return _ok({"files": files, "count": len(files)})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_read_file(relative_path: str) -> dict:
    try:
        content = safe_read_file(relative_path)
        size_bytes = len(content.encode("utf-8"))
        return _ok({"path": relative_path, "content": content, "size_bytes": size_bytes})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_create_file(relative_path: str, content: str) -> dict:
    try:
        bytes_written = safe_create_file(relative_path, content)
        ws_root = WORKSPACE_ROOT.resolve()
        abs_path = str(ws_root / relative_path)
        return _ok({"path": relative_path, "abs_path": abs_path, "bytes_written": bytes_written})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def get_workspace_summary() -> dict:
    try:
        workspace = WORKSPACE_ROOT.resolve()
        if not workspace.exists():
            return {"exists": False, "file_count": 0, "total_bytes": 0}
        files = [p for p in workspace.iterdir() if p.is_file() and not p.is_symlink() and p.suffix.lower() in ALLOWED_EXTENSIONS]
        total = sum(p.stat().st_size for p in files)
        return {"exists": True, "file_count": len(files), "total_bytes": total}
    except OSError:
        return {"exists": False, "file_count": 0, "total_bytes": 0}


def tool_patch_file(relative_path: str, old_text: str, new_text: str) -> dict:
    """Replace an exact substring in an allowed workspace file (fail-closed)."""
    if not old_text:
        return _err("Patch error: old_text must be non-empty.")
    try:
        current = safe_read_file(relative_path)
        if old_text not in current:
            return _err(f"Patch error: target text not found in '{relative_path}'.")
        updated = current.replace(old_text, new_text, 1)
        if len(updated.encode("utf-8")) > MAX_FILE_SIZE:
            return _err(f"Security violation: patched content exceeds size limit ({MAX_FILE_SIZE} bytes).")
        bytes_written = safe_create_file(relative_path, updated)
        return _ok({"path": relative_path, "bytes_written": bytes_written, "patched": True})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_delete_file(relative_path: str) -> dict:
    """Delete an allowed regular file inside the workspace sandbox."""
    try:
        resolved = security._resolve_safe(relative_path, check_extension=True, for_write=True)
        if not resolved.exists() or not resolved.is_file():
            return _err(f"File not found: '{relative_path}'")
        resolved.unlink()
        return _ok({"path": relative_path, "deleted": True})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_delete_dir(relative_path: str) -> dict:
    """Delete an empty directory strictly inside WORKSPACE_ROOT (never recursive)."""
    try:
        resolved = security.validate_delete_dir(relative_path, require_exists=True, require_empty=True)
        resolved.rmdir()
        if resolved.exists():
            return _err(f"Verification failed: directory still exists: '{relative_path}'")
        return _ok({"path": relative_path, "deleted": True})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_delete_dir_recursive(relative_path: str, expected_manifest_hash: str = "") -> dict:
    """
    Safely delete a non-empty workspace directory bottom-up without following symlinks.
    Requires an exact manifest_hash match so extra files cannot be deleted silently.
    """
    try:
        manifest = security.validate_delete_dir_recursive(relative_path, require_exists=True)
        if not expected_manifest_hash or expected_manifest_hash.lower() != manifest["manifest_hash"].lower():
            return _err("Security violation: manifest_hash mismatch (directory contents changed or missing hash).")
        ws_root = security.WORKSPACE_ROOT.resolve()
        deleted_files: list[str] = []
        deleted_dirs: list[str] = []
        errors: list[str] = []

        for rel_file in manifest["files"]:
            target = (ws_root / rel_file)
            if target.is_symlink():
                errors.append(f"Refused symlink file: '{rel_file}'")
                continue
            try:
                target.unlink()
                deleted_files.append(rel_file)
            except OSError as exc:
                errors.append(f"Failed deleting file '{rel_file}': {exc}")

        for rel_dir in sorted(manifest["dirs"], key=lambda p: p.count("/"), reverse=True):
            target = (ws_root / rel_dir)
            if target.is_symlink():
                errors.append(f"Refused symlink dir: '{rel_dir}'")
                continue
            try:
                target.rmdir()
                deleted_dirs.append(rel_dir)
            except OSError as exc:
                errors.append(f"Failed deleting dir '{rel_dir}': {exc}")

        root_dir = manifest["resolved"]
        if not errors:
            try:
                root_dir.rmdir()
                deleted_dirs.append(manifest["target"])
            except OSError as exc:
                errors.append(f"Failed deleting root dir '{manifest['target']}': {exc}")

        if errors or root_dir.exists():
            return {
                "success": False,
                "data": {
                    "path": manifest["target"],
                    "deleted": False,
                    "deleted_files": deleted_files,
                    "deleted_dirs": deleted_dirs,
                    "manifest_hash": manifest["manifest_hash"],
                },
                "error": "; ".join(errors) if errors else f"Verification failed: directory still exists: '{relative_path}'",
            }
        return _ok({
            "path": manifest["target"],
            "deleted": True,
            "deleted_files": deleted_files,
            "deleted_dirs": deleted_dirs,
            "manifest_hash": manifest["manifest_hash"],
        })
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_mkdir_scope(relative_path: str) -> dict:
    """Create a scoped subdirectory strictly inside WORKSPACE_ROOT."""
    try:
        resolved = _validate_scope_dir(relative_path)
        resolved.mkdir(parents=True, exist_ok=True)
        return _ok({"path": relative_path, "created": True})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_search_text(query: str, max_results: int = 20) -> dict:
    """Read-only substring search across allowed workspace text files."""
    if not isinstance(query, str) or not query.strip():
        return _err("Search query must be a non-empty string.")
    needle = query.lower()
    matches = []
    try:
        workspace = validate_list_workspace()
        for p in sorted(workspace.rglob("*")):
            if len(matches) >= max_results:
                break
            if not p.is_file() or p.is_symlink() or p.suffix.lower() not in ALLOWED_EXTENSIONS:
                continue
            rel = p.relative_to(workspace).as_posix()
            try:
                content = safe_read_file(rel)
            except SecurityError:
                continue
            for lineno, line in enumerate(content.splitlines(), start=1):
                if needle in line.lower():
                    matches.append({"path": rel, "line": lineno, "text": line[:200]})
                    if len(matches) >= max_results:
                        break
        return _ok({"query": query, "matches": matches, "count": len(matches)})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_summarize_workspace() -> dict:
    """Read-only summary of allowed workspace files grouped by extension."""
    try:
        workspace = validate_list_workspace()
        by_ext: dict = {}
        files = []
        total_bytes = 0
        for p in sorted(workspace.rglob("*")):
            if p.is_file() and not p.is_symlink() and p.suffix.lower() in ALLOWED_EXTENSIONS:
                size = p.stat().st_size
                ext = p.suffix.lower()
                by_ext[ext] = by_ext.get(ext, 0) + 1
                total_bytes += size
                files.append(p.relative_to(workspace).as_posix())
        return _ok({
            "exists": True,
            "file_count": len(files),
            "total_bytes": total_bytes,
            "by_extension": by_ext,
            "files": files,
        })
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")


def tool_move_file(src: str, dst: str, overwrite: bool = False) -> dict:
    """Move an allowed workspace file strictly inside WORKSPACE_ROOT without silent overwrite."""
    try:
        src_resolved = security._resolve_safe(src, check_extension=True, for_write=True)
        if not src_resolved.exists() or not src_resolved.is_file():
            return _err(f"Source file not found: '{src}'")
        dst_resolved = security._resolve_safe(dst, check_extension=True, for_write=True)
        if dst_resolved.exists() and not overwrite:
            return _err(f"Destination already exists (overwrite blocked): '{dst}'")
        dst_resolved.parent.mkdir(parents=True, exist_ok=True)
        src_resolved.replace(dst_resolved)
        return _ok({"src": src, "dst": dst, "moved": True})
    except SecurityError as exc:
        return _err(f"Security violation: {exc}")
    except OSError as exc:
        return _err(f"OS error: {exc}")