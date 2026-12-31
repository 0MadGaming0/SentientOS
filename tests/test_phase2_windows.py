"""Phase 2 tests: Secure Windows integration (Desktop) with mocked bridge.

Never modifies the real Windows Desktop during automated tests.
"""
from __future__ import annotations

import hashlib
import time
from pathlib import Path
from typing import Any, Dict

import pytest

from sentientos import security
from sentientos import windows_adapter as wa
from sentientos.agents import HybridOrchestrator, VerifierAuditorWorker
from sentientos.daemon import JarvisDaemon
from sentientos.executor import execute_plan
from sentientos.hud_proto import build_hud_state_from_result, render_hud
from sentientos.lifecycle import run_closed_loop
from sentientos.llm_router import LLMRouter
from sentientos.memory import GovernedMemory
from sentientos.planner import parse_command


class FakeWindowsBridge:
    """In-memory fake Windows Desktop filesystem simulating windows_bridge.ps1."""

    def __init__(
        self,
        desktop_path: str = r"C:\Users\alice\OneDrive\Desktop",
        downloads_path: str = r"C:\Users\alice\Downloads",
    ) -> None:
        self.desktop_path = desktop_path
        self.downloads_path = downloads_path
        self.dirs = {""}
        self.scope_dirs: Dict[str, set[str]] = {"desktop": self.dirs, "downloads": {""}}
        self.files: Dict[str, bytes] = {}
        self.quarantine: Dict[str, Dict[str, Any]] = {}
        self.quarantine_meta: Dict[tuple[str, str], Dict[str, Any]] = {}
        self.reparse_paths: set[str] = set()
        self.fail_op: str | None = None
        self.fail_scope: str | None = None
        self.fake_missing_after_create = False
        self.desktop_is_reparse = False
        self.calls: list[dict] = []

    def _root_path(self, scope: str) -> str:
        return self.downloads_path if scope == "downloads" else self.desktop_path

    def _dirs_for(self, scope: str) -> set[str]:
        return self.scope_dirs.setdefault(scope, {""})

    def _norm(self, rel: str) -> str:
        return rel.replace("\\", "/").strip("/")

    def _sha(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def _has_reparse(self, rel: str) -> bool:
        parts = self._norm(rel).split("/") if rel else []
        cur = ""
        for p in parts:
            cur = f"{cur}/{p}" if cur else p
            if cur in self.reparse_paths:
                return True
        return False

    def __call__(self, payload: Dict[str, Any], _timeout: int) -> Dict[str, Any]:
        self.calls.append(dict(payload))
        op = payload.get("op")
        if self.fail_op == op:
            return {"ok": False, "error": f"Simulated bridge failure for {op}"}

        if op == "resolve_desktop":
            return {
                "ok": True,
                "op": op,
                "desktop_path": self.desktop_path,
                "exists": True,
                "is_reparse_point": self.desktop_is_reparse,
            }

        if op == "resolve_root":
            scope = str(payload.get("scope", "desktop")).lower()
            if scope not in ("desktop", "downloads"):
                return {"ok": False, "error": f"Unauthorized Windows scope: {scope}"}
            if self.fail_scope == scope:
                return {"ok": False, "error": f"Simulated root discovery failure for {scope}"}
            return {
                "ok": True,
                "op": op,
                "scope": scope,
                "root_path": self._root_path(scope),
                "exists": True,
                "is_reparse_point": False,
            }

        if op == "mkdir":
            scope = str(payload.get("scope", "desktop")).lower()
            rel = self._norm(payload["rel_path"])
            if self.fail_scope == scope:
                return {"ok": False, "error": f"Simulated mkdir failure for {scope}"}
            if self._has_reparse(rel):
                return {"ok": False, "error": "Symlink or reparse point detected inside path."}
            dirs = self._dirs_for(scope)
            if scope == "desktop" and rel in self.files:
                return {"ok": False, "error": "Destination exists and is not a directory."}
            existed = rel in dirs
            dirs.add(rel)
            return {
                "ok": True,
                "op": op,
                "path": f"{self._root_path(scope)}\\{rel.replace('/', chr(92))}",
                "existed_before": existed,
                "created": not existed,
                "is_dir": True,
            }

        if op == "create_file":
            rel = self._norm(payload["rel_path"])
            if self._has_reparse(rel):
                return {"ok": False, "error": "Symlink or reparse point detected inside path."}
            if rel in self.files and not payload.get("overwrite"):
                return {"ok": False, "error": "Destination already exists (overwrite disabled)."}
            parent = "/".join(rel.split("/")[:-1])
            if parent not in self.dirs:
                return {"ok": False, "error": "Parent directory does not exist."}
            data = str(payload["content"]).encode("utf-8")
            if not self.fake_missing_after_create:
                self.files[rel] = data
            return {
                "ok": True,
                "op": op,
                "path": f"{self.desktop_path}\\{rel.replace('/', chr(92))}",
                "bytes_written": len(data),
                "sha256": self._sha(data),
                "created": True,
            }

        if op == "move_file":
            src = self._norm(payload["src_rel"])
            dst = self._norm(payload["dst_rel"])
            if self._has_reparse(src) or self._has_reparse(dst):
                return {"ok": False, "error": "Symlink or reparse point detected inside path."}
            if src in self.dirs:
                return {"ok": False, "error": "Recursive directory moves are disabled."}
            if src not in self.files:
                return {"ok": False, "error": "Source file does not exist."}
            if dst in self.files or dst in self.dirs:
                return {"ok": False, "error": "Destination already exists (collision rejected)."}
            dst_parent = "/".join(dst.split("/")[:-1])
            if dst_parent not in self.dirs:
                return {"ok": False, "error": "Destination parent directory does not exist."}
            data = self.files[src]
            self.files[dst] = data
            del self.files[src]
            return {
                "ok": True,
                "op": op,
                "src": f"{self.desktop_path}\\{src.replace('/', chr(92))}",
                "dst": f"{self.desktop_path}\\{dst.replace('/', chr(92))}",
                "sha256": self._sha(data),
                "moved": True,
            }

        if op == "inspect":
            scope = str(payload.get("scope", "desktop")).lower()
            rel = self._norm(payload["rel_path"])
            dirs = self._dirs_for(scope)
            if rel in dirs:
                return {"ok": True, "op": op, "path": rel, "exists": True, "is_dir": True, "is_reparse_point": rel in self.reparse_paths}
            if scope == "desktop" and rel in self.files:
                data = self.files[rel]
                return {
                    "ok": True,
                    "op": op,
                    "path": rel,
                    "exists": True,
                    "is_dir": False,
                    "is_reparse_point": rel in self.reparse_paths,
                    "size_bytes": len(data),
                    "sha256": self._sha(data),
                }
            return {"ok": True, "op": op, "path": rel, "exists": False}

        if op == "recover_remove_file":
            rel = self._norm(payload["rel_path"])
            if rel not in self.files:
                return {"ok": True, "op": op, "removed": False, "reason": "already_missing"}
            expected = payload.get("expected_sha256", "")
            if expected and self._sha(self.files[rel]) != expected:
                return {"ok": False, "error": "Recovery aborted: file hash no longer matches created artifact."}
            del self.files[rel]
            return {"ok": True, "op": op, "removed": True}

        if op == "recover_remove_dir":
            rel = self._norm(payload["rel_path"])
            if rel not in self.dirs:
                return {"ok": True, "op": op, "removed": False, "reason": "already_missing"}
            prefix = rel + "/"
            if any(k.startswith(prefix) for k in self.files) or any(d.startswith(prefix) for d in self.dirs if d != rel):
                return {"ok": False, "error": "Recovery aborted: directory is not empty."}
            self.dirs.discard(rel)
            return {"ok": True, "op": op, "removed": True}

        if op == "recover_restore_move":
            src = self._norm(payload["src_rel"])
            dst = self._norm(payload["dst_rel"])
            if src in self.files:
                return {"ok": False, "error": "Recovery aborted: original source path already exists."}
            if dst not in self.files:
                return {"ok": False, "error": "Recovery aborted: moved destination not found."}
            self.files[src] = self.files[dst]
            del self.files[dst]
            return {"ok": True, "op": op, "restored": True}

        if op == "delete_file":
            scope = str(payload.get("scope", "desktop")).lower()
            rel = self._norm(payload["rel_path"])
            if self._has_reparse(rel):
                return {"ok": False, "error": "Deleting symlink or reparse point is forbidden."}
            dirs = self._dirs_for(scope)
            files = self.files if scope == "desktop" else self.__dict__.setdefault("scope_files", {}).setdefault(scope, {})
            if rel in dirs:
                return {"ok": False, "error": "Target is a directory, not a file."}
            if rel not in files:
                return {"ok": False, "error": "File not found."}
            del files[rel]
            return {"ok": True, "op": op, "path": f"{self._root_path(scope)}\\{rel.replace('/', chr(92))}", "deleted": True}

        if op == "delete_dir":
            scope = str(payload.get("scope", "desktop")).lower()
            rel = self._norm(payload["rel_path"])
            if self._has_reparse(rel):
                return {"ok": False, "error": "Deleting symlink or reparse point directory is forbidden."}
            dirs = self._dirs_for(scope)
            files = self.files if scope == "desktop" else self.__dict__.setdefault("scope_files", {}).setdefault(scope, {})
            if rel in files:
                return {"ok": False, "error": "Target is not a directory."}
            if rel not in dirs:
                return {"ok": False, "error": "Directory not found."}
            prefix = rel + "/"
            if any(k.startswith(prefix) for k in files) or any(d.startswith(prefix) for d in dirs if d != rel):
                return {"ok": False, "error": "Cannot delete non-empty directory (recursive deletion is disabled)."}
            dirs.discard(rel)
            return {"ok": True, "op": op, "path": f"{self._root_path(scope)}\\{rel.replace('/', chr(92))}", "deleted": True}

        if op in ("scan_tree", "delete_tree"):
            scope = str(payload.get("scope", "desktop")).lower()
            rel = self._norm(payload["rel_path"])
            if self._has_reparse(rel):
                return {"ok": False, "error": "Symlink, junction, or reparse point directory is forbidden."}
            dirs = self._dirs_for(scope)
            files = self.files if scope == "desktop" else self.__dict__.setdefault("scope_files", {}).setdefault(scope, {})
            if rel in files:
                return {"ok": False, "error": "Target is not a directory."}
            if rel not in dirs:
                return {"ok": False, "error": "Directory not found."}
            prefix = rel + "/"
            sub_dirs = sorted(d[len(prefix):] for d in dirs if d.startswith(prefix))
            sub_files = sorted(f[len(prefix):] for f in files if f.startswith(prefix))
            for sd in sub_dirs:
                if f"{prefix}{sd}" in self.reparse_paths:
                    return {"ok": False, "error": f"Symlink, junction, or reparse point detected inside tree: {sd}"}
            for sf in sub_files:
                if f"{prefix}{sf}" in self.reparse_paths:
                    return {"ok": False, "error": f"Symlink, junction, or reparse point detected inside tree: {sf}"}
            items = sorted([f"{sd}/" for sd in sub_dirs] + sub_files)
            total_bytes = sum(len(files[f"{prefix}{sf}"]) for sf in sub_files)
            sig_lines = sorted(
                [f"D|{sd}|0|0" for sd in sub_dirs]
                + [f"F|{sf}|{len(files[f'{prefix}{sf}'])}|{self._sha(files[f'{prefix}{sf}'])}" for sf in sub_files]
            )
            mhash = hashlib.sha256("\n".join(sig_lines).encode("utf-8")).hexdigest()
            win_path = f"{self._root_path(scope)}\\{rel.replace('/', chr(92))}"
            if op == "scan_tree":
                return {
                    "ok": True,
                    "op": op,
                    "path": win_path,
                    "file_count": len(sub_files),
                    "dir_count": len(sub_dirs),
                    "total_bytes": total_bytes,
                    "items": items,
                    "manifest_hash": mhash,
                }
            expected = str(payload.get("expected_manifest_hash", ""))
            if not expected or mhash != expected:
                return {"ok": False, "error": "Tree modified after approval (manifest mismatch)."}
            for d in [rel] + [f"{prefix}{sd}" for sd in sub_dirs]:
                dirs.discard(d)
            for sf in sub_files:
                files.pop(f"{prefix}{sf}", None)
            return {
                "ok": True,
                "op": op,
                "path": win_path,
                "deleted": True,
                "permanently_deleted": True,
                "recoverable": False,
                "file_count": len(sub_files),
                "dir_count": len(sub_dirs),
                "total_bytes": total_bytes,
                "manifest_hash": mhash,
            }

        if op == "get_quarantine_meta":
            scope = str(payload.get("scope", "desktop")).lower()
            op_id = str(payload.get("operation_id", ""))
            meta = self.quarantine_meta.get((scope, op_id))
            if meta is None:
                return {"ok": False, "error": "Quarantine metadata not found."}
            return {"ok": True, "op": op, "meta": dict(meta)}

        if op == "recover_restore_tree":
            scope = str(payload.get("scope", "desktop")).lower()
            rel = self._norm(payload["rel_path"])
            op_id = str(payload.get("operation_id", ""))
            q_path = str(payload.get("quarantine_path", ""))
            expected_prefix = f"{self._root_path(scope)}\\.sentientos_quarantine\\"
            if not q_path.lower().startswith(expected_prefix.lower()):
                return {"ok": False, "error": "Recovery aborted: quarantine path is outside managed quarantine root."}
            if op_id:
                meta = self.quarantine_meta.get((scope, op_id))
                if not meta:
                    return {"ok": False, "error": "Recovery aborted: quarantine metadata missing."}
                if meta.get("operation_id") != op_id or meta.get("original_rel") != rel:
                    return {"ok": False, "error": "Recovery aborted: quarantine metadata mismatch."}
                exp_hash = str(payload.get("expected_manifest_hash", ""))
                if exp_hash and meta.get("manifest_hash") != exp_hash:
                    return {"ok": False, "error": "Recovery aborted: manifest hash mismatch."}
            dirs = self._dirs_for(scope)
            files = self.files if scope == "desktop" else self.__dict__.setdefault("scope_files", {}).setdefault(scope, {})
            if rel in dirs:
                return {"ok": False, "error": "Recovery aborted: original directory path already exists."}
            snap = self.quarantine.pop(q_path, None)
            if snap is None:
                return {"ok": False, "error": "Recovery aborted: quarantined directory not found."}
            for d in snap["dirs"]:
                dirs.add(d)
            files.update(snap["files"])
            return {"ok": True, "op": op, "path": f"{self._root_path(scope)}\\{rel.replace('/', chr(92))}", "restored": True}

        return {"ok": False, "error": f"Unknown op: {op}"}


@pytest.fixture
def fake_win(monkeypatch: pytest.MonkeyPatch) -> FakeWindowsBridge:
    bridge = FakeWindowsBridge()
    wa.set_bridge_runner(bridge)
    wa.clear_windows_audit_and_journal()
    yield bridge
    wa.set_bridge_runner(None)
    wa.clear_windows_audit_and_journal()


def test_desktop_discovery_and_onedrive_redirection(fake_win: FakeWindowsBridge) -> None:
    status = wa.get_integration_status()
    assert status["available"] is True
    assert status["desktop_path"] == r"C:\Users\alice\OneDrive\Desktop"
    assert status["authorized_roots"]["desktop"] is True
    assert status["authorized_roots"]["documents"] is False

    # Reparse-point Desktop root is rejected
    fake_win.desktop_is_reparse = True
    with pytest.raises(security.SecurityError, match="reparse point"):
        wa.resolve_desktop_path()


def test_wsl_unavailable_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    wa.set_bridge_runner(None)
    monkeypatch.setattr(wa, "is_wsl", lambda: False)
    status = wa.get_integration_status()
    assert status["available"] is False
    assert status["wsl_detected"] is False
    res = wa.windows_mkdir("DemoFolder")
    assert res["success"] is False
    assert "WSL" in res["error"] or "unavailable" in res["error"].lower()


def test_desktop_demo_folder_and_file_closed_loop_and_hud(fake_win: FakeWindowsBridge) -> None:
    goal = "Create a folder named SentientOS Demo on my Desktop and create hello.txt inside it with Hello from SentientOS."
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    prop = daemon.submit_goal(goal)
    assert prop["status"] == "pending_approval"
    assert prop["scope"] == "Windows Desktop"
    assert len(prop["pending_tickets"]) == 1
    assert prop["pending_tickets"][0]["tool"] == "windows_mkdir"

    hud = render_hud(build_hud_state_from_result(goal, prop), prefer_rich=False)
    assert "Windows Desktop" in hud
    assert "Approval: Required" in hud
    assert "Create Desktop/SentientOS Demo/" in hud

    mem = GovernedMemory()
    res = run_closed_loop(goal, memory=mem, approver=lambda _t: True, router=LLMRouter.from_env(env={}))
    assert res["status"] == "done"
    assert "SentientOS Demo" in fake_win.dirs
    assert fake_win.files["SentientOS Demo/hello.txt"] == b"Hello from SentientOS"
    assert mem.verify_audit_integrity() is True

    # Audit log must never contain file contents
    logs = wa.get_windows_audit_log()
    assert len(logs) >= 2
    assert all("Hello from SentientOS" not in str(ev) for ev in logs)
    assert any(ev["verification_result"] == "passed" for ev in logs)


def test_move_file_collision_and_recovery(fake_win: FakeWindowsBridge) -> None:
    assert wa.windows_mkdir("Target")["success"] is True
    assert wa.windows_create_file("source.txt", "secret-body-not-logged")["success"] is True
    assert wa.windows_create_file("Target/existing.txt", "keep-me")["success"] is True

    # Collision rejected without overwriting
    coll = wa.windows_move_file("source.txt", "Target/existing.txt")
    assert coll["success"] is False
    assert "collision" in coll["error"].lower() or "exists" in coll["error"].lower()
    assert fake_win.files["source.txt"] == b"secret-body-not-logged"
    assert fake_win.files["Target/existing.txt"] == b"keep-me"

    # Successful move + verification + journaled recovery
    mv = wa.windows_move_file("source.txt", "Target/moved.txt")
    assert mv["success"] is True
    assert wa.verify_windows_result("windows_move_file", mv) is True
    rec = wa.recover_windows_operation(mv["operation_id"])
    assert rec["recovered"] is True
    assert fake_win.files["source.txt"] == b"secret-body-not-logged"
    assert "Target/moved.txt" not in fake_win.files

    # File content never appears in audit log
    assert all("secret-body-not-logged" not in str(ev) for ev in wa.get_windows_audit_log())


def test_security_rejections_traversal_scope_extensions_size_reparse(fake_win: FakeWindowsBridge) -> None:
    # Unauthorized root
    assert wa.windows_mkdir("x", scope="documents")["success"] is False
    # Traversal
    assert wa.windows_mkdir("../escape")["success"] is False
    # Absolute / drive / UNC
    assert wa.windows_mkdir(r"C:\Windows\System32")["success"] is False
    assert wa.windows_mkdir("//server/share/x")["success"] is False
    # Disallowed extension
    assert wa.windows_create_file("evil.exe", "bin")["success"] is False
    assert wa.windows_create_file("script.ps1", "echo hi")["success"] is False
    # Oversized file
    assert wa.windows_create_file("big.txt", "a" * (wa.WINDOWS_MAX_FILE_SIZE + 1))["success"] is False
    # Reparse point inside Desktop
    fake_win.reparse_paths.add("link_dir")
    assert wa.windows_mkdir("link_dir/sub")["success"] is False


def test_approval_replay_expiry_and_content_binding(fake_win: FakeWindowsBridge) -> None:
    orch = HybridOrchestrator()
    goal = "create file note.txt on my Desktop with content 'original'"
    prop = orch.propose_goal(goal)
    assert prop["status"] == "pending_approval"
    t = prop["proposals"][0]["ticket"]
    step = prop["proposals"][0]["step"]
    orch.tickets.approve(t.ticket_id, actor="human")

    # Tampered content must be rejected
    tampered = dict(step.params, content="tampered")
    res_tampered = orch.exec_ticket(t.ticket_id, prop["goal_hash"], step.tool, tampered)
    assert res_tampered["status"] == "denied"

    # Valid approval succeeds (create parent dir first not needed for root Desktop)
    ok_res = orch.exec_ticket(t.ticket_id, prop["goal_hash"], step.tool, step.params)
    assert ok_res["status"] == "ok"

    # Replay must be rejected
    replay = orch.exec_ticket(t.ticket_id, prop["goal_hash"], step.tool, step.params)
    assert replay["status"] == "denied"
    assert "replay" in replay["error"].lower()

    # Expired ticket must be rejected
    t_exp = orch.tickets.propose(prop["goal_hash"], orch.writer.name, "windows_mkdir", {"path": "Late", "scope": "desktop"}, ttl_seconds=-1)
    with pytest.raises(security.SecurityError, match="expired"):
        orch.tickets.approve(t_exp.ticket_id, actor="human")


def test_independent_verification_and_bridge_failure(fake_win: FakeWindowsBridge) -> None:
    fake_win.fake_missing_after_create = True
    res = wa.windows_create_file("ghost.txt", "boo")
    assert res["success"] is True  # worker reports success
    verifier = VerifierAuditorWorker()
    assert verifier.verify_result("windows_create_file", res) is False  # verifier catches missing file

    fake_win.fake_missing_after_create = False
    fake_win.fail_op = "mkdir"
    fail_res = wa.windows_mkdir("WillFail")
    assert fail_res["success"] is False
    assert "Simulated bridge failure" in fail_res["error"]


def test_streamlit_executor_uses_same_security_gateway(fake_win: FakeWindowsBridge) -> None:
    plan = parse_command("create folder named SharedDemo on my Desktop")
    pending = execute_plan(plan, session_id="streamlit-test", approval_token=None)
    assert pending["status"] == "pending_approval"
    tok = pending["approval_token"]
    assert tok

    done = execute_plan(plan, session_id="streamlit-test", approval_token=tok)
    assert done["status"] == "done"
    assert "SharedDemo" in fake_win.dirs

    # Replay of same approval token fails closed
    replayed = execute_plan(plan, session_id="streamlit-test", approval_token=tok)
    assert replayed["status"] == "failed"


def test_multistep_natural_language_desktop_inside_the_folder(fake_win: FakeWindowsBridge) -> None:
    goal = "Create a folder named Test on my desktop and inside the folder create a file named hello.txt with content success"
    plan = parse_command(goal)
    assert plan.understood is True
    assert len(plan.steps) == 2
    assert plan.steps[0].tool == "windows_mkdir"
    assert plan.steps[0].params == {"path": "Test", "scope": "desktop"}
    assert plan.steps[0].requires_approval is True
    assert plan.steps[1].tool == "windows_create_file"
    assert plan.steps[1].params["path"] == "Test/hello.txt"
    assert plan.steps[1].params["content"] == "success"
    assert plan.steps[1].params["scope"] == "desktop"
    assert plan.steps[1].requires_approval is True

    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    prop = daemon.submit_goal(goal)
    assert prop["status"] == "pending_approval"
    assert prop["scope"] == "Windows Desktop"
    assert len(prop["pending_tickets"]) == 1
    assert prop["pending_tickets"][0]["tool"] == "windows_mkdir"
    # Nothing executed before approval
    assert "Test" not in fake_win.dirs
    assert "Test/hello.txt" not in fake_win.files

    mem = GovernedMemory()
    res = run_closed_loop(goal, memory=mem, approver=lambda _t: True, router=LLMRouter.from_env(env={}))
    assert res["status"] == "done"
    assert "Test" in fake_win.dirs
    assert fake_win.files["Test/hello.txt"] == b"success"


def test_consecutive_hud_submissions_no_contamination(fake_win: FakeWindowsBridge) -> None:
    from sentientos.cli import run_hud_loop

    g1 = "Create a folder named SentientOS Demo on my Desktop and create hello.txt inside it with Hello from SentientOS."
    g2 = "Create a folder named Test on my desktop and inside the folder create a file named hello.txt with content success"
    inputs = iter([g1, "n", g2, "y", "y", "quit"])
    outputs: list[str] = []
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    rc = run_hud_loop(daemon, input_fn=lambda _p: next(inputs), output_fn=outputs.append)
    assert rc == 0

    joined = "\n".join(outputs)
    normalized = " ".join(joined.replace("│", " ").split())
    assert "Command not recognised" not in joined
    # Goal 2 must never be prefixed with Goal 1 text
    assert f"Hello from SentientOS.{g2}" not in joined
    assert f"Hello from SentientOS. {g2}" not in normalized
    assert g2 in normalized
    assert "SentientOS Demo" not in fake_win.dirs
    assert "Test" in fake_win.dirs
    assert fake_win.files["Test/hello.txt"] == b"success"


def test_workspace_still_works_and_unavailable_windows_errors_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sentientos import tools as tools_mod

    ws = tmp_path / "workspace"
    ws.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", ws.resolve())
    monkeypatch.setattr(tools_mod, "WORKSPACE_ROOT", ws.resolve())

    # Workspace request still succeeds without Windows bridge
    wa.set_bridge_runner(None)
    monkeypatch.setattr(wa, "is_wsl", lambda: False)
    ws_res = run_closed_loop(
        "create folder ws_ok",
        memory=GovernedMemory(),
        approver=lambda _t: True,
        router=LLMRouter.from_env(env={}),
    )
    assert ws_res["status"] == "done"
    assert (ws / "ws_ok").is_dir()

    # Windows Desktop request fails with actionable error and never redirects to workspace
    desk_res = run_closed_loop(
        "Create a folder named Test on my desktop and inside the folder create a file named hello.txt with content success",
        memory=GovernedMemory(),
        approver=lambda _t: True,
        router=LLMRouter.from_env(env={}),
    )
    assert desk_res["status"] != "done"
    assert not (ws / "Test").exists()
    err_str = str(desk_res.get("result", {}))
    assert "WSL" in err_str or "unavailable" in err_str.lower()


def test_windows_delete_folder_parsing_approval_and_verification(fake_win: FakeWindowsBridge) -> None:
    assert wa.windows_mkdir("Test")["success"] is True
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    # Explicit "empty folder" uses windows_delete_dir
    prop_empty = daemon.submit_goal("delete the empty folder named Test from desktop")
    assert prop_empty["status"] == "pending_approval"
    assert prop_empty["risk"] == "HIGH"
    assert prop_empty["tool"] == "windows_delete_dir"
    assert prop_empty["params"] == {"path": "Test", "scope": "desktop"}
    assert prop_empty["scope"] == "Windows Desktop/Test"
    assert "Windows Desktop/Test" in prop_empty["diff_preview"]
    assert "Test" in fake_win.dirs  # not deleted before approval

    daemon.approve(prop_empty["ticket_id"], actor="human")
    done = daemon.exec_pending(prop_empty["ticket_id"])
    assert done["status"] == "done"
    assert "Test" not in fake_win.dirs
    assert any(ev["operation_type"] == "windows_delete_dir" and ev["verification_result"] == "passed" for ev in wa.get_windows_audit_log())


def test_windows_delete_multiple_targets_and_file_from_desktop(fake_win: FakeWindowsBridge) -> None:
    assert wa.windows_mkdir("test")["success"] is True
    assert wa.windows_create_file("hello.txt", "bye")["success"] is True
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    prop = daemon.submit_goal("delete the folder named test and hello.txt from desktop")
    assert prop["status"] == "pending_approval"
    tickets = prop["pending_tickets"]
    assert len(tickets) == 2
    # Dependency-aware ordering: file deletion precedes directory deletion
    assert tickets[0]["tool"] == "windows_delete_file"
    assert tickets[0]["params"] == {"path": "hello.txt", "scope": "desktop"}
    assert tickets[0]["risk"] == "HIGH"
    assert tickets[1]["tool"] == "windows_delete_dir"
    assert tickets[1]["params"] == {"path": "test", "scope": "desktop"}
    assert tickets[1]["risk"] == "HIGH"

    for t in tickets:
        daemon.approve(t["ticket_id"], actor="human")
        res = daemon.exec_pending(t["ticket_id"])
        assert res["status"] == "done"
    assert "test" not in fake_win.dirs
    assert "hello.txt" not in fake_win.files


def test_windows_delete_folder_and_nested_file_inside_it(fake_win: FakeWindowsBridge) -> None:
    assert wa.windows_mkdir("Test")["success"] is True
    assert wa.windows_create_file("Test/hello.txt", "success")["success"] is True
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    goal = "Delete folder named Test from desktop and also the file named hello.txt inside it"
    prop = daemon.submit_goal(goal)
    assert prop["status"] == "pending_approval"
    tickets = prop["pending_tickets"]
    assert len(tickets) == 2
    assert tickets[0]["tool"] == "windows_delete_file"
    assert tickets[0]["params"] == {"path": "Test/hello.txt", "scope": "desktop"}
    assert tickets[0]["scope"] == "Windows Desktop/Test/hello.txt"
    assert tickets[0]["risk"] == "HIGH"
    assert tickets[1]["tool"] == "windows_delete_dir"
    assert tickets[1]["params"] == {"path": "Test", "scope": "desktop"}
    assert tickets[1]["scope"] == "Windows Desktop/Test"
    assert tickets[1]["risk"] == "HIGH"

    # Nothing deleted before approval
    assert "Test" in fake_win.dirs
    assert "Test/hello.txt" in fake_win.files

    # Approve and execute in order: file first, then empty directory
    daemon.approve(tickets[0]["ticket_id"], actor="human")
    r_file = daemon.exec_pending(tickets[0]["ticket_id"])
    assert r_file["status"] == "done"
    assert "Test/hello.txt" not in fake_win.files
    assert "Test" in fake_win.dirs

    daemon.approve(tickets[1]["ticket_id"], actor="human")
    r_dir = daemon.exec_pending(tickets[1]["ticket_id"])
    assert r_dir["status"] == "done"
    assert "Test" not in fake_win.dirs

    # Ambiguous "inside it" without parent folder must be rejected before approval
    amb = daemon.submit_goal("delete the file named hello.txt inside it from desktop")
    assert amb["status"] == "denied"
    assert "ambiguous" in amb["error"].lower()


def test_windows_delete_trailing_file_label_and_precheck_blocks_parent_dir(fake_win: FakeWindowsBridge) -> None:
    assert wa.windows_mkdir("Test")["success"] is True
    assert wa.windows_create_file("Test/hello.txt", "ok")["success"] is True
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    goal = "delete Test folder from my desktop and hello.txt file in it"
    prop = daemon.submit_goal(goal)
    assert prop["status"] == "pending_approval"
    tickets = prop["pending_tickets"]
    assert len(tickets) == 2
    assert tickets[0]["tool"] == "windows_delete_file"
    assert tickets[0]["params"] == {"path": "Test/hello.txt", "scope": "desktop"}
    assert tickets[0]["risk"] == "HIGH"
    assert tickets[1]["tool"] == "windows_delete_dir"
    assert tickets[1]["params"] == {"path": "Test", "scope": "desktop"}
    assert tickets[1]["risk"] == "HIGH"

    # Disallowed child file extension must reject whole compound plan (never prompt for parent dir)
    bad = daemon.submit_goal("delete Test folder from my desktop and payload.exe file in it")
    assert bad["status"] == "denied"
    assert "pending_tickets" not in bad
    assert "Test" in fake_win.dirs
    assert "Test/hello.txt" in fake_win.files


def test_windows_delete_all_four_reported_forms(fake_win: FakeWindowsBridge) -> None:
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    # 1. Explicit Desktop/... paths with "and then delete the empty folder"
    p1 = daemon.submit_goal("Delete the file Desktop/Test/hello.txt and then delete the empty folder Desktop/Test")
    assert p1["status"] == "pending_approval"
    assert len(p1["pending_tickets"]) == 2
    assert p1["pending_tickets"][0]["tool"] == "windows_delete_file"
    assert p1["pending_tickets"][0]["params"] == {"path": "Test/hello.txt", "scope": "desktop"}
    assert p1["pending_tickets"][1]["tool"] == "windows_delete_dir"
    assert p1["pending_tickets"][1]["params"] == {"path": "Test", "scope": "desktop"}

    # 2. "delete Test folder from my desktop" -> windows_delete_tree (with manifest)
    assert wa.windows_mkdir("Test")["success"] is True
    assert wa.windows_create_file("Test/hello.txt", "keep")["success"] is True
    p2 = daemon.submit_goal("delete Test folder from my desktop")
    assert p2["status"] == "pending_approval"
    assert p2["tool"] == "windows_delete_tree"
    assert p2["params"]["path"] == "Test"
    assert p2["params"]["scope"] == "desktop"
    assert "manifest_hash" in p2["params"]
    assert "hello.txt" in p2["diff_preview"]
    assert "Test" in fake_win.dirs

    # Explicit "empty folder" still blocks non-empty directories
    p2_empty = daemon.submit_goal("delete the empty folder named Test from my desktop")
    assert p2_empty["status"] == "pending_approval"
    assert p2_empty["tool"] == "windows_delete_dir"
    daemon.approve(p2_empty["ticket_id"], actor="human")
    r2 = daemon.exec_pending(p2_empty["ticket_id"])
    assert r2["status"] != "done"
    assert "Test" in fake_win.dirs

    # 3. "delete hello.txt from my desktop folder Test" -> windows_delete_file("Test/hello.txt")
    p3 = daemon.submit_goal("delete hello.txt from my desktop folder Test")
    assert p3["status"] == "pending_approval"
    assert p3["tool"] == "windows_delete_file"
    assert p3["params"] == {"path": "Test/hello.txt", "scope": "desktop"}

    # 4. "delete the file hello.txt inside folder Test from my desktop" -> windows_delete_file("Test/hello.txt")
    p4 = daemon.submit_goal("delete the file hello.txt inside folder Test from my desktop")
    assert p4["status"] == "pending_approval"
    assert p4["tool"] == "windows_delete_file"
    assert p4["params"] == {"path": "Test/hello.txt", "scope": "desktop"}
    daemon.approve(p4["ticket_id"], actor="human")
    r4 = daemon.exec_pending(p4["ticket_id"])
    assert r4["status"] == "done"
    assert "Test/hello.txt" not in fake_win.files
    assert "Test" in fake_win.dirs

    # Now empty folder deletion succeeds
    p5 = daemon.submit_goal("delete the empty Test folder from my desktop")
    daemon.approve(p5["ticket_id"], actor="human")
    r5 = daemon.exec_pending(p5["ticket_id"])
    assert r5["status"] == "done"
    assert "Test" not in fake_win.dirs


def test_windows_delete_tree_manifest_tamper_reparse_and_recovery(
    fake_win: FakeWindowsBridge, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Nested folder with multiple file types
    assert wa.windows_mkdir("Test")["success"] is True
    assert wa.windows_mkdir("Test/sub")["success"] is True
    assert wa.windows_create_file("Test/hello.txt", "hello")["success"] is True
    assert wa.windows_create_file("Test/sub/readme.md", "# hi")["success"] is True
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    # Propose recursive delete -> single HIGH-risk ticket bound to manifest
    prop = daemon.submit_goal("Delete the Test folder from my Desktop.")
    assert prop["status"] == "pending_approval"
    assert prop["tool"] == "windows_delete_tree"
    assert prop["risk"] == "HIGH"
    assert prop["scope"] == "Windows Desktop/Test"
    assert "2 file(s), 1 directorie(s), 9 bytes" in prop["diff_preview"]
    assert "hello.txt" in prop["diff_preview"]
    assert "sub/readme.md" in prop["diff_preview"]
    assert "WARNING:" in prop["diff_preview"]
    assert "Test" in fake_win.dirs  # nothing deleted before approval

    # Tree modification after approval must fail closed
    assert wa.windows_create_file("Test/extra.txt", "sneaky")["success"] is True
    daemon.approve(prop["ticket_id"], actor="human")
    tampered = daemon.exec_pending(prop["ticket_id"])
    assert tampered["status"] != "done"
    assert "manifest mismatch" in str(tampered).lower()
    assert "Test" in fake_win.dirs

    # Fresh approval against updated tree succeeds permanently (no quarantine created)
    prop2 = daemon.submit_goal("Delete the Test folder from my Desktop.")
    assert prop2["status"] == "pending_approval"
    assert "3 file(s), 1 directorie(s)" in prop2["diff_preview"]
    assert "PERMANENTLY deleted" in prop2["diff_preview"]
    assert "quarantine" not in prop2["diff_preview"].lower()
    daemon.approve(prop2["ticket_id"], actor="human")
    done = daemon.exec_pending(prop2["ticket_id"])
    assert done["status"] == "done"
    assert "Test" not in fake_win.dirs
    assert "Test/sub/readme.md" not in fake_win.files
    assert done["result"]["result"]["data"]["permanently_deleted"] is True
    assert done["result"]["result"]["data"]["recoverable"] is False
    assert not fake_win.quarantine

    # Restore fixture folder for subsequent security checks
    assert wa.windows_mkdir("Test")["success"] is True
    assert wa.windows_mkdir("Test/sub")["success"] is True
    assert wa.windows_create_file("Test/sub/readme.md", "# hi")["success"] is True

    # Reparse point inside tree must be rejected before approval
    fake_win.reparse_paths.add("Test/sub")
    rp = daemon.submit_goal("Delete the Test folder from my Desktop.")
    assert rp["status"] == "denied"
    assert "reparse point" in rp["error"].lower()
    fake_win.reparse_paths.discard("Test/sub")

    # Protected directory / traversal / unauthorized root rejected
    assert daemon.submit_goal("Delete the .sentientos_quarantine folder from my Desktop.")["status"] == "denied"
    assert daemon.submit_goal("Delete the ../escape folder from my Desktop.")["status"] == "denied"
    assert daemon.submit_goal("Delete the Test folder from documents.")["status"] == "denied"

    # Empty folder tree delete works
    assert wa.windows_mkdir("EmptyTree")["success"] is True
    pe = daemon.submit_goal("Delete the EmptyTree folder from my Desktop.")
    assert pe["status"] == "pending_approval"
    assert "0 file(s), 0 directorie(s), 0 bytes" in pe["diff_preview"]
    daemon.approve(pe["ticket_id"], actor="human")
    assert daemon.exec_pending(pe["ticket_id"])["status"] == "done"
    assert "EmptyTree" not in fake_win.dirs

    # Adapter unavailable fails safely
    wa.set_bridge_runner(None)
    monkeypatch.setattr(wa, "is_wsl", lambda: False)
    unavail = daemon.submit_goal("Delete the Test folder from my Desktop.")
    assert unavail["status"] == "denied"
    assert "WSL" in unavail["error"] or "unavailable" in unavail["error"].lower()


def test_multi_destination_desktop_and_downloads_independent_tickets(
    fake_win: FakeWindowsBridge, capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sentientos import tools as tools_mod
    from sentientos.cli import handle_line

    ws = tmp_path / "workspace"
    ws.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", ws.resolve())
    monkeypatch.setattr(tools_mod, "WORKSPACE_ROOT", ws.resolve())

    # 1. Desktop-only and Downloads-only
    p_desk = parse_command("create a folder named d_only on my desktop")
    assert p_desk.understood and len(p_desk.steps) == 1
    assert p_desk.steps[0].tool == "windows_mkdir"
    assert p_desk.steps[0].params == {"path": "d_only", "scope": "desktop"}

    p_dl = parse_command("create a folder named dl_only in my downloads folder")
    assert p_dl.understood and len(p_dl.steps) == 1
    assert p_dl.steps[0].tool == "windows_mkdir"
    assert p_dl.steps[0].params == {"path": "dl_only", "scope": "downloads"}

    # 2. Both Desktop and Downloads in one goal -> 2 independent tasks & tickets
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    goal = "create a folder named test2 in my desktop and in the downloads folder"
    prop = daemon.submit_goal(goal)
    assert prop["status"] == "pending_approval"
    tickets = prop["pending_tickets"]
    assert len(tickets) == 2
    assert tickets[0]["tool"] == "windows_mkdir"
    assert tickets[0]["scope"] == "Windows Desktop"
    assert tickets[1]["tool"] == "windows_mkdir"
    assert tickets[1]["scope"] == "Windows Downloads"
    assert tickets[0]["ticket_id"] != tickets[1]["ticket_id"]
    assert not (ws / "test2").exists()  # never redirected into workspace

    # 3. Bare 'y' while multiple tickets are pending must NOT execute or be parsed as a new goal
    handle_line(daemon, "y")
    out = capsys.readouterr().out
    assert "ambiguous_approval" in out
    assert "Command not recognised" not in out
    assert "test2" not in fake_win.scope_dirs["desktop"]
    assert "test2" not in fake_win.scope_dirs["downloads"]

    # 4. Approve and execute only Desktop ticket -> Downloads stays untouched
    t_desk, t_dl = tickets[0]["ticket_id"], tickets[1]["ticket_id"]
    daemon.approve(t_desk, actor="human")
    r_desk = daemon.exec_pending(t_desk)
    assert r_desk["status"] == "done"
    assert "test2" in fake_win.scope_dirs["desktop"]
    assert "test2" not in fake_win.scope_dirs["downloads"]

    # 5. Bare 'y' with single pending ticket still fails safe and guides explicit command
    handle_line(daemon, "y")
    out2 = capsys.readouterr().out
    assert "approval_required" in out2
    assert t_dl in out2
    assert "test2" not in fake_win.scope_dirs["downloads"]

    # 6. Partial failure: simulate Downloads failure -> fails cleanly without claiming success
    fake_win.fail_scope = "downloads"
    daemon.approve(t_dl, actor="human")
    r_dl_fail = daemon.exec_pending(t_dl)
    assert r_dl_fail["status"] != "done"
    assert "test2" not in fake_win.scope_dirs["downloads"]

    # 7. Fresh Downloads ticket succeeds with independent verification
    fake_win.fail_scope = None
    p_dl2 = daemon.submit_goal("create a folder named test2 in my downloads folder")
    daemon.approve(p_dl2["ticket_id"], actor="human")
    r_dl_ok = daemon.exec_pending(p_dl2["ticket_id"])
    assert r_dl_ok["status"] == "done"
    assert "test2" in fake_win.scope_dirs["downloads"]
    assert not (ws / "test2").exists()


def test_create_name_before_folder_multi_dest_and_dedup(fake_win: FakeWindowsBridge) -> None:
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    # Exact reported phrasing: name before "folder"
    p = daemon.submit_goal("create Test2 folder in my desktop and in downloads folder")
    assert p["status"] == "pending_approval"
    tickets = p["pending_tickets"]
    assert len(tickets) == 2
    assert tickets[0]["tool"] == "windows_mkdir"
    assert tickets[0]["scope"] == "Windows Desktop"
    assert tickets[1]["tool"] == "windows_mkdir"
    assert tickets[1]["scope"] == "Windows Downloads"

    # Duplicate destination is deduplicated to 1 ticket
    p_dup = daemon.submit_goal("create DupDir folder in my desktop and on my desktop")
    assert p_dup["status"] == "pending_approval"
    assert len(p_dup["pending_tickets"]) == 1
    assert p_dup["pending_tickets"][0]["scope"] == "Windows Desktop"

    # Downloads root resolution failure explains clearly and never redirects to Desktop
    fake_win.fail_scope = "downloads"
    r_dl = wa.windows_mkdir("NoRedirect", scope="downloads")
    assert r_dl["success"] is False
    assert "downloads" in r_dl["error"].lower()
    assert "NoRedirect" not in fake_win.scope_dirs["desktop"]
    assert "NoRedirect" not in fake_win.scope_dirs["downloads"]


def test_downloads_delete_file_empty_dir_tree_and_failures(fake_win: FakeWindowsBridge) -> None:
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    dl_files = fake_win.__dict__.setdefault("scope_files", {}).setdefault("downloads", {})

    # 1. Exact reported phrasing: "delete Test2 from downloads folder" -> windows_delete_tree
    assert wa.windows_mkdir("Test2", scope="downloads")["success"] is True
    dl_files["Test2/note.txt"] = b"hello"
    p_tree = daemon.submit_goal("delete Test2 from downloads folder")
    assert p_tree["status"] == "pending_approval"
    assert p_tree["tool"] == "windows_delete_tree"
    assert p_tree["scope"] == "Windows Downloads/Test2"
    assert p_tree["risk"] == "HIGH"
    assert "manifest_hash" in p_tree["params"]
    assert "note.txt" in p_tree["diff_preview"]

    # Tree modification after approval must reject
    dl_files["Test2/changed.txt"] = b"x"
    daemon.approve(p_tree["ticket_id"], actor="human")
    bad_exec = daemon.exec_pending(p_tree["ticket_id"])
    assert bad_exec["status"] != "done"
    assert "manifest mismatch" in str(bad_exec).lower()
    assert "Test2" in fake_win.scope_dirs["downloads"]

    # Fresh approval succeeds and recovers cleanly
    p_tree2 = daemon.submit_goal("delete Test2 from downloads folder")
    daemon.approve(p_tree2["ticket_id"], actor="human")
    ok_tree = daemon.exec_pending(p_tree2["ticket_id"])
    assert ok_tree["status"] == "done"
    assert "Test2" not in fake_win.scope_dirs["downloads"]

    # 2. Downloads file deletion
    dl_files["old.txt"] = b"bye"
    p_file = daemon.submit_goal("delete old.txt from downloads folder")
    assert p_file["status"] == "pending_approval"
    assert p_file["tool"] == "windows_delete_file"
    assert p_file["params"] == {"path": "old.txt", "scope": "downloads"}
    daemon.approve(p_file["ticket_id"], actor="human")
    assert daemon.exec_pending(p_file["ticket_id"])["status"] == "done"
    assert "old.txt" not in dl_files

    # 3. Downloads empty-folder deletion
    assert wa.windows_mkdir("EmptyDL", scope="downloads")["success"] is True
    p_empty = daemon.submit_goal("delete the empty folder named EmptyDL from downloads")
    assert p_empty["status"] == "pending_approval"
    assert p_empty["tool"] == "windows_delete_dir"
    assert p_empty["params"] == {"path": "EmptyDL", "scope": "downloads"}
    daemon.approve(p_empty["ticket_id"], actor="human")
    assert daemon.exec_pending(p_empty["ticket_id"])["status"] == "done"
    assert "EmptyDL" not in fake_win.scope_dirs["downloads"]

    # 4. Unauthorized root and resolver failure stay fail-closed
    assert daemon.submit_goal("delete secret from documents folder")["status"] == "denied"
    assert daemon.submit_goal("delete ../escape from downloads folder")["status"] == "denied"
    fake_win.fail_scope = "downloads"
    assert wa.windows_mkdir("StillThere", scope="desktop")["success"] is True
    assert daemon.submit_goal("delete StillThere from downloads folder")["status"] == "denied"
    assert "StillThere" in fake_win.scope_dirs["desktop"]


def test_quarantine_protected_across_all_ops_and_restart_recovery(fake_win: FakeWindowsBridge) -> None:
    # 1. Quarantine root and contents blocked across every Windows entry point
    for scope in ("desktop", "downloads"):
        assert wa.windows_mkdir(".sentientos_quarantine", scope=scope)["success"] is False
        assert wa.windows_mkdir(".sentientos_quarantine/sub", scope=scope)["success"] is False
        assert wa.windows_create_file(".sentientos_quarantine/a.txt", "x", scope=scope)["success"] is False
        assert wa.windows_move_file(".sentientos_quarantine/a.txt", "b.txt", scope=scope)["success"] is False
        assert wa.windows_move_file("a.txt", ".sentientos_quarantine/b.txt", scope=scope)["success"] is False
        assert wa.windows_delete_file(".sentientos_quarantine/a.txt", scope=scope)["success"] is False
        assert wa.windows_delete_dir(".sentientos_quarantine", scope=scope)["success"] is False
        assert wa.windows_delete_tree(".sentientos_quarantine", "0" * 64, scope=scope)["success"] is False

    # 2. Legacy quarantined Downloads folder still recovers after process restart
    op_id = "win-legacy001"
    q_path = f"{fake_win.downloads_path}\\.sentientos_quarantine\\{op_id}\\RestartTest"
    dl_files = fake_win.__dict__.setdefault("scope_files", {}).setdefault("downloads", {})
    valid_hash = hashlib.sha256(b"legacy").hexdigest()
    fake_win.quarantine[q_path] = {
        "scope": "downloads",
        "rel": "RestartTest",
        "dirs": ["RestartTest"],
        "files": {"RestartTest/data.txt": b"persist-me"},
    }
    fake_win.quarantine_meta[("downloads", op_id)] = {
        "operation_id": op_id,
        "operation_type": "windows_delete_tree",
        "scope": "downloads",
        "original_rel": "RestartTest",
        "original_path": f"{fake_win.downloads_path}\\RestartTest",
        "quarantine_path": q_path,
        "manifest_hash": valid_hash,
        "file_count": 1,
        "dir_count": 0,
        "total_bytes": 10,
    }
    wa.clear_windows_audit_and_journal()
    assert wa.get_journal_entry(op_id) is None

    # 3. Corrupted manifest hash must fail closed
    fake_win.quarantine_meta[("downloads", op_id)]["manifest_hash"] = "not-a-valid-sha256"
    assert wa.recover_windows_operation(op_id)["recovered"] is False
    assert "RestartTest" not in fake_win.scope_dirs["downloads"]

    # Restore valid metadata -> recovery succeeds after restart and verifies disk state
    fake_win.quarantine_meta[("downloads", op_id)]["manifest_hash"] = valid_hash
    rec = wa.recover_windows_operation(op_id)
    assert rec["recovered"] is True
    assert rec["verified"] is True
    assert "RestartTest" in fake_win.scope_dirs["downloads"]
    assert dl_files["RestartTest/data.txt"] == b"persist-me"

    # 4. Missing metadata fails closed
    assert wa.recover_windows_operation("win-doesnotexist")["recovered"] is False


def test_windows_delete_rejects_non_empty_unauthorized_traversal_and_unavailable(
    fake_win: FakeWindowsBridge, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert wa.windows_mkdir("NonEmpty")["success"] is True
    assert wa.windows_create_file("NonEmpty/keep.txt", "data")["success"] is True
    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))

    # Non-empty explicit empty-folder deletion must fail closed
    prop = daemon.submit_goal("delete the empty folder named NonEmpty from desktop")
    assert prop["status"] == "pending_approval"
    daemon.approve(prop["ticket_id"], actor="human")
    res = daemon.exec_pending(prop["ticket_id"])
    assert res["status"] != "done"
    assert "NonEmpty" in fake_win.dirs
    assert "NonEmpty/keep.txt" in fake_win.files

    # Unauthorized root and traversal rejected before approval
    bad_root = daemon.submit_goal("delete the folder named Secret from documents")
    assert bad_root["status"] == "denied"
    bad_trav = daemon.submit_goal("delete the folder named ../escape from desktop")
    assert bad_trav["status"] == "denied"

    # Windows adapter unavailable produces clear error
    wa.set_bridge_runner(None)
    monkeypatch.setattr(wa, "is_wsl", lambda: False)
    unavail = daemon.submit_goal("delete hello.txt from desktop", approver=lambda _t: True)
    assert unavail["status"] != "done"
    assert "WSL" in str(unavail) or "unavailable" in str(unavail).lower()


