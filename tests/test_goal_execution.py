"""Tests for multi-step goal execution, scoped workspace tools, and secret isolation."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos import tools as tools_mod
from sentientos.daemon import JarvisDaemon
from sentientos.lifecycle import STAGES, run_closed_loop
from sentientos.llm_router import LLMRouter, RoleConfig
from sentientos.memory import GovernedMemory
from sentientos.tools import (
    tool_delete_file,
    tool_mkdir_scope,
    tool_patch_file,
    tool_search_text,
    tool_summarize_workspace,
)


@pytest.fixture
def isolated_ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    ws = tmp_path / "workspace"
    ws.mkdir()
    monkeypatch.setattr(security, "WORKSPACE_ROOT", ws.resolve())
    monkeypatch.setattr(tools_mod, "WORKSPACE_ROOT", ws.resolve())
    (ws / "notes.txt").write_text("SentientOS autonomous runtime notes\nalpha line", encoding="utf-8")
    return ws


def test_ten_stage_lifecycle_complete_on_create(isolated_ws: Path) -> None:
    mem = GovernedMemory()
    router = LLMRouter.from_env(env={})
    res = run_closed_loop(
        "create file summary.txt with content 'verified goal'",
        memory=mem,
        approver=lambda _t: True,
        router=router,
    )
    assert res["status"] == "done"
    for stage in ("GOAL", "PLAN", "DECOMPOSE", "ALLOCATE", "SECURE", "EXECUTE", "OBSERVE", "EVALUATE", "LEARN"):
        assert stage in res["trace"]
    assert set(STAGES).issuperset(res["trace"])
    assert (isolated_ws / "summary.txt").read_text(encoding="utf-8") == "verified goal"
    assert mem.verify_audit_integrity() is True


def test_scoped_workspace_tools_patch_mkdir_search_summarize_delete(isolated_ws: Path) -> None:
    mk = tool_mkdir_scope("reports/2026")
    assert mk["success"] is True
    assert (isolated_ws / "reports" / "2026").is_dir()

    # Traversal and absolute paths blocked
    assert tool_mkdir_scope("../outside")["success"] is False
    assert tool_mkdir_scope("/tmp/evil")["success"] is False

    # Patch existing file
    bad_patch = tool_patch_file("notes.txt", "nonexistent marker", "replacement")
    assert bad_patch["success"] is False
    ok_patch = tool_patch_file("notes.txt", "alpha line", "beta line")
    assert ok_patch["success"] is True
    assert "beta line" in (isolated_ws / "notes.txt").read_text(encoding="utf-8")

    # Search text
    srch = tool_search_text("beta")
    assert srch["success"] is True
    assert srch["data"]["count"] == 1
    assert srch["data"]["matches"][0]["path"] == "notes.txt"

    # Summarize workspace
    summ = tool_summarize_workspace()
    assert summ["success"] is True
    assert summ["data"]["file_count"] == 1
    assert summ["data"]["by_extension"][".txt"] == 1

    # Delete valid file and block traversal/extension
    assert tool_delete_file("../escape.txt")["success"] is False
    assert tool_delete_file("evil.sh")["success"] is False
    dl = tool_delete_file("notes.txt")
    assert dl["success"] is True
    assert not (isolated_ws / "notes.txt").exists()


def test_env_secret_isolation_on_failure_and_audit(isolated_ws: Path) -> None:
    secret = "sk-test-secret-do-not-leak-0001"

    def failing_transport(cfg: RoleConfig, _prompt: str) -> str:
        raise TimeoutError(f"boom {cfg.api_key}")

    router = LLMRouter.from_env(
        env={
            "SENTIENTOS_PLANNER_MODEL": "mock-model",
            "SENTIENTOS_PLANNER_KEY": secret,
        },
        transport=failing_transport,
    )
    daemon = JarvisDaemon(router=router)
    res = daemon.submit_goal("read notes.txt")
    assert res["status"] == "done"
    assert secret not in repr(router.get_role("planner"))
    assert secret not in str(daemon.status())
    assert secret not in str(daemon.orchestrator.auditor.frames)


def test_p0_create_named_file_inside_workspace_with_exact_text(isolated_ws: Path) -> None:
    from sentientos.cli import run_hud_loop
    from sentientos.planner import parse_command
    from sentientos.voice import submit_via_voice_or_text

    goal = "Create a file named hello.txt inside the workspace with exactly the text hello."
    plan = parse_command(goal)
    assert plan.understood is True
    assert plan.command == "create_file"
    for step in plan.steps:
        assert step.params["path"] == "hello.txt"
        assert step.params["content"] == "hello"

    daemon = JarvisDaemon(router=LLMRouter.from_env(env={}))
    voice_res = submit_via_voice_or_text(daemon, goal, source="voice")
    text_res = submit_via_voice_or_text(daemon, goal, source="text")
    assert voice_res["status"] == "pending_approval"
    assert text_res["status"] == "pending_approval"
    assert voice_res["tool"] == text_res["tool"] == "create_file"
    assert "+hello" in voice_res["diff_preview"]
    assert voice_res["diff_preview"] == text_res["diff_preview"]

    # Approve and execute -> exact content written
    daemon.approve(text_res["ticket_id"], actor="human")
    exec_res = daemon.exec_pending(text_res["ticket_id"])
    assert exec_res["status"] == "done"
    assert (isolated_ws / "hello.txt").read_text(encoding="utf-8") == "hello"

    # Missing extension rejected by security policy (never auto-appends .txt)
    no_ext = daemon.submit_goal("create file readme with content 'hi'")
    assert no_ext["status"] == "failed"
    assert "extension ''" in no_ext["reason"]

    # Unsupported extension rejected
    bad_ext = daemon.submit_goal("create file evil.py with content 'print(1)'")
    assert bad_ext["status"] == "failed"
    assert ".py" in bad_ext["reason"]

    # Directory traversal rejected and never reaches execution
    trav = daemon.submit_goal("create file ../escape.txt with content 'nope'")
    assert trav["status"] == "failed"
    assert not (isolated_ws.parent / "escape.txt").exists()

    # HUD survives SecurityError / rejected goals and returns to ready state
    inputs = iter([
        "create file readme with content 'hi'",
        "create file ok.txt with content 'survived'",
        "y",
        "quit",
    ])
    outputs = []
    rc = run_hud_loop(daemon, input_fn=lambda _p: next(inputs), output_fn=outputs.append)
    assert rc == 0
    assert (isolated_ws / "ok.txt").read_text(encoding="utf-8") == "survived"
    assert any("extension ''" in line for line in outputs)

