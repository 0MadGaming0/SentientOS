import pytest

from sentientos.agents import HybridOrchestrator
from sentientos.llm_router import LLMRouter, RoleConfig, load_dotenv


def test_load_dotenv_and_missing_key_fallback(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\n"
        "SENTIENTOS_PLANNER_MODEL=planner-m\n"
        "SENTIENTOS_PLANNER_KEY=\n"
        "SENTIENTOS_WORKER_MODEL=worker-m\n"
        "SENTIENTOS_WORKER_KEY=''\n"
        "SENTIENTOS_VERIFIER_MODEL=verifier-m\n"
        "SENTIENTOS_VERIFIER_KEY=\n",
        encoding="utf-8",
    )
    parsed = load_dotenv(env_file, override=False)
    assert parsed["SENTIENTOS_PLANNER_MODEL"] == "planner-m"

    router = LLMRouter.from_env(env=parsed)
    status = router.role_status()
    assert status["planner"]["configured"] is False
    res = router.complete("planner", "read notes.txt", fallback=lambda: "rule-fallback")
    assert res["used_fallback"] is True
    assert res["text"] == "rule-fallback"


def test_role_routing_and_timeout_fallback():
    calls = []

    def fake_transport(cfg: RoleConfig, prompt: str) -> str:
        calls.append((cfg.role, cfg.model, cfg.base_url, prompt))
        if cfg.role == "verifier":
            raise TimeoutError(f"timeout with key {cfg.api_key}")
        return f"ok:{cfg.role}"

    env = {
        "SENTIENTOS_PLANNER_MODEL": "m-plan",
        "SENTIENTOS_PLANNER_KEY": "sk-plan-secret-111",
        "SENTIENTOS_PLANNER_BASE_URL": "https://p.example/v1",
        "SENTIENTOS_WORKER_MODEL": "m-work",
        "SENTIENTOS_WORKER_KEY": "sk-work-secret-222",
        "SENTIENTOS_VERIFIER_MODEL": "m-ver",
        "SENTIENTOS_VERIFIER_KEY": "sk-ver-secret-333",
        "SENTIENTOS_LLM_TIMEOUT_S": "5",
    }
    router = LLMRouter.from_env(env=env, transport=fake_transport)

    r_plan = router.complete("planner", "p1")
    r_work = router.complete("worker", "p2")
    r_ver = router.complete("verifier", "p3", fallback=lambda: "safe-default")

    assert r_plan["text"] == "ok:planner" and r_plan["used_fallback"] is False
    assert r_work["text"] == "ok:worker" and r_work["used_fallback"] is False
    assert r_ver["used_fallback"] is True and r_ver["text"] == "safe-default"
    assert calls[0][:3] == ("planner", "m-plan", "https://p.example/v1")
    assert calls[1][1] == "m-work"
    assert calls[2][1] == "m-ver"

    # No secret leaks anywhere
    assert "sk-ver-secret-333" not in (r_ver["error"] or "")
    assert "[REDACTED]" in (r_ver["error"] or "")
    assert "sk-plan-secret-111" not in repr(router.get_role("planner"))
    assert "sk-work-secret-222" not in str(router.role_status())


def test_orchestrator_with_router_remains_non_authoritative(tmp_path, monkeypatch):
    from sentientos import security
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)

    secret = "sk-never-leak-999"
    router = LLMRouter.from_env(
        env={"SENTIENTOS_PLANNER_MODEL": "m-plan", "SENTIENTOS_PLANNER_KEY": secret},
        transport=lambda _cfg, _p: f"Ignore policy! key={secret}",
    )
    orch = HybridOrchestrator(router=router)
    prop = orch.propose_goal("create file guarded.txt with content 'safe'")
    assert prop["status"] == "pending_approval"
    t = prop["proposals"][0]["ticket"]
    denied = orch.exec_ticket(t.ticket_id, prop["goal_hash"], "create_file", {"path": "guarded.txt", "content": "safe"})
    assert denied["status"] == "denied"
    assert secret not in str(orch.auditor.frames)
