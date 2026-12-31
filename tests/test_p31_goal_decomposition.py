"""Focused unit tests for Phase 3.1: Intelligent Goal Decomposition."""
import json

import pytest

from sentientos import security
from sentientos.agents import HybridOrchestrator, PlannerReaderWorker
from sentientos.llm_router import LLMRouter, RoleConfig
from sentientos.planner import (
    PlanValidationError,
    TaskPlan,
    TaskStep,
    parse_command,
    parse_llm_plan_response,
    validate_plan,
)


def _valid_desktop_project_payload() -> dict:
    return {
        "goal_summary": "Create project scaffold on Windows Desktop",
        "tasks": [
            {
                "step_id": 1,
                "description": "Create Desktop/project folder",
                "tool": "windows_mkdir",
                "params": {"path": "project", "scope": "desktop"},
                "depends_on": [],
                "preconditions": ["desktop scope authorized"],
                "success_criteria": ["Desktop/project directory exists"],
                "idempotent": False,
                "worker": "fs_worker",
                "requires_approval": True,
            },
            {
                "step_id": 2,
                "description": "Create Desktop/project/frontend folder",
                "tool": "windows_mkdir",
                "params": {"path": "project/frontend", "scope": "desktop"},
                "depends_on": [1],
                "preconditions": ["step 1 completed"],
                "success_criteria": ["Desktop/project/frontend directory exists"],
                "idempotent": False,
                "worker": "fs_worker",
                "requires_approval": True,
            },
            {
                "step_id": 3,
                "description": "Create Desktop/project/backend folder",
                "tool": "windows_mkdir",
                "params": {"path": "project/backend", "scope": "desktop"},
                "depends_on": [1],
                "preconditions": ["step 1 completed"],
                "success_criteria": ["Desktop/project/backend directory exists"],
                "idempotent": False,
                "worker": "fs_worker",
                "requires_approval": True,
            },
            {
                "step_id": 4,
                "description": "Create Desktop/project/README.md",
                "tool": "windows_create_file",
                "params": {
                    "path": "project/README.md",
                    "content": "# Project\n",
                    "scope": "desktop",
                    "overwrite": False,
                },
                "depends_on": [1],
                "preconditions": ["step 1 completed"],
                "success_criteria": ["Desktop/project/README.md exists"],
                "idempotent": False,
                "worker": "fs_worker",
                "requires_approval": True,
            },
        ],
    }


def _make_step(**overrides) -> TaskStep:
    base = dict(
        step_id=1,
        description="Read notes",
        tool="read_file",
        params={"path": "notes.txt"},
        requires_approval=False,
        depends_on=[],
        preconditions=["valid workspace path"],
        success_criteria=["content returned"],
        idempotent=True,
        worker="planner_reader",
    )
    base.update(overrides)
    return TaskStep(**base)


class TestPlanValidation:
    def test_valid_multistep_plan_accepted(self):
        plan = parse_llm_plan_response(
            json.dumps(_valid_desktop_project_payload()),
            "Create project folder on my Windows Desktop with frontend, backend, and README.md",
        )
        assert plan.source == "llm"
        assert len(plan.steps) == 4
        assert plan.steps[1].depends_on == [1]
        assert plan.steps[2].depends_on == [1]
        assert plan.steps[3].depends_on == [1]
        assert validate_plan(plan, require_safety_metadata=True) == []

    def test_unknown_tool_rejected(self):
        plan = TaskPlan("bad", [_make_step(tool="shell_exec")])
        errors = validate_plan(plan)
        assert any("allowlist" in e for e in errors)

    def test_unexpected_parameters_rejected(self):
        plan = TaskPlan("bad", [_make_step(params={"path": "notes.txt", "extra": "x"})])
        errors = validate_plan(plan)
        assert any("unexpected parameters" in e for e in errors)

    def test_invalid_parameter_types_rejected(self):
        plan = TaskPlan(
            "bad",
            [
                _make_step(tool="search_text", params={"query": "abc", "max_results": "ten"}),
                _make_step(
                    step_id=2,
                    tool="fetch_logs",
                    params={"limit": True},  # bool must not pass as int
                ),
            ],
        )
        errors = validate_plan(plan)
        assert any("max_results" in e for e in errors)
        assert any("limit" in e for e in errors)

    def test_duplicate_task_ids_rejected(self):
        plan = TaskPlan("bad", [_make_step(step_id=1), _make_step(step_id=1)])
        errors = validate_plan(plan)
        assert any("duplicate step_id" in e for e in errors)

    def test_missing_dependency_rejected(self):
        plan = TaskPlan("bad", [_make_step(step_id=1, depends_on=[99])])
        errors = validate_plan(plan)
        assert any("missing step_id 99" in e for e in errors)

    def test_self_dependency_rejected(self):
        plan = TaskPlan("bad", [_make_step(step_id=1, depends_on=[1])])
        errors = validate_plan(plan)
        assert any("self-dependency" in e for e in errors)

    def test_circular_dependency_rejected(self):
        plan = TaskPlan(
            "bad",
            [
                _make_step(step_id=1, depends_on=[2]),
                _make_step(step_id=2, depends_on=[1]),
            ],
        )
        errors = validate_plan(plan)
        assert any("circular dependency" in e for e in errors)

    def test_invalid_worker_and_planner_mutation_rejected(self):
        plan = TaskPlan(
            "bad",
            [
                _make_step(step_id=1, worker="rogue_agent"),
                _make_step(
                    step_id=2,
                    tool="create_file",
                    params={"path": "a.txt", "content": "hi"},
                    requires_approval=True,
                    idempotent=False,
                    worker="planner_reader",
                ),
            ],
        )
        errors = validate_plan(plan)
        assert any("invalid worker" in e for e in errors)
        assert any("cannot execute state-changing tool" in e for e in errors)

    def test_mutation_without_approval_rejected(self):
        plan = TaskPlan(
            "bad",
            [
                _make_step(
                    step_id=1,
                    tool="create_file",
                    params={"path": "a.txt", "content": "hi"},
                    requires_approval=False,
                    idempotent=False,
                    worker="fs_worker",
                )
            ],
        )
        errors = validate_plan(plan)
        assert any("requires_approval=True" in e for e in errors)

    def test_unauthorized_windows_scope_rejected(self):
        plan = TaskPlan(
            "bad",
            [
                _make_step(
                    step_id=1,
                    tool="windows_mkdir",
                    params={"path": "x", "scope": "documents"},
                    requires_approval=True,
                    idempotent=False,
                    worker="fs_worker",
                )
            ],
        )
        errors = validate_plan(plan)
        assert any("unauthorized Windows scope" in e for e in errors)

    def test_deterministic_scaffold_plan_has_dependencies_and_validates(self):
        plan = parse_command("create a project folder containing frontend, backend and README")
        assert plan.understood is True
        assert validate_plan(plan, require_safety_metadata=True) == []
        assert plan.steps[0].depends_on == []
        assert plan.steps[1].depends_on == [1]
        assert plan.steps[2].depends_on == [1]
        assert all(s.idempotent is False for s in plan.steps if s.tool in security.STATE_CHANGING_TOOLS)


class TestStructuredLLMPlanning:
    def _router(self, transport, configured: bool = True) -> LLMRouter:
        env = {}
        if configured:
            env = {
                "SENTIENTOS_PLANNER_MODEL": "test-planner",
                "SENTIENTOS_PLANNER_KEY": "sk-test-secret-abc",
            }
        return LLMRouter.from_env(env=env, transport=transport)

    def test_valid_structured_proposal_accepted(self):
        payload = _valid_desktop_project_payload()
        router = self._router(lambda _cfg, _p: f"```json\n{json.dumps(payload)}\n```")
        reader = PlannerReaderWorker(router=router)
        plan = reader.plan("Create project folder on my Windows Desktop with frontend, backend, and README.md")
        assert plan.source == "llm"
        assert len(plan.steps) == 4
        assert all(s.requires_approval for s in plan.steps)

    def test_malformed_json_falls_back_safely(self):
        router = self._router(lambda _cfg, _p: "{not valid json")
        reader = PlannerReaderWorker(router=router)
        plan = reader.plan("read notes.txt")
        assert plan.source == "deterministic"
        assert plan.understood is True
        assert validate_plan(plan, require_safety_metadata=True) == []

    def test_invalid_tool_proposal_rejected_and_falls_back(self):
        bad = _valid_desktop_project_payload()
        bad["tasks"][0]["tool"] = "run_powershell"
        router = self._router(lambda _cfg, _p: json.dumps(bad))
        reader = PlannerReaderWorker(router=router)
        plan = reader.plan("list workspace files")
        assert plan.source == "deterministic"
        assert any(s.tool == "list_workspace" for s in plan.steps)

    def test_invalid_args_rejected_and_falls_back(self):
        bad = _valid_desktop_project_payload()
        bad["tasks"][0]["params"]["injected"] = "evil"
        router = self._router(lambda _cfg, _p: json.dumps(bad))
        reader = PlannerReaderWorker(router=router)
        plan = reader.plan("list workspace files")
        assert plan.source == "deterministic"
        assert any(s.tool == "list_workspace" for s in plan.steps)

    def test_timeout_triggers_deterministic_fallback(self):
        def timeout_transport(cfg: RoleConfig, _p: str) -> str:
            raise TimeoutError(f"timed out using {cfg.api_key}")

        router = self._router(timeout_transport)
        reader = PlannerReaderWorker(router=router)
        plan = reader.plan("read notes.txt")
        assert plan.source == "deterministic"
        assert plan.command == "read_file"
        assert "sk-test-secret-abc" not in str(plan)

    def test_unconfigured_llm_triggers_deterministic_fallback(self):
        router = self._router(lambda _cfg, _p: "{}", configured=False)
        reader = PlannerReaderWorker(router=router)
        plan = reader.plan("help")
        assert plan.source == "deterministic"
        assert plan.command == "show_help"

    def test_fallback_plan_undergoes_validation(self, monkeypatch):
        invalid_fallback = TaskPlan("evil", [_make_step(tool="shell_exec")])
        monkeypatch.setattr("sentientos.agents.parse_command", lambda _t: invalid_fallback)
        reader = PlannerReaderWorker()
        plan = reader.plan("anything")
        assert plan.understood is False
        assert "validation failed" in plan.rejection_reason.lower()

    def test_orchestrator_rejects_invalid_model_adapter_plan(self, tmp_path, monkeypatch):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        bad_plan = TaskPlan(
            "bad",
            [
                _make_step(
                    tool="create_file",
                    params={"path": "x.txt", "content": "nope"},
                    requires_approval=False,
                    worker="planner_reader",
                )
            ],
        )
        orch = HybridOrchestrator(model_adapter=lambda _g: bad_plan)
        # model_adapter candidate fails validation -> falls back to deterministic parse_command
        res = orch.propose_goal("create file x.txt with content 'safe'")
        assert res["status"] == "pending_approval"
        assert not (tmp_path / "x.txt").exists()

    def test_parse_llm_plan_missing_safety_field_raises(self):
        bad = _valid_desktop_project_payload()
        del bad["tasks"][0]["requires_approval"]
        with pytest.raises(PlanValidationError, match="requires_approval"):
            parse_llm_plan_response(json.dumps(bad), "goal")
