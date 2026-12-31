"""
coordinator.py  -  Dependency-aware task coordinator for SentientOS (Phase 3.2).

Coordinates validated TaskPlans across Planner, Worker, and Verifier roles
with explicit task states, strict transition validation, topological scheduling,
typed output handoff, fail-closed dependency blocking, and bridge telemetry.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set

from sentientos.planner import PlanValidationError, TaskPlan, TaskStep, validate_plan


class TaskState(str, Enum):
    PENDING = "PENDING"
    READY = "READY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    RUNNING = "RUNNING"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    DENIED = "DENIED"


TERMINAL_STATES: Set[TaskState] = {
    TaskState.COMPLETED,
    TaskState.FAILED,
    TaskState.BLOCKED,
    TaskState.DENIED,
}

VALID_TRANSITIONS: Dict[TaskState, Set[TaskState]] = {
    TaskState.PENDING: {TaskState.READY, TaskState.BLOCKED},
    TaskState.READY: {
        TaskState.AWAITING_APPROVAL,
        TaskState.RUNNING,
        TaskState.BLOCKED,
        TaskState.DENIED,
    },
    TaskState.AWAITING_APPROVAL: {TaskState.RUNNING, TaskState.DENIED, TaskState.BLOCKED},
    TaskState.RUNNING: {TaskState.VERIFYING, TaskState.FAILED, TaskState.DENIED},
    TaskState.VERIFYING: {TaskState.COMPLETED, TaskState.FAILED},
    TaskState.COMPLETED: set(),
    # FAILED may only re-enter READY when explicitly re-queued by a bounded retry policy.
    TaskState.FAILED: {TaskState.READY},
    TaskState.BLOCKED: set(),
    TaskState.DENIED: set(),
}


def to_bridge_step_status(state: TaskState) -> str:
    """Map rich coordinator TaskState to bridge.py v1 VALID_STEP_STATUSES."""
    if state in (TaskState.PENDING, TaskState.READY, TaskState.AWAITING_APPROVAL):
        return "pending"
    if state in (TaskState.RUNNING, TaskState.VERIFYING):
        return "running"
    if state == TaskState.COMPLETED:
        return "done"
    if state == TaskState.FAILED:
        return "failed"
    if state == TaskState.DENIED:
        return "denied"
    return "skipped"


class TaskStateError(ValueError):
    """Raised when an invalid task state transition is attempted."""


@dataclass
class VerificationResult:
    passed: bool
    reason: str
    inspected: bool = True


@dataclass
class TaskResult:
    task_id: int
    status: str
    output: Any = None
    verification_status: str = "pending"  # pending | passed | failed | skipped
    error_category: str = ""
    operation_id: str = ""
    error: str = ""
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    rollback_applied: bool = False
    attempts: int = 0


@dataclass
class TaskRecord:
    step: TaskStep
    state: TaskState = TaskState.PENDING
    depends_on: List[int] = field(default_factory=list)
    result: Optional[TaskResult] = None
    ticket_id: str = ""
    started_at: Optional[float] = None
    completed_at: Optional[float] = None

    @property
    def step_id(self) -> int:
        return self.step.step_id


class DependencyCoordinator:
    """Sequential, dependency-aware coordinator over an already validated TaskPlan."""

    def __init__(
        self,
        plan: TaskPlan,
        goal_id: str,
        goal_hash: str,
        emit_step_fn: Optional[Callable[[str, TaskRecord], Any]] = None,
    ) -> None:
        errors = validate_plan(plan)
        if errors:
            raise PlanValidationError(errors)

        self.plan = plan
        self.goal_id = goal_id
        self.goal_hash = goal_hash
        self._emit_step_fn = emit_step_fn
        self.records: Dict[int, TaskRecord] = {
            step.step_id: TaskRecord(step=step, depends_on=list(step.depends_on))
            for step in plan.steps
        }
        self._dependents: Dict[int, List[int]] = {sid: [] for sid in self.records}
        for sid, rec in self.records.items():
            for dep in rec.depends_on:
                self._dependents[dep].append(sid)

        self.refresh_ready()

    def _emit(self, record: TaskRecord) -> None:
        if self._emit_step_fn is not None:
            self._emit_step_fn(self.goal_id, record)

    def get(self, step_id: int) -> TaskRecord:
        if step_id not in self.records:
            raise KeyError(f"Unknown task step_id: {step_id}")
        return self.records[step_id]

    def transition(
        self,
        step_id: int,
        new_state: TaskState,
        result: Optional[TaskResult] = None,
        emit: bool = True,
    ) -> TaskRecord:
        record = self.get(step_id)
        allowed = VALID_TRANSITIONS.get(record.state, set())
        if new_state not in allowed:
            raise TaskStateError(
                f"Invalid transition for task {step_id}: {record.state.value} -> {new_state.value}"
            )

        now = time.time()
        record.state = new_state
        record.step.status = to_bridge_step_status(new_state)

        if new_state == TaskState.RUNNING and record.started_at is None:
            record.started_at = now
        if new_state in TERMINAL_STATES:
            record.completed_at = now

        if result is not None:
            if result.started_at is None:
                result.started_at = record.started_at
            if new_state in TERMINAL_STATES and result.completed_at is None:
                result.completed_at = record.completed_at
            record.result = result

        if emit:
            self._emit(record)

        if new_state in (TaskState.FAILED, TaskState.DENIED, TaskState.BLOCKED):
            self.block_dependents(
                step_id,
                reason=f"Blocked because prerequisite task {step_id} ended in {new_state.value}.",
            )
        elif new_state == TaskState.COMPLETED:
            self.refresh_ready()

        return record

    def requeue_for_retry(self, step_id: int, reason: str = "") -> TaskRecord:
        """Transition a failed/verifying attempt back to READY without blocking dependents."""
        record = self.get(step_id)
        if record.state == TaskState.VERIFYING:
            record.state = TaskState.FAILED
            record.step.status = to_bridge_step_status(TaskState.FAILED)
            record.result = TaskResult(
                task_id=step_id,
                status=TaskState.FAILED.value,
                verification_status="failed",
                error_category="retry_scheduled",
                error=reason,
            )
            self._emit(record)
        if record.state != TaskState.FAILED:
            raise TaskStateError(
                f"Cannot requeue task {step_id} from state {record.state.value} (must be VERIFYING or FAILED)."
            )
        return self.transition(step_id, TaskState.READY)

    def refresh_ready(self) -> List[TaskRecord]:
        newly_ready: List[TaskRecord] = []
        for sid in sorted(self.records):
            rec = self.records[sid]
            if rec.state != TaskState.PENDING:
                continue
            dep_states = [self.records[d].state for d in rec.depends_on]
            if any(s in (TaskState.FAILED, TaskState.DENIED, TaskState.BLOCKED) for s in dep_states):
                self.transition(
                    sid,
                    TaskState.BLOCKED,
                    result=TaskResult(
                        task_id=sid,
                        status=TaskState.BLOCKED.value,
                        verification_status="skipped",
                        error_category="dependency_failed",
                        error="Prerequisite task did not complete.",
                    ),
                )
            elif all(s == TaskState.COMPLETED for s in dep_states):
                self.transition(sid, TaskState.READY)
                newly_ready.append(rec)
        return newly_ready

    def block_dependents(self, step_id: int, reason: str = "") -> List[int]:
        blocked: List[int] = []
        stack = list(self._dependents.get(step_id, []))
        while stack:
            dep_sid = stack.pop(0)
            dep_rec = self.records[dep_sid]
            if dep_rec.state in (TaskState.PENDING, TaskState.READY, TaskState.AWAITING_APPROVAL):
                dep_rec.state = TaskState.BLOCKED
                dep_rec.step.status = to_bridge_step_status(TaskState.BLOCKED)
                dep_rec.completed_at = time.time()
                dep_rec.result = TaskResult(
                    task_id=dep_sid,
                    status=TaskState.BLOCKED.value,
                    verification_status="skipped",
                    error_category="dependency_failed",
                    error=reason or f"Prerequisite task {step_id} failed.",
                    completed_at=dep_rec.completed_at,
                )
                self._emit(dep_rec)
                blocked.append(dep_sid)
                stack.extend(self._dependents.get(dep_sid, []))
        return blocked

    def ready_tasks(self) -> List[TaskRecord]:
        return [self.records[sid] for sid in sorted(self.records) if self.records[sid].state == TaskState.READY]

    def next_ready(self) -> Optional[TaskRecord]:
        ready = self.ready_tasks()
        return ready[0] if ready else None

    def get_dependency_outputs(
        self,
        step_id: int,
        expected_types: Optional[Dict[int, type]] = None,
    ) -> Dict[int, Any]:
        """Return verified outputs from completed prerequisite tasks only."""
        record = self.get(step_id)
        outputs: Dict[int, Any] = {}
        for dep_id in record.depends_on:
            dep = self.get(dep_id)
            if dep.state != TaskState.COMPLETED or dep.result is None:
                raise TaskStateError(f"Dependency {dep_id} for task {step_id} is not completed.")
            if dep.result.verification_status != "passed":
                raise TaskStateError(
                    f"Dependency {dep_id} for task {step_id} did not pass independent verification."
                )
            val = dep.result.output
            if expected_types and dep_id in expected_types:
                exp_t = expected_types[dep_id]
                if not isinstance(val, exp_t):
                    raise TypeError(
                        f"Output type mismatch from dependency {dep_id}: expected {exp_t.__name__}, got {type(val).__name__}."
                    )
            outputs[dep_id] = val
        return outputs

    def summary(self) -> Dict[str, Any]:
        states = {sid: rec.state for sid, rec in sorted(self.records.items())}
        completed = [sid for sid, st in states.items() if st == TaskState.COMPLETED]
        failed = [sid for sid, st in states.items() if st == TaskState.FAILED]
        denied = [sid for sid, st in states.items() if st == TaskState.DENIED]
        blocked = [sid for sid, st in states.items() if st == TaskState.BLOCKED]
        awaiting = [sid for sid, st in states.items() if st == TaskState.AWAITING_APPROVAL]
        active = [
            sid for sid, st in states.items()
            if st in (TaskState.PENDING, TaskState.READY, TaskState.RUNNING, TaskState.VERIFYING)
        ]

        substantive_completed = [
            sid for sid in completed
            if self.records[sid].step.tool not in ("security_check", "human_approval")
        ]

        if awaiting:
            goal_status = "pending_approval"
        elif active:
            goal_status = "in_progress"
        elif len(completed) == len(self.records):
            goal_status = "done"
        elif substantive_completed and (failed or denied or blocked):
            goal_status = "partial"
        elif denied and not failed:
            goal_status = "denied"
        else:
            goal_status = "failed"

        return {
            "goal_id": self.goal_id,
            "status": goal_status,
            "total": len(self.records),
            "completed": len(completed),
            "failed": len(failed),
            "denied": len(denied),
            "blocked": len(blocked),
            "awaiting_approval": len(awaiting),
            "task_states": {sid: st.value for sid, st in states.items()},
            "completed_ids": completed,
            "failed_ids": failed,
            "denied_ids": denied,
            "blocked_ids": blocked,
            "awaiting_ids": awaiting,
        }
