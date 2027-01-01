"""
hud_proto.py  -  Restrained glass/amber terminal HUD prototype for SentientOS.

Uses `rich` when available and falls back cleanly to ANSI/plain text.
Purely a presentation layer over JarvisDaemon state — it cannot bypass the
security gateway or execute tools directly.
"""
from __future__ import annotations

import importlib.util
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from sentientos.lifecycle import STAGES

HAS_RICH = importlib.util.find_spec("rich") is not None


@dataclass
class HUDState:
    system_state: str = "IDLE"
    current_goal: str = ""
    execution_status: str = "ready"
    active_agent: str = "none"
    current_task: str = ""
    completed_tasks: List[str] = field(default_factory=list)
    pending_tasks: List[str] = field(default_factory=list)
    task_states: Dict[str, str] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    lifecycle_stage: str = "GOAL"
    observation: str = ""
    verification: str = ""
    recovery: str = ""
    rollback: str = "none"
    learning: str = ""
    input_mode: str = "text"
    voice_transcript: str = ""
    pending_ticket_id: str = ""
    pending_risk: str = ""
    pending_operation: str = ""
    pending_scope: str = ""
    proposed_operations: List[str] = field(default_factory=list)
    dry_run_diff: str = ""
    workflow_suggestions: List[str] = field(default_factory=list)


def build_hud_state_from_result(
    goal_text: str,
    result: Dict[str, Any],
    input_mode: str = "text",
    voice_transcript: str = "",
) -> HUDState:
    """Project a JarvisDaemon / lifecycle result into a HUDState snapshot."""
    status = str(result.get("status", "unknown"))
    errors: List[str] = []
    if status in ("failed", "denied", "error", "partial"):
        err = result.get("reason") or result.get("error")
        if not err and isinstance(result.get("result"), dict):
            err = result["result"].get("error")
        if err:
            errors.append(str(err))

    trace = result.get("trace") or []
    stage = str(trace[-1]) if trace else ("SECURE" if status == "pending_approval" else "LEARN" if status == "done" else "EVALUATE")

    rollback = "none"
    inner = result.get("result")
    if isinstance(inner, dict) and inner.get("rollback_applied"):
        rollback = "applied"
    elif status == "rolled_back":
        rollback = "applied"

    active_agent = "verifier" if status in ("done", "rolled_back", "failed") else ("planner" if status == "pending_approval" else "worker")

    pending_tickets = result.get("pending_tickets") or []
    proposed_ops = [
        str(item.get("description") or item.get("tool") or "")
        for item in pending_tickets
        if item.get("description") or item.get("tool")
    ]
    resolved_scope = str(result.get("scope") or (pending_tickets[0].get("scope") if pending_tickets else "") or "workspace")

    fc = result.get("failure_classification")
    recovery_label = "triggered" if "RECOVER" in trace or rollback == "applied" else "none"
    if isinstance(fc, dict) and fc.get("category"):
        recovery_label = f"{recovery_label} ({fc['category']})"

    wf_suggestions = [
        f"{s.get('workflow_id')} (v{s.get('version', 1)}, score={s.get('score', 0)}): {s.get('match_reason', '')}"
        for s in (result.get("workflow_suggestions") or [])
        if isinstance(s, dict) and s.get("workflow_id")
    ]

    summary = result.get("summary")
    raw_states = summary.get("task_states") if isinstance(summary, dict) else {}
    task_states = {f"#{k}": str(v) for k, v in sorted(raw_states.items())} if isinstance(raw_states, dict) else {}

    return HUDState(
        system_state="AWAITING_APPROVAL" if status == "pending_approval" else ("ONLINE" if status == "done" else status.upper()),
        current_goal=goal_text,
        execution_status=status,
        active_agent=active_agent,
        current_task=str(result.get("tool") or result.get("goal_id") or ""),
        completed_tasks=[str(result.get("goal_id", ""))] if status == "done" and result.get("goal_id") else [],
        pending_tasks=[str(t.get("ticket_id", "")) for t in pending_tickets] if status == "pending_approval" and pending_tickets else ([str(result.get("ticket_id", ""))] if status == "pending_approval" and result.get("ticket_id") else []),
        task_states=task_states,
        errors=errors,
        lifecycle_stage=stage,
        observation=f"status={status}",
        verification="passed" if status == "done" else ("pending" if status == "pending_approval" else "not_passed"),
        recovery=recovery_label,
        rollback=rollback,
        learning="recorded" if status in ("done", "rolled_back", "denied") else "pending",
        input_mode=input_mode,
        voice_transcript=voice_transcript if input_mode == "voice" else "",
        pending_ticket_id=str(result.get("ticket_id", "")),
        pending_risk=str(result.get("risk", "")),
        pending_operation=str(result.get("tool", "")),
        pending_scope=resolved_scope,
        proposed_operations=proposed_ops,
        dry_run_diff=str(result.get("diff_preview", "")),
        workflow_suggestions=wf_suggestions,
    )


def _stage_bar(current_stage: str) -> str:
    parts = []
    seen = False
    for st in STAGES:
        if st == current_stage:
            parts.append(f"[{st}]")
            seen = True
        elif not seen:
            parts.append(f"*{st}")
        else:
            parts.append(st)
    return " -> ".join(parts)


def render_hud_ansi(state: HUDState) -> str:
    """Render a compact amber-accented plain/ANSI HUD without external deps."""
    amber = "\033[33m"
    dim = "\033[2m"
    reset = "\033[0m"
    lines = [
        f"{amber}=== SentientOS HUD :: {state.system_state} ==={reset}",
        f"Goal       : {state.current_goal or '(none)'}",
        f"Status     : {state.execution_status}  |  Input: {state.input_mode}",
        *(
            [f"Transcript : \"{state.voice_transcript}\""]
            if state.voice_transcript
            else []
        ),
        f"Pipeline   : Planner -> Worker -> Verifier  (active: {state.active_agent})",
        f"Tasks      : done={len(state.completed_tasks)} pending={len(state.pending_tasks)} errors={len(state.errors)}",
        f"Lifecycle  : {_stage_bar(state.lifecycle_stage)}",
        f"Telemetry  : obs={state.observation or '-'} | ver={state.verification or '-'} | rec={state.recovery or '-'} | rb={state.rollback} | learn={state.learning or '-'}",
    ]
    if state.pending_ticket_id:
        lines.append(f"{amber}--- Security Ticket ---{reset}")
        lines.append(f"Ticket     : {state.pending_ticket_id}  |  Risk: {state.pending_risk or 'UNKNOWN'}")
        lines.append(f"Operation  : {state.pending_operation}  |  Scope: {state.pending_scope}  |  Approval: Required")
        if state.proposed_operations:
            lines.append("Proposed operations:")
            for op in state.proposed_operations:
                lines.append(f"  - {op}")
        if state.dry_run_diff:
            lines.append(f"{dim}Diff Preview:\n{state.dry_run_diff.strip()}{reset}")
    if state.task_states:
        dep_line = ", ".join(f"{k}={v}" for k, v in state.task_states.items())
        lines.append(f"Deps       : {dep_line}")
    if state.workflow_suggestions:
        lines.append("Workflow suggestions (approval required to reuse):")
        for s in state.workflow_suggestions:
            lines.append(f"  - {s}")
    if state.errors:
        lines.append("Errors     : " + "; ".join(state.errors))
    return "\n".join(lines)


def render_hud_rich(state: HUDState) -> str:
    """Render HUD using Rich into a string buffer."""
    from io import StringIO
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    buf = StringIO()
    console = Console(file=buf, force_terminal=False, width=96)

    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold yellow", justify="right")
    table.add_column()
    table.add_row("State", f"{state.system_state} ({state.execution_status})")
    table.add_row("Goal", state.current_goal or "(none)")
    table.add_row("Input", state.input_mode)
    if state.voice_transcript:
        table.add_row("Transcript", f"\"{state.voice_transcript}\"")
    table.add_row("Pipeline", f"Planner -> Worker -> Verifier  [active: {state.active_agent}]")
    table.add_row("Tasks", f"done={len(state.completed_tasks)} | pending={len(state.pending_tasks)} | errors={len(state.errors)}")
    table.add_row("Lifecycle", _stage_bar(state.lifecycle_stage))
    table.add_row(
        "Monitor",
        f"obs={state.observation or '-'} | ver={state.verification or '-'} | "
        f"rec={state.recovery or '-'} | rb={state.rollback} | learn={state.learning or '-'}",
    )

    console.print(Panel(table, title="SentientOS // AI-Native Control Plane", border_style="yellow"))

    if state.pending_ticket_id:
        sec_lines = [
            f"Ticket: {state.pending_ticket_id}  |  Risk: {state.pending_risk or 'UNKNOWN'}",
            f"Operation: {state.pending_operation}  |  Scope: {state.pending_scope}  |  Approval: Required",
        ]
        if state.proposed_operations:
            sec_lines.append("Proposed operations:")
            for op in state.proposed_operations:
                sec_lines.append(f"  - {op}")
        if state.dry_run_diff:
            sec_lines.append("Diff Preview:\n" + state.dry_run_diff.strip())
        console.print(Panel("\n".join(sec_lines), title="Security Approval Required", border_style="bright_yellow"))

    if state.task_states:
        dep_line = ", ".join(f"{k}={v}" for k, v in state.task_states.items())
        console.print(Panel(dep_line, title="Task Dependencies", border_style="dim"))
    if state.workflow_suggestions:
        console.print(
            Panel(
                "\n".join(state.workflow_suggestions),
                title="Workflow Suggestions (Approval Required)",
                border_style="cyan",
            )
        )

    if state.errors:
        console.print(Panel("\n".join(state.errors), title="Errors", border_style="red"))

    return buf.getvalue().rstrip()


def render_hud(state: HUDState, prefer_rich: bool = True) -> str:
    """Render the HUD using Rich when installed, else ANSI fallback."""
    if prefer_rich and HAS_RICH:
        return render_hud_rich(state)
    return render_hud_ansi(state)


def format_approval_prompt(
    ticket_id: str,
    risk: str,
    operation: str,
    scope: str = "workspace",
    diff_preview: str = "",
) -> str:
    lines = [
        f"APPROVAL REQUIRED [{risk}]",
        f"  Ticket    : {ticket_id}",
        f"  Operation : {operation}",
        f"  Scope     : {scope}",
    ]
    if diff_preview.strip():
        lines.append("  Dry-run diff:")
        for ln in diff_preview.strip().splitlines():
            lines.append(f"    {ln}")
    lines.append("  Approve & execute? [y/N]: ")
    return "\n".join(lines)


def prompt_approval(
    ticket_id: str,
    risk: str,
    operation: str,
    scope: str = "workspace",
    diff_preview: str = "",
    input_fn: Callable[[str], str] = input,
) -> bool:
    prompt_text = format_approval_prompt(ticket_id, risk, operation, scope, diff_preview)
    return input_fn(prompt_text).strip().lower() in ("y", "yes")
