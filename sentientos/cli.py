"""
cli.py  -  JARVIS-style CLI frontend for the SentientOS daemon.

Usage:
    python3 -m sentientos.cli                 # interactive REPL
    python3 -m sentientos.cli --goal "help"   # single-shot goal
    python3 -m sentientos.cli --status        # daemon & LLM router status
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Callable, Optional, Sequence

from sentientos.daemon import JarvisDaemon
from sentientos.hud_proto import (
    HUDState,
    build_hud_state_from_result,
    prompt_approval,
    render_hud,
)
from sentientos.memory import MemoryGovernanceError
from sentientos.security import SecurityError
from sentientos.voice import VoiceAdapter, submit_via_voice_or_text


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, sort_keys=True, default=str))


def handle_line(daemon: JarvisDaemon, line: str) -> bool:
    """Process one CLI command. Returns False to exit REPL."""
    text = line.strip()
    if not text:
        return True

    parts = text.split(maxsplit=2)
    cmd = parts[0].lower()

    try:
        if cmd in ("quit", "exit"):
            return False
        if cmd == "status":
            _print_json(daemon.status())
        elif cmd == "telemetry":
            for frame in daemon.com1_telemetry():
                print(frame)
        elif cmd == "audit":
            _print_json(daemon.orchestrator.auditor.frames)
        elif cmd == "approve" and len(parts) >= 2:
            _print_json(daemon.approve(parts[1]))
        elif cmd == "deny" and len(parts) >= 2:
            _print_json(daemon.deny(parts[1]))
        elif cmd == "exec" and len(parts) >= 2:
            _print_json(daemon.exec_pending(parts[1]))
        elif cmd == "learn" and len(parts) == 3:
            _print_json(daemon.learn_preference(parts[1], parts[2], user_approved=True))
        elif cmd == "forget" and len(parts) >= 2:
            _print_json({"forgotten": daemon.forget_preference(parts[1])})
        elif cmd == "cancel":
            _print_json(daemon.cancel_active_goal())
        elif cmd == "goal" and len(parts) >= 2:
            goal_text = text.split(maxsplit=1)[1]
            _print_json(submit_via_voice_or_text(daemon, goal_text, source="text"))
        elif cmd in ("voice", "ptt"):
            adapter = VoiceAdapter()
            captured = adapter.push_to_talk()
            if captured.cancelled or not captured.confirmed:
                _print_json({
                    "status": "cancelled",
                    "input_source": captured.source,
                    "backend": captured.backend,
                    "error": captured.error,
                })
                adapter.speak_event("cancelled", async_mode=True)
            else:
                adapter.speak_event("goal_received", async_mode=True)
                res = submit_via_voice_or_text(daemon, captured.transcript, source=captured.source)
                _print_json(res)
                st = res.get("status", "unknown")
                if st == "pending_approval":
                    adapter.speak_event("approval_required", async_mode=True)
                elif st == "done":
                    adapter.speak_event("task_completed", async_mode=True)
                else:
                    adapter.speak_event("task_failed", async_mode=True)
        elif cmd in ("y", "yes", "n", "no") and daemon._pending:
            pending_ids = sorted(daemon._pending.keys())
            if len(pending_ids) == 1:
                tid = pending_ids[0]
                _print_json({
                    "status": "approval_required",
                    "message": (
                        f"Pending ticket '{tid}' requires explicit confirmation. "
                        f"Run: approve {tid} && exec {tid} (or deny {tid})."
                    ),
                    "pending_tickets": pending_ids,
                })
            else:
                _print_json({
                    "status": "ambiguous_approval",
                    "message": (
                        f"Multiple tickets pending ({len(pending_ids)}). "
                        "Specify the exact ticket with: approve <ticket_id> / exec <ticket_id> / deny <ticket_id>."
                    ),
                    "pending_tickets": pending_ids,
                })
        else:
            _print_json(submit_via_voice_or_text(daemon, text, source="text"))
    except (SecurityError, MemoryGovernanceError, ValueError) as exc:
        print(f"ERROR: {exc}")
    return True


def run_hud_loop(
    daemon: JarvisDaemon,
    voice: Optional[VoiceAdapter] = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> int:
    """Interactive terminal HUD loop with approval prompts and safe error recovery."""
    adapter = voice or VoiceAdapter()
    state = HUDState(system_state="ONLINE", current_goal="", execution_status="ready")
    output_fn(render_hud(state))
    output_fn("Commands: <goal>, 'voice'/'ptt', 'status', 'quit'")

    while True:
        source = "text"
        goal_text = ""
        try:
            raw = input_fn("sentient-hud> ").strip()
        except (EOFError, KeyboardInterrupt):
            output_fn("")
            return 0
        if not raw:
            continue
        if raw.lower() in ("quit", "exit"):
            return 0
        if raw.lower() == "status":
            output_fn(json.dumps({
                "daemon": daemon.status(),
                "interaction": daemon.get_interaction_state(),
                "voice": adapter.status(),
            }, indent=2, sort_keys=True, default=str))
            continue
        if raw.lower() == "cancel":
            cancelled = daemon.cancel_active_goal()
            adapter.speak_event("cancelled", async_mode=True)
            output_fn(render_hud(build_hud_state_from_result("", cancelled, input_mode="text")))
            continue

        if raw.lower() in ("y", "yes", "n", "no") and daemon._pending:
            pending_ids = sorted(daemon._pending.keys())
            output_fn(
                f"[hud] Ambiguous '{raw}' ignored. Pending tickets: {', '.join(pending_ids)}. "
                "Use explicit approve/deny/exec with ticket ID."
            )
            continue

        goal_text = raw
        voice_transcript = ""
        if raw.lower() in ("voice", "ptt"):
            captured = adapter.push_to_talk()
            if captured.cancelled or not captured.confirmed:
                reason = f" ({captured.error})" if captured.error else ""
                output_fn(f"[hud] Voice goal cancelled{reason}.")
                adapter.speak_event("cancelled", async_mode=True)
                continue
            goal_text = captured.transcript
            source = captured.source
            voice_transcript = captured.transcript if source == "voice" else ""

        try:
            adapter.speak_event("goal_received", async_mode=True)
            res = submit_via_voice_or_text(daemon, goal_text, source=source)
            state = build_hud_state_from_result(
                goal_text,
                res,
                input_mode=source,
                voice_transcript=voice_transcript,
            )
            output_fn(render_hud(state))

            if res.get("status") == "pending_approval" and res.get("ticket_id"):
                adapter.speak_event("approval_required", async_mode=True)
                queue = res.get("pending_tickets") or [{
                    "ticket_id": res["ticket_id"],
                    "risk": str(res.get("risk", "UNKNOWN")),
                    "tool": str(res.get("tool", "")),
                    "scope": str(res.get("scope", "workspace")),
                    "diff_preview": str(res.get("diff_preview", "")),
                }]
                rejected_tasks = list(res.get("rejected_tasks") or [])
                is_independent_multi = (len(queue) > 1 or bool(rejected_tasks)) and all(
                    item.get("tool") in ("delete_dir", "delete_dir_recursive") for item in queue
                )
                outcomes = []
                for rj in rejected_tasks:
                    outcomes.append({"status": "denied", "error": rj.get("error", "")})
                    output_fn(f"[hud] Rejected before execution: {rj.get('error', '')}")

                idx = 0
                while idx < len(queue):
                    item = queue[idx]
                    idx += 1
                    tid = item["ticket_id"]
                    ok = prompt_approval(
                        ticket_id=tid,
                        risk=str(item.get("risk", "UNKNOWN")),
                        operation=str(item.get("tool", "")),
                        scope=str(item.get("scope", "workspace")),
                        diff_preview=str(item.get("diff_preview", "")),
                        input_fn=input_fn,
                    )
                    if ok:
                        adapter.speak_event("execution_started", async_mode=True)
                        daemon.approve(tid, actor="human", reason="hud_approved")
                        exec_res = daemon.exec_pending(tid)
                        outcomes.append(exec_res)
                        for next_item in exec_res.get("next_pending_tickets") or []:
                            if all(existing["ticket_id"] != next_item["ticket_id"] for existing in queue):
                                queue.append(next_item)
                        state = build_hud_state_from_result(
                            goal_text,
                            exec_res,
                            input_mode=source,
                            voice_transcript=voice_transcript,
                        )
                        output_fn(render_hud(state))
                        if exec_res.get("status") != "done" and not is_independent_multi:
                            break
                    else:
                        denied = daemon.deny(tid, actor="human", reason="hud_denied")
                        outcomes.append({"status": "denied", **denied})
                        state = build_hud_state_from_result(
                            goal_text,
                            {"status": "denied", **denied},
                            input_mode=source,
                            voice_transcript=voice_transcript,
                        )
                        output_fn(render_hud(state))
                        if not is_independent_multi:
                            break

                if is_independent_multi:
                    succeeded = sum(1 for o in outcomes if o.get("status") == "done")
                    denied_cnt = sum(1 for o in outcomes if o.get("status") == "denied")
                    agg = (
                        "done" if succeeded == len(outcomes)
                        else ("partial" if succeeded > 0 else ("denied" if denied_cnt == len(outcomes) else "failed"))
                    )
                    errs = [
                        str(o.get("error") or (o.get("result", {}).get("error") if isinstance(o.get("result"), dict) else ""))
                        for o in outcomes
                        if o.get("status") != "done"
                    ]
                    errs = [e for e in errs if e]
                    state = build_hud_state_from_result(
                        goal_text,
                        {"status": agg, "goal_id": res.get("goal_id", ""), "error": "; ".join(errs)},
                        input_mode=source,
                    )
                    output_fn(render_hud(state))
                if state.execution_status == "done":
                    adapter.speak_event("task_completed", async_mode=True)
                elif state.execution_status in ("rolled_back", "partial"):
                    adapter.speak_event("recovery_started", async_mode=True)
                else:
                    adapter.speak_event("task_failed", async_mode=True)
        except (SecurityError, MemoryGovernanceError, ValueError) as exc:
            daemon.orchestrator.auditor.record("hud_error", "cli", str(exc), risk="LOW")
            state = build_hud_state_from_result(
                goal_text,
                {"status": "failed", "reason": str(exc)},
                input_mode=source,
            )
            output_fn(render_hud(state))
            output_fn(f"[hud] Recovered to ready state after error: {exc}")
        except Exception as exc:
            daemon.orchestrator.auditor.record("hud_unexpected_error", "cli", f"{type(exc).__name__}: {exc}", risk="MED")
            state = build_hud_state_from_result(
                goal_text,
                {"status": "failed", "reason": f"{type(exc).__name__}: {exc}"},
                input_mode=source,
            )
            output_fn(render_hud(state))
            output_fn(f"[hud] Unexpected error handled ({type(exc).__name__}): {exc}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SentientOS JARVIS CLI / Daemon")
    parser.add_argument("--goal", help="Run a single goal and exit.")
    parser.add_argument("--status", action="store_true", help="Print daemon status and exit.")
    parser.add_argument("--hud", action="store_true", help="Launch prototype terminal HUD.")
    args = parser.parse_args(argv)

    daemon = JarvisDaemon()
    if args.status:
        _print_json(daemon.status())
        return 0
    if args.goal:
        _print_json(submit_via_voice_or_text(daemon, args.goal, source="text"))
        return 0
    if args.hud:
        return run_hud_loop(daemon)

    print("SentientOS JARVIS Daemon (type 'status', 'telemetry', 'approve <id>', 'exec <id>', 'voice', 'quit')")
    while True:
        try:
            line = input("sentient> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not handle_line(daemon, line):
            return 0


if __name__ == "__main__":
    sys.exit(main())
