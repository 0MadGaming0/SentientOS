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
from typing import Optional, Sequence

from sentientos.daemon import JarvisDaemon
from sentientos.memory import MemoryGovernanceError
from sentientos.security import SecurityError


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
        elif cmd == "goal" and len(parts) >= 2:
            goal_text = text.split(maxsplit=1)[1]
            _print_json(daemon.submit_goal(goal_text))
        else:
            _print_json(daemon.submit_goal(text))
    except (SecurityError, MemoryGovernanceError, ValueError) as exc:
        print(f"ERROR: {exc}")
    return True


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SentientOS JARVIS CLI / Daemon")
    parser.add_argument("--goal", help="Run a single goal and exit.")
    parser.add_argument("--status", action="store_true", help="Print daemon status and exit.")
    args = parser.parse_args(argv)

    daemon = JarvisDaemon()
    if args.status:
        _print_json(daemon.status())
        return 0
    if args.goal:
        _print_json(daemon.submit_goal(args.goal))
        return 0

    print("SentientOS JARVIS Daemon (type 'status', 'telemetry', 'approve <id>', 'exec <id>', 'quit')")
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
