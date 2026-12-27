#!/usr/bin/env python3
"""Optional manual smoke test for Phase 2 Windows Desktop integration.

WARNING: This script touches the REAL Windows Desktop (only when run manually).
It is NOT executed by pytest. It creates a uniquely named folder and .txt file,
verifies them independently, and cleans them up safely using the recovery journal.
"""
from __future__ import annotations

import uuid

from sentientos import windows_adapter as wa


def main() -> int:
    status = wa.get_integration_status()
    print("Integration status:", status)
    if not status["available"]:
        print("Windows integration unavailable; exiting.")
        return 1

    tag = uuid.uuid4().hex[:6]
    folder = f"SentientOS_Smoke_{tag}"
    file_rel = f"{folder}/smoke.txt"

    mk = wa.windows_mkdir(folder, scope="desktop")
    print("mkdir:", mk)
    assert mk["success"] and wa.verify_windows_result("windows_mkdir", mk)

    cf = wa.windows_create_file(file_rel, "Hello from SentientOS smoke test", scope="desktop")
    print("create_file:", cf)
    assert cf["success"] and wa.verify_windows_result("windows_create_file", cf)

    print("Cleaning up smoke test artifacts via recovery journal...")
    print("recover file:", wa.recover_windows_operation(cf["operation_id"]))
    print("recover dir:", wa.recover_windows_operation(mk["operation_id"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
