"""
recovery.py  -  Autonomous failure classification, safe retry policy, snapshot
validation, and compensating recovery helpers for SentientOS (Phase 3.3).

All classification decisions are derived strictly from execution results and
independent state evidence — never from untrusted LLM prose.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from sentientos import security
from sentientos.bridge import sha256_hex


class FailureCategory(str, Enum):
    SECURITY_DENIED = "SECURITY_DENIED"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    TRANSIENT_IO = "TRANSIENT_IO"
    PARTIAL_EFFECT = "PARTIAL_EFFECT"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"
    DEPENDENCY_FAILED = "DEPENDENCY_FAILED"
    UNKNOWN = "UNKNOWN"


_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{6,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{6,}", re.I),
    re.compile(r"(api[_-]?key|token|secret|password)\s*[=:]\s*\S+", re.I),
]


def sanitize_error_text(value: Any, max_len: int = 240) -> str:
    """Return a single-line, redacted, bounded error string safe for logs/memory."""
    text = str(value or "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    for pat in _SECRET_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    return text.strip()[:max_len]


@dataclass(frozen=True)
class FailureClassification:
    task_id: int
    category: FailureCategory
    may_have_side_effects: bool
    retry_permitted: bool
    recommendation: str  # abort | inspect_and_recover | retry_safe | replan | skip_blocked
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "category": self.category.value,
            "may_have_side_effects": self.may_have_side_effects,
            "retry_permitted": self.retry_permitted,
            "recommendation": self.recommendation,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class RecoveryDecision:
    retry: bool
    reason: str
    requires_fresh_approval: bool = False
    already_succeeded: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "retry": self.retry,
            "reason": self.reason,
            "requires_fresh_approval": self.requires_fresh_approval,
            "already_succeeded": self.already_succeeded,
        }


@dataclass(frozen=True)
class CompensationAction:
    task_id: int
    tool: str
    operation_id: str
    safe: bool
    reason: str
    inverse_tool: str = ""
    params: Dict[str, Any] = field(default_factory=dict)


def classify_failure(
    task_id: int,
    status: str,
    error: str = "",
    rollback_applied: bool = False,
    verification_status: str = "",
    operation_id: str = "",
    tool: str = "",
    error_category: str = "",
) -> FailureClassification:
    """Deterministically classify a task failure from execution evidence."""
    st = str(status or "").lower()
    err_cat = str(error_category or "").lower()
    clean_err = sanitize_error_text(error)
    low = clean_err.lower()
    is_mut = tool in security.STATE_CHANGING_TOOLS

    if st == "blocked" or err_cat == "dependency_failed":
        return FailureClassification(
            task_id=task_id,
            category=FailureCategory.DEPENDENCY_FAILED,
            may_have_side_effects=False,
            retry_permitted=False,
            recommendation="skip_blocked",
            evidence=clean_err or "Prerequisite task failed or was denied.",
        )

    if (
        st == "denied"
        or err_cat in ("security_denied", "approval_denied")
        or any(tok in low for tok in ("security violation", "replay rejected", "unauthorized", "ticket tampered", "expired", "approval"))
    ):
        return FailureClassification(
            task_id=task_id,
            category=FailureCategory.SECURITY_DENIED,
            may_have_side_effects=False,
            retry_permitted=False,
            recommendation="abort",
            evidence=clean_err or "Security gateway or approval policy denied execution.",
        )

    if (
        err_cat in ("validation_error", "plan_rejected")
        or any(tok in low for tok in (
            "validation failed",
            "unexpected parameter",
            "missing required",
            "extension",
            "malformed",
            "not found",
            "not empty",
            "already exists",
            "overwrite blocked",
            "invalid",
        ))
    ):
        return FailureClassification(
            task_id=task_id,
            category=FailureCategory.VALIDATION_ERROR,
            may_have_side_effects=False,
            retry_permitted=False,
            recommendation="abort",
            evidence=clean_err or "Input or target validation failed.",
        )

    if rollback_applied or st == "rolled_back" or any(tok in low for tok in ("partial", "rolled back", "incomplete")):
        return FailureClassification(
            task_id=task_id,
            category=FailureCategory.PARTIAL_EFFECT,
            may_have_side_effects=True,
            retry_permitted=False,
            recommendation="inspect_and_recover",
            evidence=clean_err or "Execution produced side effects and triggered rollback.",
        )

    if (
        verification_status == "failed"
        or any(tok in low for tok in ("verification failed", "evaluation failed", "postcondition"))
    ):
        return FailureClassification(
            task_id=task_id,
            category=FailureCategory.VERIFICATION_FAILED,
            may_have_side_effects=bool(operation_id) or is_mut,
            retry_permitted=False,
            recommendation="inspect_and_recover",
            evidence=clean_err or "Independent post-execution verification failed.",
        )

    if any(tok in low for tok in (
        "timeout",
        "timed out",
        "temporarily unavailable",
        "temporary",
        "resource busy",
        "interrupted",
        "connection reset",
        "try again",
    )):
        side_effects = is_mut and bool(operation_id)
        return FailureClassification(
            task_id=task_id,
            category=FailureCategory.TRANSIENT_IO,
            may_have_side_effects=side_effects,
            retry_permitted=not side_effects,
            recommendation="inspect_and_recover" if side_effects else "retry_safe",
            evidence=clean_err or "Transient I/O error observed.",
        )

    # Fail closed on unrecognized failures.
    return FailureClassification(
        task_id=task_id,
        category=FailureCategory.UNKNOWN,
        may_have_side_effects=True,
        retry_permitted=False,
        recommendation="abort",
        evidence=clean_err or f"Unclassified failure (status={st or 'unknown'}).",
    )


def evaluate_retry_policy(
    classification: FailureClassification,
    *,
    idempotent: bool,
    attempts: int,
    max_retries: int,
    already_succeeded: bool = False,
    recovery_verified: bool = False,
    is_mutation: bool = False,
) -> RecoveryDecision:
    """Explicit fail-closed retry decision policy."""
    if already_succeeded:
        return RecoveryDecision(
            retry=False,
            reason="Independent state check shows operation already succeeded; refusing blind retry.",
            requires_fresh_approval=False,
            already_succeeded=True,
        )

    if attempts > max_retries:
        return RecoveryDecision(
            retry=False,
            reason=f"Bounded retry limit reached (attempts={attempts}, max_retries={max_retries}).",
            requires_fresh_approval=False,
        )

    cat = classification.category
    if cat in (
        FailureCategory.SECURITY_DENIED,
        FailureCategory.VALIDATION_ERROR,
        FailureCategory.DEPENDENCY_FAILED,
        FailureCategory.UNKNOWN,
    ):
        return RecoveryDecision(
            retry=False,
            reason=f"Automatic retry prohibited for category {cat.value}.",
            requires_fresh_approval=False,
        )

    if cat == FailureCategory.PARTIAL_EFFECT:
        if recovery_verified:
            return RecoveryDecision(
                retry=True,
                reason="Verified rollback restored clean pre-mutation state; bounded retry allowed.",
                requires_fresh_approval=is_mutation,
            )
        return RecoveryDecision(
            retry=False,
            reason="Partial side effects were not verified as recovered; refusing automatic retry.",
            requires_fresh_approval=is_mutation,
        )

    if cat == FailureCategory.VERIFICATION_FAILED:
        if recovery_verified and not classification.may_have_side_effects:
            return RecoveryDecision(
                retry=True,
                reason="No lingering side effects after failed verification; bounded retry allowed.",
                requires_fresh_approval=is_mutation,
            )
        return RecoveryDecision(
            retry=False,
            reason="Verification failed with possible unrecovered side effects; refusing automatic retry.",
            requires_fresh_approval=is_mutation,
        )

    # TRANSIENT_IO
    if not classification.may_have_side_effects or idempotent or recovery_verified:
        return RecoveryDecision(
            retry=True,
            reason="Transient I/O failure with no unrecovered side effects; bounded retry allowed.",
            requires_fresh_approval=is_mutation,
        )

    return RecoveryDecision(
        retry=False,
        reason="Non-idempotent transient failure with possible side effects; refusing blind retry.",
        requires_fresh_approval=is_mutation,
    )


def validate_snapshot_for_target(snap: Any, target_path: str) -> bool:
    """Verify a FileSnapshot belongs to target_path and has intact content/hash."""
    if snap is None:
        return False
    snap_path = getattr(snap, "relative_path", "")
    if not isinstance(snap_path, str) or not snap_path or snap_path != target_path:
        return False
    try:
        security._resolve_safe(snap_path, check_extension=True, for_write=True)
    except security.SecurityError:
        return False
    if getattr(snap, "existed", False):
        raw = getattr(snap, "content", None)
        expected_hash = getattr(snap, "sha256", None)
        if not isinstance(raw, (bytes, bytearray)) or not expected_hash:
            return False
        if sha256_hex(bytes(raw)) != expected_hash:
            return False
    return True


def verify_restored_snapshot(snap: Any) -> bool:
    """Independently inspect disk state after restore_snapshot()."""
    if snap is None:
        return False
    try:
        resolved = security._resolve_safe(snap.relative_path, check_extension=True, for_write=True)
    except security.SecurityError:
        return False
    if snap.existed:
        if not resolved.exists() or not resolved.is_file():
            return False
        return sha256_hex(resolved.read_bytes()) == snap.sha256
    return not resolved.exists()


def plan_compensations(completed_records: List[Any]) -> List[CompensationAction]:
    """
    Build a reverse-order compensation plan for completed steps.

    Refuses automatic compensation whenever deleting/reversing could harm
    pre-existing or unrelated user data.
    """
    actions: List[CompensationAction] = []
    for rec in reversed(completed_records):
        step = rec.step
        tool = step.tool
        res = rec.result
        op_id = res.operation_id if res is not None else ""
        if tool in security.READ_ONLY_TOOLS:
            continue
        if tool in ("windows_create_file", "windows_mkdir") and op_id:
            actions.append(
                CompensationAction(
                    task_id=step.step_id,
                    tool=tool,
                    operation_id=op_id,
                    safe=True,
                    reason="Windows recovery journal tracks whether this artifact was newly created.",
                    inverse_tool="recover_windows_operation",
                    params={"operation_id": op_id, "scope": str(step.params.get("scope", "desktop"))},
                )
            )
        else:
            actions.append(
                CompensationAction(
                    task_id=step.step_id,
                    tool=tool,
                    operation_id=op_id,
                    safe=False,
                    reason=(
                        f"Automatic compensation refused for '{tool}' to preserve pre-existing "
                        "or unrelated user data; manual approval required."
                    ),
                )
            )
    return actions


def record_recovery_memory(
    memory: Any,
    *,
    key: str,
    classification: FailureClassification,
    decision: RecoveryDecision,
    attempts: int,
    recovery_succeeded: bool,
    verification_status: str,
    strategy: str = "",
) -> None:
    """Record strictly sanitized recovery telemetry in GovernedMemory (never as a workflow)."""
    if memory is None:
        return
    memory.put(
        "failure_recovery",
        key,
        {
            "category": classification.category.value,
            "strategy": strategy or classification.recommendation,
            "retry_permitted": decision.retry,
            "reason": sanitize_error_text(decision.reason),
            "attempts": attempts,
            "rollback_applied": recovery_succeeded,
            "recovery_succeeded": recovery_succeeded,
            "verification_status": verification_status,
        },
    )
