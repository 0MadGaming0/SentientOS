"""Focused unit & security tests for Phase 3.5: Unified Voice and Text Interaction."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time

import pytest

from sentientos import security
from sentientos.daemon import JarvisDaemon
from sentientos.hud_proto import build_hud_state_from_result, render_hud, render_hud_ansi
from sentientos.llm_router import LLMRouter
from sentientos.memory import WorkflowMemory
from sentientos.planner import TaskPlan, TaskStep
from sentientos.voice import (
    VoiceAdapter,
    VoiceCapabilities,
    parse_bound_confirmation,
    submit_via_voice_or_text,
)


def _offline_daemon(tmp_path: Path | None = None) -> JarvisDaemon:
    wm = WorkflowMemory(db_path=tmp_path / "wf.db") if tmp_path is not None else None
    return JarvisDaemon(router=LLMRouter.from_env(env={}), workflows=wm)


def _text_only_caps() -> VoiceCapabilities:
    return VoiceCapabilities(
        stt_backend="text",
        tts_backend="text",
        has_speech_recognition=False,
        has_whisper_cli=False,
        has_pyttsx3=False,
        has_espeak=False,
        headless_fallback=True,
    )


class TestUnifiedPipelineAndParity:
    def test_voice_and_text_use_same_daemon_entry_and_produce_equivalent_plans(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        daemon = _offline_daemon(tmp_path)
        goal = "create file parity.txt with content 'hello'"

        voice_res = submit_via_voice_or_text(daemon, goal, source="voice")
        v_state = daemon.get_interaction_state()
        assert v_state["input_mode"] == "voice"
        assert v_state["voice_transcript"] == goal
        assert voice_res["status"] == "pending_approval"

        text_res = submit_via_voice_or_text(daemon, goal, source="text")
        t_state = daemon.get_interaction_state()
        assert t_state["input_mode"] == "text"
        assert t_state["voice_transcript"] == ""
        assert text_res["status"] == "pending_approval"

        # Equivalent plan shape & security requirements
        assert voice_res["tool"] == text_res["tool"]
        assert voice_res["risk"] == text_res["risk"]
        assert voice_res["summary"]["total"] == text_res["summary"]["total"]
        assert voice_res["ticket_id"] != text_res["ticket_id"]

    def test_workflow_suggestions_and_reuse_work_for_both_modes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        ws = tmp_path / "ws"
        ws.mkdir()
        monkeypatch.setattr(security, "WORKSPACE_ROOT", ws)
        daemon = _offline_daemon(tmp_path)
        plan = TaskPlan(
            command="list workspace files",
            steps=[
                TaskStep(
                    step_id=1,
                    description="List files",
                    tool="list_workspace",
                    params={},
                    requires_approval=False,
                    idempotent=True,
                    worker="planner_reader",
                )
            ],
        )
        saved = daemon.save_workflow(
            "list workspace files",
            plan,
            {"status": "done", "completed": 1, "total": 1, "failed": 0, "denied": 0, "blocked": 0},
            verification_passed=True,
            user_approved=True,
        )

        v_res = submit_via_voice_or_text(daemon, "list workspace files", source="voice")
        t_res = submit_via_voice_or_text(daemon, "list workspace files", source="text")
        assert v_res["workflow_suggestions"][0]["workflow_id"] == saved["workflow_id"]
        assert t_res["workflow_suggestions"][0]["workflow_id"] == saved["workflow_id"]


class TestVoiceInputAndOutputSafety:
    def test_stt_errors_empty_audio_partial_and_low_confidence_never_execute(self):
        outputs = []

        # Permission denied
        def _deny():
            raise PermissionError("mic denied")

        r1 = VoiceAdapter(stt_fn=_deny, output_fn=outputs.append, capabilities=_text_only_caps()).push_to_talk(confirm_fn=lambda _: True)
        assert r1.cancelled and not r1.confirmed and r1.error == "permission_denied"

        # Mic unavailable
        def _no_mic():
            raise OSError("no audio device")

        r2 = VoiceAdapter(stt_fn=_no_mic, output_fn=outputs.append, capabilities=_text_only_caps()).push_to_talk(confirm_fn=lambda _: True)
        assert r2.cancelled and not r2.confirmed and r2.error == "mic_unavailable"

        # Empty audio
        r3 = VoiceAdapter(stt_fn=lambda: "   ", output_fn=outputs.append, capabilities=_text_only_caps()).push_to_talk(confirm_fn=lambda _: True)
        assert r3.cancelled and not r3.confirmed and r3.error == "empty_audio"

        # Partial transcript
        r4 = VoiceAdapter(stt_fn=lambda: "delete file", output_fn=outputs.append, capabilities=_text_only_caps()).push_to_talk(
            confirm_fn=lambda _: True, is_final=False
        )
        assert r4.cancelled and not r4.confirmed and r4.partial and r4.error == "partial_transcript"

        # Low confidence
        r5 = VoiceAdapter(stt_fn=lambda: "delete file important.txt", output_fn=outputs.append, capabilities=_text_only_caps()).push_to_talk(
            confirm_fn=lambda _: True, confidence=0.25, min_confidence=0.6
        )
        assert r5.cancelled and not r5.confirmed and r5.error == "low_confidence"

    def test_misrecognized_goal_correction_and_spoken_feedback_fallback(self):
        prompts = iter(["e", "list files", "y"])
        outputs = []
        adapter = VoiceAdapter(
            stt_fn=lambda: "list fliers",
            input_fn=lambda _p: next(prompts),
            output_fn=outputs.append,
            capabilities=_text_only_caps(),
        )
        res = adapter.push_to_talk()
        assert res.confirmed is True
        assert res.corrected is True
        assert res.transcript == "list files"
        assert res.source == "text"

        # Standardized spoken event fallback + length bounding
        ev = adapter.speak_event("approval_required")
        assert ev["spoken"] is False and ev["backend"] == "text"
        assert "Approval required" in ev["text"]

        long_res = adapter.speak("x" * 500)
        assert len(long_res["text"]) <= 180

        muted = VoiceAdapter(enable_tts=False, capabilities=_text_only_caps()).speak_event("task_completed")
        assert muted["backend"] == "muted" and muted["spoken"] is False

        # Non-blocking async TTS returns immediately
        spoken = []
        async_adapter = VoiceAdapter(tts_fn=spoken.append, capabilities=_text_only_caps())
        ar = async_adapter.speak_event("goal_received", async_mode=True)
        assert ar["backend"] == "async"
        time.sleep(0.05)
        assert any("Goal received" in s for s in spoken)


class TestStateIsolationConcurrencyAndBoundApproval:
    def test_state_isolation_cancellation_and_concurrent_submissions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        daemon = _offline_daemon(tmp_path)

        r1 = submit_via_voice_or_text(daemon, "create file a.txt with content 'one'", source="voice")
        assert r1["status"] == "pending_approval"
        t1 = r1["ticket_id"]

        # New goal must NOT inherit stale transcript or old pending ticket,
        # and MUST invalidate pending tickets belonging to the previous goal.
        r2 = submit_via_voice_or_text(daemon, "help", source="text")
        assert r2["status"] == "done"
        st2 = daemon.get_interaction_state()
        assert st2["goal_id"] == r2["goal_id"]
        assert st2["voice_transcript"] == ""
        assert st2["pending_ticket_ids"] == []
        assert st2["verification_status"] == "passed"
        assert t1 not in daemon._pending
        with pytest.raises(security.SecurityError):
            daemon.approve(t1)
        assert daemon.exec_pending(t1)["status"] == "denied"

        # Cancelling an already-completed goal never claims it was cancelled
        already_done = daemon.cancel_active_goal()
        assert already_done["status"] == "already_completed"
        assert already_done["denied_tickets"] == []

        # Active goal cancellation denies its pending tickets and reports partial state accurately
        r3 = submit_via_voice_or_text(daemon, "create file b.txt with content 'two'", source="voice")
        t3 = r3["ticket_id"]
        cancelled = daemon.cancel_active_goal()
        assert cancelled["status"] == "cancelled"
        assert t3 in cancelled["denied_tickets"]
        assert t3 not in daemon._pending
        assert daemon.get_interaction_state()["cancelled"] is True
        assert daemon.exec_pending(t3)["status"] == "denied"

        # Concurrent submissions keep InteractionState internally consistent
        def _submit(i: int):
            return submit_via_voice_or_text(
                daemon, f"help", source=("voice" if i % 2 == 0 else "text")
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_submit, range(8)))
        assert all(r["status"] == "done" for r in results)
        final_state = daemon.get_interaction_state()
        assert final_state["epoch"] >= 11
        assert final_state["status"] == "done"

    def test_bound_voice_confirmation_and_security_gateway(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
        target = tmp_path / "doc.txt"
        target.write_text("keep", encoding="utf-8")
        daemon = _offline_daemon(tmp_path)

        res = submit_via_voice_or_text(daemon, "delete file doc.txt", source="voice")
        tid = res["ticket_id"]

        # Ambiguous / mismatched / stale confirmations fail closed
        assert parse_bound_confirmation("yes", tid, "delete_file", "doc.txt") == (False, "ambiguous_confirmation")
        with pytest.raises(security.SecurityError, match="ambiguous_confirmation"):
            daemon.confirm_pending_voice(tid, "yes")
        with pytest.raises(security.SecurityError, match="ticket_mismatch"):
            daemon.confirm_pending_voice(tid, "approve tkt-wrong delete_file doc.txt")
        with pytest.raises(security.SecurityError, match="operation_mismatch"):
            daemon.confirm_pending_voice(tid, f"approve {tid} create_file doc.txt")
        with pytest.raises(security.SecurityError, match="target_mismatch"):
            daemon.confirm_pending_voice(tid, f"approve {tid} delete_file other.txt")

        # Expired ticket rejected
        daemon._pending[tid]["ticket"].expires_at = time.time() - 1
        with pytest.raises(security.SecurityError, match="expired"):
            daemon.confirm_pending_voice(tid, f"approve {tid} delete_file doc.txt")

        # Fresh ticket accepts exact bound voice confirmation
        res2 = submit_via_voice_or_text(daemon, "delete file doc.txt", source="voice")
        tid2 = res2["ticket_id"]
        approved = daemon.confirm_pending_voice(tid2, f"approve {tid2} delete_file doc.txt")
        assert approved["state"] == "APPROVED"
        assert target.exists()  # still requires exec_pending through Security Gateway

        # HUD displays voice transcript alongside input mode and pending ticket
        state = build_hud_state_from_result(
            "delete file doc.txt", res2, input_mode="voice", voice_transcript="delete file doc.txt"
        )
        assert "Transcript" in render_hud(state, prefer_rich=True)
        assert "delete file doc.txt" in render_hud_ansi(state)
        assert tid2 in render_hud_ansi(state)

        # Path traversal stays denied for voice
        trav = submit_via_voice_or_text(daemon, "delete file ../escape.txt", source="voice", approver=lambda _: True)
        assert trav["status"] == "denied"
