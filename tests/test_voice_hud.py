"""Tests for SentientOS voice adapter, voice/text parity, and prototype terminal HUD."""
from pathlib import Path

import pytest

from sentientos import security
from sentientos.daemon import JarvisDaemon
from sentientos.hud_proto import (
    build_hud_state_from_result,
    prompt_approval,
    render_hud,
    render_hud_ansi,
)
from sentientos.llm_router import LLMRouter
from sentientos.voice import VoiceAdapter, VoiceCapabilities, submit_via_voice_or_text


def _offline_daemon() -> JarvisDaemon:
    return JarvisDaemon(router=LLMRouter.from_env(env={}))


def test_headless_voice_fallback_and_preview_cancel() -> None:
    caps = VoiceCapabilities(
        stt_backend="text",
        tts_backend="text",
        has_speech_recognition=False,
        has_whisper_cli=False,
        has_pyttsx3=False,
        has_espeak=False,
        headless_fallback=True,
    )
    outputs = []
    adapter = VoiceAdapter(
        capabilities=caps,
        input_fn=lambda prompt: "read notes.txt" if "fallback" in prompt else "n",
        output_fn=outputs.append,
    )
    res = adapter.push_to_talk()
    assert res.source == "text"
    assert res.backend == "text"
    assert res.transcript == "read notes.txt"
    assert res.confirmed is False
    assert res.cancelled is True
    assert any("preview" in line for line in outputs)

    spoken = adapter.speak("Task complete")
    assert spoken["spoken"] is False
    assert spoken["backend"] == "text"


def test_voice_and_text_share_exact_security_and_approval_pipeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
    target = tmp_path / "sensitive.txt"
    target.write_text("keep me", encoding="utf-8")

    daemon = _offline_daemon()
    voice_res = submit_via_voice_or_text(daemon, "delete file sensitive.txt", source="voice")
    text_res = submit_via_voice_or_text(daemon, "delete file sensitive.txt", source="text")

    assert voice_res["input_source"] == "voice"
    assert text_res["input_source"] == "text"
    assert voice_res["status"] == "pending_approval"
    assert text_res["status"] == "pending_approval"
    assert voice_res["risk"] == "HIGH"
    assert text_res["risk"] == "HIGH"
    assert target.exists()

    # Path traversal blocked identically for voice
    trav = submit_via_voice_or_text(daemon, "delete file ../escape.txt", source="voice", approver=lambda _t: True)
    assert trav["status"] == "denied"

    with pytest.raises(ValueError, match="Unsupported input source"):
        submit_via_voice_or_text(daemon, "help", source="telepathy")


def test_hud_state_projection_render_and_approval_prompt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(security, "WORKSPACE_ROOT", tmp_path)
    daemon = _offline_daemon()
    goal = "create file hud_test.txt with content 'amber'"
    res = daemon.submit_goal(goal)
    assert res["status"] == "pending_approval"

    state = build_hud_state_from_result(goal, res, input_mode="voice")
    assert state.system_state == "AWAITING_APPROVAL"
    assert state.pending_ticket_id == res["ticket_id"]
    assert state.input_mode == "voice"

    rendered_default = render_hud(state, prefer_rich=True)
    rendered_ansi = render_hud_ansi(state)
    for rendered in (rendered_default, rendered_ansi):
        assert "Planner -> Worker -> Verifier" in rendered
        assert res["ticket_id"] in rendered
        assert "+amber" in rendered

    assert prompt_approval(res["ticket_id"], "MED", "create_file", input_fn=lambda _p: "y") is True
    assert prompt_approval(res["ticket_id"], "MED", "create_file", input_fn=lambda _p: "n") is False
