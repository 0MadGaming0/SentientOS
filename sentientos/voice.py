"""
voice.py  -  Optional push-to-talk voice & TTS adapter for SentientOS.

Provides headless-safe degradation for WSL environments without microphone
hardware or audio libraries:
  - STT backends: SpeechRecognition -> local `whisper` CLI -> text fallback
  - TTS backends: pyttsx3 -> `espeak` / `espeak-ng` CLI -> text-only fallback

Voice commands NEVER gain additional privileges. Every transcribed goal passes
through the exact same planner, lifecycle, and security gateway as typed input.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

DEFAULT_STT_ORDER = ("speech_recognition", "whisper_cli", "text")
DEFAULT_TTS_ORDER = ("pyttsx3", "espeak", "text")


@dataclass(frozen=True)
class VoiceCapabilities:
    stt_backend: str
    tts_backend: str
    has_speech_recognition: bool
    has_whisper_cli: bool
    has_pyttsx3: bool
    has_espeak: bool
    headless_fallback: bool


@dataclass(frozen=True)
class VoiceInputResult:
    source: str          # "voice" | "text"
    backend: str         # backend that produced text
    transcript: str
    confirmed: bool
    cancelled: bool = False


def detect_voice_capabilities() -> VoiceCapabilities:
    """Inspect optional local STT/TTS backends without importing heavy libs."""
    has_sr = importlib.util.find_spec("speech_recognition") is not None
    has_whisper = shutil.which("whisper") is not None
    has_pyttsx3 = importlib.util.find_spec("pyttsx3") is not None
    has_espeak = shutil.which("espeak") is not None or shutil.which("espeak-ng") is not None

    if has_sr:
        stt = "speech_recognition"
    elif has_whisper:
        stt = "whisper_cli"
    else:
        stt = "text"

    if has_pyttsx3:
        tts = "pyttsx3"
    elif has_espeak:
        tts = "espeak"
    else:
        tts = "text"

    return VoiceCapabilities(
        stt_backend=stt,
        tts_backend=tts,
        has_speech_recognition=has_sr,
        has_whisper_cli=has_whisper,
        has_pyttsx3=has_pyttsx3,
        has_espeak=has_espeak,
        headless_fallback=(stt == "text" and tts == "text"),
    )


class VoiceAdapter:
    """Unified STT/TTS facade with strict voice/text pipeline parity."""

    def __init__(
        self,
        stt_fn: Optional[Callable[[], str]] = None,
        tts_fn: Optional[Callable[[str], None]] = None,
        input_fn: Callable[[str], str] = input,
        output_fn: Callable[[str], None] = print,
        enable_tts: bool = True,
        capabilities: Optional[VoiceCapabilities] = None,
    ) -> None:
        self.capabilities = capabilities or detect_voice_capabilities()
        self._stt_fn = stt_fn
        self._tts_fn = tts_fn
        self._input_fn = input_fn
        self._output_fn = output_fn
        self.enable_tts = enable_tts

    def status(self) -> Dict[str, Any]:
        return {
            "stt_backend": self.capabilities.stt_backend,
            "tts_backend": self.capabilities.tts_backend,
            "headless_fallback": self.capabilities.headless_fallback,
            "tts_enabled": self.enable_tts,
        }

    def transcribe_once(self) -> tuple[str, str]:
        """Capture a single utterance and return (transcript, backend_name)."""
        if self._stt_fn is not None:
            return self._stt_fn().strip(), "custom_stt"

        if self.capabilities.has_speech_recognition:
            try:
                import speech_recognition as sr  # type: ignore

                recognizer = sr.Recognizer()
                with sr.Microphone() as source:
                    self._output_fn("[voice] Listening (push-to-talk)...")
                    audio = recognizer.listen(source, timeout=5, phrase_time_limit=15)
                text = recognizer.recognize_google(audio)
                return str(text).strip(), "speech_recognition"
            except Exception as exc:
                self._output_fn(f"[voice] STT unavailable ({type(exc).__name__}); falling back to text.")

        # Headless / WSL text fallback
        raw = self._input_fn("[voice->text fallback] Goal> ")
        return raw.strip(), "text"

    def push_to_talk(
        self,
        confirm_fn: Optional[Callable[[str], bool]] = None,
    ) -> VoiceInputResult:
        """
        Capture a voice goal (or fallback text) and preview the transcription
        before allowing execution.
        """
        transcript, backend = self.transcribe_once()
        if not transcript:
            return VoiceInputResult(
                source="text" if backend == "text" else "voice",
                backend=backend,
                transcript="",
                confirmed=False,
                cancelled=True,
            )

        self._output_fn(f"[voice preview | {backend}] \"{transcript}\"")
        if confirm_fn is not None:
            approved = bool(confirm_fn(transcript))
        else:
            reply = self._input_fn("Execute this goal? [y/N]: ").strip().lower()
            approved = reply in ("y", "yes")

        return VoiceInputResult(
            source="text" if backend == "text" else "voice",
            backend=backend,
            transcript=transcript,
            confirmed=approved,
            cancelled=not approved,
        )

    def speak(self, text: str) -> Dict[str, Any]:
        """Emit spoken feedback when TTS is available, otherwise print cleanly."""
        message = str(text).strip()
        if not message:
            return {"spoken": False, "backend": "none", "text": ""}

        if not self.enable_tts:
            return {"spoken": False, "backend": "muted", "text": message}

        if self._tts_fn is not None:
            self._tts_fn(message)
            return {"spoken": True, "backend": "custom_tts", "text": message}

        if self.capabilities.has_pyttsx3:
            try:
                import pyttsx3  # type: ignore

                engine = pyttsx3.init()
                engine.say(message)
                engine.runAndWait()
                return {"spoken": True, "backend": "pyttsx3", "text": message}
            except Exception:
                pass

        if self.capabilities.has_espeak:
            bin_name = shutil.which("espeak-ng") or shutil.which("espeak")
            if bin_name:
                try:
                    subprocess.run(
                        [bin_name, message],
                        capture_output=True,
                        timeout=10,
                        check=False,
                    )
                    return {"spoken": True, "backend": "espeak", "text": message}
                except (OSError, subprocess.TimeoutExpired):
                    pass

        self._output_fn(f"[SentientOS] {message}")
        return {"spoken": False, "backend": "text", "text": message}


def submit_via_voice_or_text(
    daemon: Any,
    text: str,
    source: str = "text",
    session_id: str = "cli",
    **kwargs: Any,
) -> Dict[str, Any]:
    """
    Shared submission gate ensuring voice and typed text produce the exact
    same execution pipeline, approval requirements, and security checks.
    """
    if source not in ("text", "voice"):
        raise ValueError(f"Unsupported input source: '{source}'")
    normalized = str(text).strip()
    result = daemon.submit_goal(normalized, session_id=session_id, **kwargs)
    return {"input_source": source, "goal_text": normalized, **result}
