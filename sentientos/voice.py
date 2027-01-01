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
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

DEFAULT_STT_ORDER = ("speech_recognition", "whisper_cli", "text")
DEFAULT_TTS_ORDER = ("pyttsx3", "espeak", "text")
MAX_SPOKEN_CHARS = 180
DEFAULT_MIN_CONFIDENCE = 0.6

SPOKEN_EVENTS: Dict[str, str] = {
    "goal_received": "Goal received.",
    "planning_started": "Planning started.",
    "approval_required": "Approval required before executing.",
    "execution_started": "Execution started.",
    "task_completed": "Task completed.",
    "verification_failed": "Verification failed.",
    "recovery_started": "Recovery started.",
    "task_failed": "Task failed.",
    "cancelled": "Goal cancelled.",
}


def _sanitize_spoken_text(text: str, max_len: int = MAX_SPOKEN_CHARS) -> str:
    """Keep spoken output concise and strip control characters / debug noise."""
    cleaned = str(text or "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def parse_bound_confirmation(
    utterance: str,
    expected_ticket_id: str,
    expected_tool: str = "",
    expected_target: str = "",
) -> tuple[bool, str]:
    """
    Strictly validate a voice confirmation against a specific pending ticket.

    Bare phrases like 'yes' or 'approve' are ALWAYS rejected as ambiguous.
    Returns (is_valid, action_or_reason) where action_or_reason is 'approve',
    'deny', or an error reason string.
    """
    raw = str(utterance or "").strip().lower()
    tid = str(expected_ticket_id or "").strip().lower()
    if not raw:
        return False, "empty_confirmation"
    if not tid:
        return False, "missing_ticket_id"

    if raw in ("y", "yes", "ok", "okay", "sure", "approve", "confirm", "do it", "go ahead", "n", "no"):
        return False, "ambiguous_confirmation"

    is_approve = bool(re.search(r"\b(?:approve|confirm|execute)\b", raw))
    is_deny = bool(re.search(r"\b(?:deny|reject|cancel)\b", raw))
    if is_approve == is_deny:
        return False, "ambiguous_confirmation"

    # Ticket ID must be explicitly referenced so stale/unrelated approvals fail closed.
    if tid not in raw:
        return False, "ticket_mismatch"

    if expected_tool:
        tool_norm = expected_tool.strip().lower()
        tool_words = tool_norm.replace("_", " ")
        if tool_norm not in raw and tool_words not in raw:
            return False, "operation_mismatch"

    if expected_target:
        target_norm = expected_target.strip().lower()
        if target_norm and target_norm not in raw:
            return False, "target_mismatch"

    return True, ("approve" if is_approve else "deny")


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
    error: str = ""
    confidence: Optional[float] = None
    corrected: bool = False
    partial: bool = False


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
            raw = self._stt_fn()
            return str(raw or "").strip(), "custom_stt"

        if self.capabilities.has_speech_recognition:
            try:
                import speech_recognition as sr  # type: ignore

                recognizer = sr.Recognizer()
                with sr.Microphone() as source:
                    self._output_fn("[voice] Listening (push-to-talk)...")
                    audio = recognizer.listen(source, timeout=5, phrase_time_limit=15)
                text = recognizer.recognize_google(audio)
                return str(text).strip(), "speech_recognition"
            except PermissionError:
                self._output_fn("[voice] Microphone permission denied.")
                return "", "permission_denied"
            except OSError as exc:
                self._output_fn(f"[voice] Microphone unavailable ({type(exc).__name__}).")
                return "", "mic_unavailable"
            except Exception as exc:
                err_name = type(exc).__name__
                if "UnknownValueError" in err_name or "WaitTimeoutError" in err_name:
                    self._output_fn(f"[voice] Recognition failed ({err_name}); no goal submitted.")
                    return "", "recognition_failed"
                self._output_fn(f"[voice] STT unavailable ({err_name}); falling back to text.")

        # Headless / WSL text fallback
        raw = self._input_fn("[voice->text fallback] Goal> ")
        return raw.strip(), "text"

    def push_to_talk(
        self,
        confirm_fn: Optional[Callable[[str], bool]] = None,
        *,
        confidence: Optional[float] = None,
        min_confidence: float = DEFAULT_MIN_CONFIDENCE,
        is_final: bool = True,
    ) -> VoiceInputResult:
        """
        Capture a voice goal (or fallback text), reject failed/empty/partial/uncertain
        input safely, preview the transcript, and allow confirm, edit/correct, or cancel.
        """
        try:
            transcript, backend = self.transcribe_once()
        except PermissionError:
            self._output_fn("[voice] Microphone permission denied.")
            return VoiceInputResult(
                source="voice", backend="custom_stt", transcript="", confirmed=False,
                cancelled=True, error="permission_denied",
            )
        except OSError:
            self._output_fn("[voice] Microphone unavailable.")
            return VoiceInputResult(
                source="voice", backend="custom_stt", transcript="", confirmed=False,
                cancelled=True, error="mic_unavailable",
            )
        except Exception as exc:
            self._output_fn(f"[voice] Recognition failed ({type(exc).__name__}).")
            return VoiceInputResult(
                source="voice", backend="custom_stt", transcript="", confirmed=False,
                cancelled=True, error="recognition_failed",
            )

        if backend in ("permission_denied", "mic_unavailable", "recognition_failed"):
            return VoiceInputResult(
                source="voice", backend=backend, transcript="", confirmed=False,
                cancelled=True, error=backend,
            )

        if not transcript:
            return VoiceInputResult(
                source="text" if backend == "text" else "voice",
                backend=backend,
                transcript="",
                confirmed=False,
                cancelled=True,
                error="empty_audio",
                confidence=confidence,
                partial=not is_final,
            )

        if not is_final:
            self._output_fn(f"[voice rejected | partial] \"{transcript}\"")
            return VoiceInputResult(
                source="text" if backend == "text" else "voice",
                backend=backend,
                transcript=transcript,
                confirmed=False,
                cancelled=True,
                error="partial_transcript",
                confidence=confidence,
                partial=True,
            )

        if confidence is not None and confidence < min_confidence:
            self._output_fn(f"[voice rejected | low_confidence={confidence:.2f}] \"{transcript}\"")
            return VoiceInputResult(
                source="text" if backend == "text" else "voice",
                backend=backend,
                transcript=transcript,
                confirmed=False,
                cancelled=True,
                error="low_confidence",
                confidence=confidence,
                partial=False,
            )

        source = "text" if backend == "text" else "voice"
        corrected = False
        self._output_fn(f"[voice preview | {backend}] \"{transcript}\"")
        if confirm_fn is not None:
            approved = bool(confirm_fn(transcript))
        else:
            reply = self._input_fn("Execute this goal? [y=yes / e=edit / N=cancel]: ").strip()
            low = reply.lower()
            if low in ("e", "edit"):
                edited = self._input_fn("Corrected goal> ").strip()
                if not edited:
                    return VoiceInputResult(
                        source=source, backend=backend, transcript=transcript,
                        confirmed=False, cancelled=True, error="empty_correction",
                        confidence=confidence,
                    )
                transcript = edited
                corrected = True
                source = "text"
                self._output_fn(f"[voice corrected] \"{transcript}\"")
                confirm_edit = self._input_fn("Execute corrected goal? [y/N]: ").strip().lower()
                approved = confirm_edit in ("y", "yes")
            else:
                approved = low in ("y", "yes")

        return VoiceInputResult(
            source=source,
            backend=backend,
            transcript=transcript,
            confirmed=approved,
            cancelled=not approved,
            confidence=confidence,
            corrected=corrected,
            partial=False,
        )

    def speak(self, text: str) -> Dict[str, Any]:
        """Emit concise spoken feedback when TTS is available, otherwise print cleanly."""
        message = _sanitize_spoken_text(text)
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

    def speak_event(self, event: str, detail: str = "", *, async_mode: bool = False) -> Dict[str, Any]:
        """Emit concise spoken feedback for a standardized lifecycle event."""
        base = SPOKEN_EVENTS.get(event)
        if base is None:
            return {"spoken": False, "backend": "none", "text": ""}
        msg = f"{base} {detail}".strip() if detail else base
        if async_mode:
            return self.speak_async(msg)
        return self.speak(msg)

    def speak_async(self, text: str) -> Dict[str, Any]:
        """Non-blocking spoken feedback so TTS never stalls the execution pipeline."""
        message = _sanitize_spoken_text(text)
        if not message:
            return {"spoken": False, "backend": "none", "text": ""}
        if not self.enable_tts:
            return {"spoken": False, "backend": "muted", "text": message}
        t = threading.Thread(target=self.speak, args=(message,), daemon=True)
        t.start()
        return {"spoken": True, "backend": "async", "text": message}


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
    if not normalized:
        return {"input_source": source, "goal_text": "", "status": "cancelled", "reason": "empty_goal"}
    result = daemon.submit_goal(
        normalized,
        session_id=session_id,
        input_mode=source,
        voice_transcript=normalized if source == "voice" else "",
        **kwargs,
    )
    return {"input_source": source, "goal_text": normalized, **result}
