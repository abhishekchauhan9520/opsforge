"""Capability-gated voice adapters for Saaras, Dictate, and Bulbul."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class VoiceResult:
    status: str
    modality: str
    model: str
    payload: dict[str, Any]


class VoiceAdapter:
    """Explicitly configured Saaras/Dictate/Bulbul execution boundary."""

    def __init__(self, sarvam_client: Any | None = None) -> None:
        self.sarvam_client = sarvam_client

    def stt(
        self,
        audio_bytes: bytes,
        *,
        filename: str = "command.wav",
        mode: str = "codemix",
        language_code: str = "unknown",
        keyterms: list[str] | None = None,
    ) -> VoiceResult:
        if self.sarvam_client is None:
            return VoiceResult("UNAVAILABLE", "stt", "saaras:v4", {"reason": "Sarvam provider not configured"})
        if not audio_bytes:
            raise ValueError("audio bytes must be non-empty")

        from core.voice import transcribe_voice_command

        try:
            payload = transcribe_voice_command(
                audio_bytes,
                self.sarvam_client,
                filename=filename,
                mode=mode,
                language_code=language_code,
                keyterms=keyterms,
            )
            return VoiceResult("SUCCESS", "stt", "saaras:v4", payload)
        except Exception as exc:
            return VoiceResult("ERROR", "stt", "saaras:v4", {"reason": str(exc)})

    def dictate(
        self,
        audio_bytes: bytes,
        *,
        filename: str = "note.wav",
        language_code: str = "en-IN",
    ) -> VoiceResult:
        if self.sarvam_client is None:
            return VoiceResult("UNAVAILABLE", "dictate", "dictate-v1-2026-11-05", {"reason": "Sarvam provider not configured"})
        if not audio_bytes:
            raise ValueError("audio bytes must be non-empty")

        from core.voice import dictate_postmortem_note

        try:
            payload = dictate_postmortem_note(
                audio_bytes,
                self.sarvam_client,
                filename=filename,
                language_code=language_code,
            )
            return VoiceResult("SUCCESS", "dictate", "dictate-v1-2026-11-05", payload)
        except Exception as exc:
            return VoiceResult("ERROR", "dictate", "dictate-v1-2026-11-05", {"reason": str(exc)})

    def tts(
        self,
        text: str,
        *,
        language_code: str = "en-IN",
        speaker: str | None = None,
    ) -> VoiceResult:
        if self.sarvam_client is None:
            return VoiceResult("UNAVAILABLE", "tts", "bulbul:v4-flash", {"reason": "Sarvam provider not configured"})
        if not text.strip():
            raise ValueError("speech text must be non-empty")

        from core.voice import synthesize_p0_briefing

        try:
            audio = synthesize_p0_briefing(
                text,
                self.sarvam_client,
                language_code=language_code,
                speaker=speaker,
            )
            return VoiceResult("SUCCESS", "tts", "bulbul:v4-flash", {"audio_bytes": audio})
        except Exception as exc:
            return VoiceResult("ERROR", "tts", "bulbul:v4-flash", {"reason": str(exc)})
