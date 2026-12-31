"""Optional hosted modality registry and capability-gated execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ModalityCapability:
    name: str
    provider: str
    model: str
    enabled: bool
    reason: str = ""


class ModalityRegistry:
    """Advertise optional voice, translation, and document capabilities explicitly."""

    def __init__(self, *, sarvam_api_key: str = "") -> None:
        self.sarvam_api_key = sarvam_api_key.strip()

    def status(self) -> list[ModalityCapability]:
        configured = bool(self.sarvam_api_key)
        return [
            ModalityCapability("stt", "sarvam", "saaras:v4", configured, "" if configured else "SARVAM_API_KEY not configured"),
            ModalityCapability("dictate", "sarvam", "dictate-v1-2026-11-05", configured, "" if configured else "SARVAM_API_KEY not configured"),
            ModalityCapability("tts", "sarvam", "bulbul:v4-flash", configured, "" if configured else "SARVAM_API_KEY not configured"),
            ModalityCapability("translation", "sarvam", "mayura", configured, "" if configured else "SARVAM_API_KEY not configured"),
            ModalityCapability("document_ai", "sarvam", "sarvam-vision", configured, "" if configured else "SARVAM_API_KEY not configured"),
        ]

    def require(self, name: str) -> ModalityCapability:
        capability = next((item for item in self.status() if item.name == name), None)
        if capability is None:
            raise ValueError(f"unknown modality: {name}")
        if not capability.enabled:
            raise RuntimeError(f"modality {name} unavailable: {capability.reason}")
        return capability


def translate_text_unconfigured(text: str, source: str, target: str) -> dict[str, Any]:
    """Placeholder-free translation guard: no hosted call is attempted here."""
    if not text.strip():
        raise ValueError("text must be non-empty")
    raise RuntimeError("Mayura translation requires an explicitly configured Sarvam provider")
