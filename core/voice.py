"""Multilingual Voice Command Plane (saaras:v4, dictate-v1-2026-11-05, bulbul:v4-flash).

Zero-trust guarantee: voice transcripts NEVER bypass the Prism+Clef dual gate or human confirmation.
All models & speaker IDs follow .agents/skills/{speech-to-text,dictate,text-to-speech}/SKILL.md.
"""

from __future__ import annotations

import base64
import io
from typing import Any

STT_MODEL = "saaras:v4"
DICTATE_MODEL = "dictate-v1-2026-11-05"
TTS_MODEL = "bulbul:v4-flash"

# Curated DevOps keyterms (max 50 items, each <=64 chars for saaras:v4 & dictate).
DEVOPS_KEYTERMS: list[str] = [
    "Kubernetes",
    "Dockerfile",
    "Terraform",
    "CrashLoopBackOff",
    "OOMKilled",
    "Exit Code 137",
    "kubectl",
    "Helm",
    "GitHub Actions",
    "pull_request_target",
    "securityContext",
    "livenessProbe",
    "readinessProbe",
    "imagePullPolicy",
    "hostNetwork",
    "privileged",
    "IAM",
    "S3",
    "RDS",
    "VPC",
    "Security Group",
    "Prometheus",
    "Grafana",
    "CoreDNS",
    "NGINX",
    "OpsForge",
    "Sarvam",
    "Hinglish",
    "rollback",
    "post-mortem",
    "runbook",
    "blast radius",
    "AUTO_APPROVE",
    "HUMAN_REVIEW",
    "BLOCK",
]

# Verified v4 persona speaker IDs from .agents/skills/text-to-speech/SKILL.md
VERIFIED_BULBUL_V4_SPEAKERS: set[str] = {
    "shubh_enhi_ads",
    "simran_en_customer",
    "sunny_en_social",
    "aparna_hi_customer",
    "shubh_hi_customer",
    "aparna_en_companion",
    "simran_en_sales",
    "simran_hi_recovery",
    "shubh_en_recovery",
    "simran_enhi_customer",
    "roopa_bn_conversational",
    "arnab_bn_conversation",
    "gokul_ta_narration",
    "aravind_ta_ads",
    "ishita_mr_conversational",
    "bhavik_gu_conversation",
    "chaitra_kn_conversation",
    "anand_pa_conversation",
    "kavitha_te_conversation",
}


def validate_keyterms(keyterms: list[str] | None = None) -> list[str]:
    """Validate and cap keyterms at 50 items, <=64 chars each (saaras:v4 requirement)."""
    raw = DEVOPS_KEYTERMS if keyterms is None else keyterms
    cleaned: list[str] = []
    for term in raw:
        t = str(term).strip()
        if not t:
            continue
        cleaned.append(t[:64])
        if len(cleaned) >= 50:
            break
    return cleaned


def validate_bulbul_v4_speaker(speaker: str | None, language_code: str = "en-IN") -> str:
    """Validate speaker ID against verified bulbul:v4-flash persona roster."""
    if speaker and speaker in VERIFIED_BULBUL_V4_SPEAKERS:
        return speaker
    if language_code.startswith("hi"):
        return "shubh_enhi_ads"
    return "simran_en_customer"


def transcribe_voice_command(
    audio_bytes: bytes,
    sarvam_client: Any,
    *,
    filename: str = "command.wav",
    mode: str = "codemix",
    language_code: str = "unknown",
    include_word_timestamps: bool = True,
    keyterms: list[str] | None = None,
) -> dict[str, Any]:
    """Transcribe a short voice command (<=30s) via saaras:v4 REST API.

    Enforces:
    - Always pins model="saaras:v4" (never legacy saaras:v3).
    - Never combines timestamp_granularity="word" with mode="translate".
    - Sends curated DevOps keyterms via the v4 `keyterms` field (<=50 terms, <=64 chars).
    """
    kwargs: dict[str, Any] = {
        "file": (filename, io.BytesIO(audio_bytes)),
        "model": STT_MODEL,
        "mode": mode,
        "keyterms": validate_keyterms(keyterms),
    }
    if language_code and language_code != "unknown":
        kwargs["language_code"] = language_code
    if include_word_timestamps and mode != "translate":
        kwargs["timestamp_granularity"] = "word"

    resp = sarvam_client.speech_to_text.transcribe(**kwargs)
    return {
        "model": STT_MODEL,
        "mode": mode,
        "transcript": str(getattr(resp, "transcript", "") or ""),
        "language_code": str(getattr(resp, "language_code", language_code) or ""),
        "timestamps": getattr(resp, "timestamps", None),
        "zero_trust_note": "Voice transcript requires Prism+Clef dual gate before any action.",
    }


def dictate_postmortem_note(
    audio_bytes: bytes,
    sarvam_client: Any,
    *,
    filename: str = "note.wav",
    language_code: str = "en-IN",
    style_rules: str = "Produce crisp blameless SRE bullet points suitable for Jira/post-mortem.",
    vocabulary: list[str] | None = None,
) -> dict[str, Any]:
    """Turn a voice memo into clean post-mortem / Jira text via dictate-v1-2026-11-05."""
    # Map REST Odia convention od-IN -> or-IN if ever passed
    lang = "or-IN" if language_code == "od-IN" else language_code
    vocab_terms = validate_keyterms(vocabulary)
    vocab_payload = [{"word": w} for w in vocab_terms]

    resp = sarvam_client.dictate.transcribe(
        file=(filename, io.BytesIO(audio_bytes)),
        language_code=lang,
        request_options={
            "additional_body_parameters": {
                "model": DICTATE_MODEL,
                "style": f'{{"preset": "clean", "rules": "{style_rules}"}}',
                "vocabulary": str(vocab_payload).replace("'", '"'),
            }
        },
    )
    degraded = getattr(resp, "degraded", None)
    return {
        "model": DICTATE_MODEL,
        "text": str(getattr(resp, "text", "") or ""),
        "transcript": str(getattr(resp, "transcript", "") or ""),
        "degraded": degraded,
    }


def synthesize_p0_briefing(
    text: str,
    sarvam_client: Any,
    *,
    language_code: str = "en-IN",
    speaker: str | None = None,
    enable_preprocessing: bool = True,
) -> bytes:
    """Synthesize a P0 audio briefing using bulbul:v4-flash REST API.

    Uses `language_code` (REST convention per text-to-speech/SKILL.md) and validates
    speaker against the verified v4 persona roster. Returns raw WAV bytes.
    """
    if not text or not text.strip():
        raise ValueError("Briefing text must be non-empty.")
    safe_speaker = validate_bulbul_v4_speaker(speaker, language_code=language_code)
    resp = sarvam_client.text_to_speech.convert(
        text=text.strip()[:2500],
        language_code=language_code,
        model=TTS_MODEL,
        speaker=safe_speaker,
        enable_preprocessing=enable_preprocessing,
    )
    audios = getattr(resp, "audios", None) or []
    if not audios:
        raise RuntimeError("TTS response contained no audio payload.")
    return base64.b64decode(audios[0])


def build_ws_tts_config(
    *,
    language_code: str = "en-IN",
    speaker: str | None = None,
    output_audio_codec: str = "wav",
) -> dict[str, str]:
    """Return Python WebSocket ws.configure() kwargs using `target_language_code`."""
    return {
        "target_language_code": language_code,
        "speaker": validate_bulbul_v4_speaker(speaker, language_code=language_code),
        "output_audio_codec": output_audio_codec,
    }
