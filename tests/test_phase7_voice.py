"""Phase 7 voice capability-gating tests."""

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.voice_adapter import VoiceAdapter


def test_voice_adapter_is_explicitly_unavailable() -> None:
    adapter = VoiceAdapter()

    assert adapter.stt(b"wav").status == "UNAVAILABLE"
    assert adapter.dictate(b"wav").status == "UNAVAILABLE"
    assert adapter.tts("hello").status == "UNAVAILABLE"


def test_voice_adapter_validates_inputs() -> None:
    client = MagicMock()
    adapter = VoiceAdapter(client)

    with pytest.raises(ValueError, match="audio bytes"):
        adapter.stt(b"")
    with pytest.raises(ValueError, match="audio bytes"):
        adapter.dictate(b"")
    with pytest.raises(ValueError, match="speech text"):
        adapter.tts("  ")


def test_voice_adapter_success_and_degraded_dictate() -> None:
    client = MagicMock()
    client.speech_to_text.transcribe.return_value = SimpleNamespace(
        transcript="audit repo", language_code="en-IN", timestamps=None
    )
    client.dictate.transcribe.return_value = SimpleNamespace(
        text="raw fallback", transcript="raw fallback", degraded="llm_timeout"
    )
    client.text_to_speech.convert.return_value = SimpleNamespace(audios=["UklGRmRlbW8="])

    adapter = VoiceAdapter(client)

    stt = adapter.stt(b"wav", language_code="en-IN")
    dictate = adapter.dictate(b"wav", language_code="en-IN")
    tts = adapter.tts("P0 alert", language_code="en-IN", speaker="simran_en_customer")

    assert stt.status == "SUCCESS"
    assert stt.payload["transcript"] == "audit repo"
    assert dictate.status == "SUCCESS"
    assert dictate.payload["degraded"] == "llm_timeout"
    assert tts.status == "SUCCESS"
    assert tts.payload["audio_bytes"] == b"RIFFdemo"
