"""The value objects every adapter speaks: availability, requests, results."""

from __future__ import annotations

import time
from dataclasses import FrozenInstanceError

import pytest

from auth_core.factors import (
    Availability,
    Factor,
    FactorRequest,
    FactorResult,
    Selector,
    VoiceMode,
    elapsed_ms,
)


def test_factor_values_match_the_public_vocabulary() -> None:
    assert [str(f) for f in Factor] == ["fingerprint", "voice", "password"]
    assert [str(s) for s in Selector] == ["any", "fingerprint", "voice", "password"]
    assert [str(m) for m in VoiceMode] == ["presence", "challenge"]


def test_availability_round_trip() -> None:
    item = Availability(
        factor=Factor.FINGERPRINT,
        available=True,
        detail="reader present",
        data={"enrolled": 1},
    )
    assert item.as_dict() == {
        "factor": "fingerprint",
        "available": True,
        "detail": "reader present",
        "data": {"enrolled": 1},
    }


def test_availability_data_defaults_to_a_fresh_mapping() -> None:
    first = Availability(factor=Factor.VOICE, available=False, detail="no socket")
    second = Availability(factor=Factor.VOICE, available=False, detail="no socket")
    assert first.data == {}
    assert first.data is not second.data


def test_availability_is_frozen() -> None:
    item = Availability(factor=Factor.VOICE, available=True, detail="ok")
    with pytest.raises(FrozenInstanceError):
        item.available = False  # type: ignore[misc]


def test_request_defaults_are_conservative() -> None:
    request = FactorRequest(factor=Factor.VOICE, tier="standard", username=None)
    assert request.challenge is None
    assert request.voice_mode is VoiceMode.PRESENCE
    assert request.since is None
    assert request.timeout == 30.0
    assert request.secret is None


def test_request_as_dict_omits_empty_optional_fields() -> None:
    request = FactorRequest(factor=Factor.FINGERPRINT, tier="critical", username="kpihx")
    assert request.as_dict() == {
        "factor": "fingerprint",
        "tier": "critical",
        "voice_mode": "presence",
        "timeout": 30.0,
        "username": "kpihx",
    }


def test_request_as_dict_includes_challenge_and_since() -> None:
    request = FactorRequest(
        factor=Factor.VOICE,
        tier="standard",
        username=None,
        challenge="amber alloy beacon",
        voice_mode=VoiceMode.CHALLENGE,
        since=1234.5,
        timeout=3.0,
    )
    payload = request.as_dict()
    assert payload["challenge"] == "amber alloy beacon"
    assert payload["since"] == 1234.5
    assert payload["voice_mode"] == "challenge"
    assert "username" not in payload


def test_request_as_dict_never_echoes_a_secret() -> None:
    request = FactorRequest(
        factor=Factor.PASSWORD, tier="critical", username="kpihx", secret="hunter2"
    )
    payload = request.as_dict()
    assert payload["secret"] == "***"
    assert "hunter2" not in str(payload)


def test_result_round_trip() -> None:
    result = FactorResult(
        factor=Factor.VOICE,
        ok=True,
        reason="challenge spoken",
        evidence={"trust": 0.94},
        elapsed_ms=12,
    )
    assert result.as_dict() == {
        "factor": "voice",
        "ok": True,
        "reason": "challenge spoken",
        "evidence": {"trust": 0.94},
        "elapsed_ms": 12,
    }


def test_result_evidence_is_copied_by_as_dict() -> None:
    evidence = {"trust": 0.9}
    result = FactorResult(factor=Factor.VOICE, ok=True, reason="ok", evidence=evidence)
    snapshot = result.as_dict()
    snapshot["evidence"]["trust"] = 0.5
    assert result.evidence["trust"] == 0.9
    snapshot["evidence"]["new"] = 1
    assert "new" not in result.evidence


def test_elapsed_ms_measures_monotonic_time() -> None:
    started = time.monotonic()
    assert elapsed_ms(started) >= 0
    assert elapsed_ms(started) < 10_000


def test_elapsed_ms_rounds_down_to_whole_milliseconds() -> None:
    started = time.monotonic() - 0.0019
    value = elapsed_ms(started)
    assert value in (1, 2)
