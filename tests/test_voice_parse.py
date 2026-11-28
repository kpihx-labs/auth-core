"""What vox-core says, decoded: timestamps, presence records and transcripts."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fakes import reading, transcript_event

from auth_core.adapters.voice import (
    VoiceReading,
    epoch,
    parse_reading,
    parse_transcript,
)


# -- timestamps -------------------------------------------------------------------
def test_epoch_accepts_epoch_numbers() -> None:
    assert epoch(1_800_000_000) == 1_800_000_000.0
    assert epoch(1_800_000_000.25) == 1_800_000_000.25
    assert epoch("1800000000") == 1_800_000_000.0


def test_epoch_rejects_what_is_not_a_moment() -> None:
    assert epoch(None) is None
    assert epoch(True) is None
    assert epoch(False) is None
    assert epoch(0) is None
    assert epoch(-1) is None
    assert epoch("") is None
    assert epoch("   ") is None
    assert epoch("not a time") is None
    assert epoch([]) is None


def test_epoch_parses_the_zulu_format_vox_core_writes() -> None:
    parsed = epoch("2027-01-15T12:00:00Z")
    assert parsed == datetime(2027, 1, 15, 12, tzinfo=UTC).timestamp()


def test_epoch_treats_a_naive_timestamp_as_utc() -> None:
    assert epoch("2027-01-15T12:00:00") == epoch("2027-01-15T12:00:00+00:00")


def test_epoch_parses_an_offset() -> None:
    assert epoch("2027-01-15T13:00:00+01:00") == epoch("2027-01-15T12:00:00Z")


# -- a presence record ------------------------------------------------------------
def test_parse_reading_returns_none_for_an_empty_view() -> None:
    assert parse_reading(None) is None
    assert parse_reading({}) is None


def test_parse_reading_of_an_empty_now_record_says_nobody() -> None:
    found = parse_reading({"now": {}})
    assert found is not None
    assert found.kind == "unknown"
    assert found.identity is None


def test_parse_reading_rejects_a_non_object_state_file(tmp_path) -> None:
    import json

    from auth_core.adapters.voice import _read_json

    path = tmp_path / "state.json"
    path.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(ValueError, match="not a JSON object"):
        _read_json(path)


def test_parse_reading_prefers_the_now_record() -> None:
    found = parse_reading({"revision": 3, "now": {"kind": "known", "label": "kpihx"}})
    assert found is not None
    assert found.identity == "kpihx"
    assert found.raw["label"] == "kpihx"


def test_parse_reading_accepts_a_bare_record() -> None:
    found = parse_reading({"kind": "known", "label": "kpihx", "trust": 0.8})
    assert found is not None
    assert found.kind == "known"
    assert found.trust == 0.8


@pytest.mark.parametrize("key", ["label", "who", "identity", "name"])
def test_parse_reading_reads_every_identity_spelling(key: str) -> None:
    found = parse_reading({"kind": "known", key: "kpihx"})
    assert found is not None
    assert found.identity == "kpihx"


def test_parse_reading_skips_blank_identities() -> None:
    found = parse_reading({"label": "  ", "who": "kpihx"})
    assert found is not None
    assert found.identity == "kpihx"


def test_parse_reading_infers_the_kind_from_the_identity() -> None:
    known = parse_reading({"label": "kpihx"})
    unknown = parse_reading({"trust": 0.2})
    assert known is not None and known.kind == "known"
    assert unknown is not None and unknown.kind == "unknown"


def test_parse_reading_lowercases_the_kind() -> None:
    found = parse_reading({"kind": "  KNOWN "})
    assert found is not None
    assert found.kind == "known"


def test_parse_reading_clamps_trust() -> None:
    high = parse_reading({"kind": "known", "trust": 1.7})
    low = parse_reading({"kind": "known", "trust": -3})
    assert high is not None and high.trust == 1.0
    assert low is not None and low.trust == 0.0


@pytest.mark.parametrize("key", ["trust", "trust_p", "p", "confidence"])
def test_parse_reading_reads_every_trust_spelling(key: str) -> None:
    found = parse_reading({"kind": "known", key: 0.61})
    assert found is not None
    assert found.trust == 0.61


def test_parse_reading_skips_a_malformed_trust_and_uses_the_next() -> None:
    found = parse_reading({"trust": "loud", "p": 0.4})
    assert found is not None
    assert found.trust == 0.4


def test_parse_reading_defaults_trust_to_zero() -> None:
    found = parse_reading({"kind": "known", "label": "kpihx"})
    assert found is not None
    assert found.trust == 0.0


def test_parse_reading_reads_a_source_label_or_object() -> None:
    labelled = parse_reading({"source": "person"})
    object_form = parse_reading({"source": {"is": "person"}})
    kind_form = parse_reading({"source": {"kind": "device"}})
    assert labelled is not None and labelled.source == "person"
    assert object_form is not None and object_form.source == "person"
    assert kind_form is not None and kind_form.source == "device"


def test_parse_reading_ignores_an_unreadable_source() -> None:
    found = parse_reading({"source": 42})
    assert found is not None
    assert found.source is None


def test_parse_reading_reads_a_scene_label_or_posterior() -> None:
    labelled = parse_reading({"scene": "room"})
    posterior = parse_reading({"scene": {"room": 0.91, "call": 0.04}})
    assert labelled is not None and labelled.scene == "room"
    assert posterior is not None and posterior.scene == "room"


def test_parse_reading_ignores_an_empty_scene_mapping() -> None:
    found = parse_reading({"scene": {}})
    assert found is not None
    assert found.scene is None


def test_parse_reading_prefers_written_then_utc_then_timestamp() -> None:
    written = parse_reading({"written": "2027-01-15T12:00:00Z", "utc": "2020-01-01T00:00:00Z"})
    fallback = parse_reading({"timestamp": 1_800_000_000})
    assert written is not None
    assert written.timestamp == epoch("2027-01-15T12:00:00Z")
    assert fallback is not None
    assert fallback.timestamp == 1_800_000_000.0


def test_parse_reading_keeps_text_and_speaker() -> None:
    found = parse_reading({"kind": "known", "text": "hello", "speaker": "v2"})
    assert found is not None
    assert found.text == "hello"
    assert found.speaker == "v2"


def test_voice_reading_as_dict_rounds_trust() -> None:
    found = VoiceReading(
        kind="known",
        identity="kpihx",
        trust=0.123456,
        source="person",
        scene="room",
        timestamp=1.0,
    )
    payload = found.as_dict()
    assert payload["trust"] == 0.1235
    assert payload["identity"] == "kpihx"
    assert "raw" not in payload


# -- a transcript -----------------------------------------------------------------
def test_parse_transcript_ignores_non_texts() -> None:
    assert parse_transcript(None) is None
    assert parse_transcript({}) is None
    assert parse_transcript({"kind": "scene", "text": "hello"}) is None


def test_parse_transcript_ignores_an_empty_text() -> None:
    assert parse_transcript({"kind": "text", "text": "   "}) is None


def test_parse_transcript_takes_the_dominant_speaker_share_as_trust() -> None:
    event = transcript_event("amber alloy", speakers={"kpihx": 0.31, "v2": 0.86})
    found = parse_transcript(event)
    assert found is not None
    assert found.text == "amber alloy"
    assert found.speaker == "v2"
    assert found.trust == pytest.approx(0.86)
    assert found.timestamp == epoch("2027-01-15T12:00:00Z")


def test_parse_transcript_accepts_a_list_of_speakers() -> None:
    found = parse_transcript({"kind": "text", "text": "amber", "speakers": ["kpihx"]})
    assert found is not None
    assert found.speaker == "kpihx"


def test_parse_transcript_falls_back_to_a_confidence_field() -> None:
    found = parse_transcript({"kind": "text", "text": "amber", "p": 0.77})
    assert found is not None
    assert found.trust == pytest.approx(0.77)
    assert found.speaker is None


def test_parse_transcript_prefers_an_explicit_speaker() -> None:
    found = parse_transcript(transcript_event("amber", speaker="kpihx", speakers={"v9": 0.4}))
    assert found is not None
    assert found.speaker == "kpihx"


def test_parse_transcript_picks_the_dominant_of_numeric_speakers_only() -> None:
    found = parse_transcript(
        {"kind": "text", "text": "amber", "speakers": {"a": "loud", "b": 0.55}}
    )
    assert found is not None
    assert found.speaker == "b"
    assert found.trust == pytest.approx(0.55)


def test_parse_transcript_without_speakers_has_no_identity() -> None:
    found = parse_transcript({"kind": "text", "text": "amber", "speakers": {}})
    assert found is not None
    assert found.speaker is None
    assert found.trust == 0.0
    assert found.identity is None


def test_parse_transcript_clamps_the_share() -> None:
    found = parse_transcript({"kind": "text", "text": "amber", "speakers": {"kpihx": 4.2}})
    assert found is not None
    assert found.trust == 1.0


def test_parse_transcript_reads_scene_and_source() -> None:
    found = parse_transcript(
        {"kind": "text", "text": "amber", "scene": {"room": 0.8}, "source": "person"}
    )
    assert found is not None
    assert found.scene == "room"
    assert found.source == "person"


def test_parse_transcript_has_no_wall_clock_when_vox_core_omits_it() -> None:
    found = parse_transcript({"kind": "text", "text": "amber"})
    assert found is not None
    assert found.timestamp is None


def test_fake_reading_helper_is_the_real_object() -> None:
    assert isinstance(reading(), VoiceReading)
    assert isinstance(transcript_event("x"), dict)
