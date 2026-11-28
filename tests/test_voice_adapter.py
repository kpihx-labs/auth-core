"""The voice leg's own policy: who spoke, from where, how recently, how surely."""

from __future__ import annotations

import pytest
from fakes import FakeClock, FakeVoxSource, reading, transcript

from auth_core import thresholds
from auth_core.adapters.voice import VoiceAdapter
from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Factor, FactorRequest, VoiceMode

NOW = 1_800_000_000.0


def build(
    source: FakeVoxSource,
    *,
    owner: str | None = "kpihx",
    extra_labels: tuple[str, ...] = (),
    clock: FakeClock | None = None,
) -> tuple[VoiceAdapter, FakeClock]:
    moment = clock or FakeClock(now=NOW)
    adapter = VoiceAdapter(
        source,
        owner=owner,
        extra_labels=extra_labels,
        poll_s=0.25,
        clock=moment,
        sleep=moment.sleep(),
    )
    return adapter, moment


def presence_request(timeout: float = 1.0, tier: str = "relaxed") -> FactorRequest:
    return FactorRequest(factor=Factor.VOICE, tier=tier, username=None, timeout=timeout)


def challenge_request(phrase: str, since: float, timeout: float = 1.0) -> FactorRequest:
    return FactorRequest(
        factor=Factor.VOICE,
        tier="standard",
        username=None,
        challenge=phrase,
        voice_mode=VoiceMode.CHALLENGE,
        since=since,
        timeout=timeout,
    )


def current(**overrides: object):
    values: dict[str, object] = {"timestamp": NOW}
    values.update(overrides)
    return reading(**values)  # type: ignore[arg-type]


# -- probe ------------------------------------------------------------------------
async def test_probe_passes_the_source_view_through() -> None:
    source = FakeVoxSource(probe_result=(True, "state file", {"path": "/state.json"}))
    adapter, _ = build(source)
    availability = await adapter.probe()
    assert availability.available is True
    assert availability.detail == "state file"
    assert availability.data["path"] == "/state.json"
    assert availability.data["owner"] == "kpihx"
    assert "elapsed_ms" in availability.data


async def test_probe_reports_an_unavailable_voice_core() -> None:
    source = FakeVoxSource(probe_result=(False, "no socket", {}))
    adapter, _ = build(source)
    availability = await adapter.probe()
    assert availability.available is False
    assert availability.detail == "no socket"


# -- presence ---------------------------------------------------------------------
async def test_presence_grants_for_the_operator_in_the_room() -> None:
    adapter, _ = build(FakeVoxSource(presence=[current()]))
    result = await adapter.verify(presence_request())
    assert result.ok is True
    assert result.reason.startswith("presence")
    assert result.evidence["mode"] == "presence"
    assert result.evidence["reading"]["identity"] == "kpihx"


async def test_presence_polls_until_a_usable_reading() -> None:
    source = FakeVoxSource(presence=[None, current(identity="mallory"), current()])
    adapter, clock = build(source)
    result = await adapter.verify(presence_request(timeout=2.0))
    assert result.ok is True
    assert source.presence_calls == 3
    assert clock.now > NOW


async def test_presence_gives_up_at_the_deadline() -> None:
    source = FakeVoxSource(presence=[], repeat_last=True)
    adapter, _ = build(source)
    result = await adapter.verify(presence_request(timeout=0.5))
    assert result.ok is False
    assert "no voice reading available" in result.reason
    assert result.evidence["required_trust"] == thresholds.PRESENCE_TRUST


async def test_presence_keeps_the_last_reason_it_saw() -> None:
    source = FakeVoxSource(presence=[current(identity="mallory")], repeat_last=True)
    adapter, _ = build(source)
    result = await adapter.verify(presence_request(timeout=0.5))
    assert result.ok is False
    assert "not the operator" in result.reason


async def test_presence_without_a_configured_owner_accepts_any_named_voice() -> None:
    adapter, _ = build(FakeVoxSource(presence=[current(identity="someone")]), owner=None)
    result = await adapter.verify(presence_request())
    assert result.ok is True


async def test_extra_labels_are_normalised_matches() -> None:
    source = FakeVoxSource(presence=[current(identity="KPIHX")])
    adapter, _ = build(source, extra_labels=("Kpihx-Labs",))
    result = await adapter.verify(presence_request())
    assert result.ok is True


async def test_presence_propagates_a_provider_fault() -> None:
    source = FakeVoxSource(presence=[AdapterUnavailable("vox-core is gone")])
    adapter, _ = build(source)
    with pytest.raises(AdapterUnavailable):
        await adapter.verify(presence_request())


async def test_presence_requires_the_tier_trust_floor() -> None:
    source = FakeVoxSource(presence=[current(trust=0.74)], repeat_last=True)
    adapter, _ = build(source)
    result = await adapter.verify(presence_request(tier="standard", timeout=0.5))
    assert result.ok is False
    assert "below the" in result.reason


# -- the judge --------------------------------------------------------------------
@pytest.mark.parametrize(
    ("candidate", "fragment"),
    [
        (None, "no voice reading available"),
        (current(kind="noise", identity=None), "not identified"),
        (current(kind="unknown"), "not identified"),
        (current(identity=None), "not the operator"),
        (current(identity="mallory"), "not the operator"),
        (current(source="device"), "comes from a device"),
        (current(scene="call"), "not in the room"),
        (current(trust=0.10), "below the"),
        (current(timestamp=None), "no wall-clock"),
        (current(timestamp=NOW - thresholds.VOICE_EVIDENCE_MAX_AGE_S - 1), "older than"),
        (current(kind="ghost", identity=None), "unexpected voice kind"),
    ],
)
def test_judge_rejects_every_untrustworthy_reading(candidate, fragment: str) -> None:
    adapter, _ = build(FakeVoxSource())
    verdict = adapter._judge(candidate, required=thresholds.PRESENCE_TRUST, now=NOW)
    assert verdict is not None
    assert fragment in verdict


def test_judge_accepts_an_unknown_kind_that_is_named() -> None:
    adapter, _ = build(FakeVoxSource())
    assert adapter._judge(current(kind="speaker"), required=0.3, now=NOW) is None
    assert adapter._judge(current(kind="new"), required=0.3, now=NOW) is None


def test_judge_allows_a_missing_scene() -> None:
    adapter, _ = build(FakeVoxSource())
    assert adapter._judge(current(scene=None), required=0.3, now=NOW) is None


def test_judge_uses_the_evidence_window() -> None:
    adapter, _ = build(FakeVoxSource())
    boundary = current(timestamp=NOW - thresholds.VOICE_EVIDENCE_MAX_AGE_S + 0.01)
    assert adapter._judge(boundary, required=0.3, now=NOW) is None


def test_required_trust_follows_the_tier() -> None:
    adapter, _ = build(FakeVoxSource())
    assert adapter._required_trust(presence_request()) == thresholds.PRESENCE_TRUST
    standard = FactorRequest(factor=Factor.VOICE, tier="standard", username=None)
    critical = FactorRequest(factor=Factor.VOICE, tier="critical", username=None)
    assert adapter._required_trust(standard) == thresholds.VERIFIED_TRUST
    assert adapter._required_trust(critical) == thresholds.CRITICAL_TRUST


# -- challenge --------------------------------------------------------------------
async def test_challenge_is_granted_when_the_phrase_is_heard_after_it_was_issued() -> None:
    phrase = "amber alloy beacon"
    source = FakeVoxSource(
        presence=[current()],
        transcripts=[[transcript(phrase, timestamp=NOW)]],
    )
    adapter, _ = build(source)
    result = await adapter.verify(challenge_request(phrase, since=NOW))
    assert result.ok is True
    assert result.evidence["mode"] == "challenge"
    assert result.evidence["transcript"] == phrase
    assert result.evidence["match"]["ok"] is True
    assert source.transcript_calls == [NOW]


async def test_challenge_tolerates_asr_noise_and_extra_words() -> None:
    phrase = "amber alloy beacon"
    source = FakeVoxSource(
        presence=[current()],
        transcripts=[[transcript("so, Amber Alloy Beacon, right?", timestamp=NOW)]],
    )
    adapter, _ = build(source)
    assert (await adapter.verify(challenge_request(phrase, since=NOW))).ok is True


async def test_challenge_refuses_a_replayed_old_transcript() -> None:
    phrase = "amber alloy beacon"
    source = FakeVoxSource(
        presence=[current()],
        transcripts=[[transcript(phrase, timestamp=NOW - 60)]],
    )
    adapter, _ = build(source)
    result = await adapter.verify(challenge_request(phrase, since=NOW, timeout=0.5))
    assert result.ok is False
    assert result.evidence["mode"] == "challenge"


async def test_challenge_reports_a_phrase_that_did_not_match() -> None:
    source = FakeVoxSource(
        presence=[current()],
        transcripts=[[transcript("something else entirely", timestamp=NOW)]],
        repeat_last=True,
    )
    adapter, _ = build(source)
    result = await adapter.verify(challenge_request("amber alloy beacon", since=NOW, timeout=0.5))
    assert result.ok is False
    assert "did not match" in result.reason


async def test_challenge_reports_a_transcript_without_a_time() -> None:
    phrase = "amber alloy beacon"
    source = FakeVoxSource(
        presence=[current()],
        transcripts=[[transcript(phrase, timestamp=None)]],
    )
    adapter, _ = build(source)
    result = await adapter.verify(challenge_request(phrase, since=NOW, timeout=0.5))
    assert result.ok is False


async def test_challenge_needs_the_operator_verified_first() -> None:
    phrase = "amber alloy beacon"
    source = FakeVoxSource(
        presence=[current(identity="mallory")],
        transcripts=[[transcript(phrase, timestamp=NOW)]],
    )
    adapter, _ = build(source)
    result = await adapter.verify(challenge_request(phrase, since=NOW, timeout=0.5))
    assert result.ok is False
    assert source.transcript_calls == []


async def test_challenge_without_a_transcript_is_denied() -> None:
    source = FakeVoxSource(presence=[current()], transcripts=[[]])
    adapter, _ = build(source)
    result = await adapter.verify(challenge_request("amber alloy", since=NOW, timeout=0.5))
    assert result.ok is False


async def test_challenge_requires_a_phrase() -> None:
    adapter, _ = build(FakeVoxSource())
    with pytest.raises(AdapterFailure) as caught:
        await adapter.verify(
            FactorRequest(
                factor=Factor.VOICE,
                tier="standard",
                username=None,
                voice_mode=VoiceMode.CHALLENGE,
                since=NOW,
            )
        )
    assert "without a challenge phrase" in caught.value.message


async def test_challenge_requires_an_issue_time() -> None:
    adapter, _ = build(FakeVoxSource())
    with pytest.raises(AdapterFailure) as caught:
        await adapter.verify(
            FactorRequest(
                factor=Factor.VOICE,
                tier="standard",
                username=None,
                challenge="amber alloy",
                voice_mode=VoiceMode.CHALLENGE,
            )
        )
    assert "without an issue time" in caught.value.message
