"""The orchestrator: alternatives, legs, challenges, and one decision per call."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fakes import FakeClock, ScriptedAdapter, factor_result

from auth_core import challenge as challenge_mod
from auth_core.adapters.base import Registry
from auth_core.errors import AdapterFailure, AdapterUnavailable, ChallengeError, Denied, ExitCode
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult, Selector
from auth_core.orchestrator import (
    FAULT,
    GRANTED,
    REFUSED,
    UNAVAILABLE,
    Attempt,
    Decision,
    LegAttempt,
    Orchestrator,
)
from auth_core.tiers import Tier, policy_for


class RecordingAudit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def record(self, event: str, **fields: Any) -> None:
        self.events.append((event, fields))

    def names(self) -> list[str]:
        return [name for name, _ in self.events]


def registry(**scripts: Any) -> Registry:
    adapters = []
    for name, script in scripts.items():
        factor = Factor(name)
        if isinstance(script, ScriptedAdapter):
            adapters.append(script)
        elif isinstance(script, dict):
            adapters.append(ScriptedAdapter(factor, **script))
        else:
            adapters.append(ScriptedAdapter(factor, results=script))
    return Registry(adapters)


def build(registry_: Registry, **kwargs: Any) -> Orchestrator:
    kwargs.setdefault("owner", "kpihx")
    return Orchestrator(registry_, **kwargs)


# -- alternatives ----------------------------------------------------------------
async def test_the_first_alternative_that_succeeds_wins() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[True])
    decision = await build(Registry([voice, fingerprint])).verify(Tier.STANDARD)
    assert decision.granted is True
    assert decision.exit_code is ExitCode.GRANTED
    assert decision.trust == policy_for(Tier.STANDARD).trust
    assert len(decision.attempts) == 1
    assert voice.requests and not fingerprint.requests


async def test_a_failed_alternative_never_poisons_the_next() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[AdapterFailure("no microphone")])
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[True])
    decision = await build(Registry([voice, fingerprint])).verify(Tier.STANDARD)
    assert decision.granted is True
    assert len(decision.attempts) == 2
    assert decision.attempts[0].outcome == FAULT
    assert decision.attempts[1].ok is True


async def test_every_alternative_failing_is_a_denial() -> None:
    decision = await build(registry(voice=[False], fingerprint=[False])).verify(Tier.STANDARD)
    assert decision.granted is False
    assert decision.exit_code is ExitCode.DENIED
    assert decision.trust == 0.0
    assert len(decision.attempts) == 2
    assert all(attempt.outcome == REFUSED for attempt in decision.attempts)


async def test_a_fault_outranks_a_denial_in_the_exit_code() -> None:
    decision = await build(
        registry(voice=[AdapterFailure("bus died")], fingerprint=[False])
    ).verify(Tier.STANDARD)
    assert decision.granted is False
    assert decision.exit_code is ExitCode.ERROR
    assert {leg.outcome for attempt in decision.attempts for leg in attempt.legs} == {
        FAULT,
        REFUSED,
    }


async def test_nothing_reachable_is_unavailable() -> None:
    decision = await build(Registry()).verify(Tier.STANDARD)
    assert decision.granted is False
    assert decision.exit_code is ExitCode.UNAVAILABLE
    assert {leg.outcome for attempt in decision.attempts for leg in attempt.legs} == {UNAVAILABLE}


async def test_a_mixed_unavailable_and_refusal_is_a_denial() -> None:
    decision = await build(registry(fingerprint=[False])).verify(Tier.STANDARD)
    assert decision.exit_code is ExitCode.DENIED


async def test_a_selector_that_cannot_satisfy_the_tier_is_explained() -> None:
    decision = await build(registry(password=[True])).verify(
        Tier.STANDARD, selector=Selector.PASSWORD
    )
    assert decision.granted is False
    assert decision.exit_code is ExitCode.DENIED
    assert decision.attempts == ()
    assert "cannot be satisfied" in decision.reason
    assert "password" in decision.reason
    assert decision.required == "voice:challenge or fingerprint"


async def test_relaxed_cannot_be_asked_for_a_fingerprint() -> None:
    decision = await build(registry(fingerprint=[True])).verify(
        Tier.RELAXED, selector=Selector.FINGERPRINT
    )
    assert decision.granted is False
    assert "voice:presence" in decision.reason


async def test_a_decision_without_attempts_is_a_denial() -> None:
    decision = Decision(
        granted=False,
        tier=Tier.STANDARD,
        selector=Selector.ANY,
        trust=0.0,
        reason="never tried",
    )
    assert decision.exit_code is ExitCode.DENIED


# -- legs -------------------------------------------------------------------------
async def test_critical_voice_needs_its_password_leg() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    decision = await build(Registry([voice, password])).verify(
        Tier.CRITICAL, selector=Selector.VOICE, secret="hunter2"
    )
    assert decision.granted is True
    assert len(decision.attempts) == 1
    assert [leg.leg.label() for leg in decision.attempts[0].legs] == [
        "voice:challenge",
        "password",
    ]
    assert voice.requests[0].challenge
    assert password.requests[0].secret == "hunter2"


async def test_a_failed_second_leg_fails_the_whole_alternative() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[False])
    decision = await build(Registry([voice, password])).verify(
        Tier.CRITICAL, selector=Selector.VOICE, secret="wrong"
    )
    assert decision.granted is False
    assert decision.attempts[0].legs[-1].ok is False


async def test_critical_prefers_a_finger_when_it_works() -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[True])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    decision = await build(Registry([fingerprint, voice, password])).verify(Tier.CRITICAL)
    assert decision.granted is True
    assert len(decision.attempts) == 1
    assert decision.attempts[0].legs[0].leg.label() == "fingerprint"
    assert not voice.requests and not password.requests


async def test_request_timeout_is_the_policy_default_unless_overridden() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    orchestrator = build(Registry([voice]))
    await orchestrator.verify(Tier.RELAXED)
    await orchestrator.verify(Tier.RELAXED, timeout_s=1.25)
    assert voice.requests[0].timeout == policy_for(Tier.RELAXED).timeout_s
    assert voice.requests[1].timeout == 1.25


async def test_the_username_is_the_argument_then_the_owner() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True, True])
    orchestrator = build(Registry([voice]))
    first = await orchestrator.verify(Tier.RELAXED)
    second = await orchestrator.verify(Tier.RELAXED, username="someone")
    assert first.username == "kpihx"
    assert second.username == "someone"
    assert voice.requests[0].username == "kpihx"
    assert voice.requests[1].username == "someone"


# -- challenges -------------------------------------------------------------------
async def test_a_supplied_challenge_is_consumed_once() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True, True])
    clock = FakeClock(now=1_800_000_000.0)
    orchestrator = build(Registry([voice]), challenges=challenge_mod.ChallengeStore(clock=clock))
    minted = challenge_mod.mint(clock=clock, word_count=2)
    orchestrator.challenges.put(minted)
    first = await orchestrator.verify(Tier.STANDARD, selector=Selector.VOICE, challenge=minted)
    second = await orchestrator.verify(Tier.STANDARD, selector=Selector.VOICE, challenge=minted)
    assert first.granted is True
    assert second.granted is False
    assert voice.requests[0].challenge == minted.phrase
    assert voice.requests[0].since == minted.issued_at
    assert len(voice.requests) == 1


async def test_an_unknown_challenge_is_refused_without_touching_the_adapter() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    orchestrator = build(Registry([voice]))
    unknown = challenge_mod.mint(clock=lambda: 1.0)
    decision = await orchestrator.verify(Tier.STANDARD, selector=Selector.VOICE, challenge=unknown)
    assert decision.granted is False
    assert decision.attempts[0].outcome == REFUSED
    assert "unknown or already used" in decision.attempts[0].legs[0].reason
    assert voice.requests == []


async def test_an_expired_challenge_is_refused() -> None:
    clock = FakeClock(now=1_800_000_000.0)
    store = challenge_mod.ChallengeStore(clock=clock)
    orchestrator = build(Registry([ScriptedAdapter(Factor.VOICE)]), challenges=store)
    minted = challenge_mod.mint(clock=clock, word_count=2)
    orchestrator.challenges.put(minted)
    clock.advance(10_000)
    decision = await orchestrator.verify(Tier.STANDARD, challenge=minted)
    assert decision.granted is False
    assert "expired" in decision.attempts[0].legs[0].reason


async def test_a_challenge_is_minted_and_shown_when_the_caller_does_not_supply_one() -> None:
    shown: list[str] = []
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    orchestrator = build(Registry([voice]), presenter=shown.append)
    decision = await orchestrator.verify(Tier.STANDARD, selector=Selector.VOICE)
    assert decision.granted is True
    assert len(shown) == 1
    assert voice.requests[0].challenge == shown[0]
    assert voice.requests[0].since is not None


async def test_issue_honours_the_word_count() -> None:
    shown: list[str] = []
    orchestrator = build(Registry(), presenter=shown.append)
    minted = orchestrator.issue(Tier.CRITICAL, words=2)
    assert len(minted.words) == 2
    assert shown == [minted.phrase]
    assert len(orchestrator.challenges) == 1


# -- passwords --------------------------------------------------------------------
async def test_the_password_comes_from_the_provider_when_not_supplied() -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[False])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    asked: list[str] = []

    def provider(username: str) -> str:
        asked.append(username)
        return "s3cret"

    orchestrator = build(Registry([fingerprint, voice, password]), secret_provider=provider)
    decision = await orchestrator.verify(Tier.CRITICAL)
    assert decision.granted is True
    assert asked == ["kpihx"]
    assert password.requests[0].secret == "s3cret"


async def test_without_a_provider_the_password_leg_is_refused() -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[False])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    decision = await build(Registry([fingerprint, voice, password])).verify(Tier.CRITICAL)
    assert decision.granted is False
    assert password.requests == []
    last = decision.attempts[-1].legs[-1]
    assert last.reason == "no password available"
    assert last.outcome == REFUSED


async def test_a_cancelled_prompt_is_not_a_crash() -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[False])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])

    def cancel(_username: str) -> str:
        raise EOFError

    orchestrator = build(
        Registry([fingerprint, voice, ScriptedAdapter(Factor.PASSWORD)]),
        secret_provider=cancel,
    )
    decision = await orchestrator.verify(Tier.CRITICAL)
    assert decision.granted is False
    assert decision.exit_code is ExitCode.DENIED


async def test_an_interrupted_prompt_is_not_a_crash() -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[False])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])

    def interrupt(_username: str) -> str:
        raise KeyboardInterrupt

    orchestrator = build(
        Registry([fingerprint, voice, ScriptedAdapter(Factor.PASSWORD)]),
        secret_provider=interrupt,
    )
    decision = await orchestrator.verify(Tier.CRITICAL)
    assert decision.granted is False


# -- adapter faults ---------------------------------------------------------------
async def test_a_denial_from_the_adapter_is_a_decision() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[Denied("voice refused", detail="low trust")])
    decision = await build(registry(voice=voice, fingerprint=[True])).verify(Tier.STANDARD)
    leg = decision.attempts[0].legs[0]
    assert leg.outcome == REFUSED
    assert leg.reason == "voice refused"
    assert leg.evidence["detail"] == "low trust"
    assert decision.granted is True


async def test_an_unexpected_exception_is_a_fault() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[RuntimeError("adapter bug")])
    decision = await build(registry(voice=voice, fingerprint=[False])).verify(Tier.STANDARD)
    leg = decision.attempts[0].legs[0]
    assert leg.outcome == FAULT
    assert leg.reason == "RuntimeError: adapter bug"
    assert decision.exit_code is ExitCode.ERROR


async def test_an_adapter_result_is_carried_into_the_evidence() -> None:
    voice = ScriptedAdapter(
        Factor.VOICE,
        results=[factor_result(Factor.VOICE, ok=False, reason="too quiet", evidence={"rms": 0.01})],
    )
    decision = await build(registry(voice=voice, fingerprint=[False])).verify(Tier.STANDARD)
    leg = decision.attempts[0].legs[0]
    assert leg.reason == "too quiet"
    assert leg.evidence["evidence"] == {"rms": 0.01}
    assert leg.evidence["factor"] == "voice"


async def test_an_unavailable_adapter_is_reported_with_its_detail() -> None:
    voice = ScriptedAdapter(
        Factor.VOICE, results=[AdapterUnavailable("no microphone", detail="device absent")]
    )
    decision = await build(registry(voice=voice, fingerprint=[False])).verify(Tier.STANDARD)
    leg = decision.attempts[0].legs[0]
    assert leg.outcome == UNAVAILABLE
    assert leg.reason == "device absent"


# -- audit and reporting ----------------------------------------------------------
async def test_audit_records_the_decision_without_a_secret() -> None:
    audit = RecordingAudit()
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    orchestrator = build(Registry([voice, password]), audit=audit)
    decision = await orchestrator.verify(Tier.CRITICAL, selector=Selector.VOICE, secret="hunter2")
    assert decision.granted is True
    assert "challenge_issued" in audit.names()
    event, fields = audit.events[-1]
    assert event == "verify"
    assert fields["granted"] is True
    assert fields["exit_code"] == ExitCode.GRANTED
    assert "hunter2" not in str(audit.events)


async def test_availability_delegates_to_the_registry() -> None:
    voice = ScriptedAdapter(Factor.VOICE, available=True, detail="microphone ready")
    orchestrator = build(Registry([voice]))
    available = await orchestrator.availability()
    assert isinstance(available[0], Availability)
    assert available[0].detail == "microphone ready"


async def test_the_decision_serialises_to_a_stable_shape() -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    decision = await build(Registry([voice])).verify(Tier.RELAXED)
    payload = decision.as_dict()
    assert payload["granted"] is True
    assert payload["tier"] == "relaxed"
    assert payload["factor"] == "any"
    assert payload["trust"] == 0.3
    assert payload["required"] == "voice:presence"
    assert payload["exit_code"] == 0
    assert payload["attempts"][0]["legs"][0]["leg"] == "voice:presence"
    assert payload["username"] == "kpihx"
    assert "session" not in payload


async def test_a_denied_decision_keeps_every_reason() -> None:
    decision = await build(registry(voice=[False], fingerprint=[False])).verify(Tier.STANDARD)
    payload = decision.as_dict()
    assert payload["granted"] is False
    assert payload["trust"] == 0.0
    assert "scripted refusal" in payload["reason"]
    assert len(payload["attempts"]) == 2


def test_an_anonymous_decision_omits_the_optional_keys() -> None:
    """No username and no session: the payload says so by leaving the keys out."""
    decision = Decision(
        granted=False,
        tier=Tier.RELAXED,
        selector=Selector.ANY,
        trust=0.0,
        reason="nobody",
    )
    payload = decision.as_dict()
    assert "username" not in payload
    assert "session" not in payload


def test_leg_attempt_serialises_the_voice_mode_only_for_voice() -> None:
    voice = LegAttempt(
        leg=policy_for(Tier.STANDARD).alternatives[0][0],
        ok=True,
        reason="heard",
        outcome=GRANTED,
    )
    fingerprint = LegAttempt(
        leg=policy_for(Tier.STANDARD).alternatives[1][0],
        ok=True,
        reason="touched",
        outcome=GRANTED,
    )
    assert voice.as_dict()["voice_mode"] == "challenge"
    assert fingerprint.as_dict()["voice_mode"] is None


def test_attempt_serialises_its_legs() -> None:
    leg = LegAttempt(
        leg=policy_for(Tier.RELAXED).alternatives[0][0],
        ok=False,
        reason="no",
        outcome=REFUSED,
    )
    attempt = Attempt(index=0, legs=(leg,), ok=False, reason="failed", outcome=REFUSED)
    payload = attempt.as_dict()
    assert payload["alternative"] == 0
    assert payload["legs"][0]["outcome"] == "refused"


async def test_verifications_are_serialised() -> None:
    class Counting(ScriptedAdapter):
        def __init__(self) -> None:
            super().__init__(Factor.VOICE)
            self.running = 0
            self.high_water = 0

        async def verify(self, request: FactorRequest) -> FactorResult:
            self.running += 1
            self.high_water = max(self.high_water, self.running)
            await asyncio.sleep(0.01)
            self.running -= 1
            return self.result(request, ok=True, reason="fine", started=0.0)

    voice = Counting()
    orchestrator = build(Registry([voice]))
    decisions = await asyncio.gather(
        orchestrator.verify(Tier.RELAXED),
        orchestrator.verify(Tier.RELAXED),
    )
    assert all(decision.granted for decision in decisions)
    assert voice.high_water == 1


def test_challenge_store_defaults_to_the_orchestrator_clock() -> None:
    orchestrator = build(Registry())
    assert isinstance(orchestrator.challenges, challenge_mod.ChallengeStore)
    with pytest.raises(ChallengeError):
        orchestrator.challenges.take("missing")
