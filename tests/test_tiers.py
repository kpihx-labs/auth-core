"""The policy engine: the three tiers and the alternatives each one allows."""

from __future__ import annotations

import pytest

from auth_core import thresholds
from auth_core.errors import TierError
from auth_core.factors import Factor, Selector, VoiceMode
from auth_core.tiers import (
    POLICIES,
    TIER_ORDER,
    Leg,
    Policy,
    Tier,
    describe_policies,
    parse_selector,
    parse_tier,
    policy_for,
)


def labels(policy: Policy) -> list[tuple[str, ...]]:
    return [tuple(leg.label() for leg in alternative) for alternative in policy.alternatives]


# -- ordering --------------------------------------------------------------------
def test_rank_is_the_only_ordering() -> None:
    assert [tier.rank for tier in TIER_ORDER] == [0, 1, 2]
    assert Tier.RELAXED.at_least(Tier.RELAXED)
    assert Tier.STANDARD.at_least(Tier.RELAXED)
    assert Tier.CRITICAL.at_least(Tier.STANDARD)
    assert not Tier.RELAXED.at_least(Tier.STANDARD)
    assert not Tier.STANDARD.at_least(Tier.CRITICAL)


def test_tier_order_is_weakest_first() -> None:
    assert TIER_ORDER == (Tier.RELAXED, Tier.STANDARD, Tier.CRITICAL)
    assert [str(t) for t in TIER_ORDER] == ["relaxed", "standard", "critical"]


# -- shape of each policy --------------------------------------------------------
def test_every_tier_has_a_policy() -> None:
    assert set(POLICIES) == set(TIER_ORDER)


def test_no_alternative_is_empty() -> None:
    for tier, policy in POLICIES.items():
        assert policy.alternatives, tier
        for alternative in policy.alternatives:
            assert alternative, f"{tier} has an empty alternative"


def test_password_never_stands_alone() -> None:
    for policy in POLICIES.values():
        for alternative in policy.alternatives:
            assert not (len(alternative) == 1 and alternative[0].factor is Factor.PASSWORD), (
                f"{policy.tier} lets a password alone satisfy the tier"
            )


def test_relaxed_is_presence_only() -> None:
    policy = POLICIES[Tier.RELAXED]
    assert labels(policy) == [("voice:presence",)]
    assert policy.trust == thresholds.PRESENCE_TRUST


def test_relaxed_never_uses_a_secret() -> None:
    factors = {leg.factor for alt in POLICIES[Tier.RELAXED].alternatives for leg in alt}
    assert factors == {Factor.VOICE}


def test_standard_is_challenge_or_fingerprint() -> None:
    policy = POLICIES[Tier.STANDARD]
    assert labels(policy) == [("voice:challenge",), ("fingerprint",)]
    assert policy.trust == thresholds.VERIFIED_TRUST


def test_critical_requires_fingerprint_or_challenge_plus_password() -> None:
    policy = POLICIES[Tier.CRITICAL]
    assert labels(policy) == [("fingerprint",), ("voice:challenge", "password")]
    assert policy.trust == thresholds.CRITICAL_TRUST


def test_critical_never_accepts_presence() -> None:
    for alternative in POLICIES[Tier.CRITICAL].alternatives:
        for leg in alternative:
            assert not (leg.factor is Factor.VOICE and leg.voice_mode is VoiceMode.PRESENCE)


def test_trust_floors_increase_with_the_tier() -> None:
    floors = [POLICIES[tier].trust for tier in TIER_ORDER]
    assert floors == sorted(floors)
    assert len(set(floors)) == len(floors)
    assert floors[0] < floors[1] < floors[2]


def test_timeouts_come_from_the_thresholds_module() -> None:
    assert POLICIES[Tier.RELAXED].timeout_s == thresholds.VOICE_TIMEOUT_S
    assert POLICIES[Tier.STANDARD].timeout_s == thresholds.FINGERPRINT_TIMEOUT_S
    assert POLICIES[Tier.CRITICAL].timeout_s == thresholds.FINGERPRINT_TIMEOUT_S


def test_each_policy_carries_a_human_sentence() -> None:
    for policy in POLICIES.values():
        assert len(policy.description) > 20
        assert policy.requirement_text()


# -- selectors -------------------------------------------------------------------
@pytest.mark.parametrize(
    ("tier", "selector", "expected"),
    [
        (Tier.RELAXED, Selector.ANY, [("voice:presence",)]),
        (Tier.STANDARD, Selector.ANY, [("voice:challenge",), ("fingerprint",)]),
        (Tier.STANDARD, Selector.FINGERPRINT, [("fingerprint",)]),
        (Tier.STANDARD, Selector.VOICE, [("voice:challenge",)]),
        (Tier.STANDARD, Selector.PASSWORD, []),
        (Tier.CRITICAL, Selector.FINGERPRINT, [("fingerprint",)]),
        (Tier.CRITICAL, Selector.VOICE, [("voice:challenge", "password")]),
        (Tier.CRITICAL, Selector.PASSWORD, [("voice:challenge", "password")]),
        (Tier.RELAXED, Selector.FINGERPRINT, []),
    ],
)
def test_alternatives_for_selector(
    tier: Tier, selector: Selector, expected: list[tuple[str, ...]]
) -> None:
    policy = POLICIES[tier]
    assert [tuple(leg.label() for leg in alt) for alt in policy.alternatives_for(selector)] == (
        expected
    )


def test_any_selector_keeps_every_alternative() -> None:
    for policy in POLICIES.values():
        assert policy.alternatives_for() == policy.alternatives


def test_requirement_text_joins_alternatives_and_legs() -> None:
    assert POLICIES[Tier.RELAXED].requirement_text() == "voice:presence"
    assert POLICIES[Tier.STANDARD].requirement_text() == "voice:challenge or fingerprint"
    assert POLICIES[Tier.CRITICAL].requirement_text() == "fingerprint or voice:challenge+password"


def test_policy_as_dict_is_serialisable() -> None:
    payload = POLICIES[Tier.CRITICAL].as_dict()
    assert payload["tier"] == "critical"
    assert payload["trust"] == thresholds.CRITICAL_TRUST
    assert payload["timeout_s"] == thresholds.FINGERPRINT_TIMEOUT_S
    assert payload["alternatives"] == [
        [{"factor": "fingerprint", "voice_mode": "presence"}],
        [
            {"factor": "voice", "voice_mode": "challenge"},
            {"factor": "password", "voice_mode": "presence"},
        ],
    ]


def test_describe_policies_is_ordered_relaxed_first() -> None:
    described = describe_policies()
    assert [item["tier"] for item in described] == ["relaxed", "standard", "critical"]


# -- does a tier need a spoken phrase? -------------------------------------------
@pytest.mark.parametrize(
    ("tier", "selector", "expected"),
    [
        (Tier.RELAXED, Selector.ANY, False),
        (Tier.RELAXED, Selector.VOICE, False),
        (Tier.STANDARD, Selector.ANY, True),
        (Tier.STANDARD, Selector.VOICE, True),
        (Tier.STANDARD, Selector.FINGERPRINT, False),
        (Tier.CRITICAL, Selector.ANY, True),
        (Tier.CRITICAL, Selector.VOICE, True),
        (Tier.CRITICAL, Selector.FINGERPRINT, False),
        # A selector this tier cannot satisfy asks for nothing at all.
        (Tier.RELAXED, Selector.PASSWORD, False),
        (Tier.STANDARD, Selector.PASSWORD, False),
    ],
)
def test_needs_voice_challenge(tier: Tier, selector: Selector, expected: bool) -> None:
    assert POLICIES[tier].needs_voice_challenge(selector) is expected


def test_relaxed_never_asks_the_operator_to_speak() -> None:
    """The contract's tier 0 is a presence check, not a challenge-response."""
    assert not any(
        leg.voice_mode is VoiceMode.CHALLENGE
        for alternative in POLICIES[Tier.RELAXED].alternatives
        for leg in alternative
    )


# -- parsing ---------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("relaxed", Tier.RELAXED),
        (" standard ", Tier.STANDARD),
        ("CRITICAL", Tier.CRITICAL),
        (Tier.CRITICAL, Tier.CRITICAL),
    ],
)
def test_parse_tier_is_lenient_about_case_and_space(raw: str | Tier, expected: Tier) -> None:
    assert parse_tier(raw) is expected


@pytest.mark.parametrize("raw", ["", "root", "stand", "critical!", "max"])
def test_parse_tier_never_guesses(raw: str) -> None:
    with pytest.raises(TierError) as caught:
        parse_tier(raw)
    assert "unknown tier" in caught.value.message
    assert caught.value.detail is not None
    assert "relaxed" in caught.value.detail


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("any", Selector.ANY),
        (" Fingerprint ", Selector.FINGERPRINT),
        ("VOICE", Selector.VOICE),
        (Selector.PASSWORD, Selector.PASSWORD),
    ],
)
def test_parse_selector_is_lenient(raw: str | Selector, expected: Selector) -> None:
    assert parse_selector(raw) is expected


@pytest.mark.parametrize("raw", ["", "face", "voiceprint", "finger"])
def test_parse_selector_rejects_unknown_factors(raw: str) -> None:
    with pytest.raises(TierError) as caught:
        parse_selector(raw)
    assert "unknown factor" in caught.value.message


def test_policy_for_parses_and_looks_up() -> None:
    assert policy_for("critical") is POLICIES[Tier.CRITICAL]
    assert policy_for(Tier.RELAXED) is POLICIES[Tier.RELAXED]
    with pytest.raises(TierError):
        policy_for("root")


def test_leg_label_and_dict() -> None:
    assert Leg(Factor.FINGERPRINT).label() == "fingerprint"
    assert Leg(Factor.VOICE, VoiceMode.CHALLENGE).label() == "voice:challenge"
    assert Leg(Factor.PASSWORD).as_dict() == {"factor": "password", "voice_mode": "presence"}


def test_policies_are_frozen() -> None:
    from dataclasses import FrozenInstanceError

    with pytest.raises(FrozenInstanceError):
        POLICIES[Tier.RELAXED].trust = 0.0  # type: ignore[misc]
