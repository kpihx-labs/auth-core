"""The three security tiers, and what each one demands.

A tier is a disjunction of alternatives; an alternative is a conjunction of legs
that must ALL succeed, in order. This is the whole policy engine: no code path
outside this module decides what "critical" means.

    relaxed   voice, presence only          the agent is told someone is here
    standard  voice + verbal challenge  OR  fingerprint
    critical  fingerprint               OR  voice + challenge + password re-entry

The tiers are written so that a weaker factor can never stand in for a stronger
one: no alternative of a higher tier is a subset of an alternative of a lower
one, and ``password`` never appears alone. ``tests/test_tiers.py`` enforces it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from auth_core import thresholds
from auth_core.errors import TierError
from auth_core.factors import Factor, Selector, VoiceMode


class Tier(StrEnum):
    RELAXED = "relaxed"
    STANDARD = "standard"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """0 relaxed, 1 standard, 2 critical. The only ordering a session may use."""
        return TIER_ORDER.index(self)

    def at_least(self, other: Tier) -> bool:
        return self.rank >= other.rank


TIER_ORDER: tuple[Tier, ...] = (Tier.RELAXED, Tier.STANDARD, Tier.CRITICAL)


@dataclass(frozen=True, slots=True)
class Leg:
    """One credential the operator must produce."""

    factor: Factor
    voice_mode: VoiceMode = VoiceMode.PRESENCE

    def label(self) -> str:
        if self.factor is Factor.VOICE:
            return f"voice:{self.voice_mode}"
        return str(self.factor)

    def as_dict(self) -> dict[str, str]:
        return {"factor": str(self.factor), "voice_mode": str(self.voice_mode)}


@dataclass(frozen=True, slots=True)
class Policy:
    """One tier: its alternatives, its trust floor, and its human sentence."""

    tier: Tier
    alternatives: tuple[tuple[Leg, ...], ...]
    trust: float
    description: str
    timeout_s: float

    def as_dict(self) -> dict[str, object]:
        return {
            "tier": str(self.tier),
            "description": self.description,
            "trust": self.trust,
            "timeout_s": self.timeout_s,
            "alternatives": [[leg.as_dict() for leg in alt] for alt in self.alternatives],
        }

    def alternatives_for(self, selector: Selector = Selector.ANY) -> tuple[tuple[Leg, ...], ...]:
        """The alternatives compatible with what the operator asked for.

        An empty tuple means the selector cannot satisfy this tier at all: the
        orchestrator reports that as a denial with a reason, never as a crash.
        """
        if selector is Selector.ANY:
            return self.alternatives
        wanted = Factor(str(selector))
        return tuple(alt for alt in self.alternatives if any(leg.factor is wanted for leg in alt))

    def requirement_text(self) -> str:
        return " or ".join("+".join(leg.label() for leg in alt) for alt in self.alternatives)

    def needs_voice_challenge(self, selector: Selector = Selector.ANY) -> bool:
        """Must the operator speak a phrase to satisfy this tier?

        ``relaxed`` is a presence check and never asks for one, and a
        fingerprint-only selector never does either. Callers use this to avoid
        minting a phrase they would then have to show for nothing.
        """
        return any(
            leg.factor is Factor.VOICE and leg.voice_mode is VoiceMode.CHALLENGE
            for alternative in self.alternatives_for(selector)
            for leg in alternative
        )


POLICIES: dict[Tier, Policy] = {
    Tier.RELAXED: Policy(
        tier=Tier.RELAXED,
        alternatives=((Leg(Factor.VOICE, VoiceMode.PRESENCE),),),
        trust=thresholds.PRESENCE_TRUST,
        description="presence check: a known voice is in the room, nothing is asked of it",
        timeout_s=thresholds.VOICE_TIMEOUT_S,
    ),
    Tier.STANDARD: Policy(
        tier=Tier.STANDARD,
        alternatives=(
            (Leg(Factor.VOICE, VoiceMode.CHALLENGE),),
            (Leg(Factor.FINGERPRINT),),
        ),
        trust=thresholds.VERIFIED_TRUST,
        description="agent read/write: a verified voice answering a challenge, or a finger",
        timeout_s=thresholds.FINGERPRINT_TIMEOUT_S,
    ),
    Tier.CRITICAL: Policy(
        tier=Tier.CRITICAL,
        alternatives=(
            (Leg(Factor.FINGERPRINT),),
            (Leg(Factor.VOICE, VoiceMode.CHALLENGE), Leg(Factor.PASSWORD)),
        ),
        trust=thresholds.CRITICAL_TRUST,
        description="elevation: a finger, or a challenge-verified voice confirmed by password",
        timeout_s=thresholds.FINGERPRINT_TIMEOUT_S,
    ),
}


def parse_tier(value: str | Tier) -> Tier:
    """Lenient, explicit: no prefix matching, no silent fallback to relaxed."""
    if isinstance(value, Tier):
        return value
    try:
        return Tier(str(value).strip().lower())
    except ValueError as exc:
        known = ", ".join(t.value for t in Tier)
        raise TierError(f"unknown tier {value!r}", detail=f"expected one of: {known}") from exc


def parse_selector(value: str | Selector) -> Selector:
    if isinstance(value, Selector):
        return value
    try:
        return Selector(str(value).strip().lower())
    except ValueError as exc:
        known = ", ".join(s.value for s in Selector)
        raise TierError(f"unknown factor {value!r}", detail=f"expected one of: {known}") from exc


def policy_for(tier: str | Tier) -> Policy:
    return POLICIES[parse_tier(tier)]


def describe_policies() -> list[dict[str, object]]:
    """Ordered relaxed → standard → critical, for ``auth-core status``."""
    return [POLICIES[t].as_dict() for t in (Tier.RELAXED, Tier.STANDARD, Tier.CRITICAL)]
