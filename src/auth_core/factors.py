"""What can prove who is there, and what a provider answers.

One vocabulary for the whole program: the CLI selector, the policy legs, the
adapter registry and the daemon protocol all speak these two enums.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Factor(StrEnum):
    """A concrete credential provider. ``any`` is a CLI selector, not a factor."""

    FINGERPRINT = "fingerprint"
    VOICE = "voice"
    PASSWORD = "password"


class VoiceMode(StrEnum):
    """What is asked of the voice provider for a given leg."""

    PRESENCE = "presence"
    CHALLENGE = "challenge"


class Selector(StrEnum):
    """What the operator may ask for on the command line."""

    ANY = "any"
    FINGERPRINT = "fingerprint"
    VOICE = "voice"
    PASSWORD = "password"


@dataclass(frozen=True, slots=True)
class Availability:
    """Whether a provider can be used at all, and why not.

    ``available`` is a *reachability* fact, never a policy decision: a device with
    no enrolled finger is available, it will simply deny.
    """

    factor: Factor
    available: bool
    detail: str
    data: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "factor": str(self.factor),
            "available": self.available,
            "detail": self.detail,
            "data": self.data,
        }


@dataclass(frozen=True, slots=True)
class FactorRequest:
    """One leg of a policy, handed to one adapter."""

    factor: Factor
    tier: str
    username: str | None
    challenge: str | None = None
    voice_mode: VoiceMode = VoiceMode.PRESENCE
    since: float | None = None
    timeout: float = 30.0
    secret: str | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "factor": str(self.factor),
            "tier": self.tier,
            "voice_mode": str(self.voice_mode),
            "timeout": self.timeout,
        }
        if self.username:
            out["username"] = self.username
        if self.challenge:
            out["challenge"] = self.challenge
        if self.since is not None:
            out["since"] = self.since
        # Never echo a secret back out: the response is logged by callers.
        if self.secret is not None:
            out["secret"] = "***"
        return out


@dataclass(frozen=True, slots=True)
class FactorResult:
    """What one adapter concluded, with the evidence it concluded it from."""

    factor: Factor
    ok: bool
    reason: str
    evidence: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "factor": str(self.factor),
            "ok": self.ok,
            "reason": self.reason,
            "evidence": dict(self.evidence),
            "elapsed_ms": self.elapsed_ms,
        }


def elapsed_ms(started: float) -> int:
    """Milliseconds elapsed since a ``time.monotonic()`` reading.

    Kept here, beside the results that carry it, so no adapter invents its own way
    of measuring a leg.
    """
    return int((time.monotonic() - started) * 1000)
