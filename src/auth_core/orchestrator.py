"""The policy engine in motion: alternatives, legs, and one decision.

``tiers.py`` says *what* each tier demands. This module is the only place that
*tries* it: alternatives in declared order, legs in order, each leg one adapter
call. Three properties are deliberate and tested:

* a failed alternative never poisons the next one — a machine without a reader
  still grants a standard tier through voice;
* a denial is a decision, a fault is an error, and unavailability is neither: the
  exit code says which of the three happened (``Decision.exit_code``);
* a challenge is minted here, shown to the operator, single-use, and handed to the
  adapter with the instant it was issued — the adapter compares against it, never
  the other way round.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from auth_core import challenge as challenge_mod
from auth_core.adapters.base import Registry
from auth_core.errors import AdapterFailure, AdapterUnavailable, ChallengeError, Denied, ExitCode
from auth_core.factors import Availability, Factor, FactorRequest, Selector, VoiceMode, elapsed_ms
from auth_core.tiers import Leg, Policy, Tier, parse_selector, parse_tier, policy_for

# What a leg concluded, in the vocabulary of the exit code.
GRANTED = "granted"
REFUSED = "refused"
UNAVAILABLE = "unavailable"
FAULT = "fault"

Presenter = Callable[[str], None]
SecretProvider = Callable[[str], "str | None"]


@dataclass(frozen=True, slots=True)
class LegAttempt:
    """One adapter call, with the sentence it answered."""

    leg: Leg
    ok: bool
    reason: str
    outcome: str
    evidence: dict[str, Any] = field(default_factory=dict)
    elapsed_ms: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "leg": self.leg.label(),
            "factor": str(self.leg.factor),
            "voice_mode": str(self.leg.voice_mode) if self.leg.factor is Factor.VOICE else None,
            "ok": self.ok,
            "reason": self.reason,
            "outcome": self.outcome,
            "evidence": dict(self.evidence),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True, slots=True)
class Attempt:
    """One alternative: all of its legs, in order, and how far it got."""

    index: int
    legs: tuple[LegAttempt, ...]
    ok: bool
    reason: str
    outcome: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "alternative": self.index,
            "ok": self.ok,
            "reason": self.reason,
            "outcome": self.outcome,
            "legs": [leg.as_dict() for leg in self.legs],
        }


@dataclass(frozen=True, slots=True)
class Decision:
    """The answer. ``exit_code`` is the part scripts are allowed to depend on."""

    granted: bool
    tier: Tier
    selector: Selector
    trust: float
    reason: str
    attempts: tuple[Attempt, ...] = ()
    username: str | None = None
    required: str = ""
    elapsed_ms: int = 0
    session: str | None = None

    @property
    def exit_code(self) -> ExitCode:
        if self.granted:
            return ExitCode.GRANTED
        outcomes = {leg.outcome for attempt in self.attempts for leg in attempt.legs}
        if not outcomes:
            return ExitCode.DENIED
        if FAULT in outcomes:
            return ExitCode.ERROR
        if outcomes == {UNAVAILABLE}:
            return ExitCode.UNAVAILABLE
        return ExitCode.DENIED

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "granted": self.granted,
            "tier": str(self.tier),
            "factor": str(self.selector),
            "trust": round(self.trust, 3),
            "required": self.required,
            "reason": self.reason,
            "exit_code": int(self.exit_code),
            "elapsed_ms": self.elapsed_ms,
            "attempts": [attempt.as_dict() for attempt in self.attempts],
        }
        if self.username:
            out["username"] = self.username
        if self.session:
            out["session"] = self.session
        return out


class Orchestrator:
    """Runs one verification at a time against the registered adapters."""

    def __init__(
        self,
        registry: Registry,
        *,
        owner: str | None = None,
        presenter: Presenter | None = None,
        secret_provider: SecretProvider | None = None,
        challenges: challenge_mod.ChallengeStore | None = None,
        clock: Callable[[], float] = time.time,
        audit: Any | None = None,
    ) -> None:
        self.registry = registry
        self.owner = owner
        self.presenter = presenter or (lambda _phrase: None)
        self.secret_provider = secret_provider
        self.challenges = challenges if challenges is not None else challenge_mod.ChallengeStore()
        self.clock = clock
        self.audit = audit
        self._lock = asyncio.Lock()

    # -- challenges ------------------------------------------------------------
    def issue(self, tier: str | Tier, *, words: int | None = None) -> challenge_mod.Challenge:
        """Mint, remember, and show a phrase. The caller gets the nonce."""
        minted = challenge_mod.mint(word_count=words)
        self.challenges.put(minted)
        self.presenter(minted.phrase)
        self._audit("challenge_issued", tier=str(parse_tier(tier)), nonce=minted.nonce)
        return minted

    # -- the one entry point ---------------------------------------------------
    async def verify(
        self,
        tier: str | Tier,
        *,
        selector: str | Selector = Selector.ANY,
        username: str | None = None,
        challenge: challenge_mod.Challenge | str | None = None,
        timeout_s: float | None = None,
        secret: str | None = None,
    ) -> Decision:
        started = time.monotonic()
        policy = policy_for(tier)
        wanted = parse_selector(selector)
        who = username or self.owner
        alternatives = policy.alternatives_for(wanted)
        if not alternatives:
            return self._decide(
                policy,
                wanted,
                who,
                granted=False,
                reason=(
                    f"{policy.tier} cannot be satisfied with {wanted}: "
                    f"it requires {policy.requirement_text()}"
                ),
                attempts=(),
                started=started,
            )

        attempts: list[Attempt] = []
        async with self._lock:
            for index, legs in enumerate(alternatives):
                attempt = await self._run_alternative(
                    index, legs, policy, who, challenge, timeout_s, secret
                )
                attempts.append(attempt)
                if attempt.ok:
                    return self._decide(
                        policy,
                        wanted,
                        who,
                        granted=True,
                        reason=f"{policy.tier} satisfied: {policy.description}",
                        attempts=tuple(attempts),
                        started=started,
                    )
        reasons = "; ".join(f"({attempt.reason})" for attempt in attempts)
        return self._decide(
            policy,
            wanted,
            who,
            granted=False,
            reason=f"no alternative satisfied: {reasons}",
            attempts=tuple(attempts),
            started=started,
        )

    # -- internals -------------------------------------------------------------
    async def _run_alternative(
        self,
        index: int,
        legs: tuple[Leg, ...],
        policy: Policy,
        username: str | None,
        challenge: challenge_mod.Challenge | str | None,
        timeout_s: float | None,
        secret: str | None = None,
    ) -> Attempt:
        done: list[LegAttempt] = []
        for leg in legs:
            attempt = await self._run_leg(leg, policy, username, challenge, timeout_s, secret)
            done.append(attempt)
            if not attempt.ok:
                return Attempt(
                    index=index,
                    legs=tuple(done),
                    ok=False,
                    reason=f"alternative {index} failed at {leg.label()}: {attempt.reason}",
                    outcome=attempt.outcome,
                )
        return Attempt(
            index=index,
            legs=tuple(done),
            ok=True,
            reason=f"alternative {index} satisfied",
            outcome=GRANTED,
        )

    async def _run_leg(
        self,
        leg: Leg,
        policy: Policy,
        username: str | None,
        challenge: challenge_mod.Challenge | str | None,
        timeout_s: float | None,
        secret: str | None = None,
    ) -> LegAttempt:
        started = time.monotonic()
        try:
            adapter = self.registry.get(leg.factor)
        except AdapterUnavailable as exc:
            return LegAttempt(
                leg=leg,
                ok=False,
                reason=exc.detail or exc.message,
                outcome=UNAVAILABLE,
                elapsed_ms=elapsed_ms(started),
            )

        request = FactorRequest(
            factor=leg.factor,
            tier=str(policy.tier),
            username=username,
            voice_mode=leg.voice_mode,
            timeout=policy.timeout_s if timeout_s is None else timeout_s,
        )

        if leg.factor is Factor.VOICE and leg.voice_mode is VoiceMode.CHALLENGE:
            prepared = self._prepare_challenge(challenge, policy, started, leg)
            if isinstance(prepared, LegAttempt):
                return prepared
            request = _replace(request, challenge=prepared.phrase, since=prepared.issued_at)
        elif leg.factor is Factor.PASSWORD:
            supplied = secret if secret is not None else self._ask_secret(username)
            if not supplied:
                return LegAttempt(
                    leg=leg,
                    ok=False,
                    reason="no password available",
                    outcome=REFUSED,
                    elapsed_ms=elapsed_ms(started),
                )
            request = _replace(request, secret=supplied)

        try:
            result = await adapter.verify(request)
        except AdapterUnavailable as exc:
            return LegAttempt(
                leg=leg,
                ok=False,
                reason=exc.detail or exc.message,
                outcome=UNAVAILABLE,
                evidence=exc.as_dict(),
                elapsed_ms=elapsed_ms(started),
            )
        except AdapterFailure as exc:
            return LegAttempt(
                leg=leg,
                ok=False,
                reason=exc.message + (f": {exc.detail}" if exc.detail else ""),
                outcome=FAULT,
                evidence=exc.as_dict(),
                elapsed_ms=elapsed_ms(started),
            )
        except Denied as exc:
            return LegAttempt(
                leg=leg,
                ok=False,
                reason=exc.message,
                outcome=REFUSED,
                evidence=exc.as_dict(),
                elapsed_ms=elapsed_ms(started),
            )
        except Exception as exc:  # an adapter bug is a fault, not a denial
            return LegAttempt(
                leg=leg,
                ok=False,
                reason=f"{type(exc).__name__}: {exc}",
                outcome=FAULT,
                elapsed_ms=elapsed_ms(started),
            )

        return LegAttempt(
            leg=leg,
            ok=result.ok,
            reason=result.reason,
            outcome=GRANTED if result.ok else REFUSED,
            evidence=result.as_dict(),
            elapsed_ms=result.elapsed_ms or elapsed_ms(started),
        )

    def _prepare_challenge(
        self,
        supplied: challenge_mod.Challenge | str | None,
        policy: Policy,
        started: float,
        leg: Leg,
    ) -> challenge_mod.Challenge | LegAttempt:
        # A caller may hand back the phrase it was shown, or only its nonce: the
        # single-use store is the only authority on whether it is still alive.
        nonce = supplied.nonce if isinstance(supplied, challenge_mod.Challenge) else supplied
        if nonce is not None:
            try:
                return self.challenges.take(nonce)
            except ChallengeError as exc:
                return LegAttempt(
                    leg=leg,
                    ok=False,
                    reason=exc.message,
                    outcome=REFUSED,
                    evidence=exc.as_dict(),
                    elapsed_ms=elapsed_ms(started),
                )
        return self.issue(policy.tier)

    def _ask_secret(self, username: str | None) -> str | None:
        if self.secret_provider is None:
            return None
        try:
            return self.secret_provider(username or self.owner or "")
        except EOFError, KeyboardInterrupt:
            return None

    def _decide(
        self,
        policy: Policy,
        selector: Selector,
        username: str | None,
        *,
        granted: bool,
        reason: str,
        attempts: tuple[Attempt, ...],
        started: float,
    ) -> Decision:
        decision = Decision(
            granted=granted,
            tier=policy.tier,
            selector=selector,
            trust=policy.trust if granted else 0.0,
            reason=reason,
            attempts=attempts,
            username=username,
            required=policy.requirement_text(),
            elapsed_ms=elapsed_ms(started),
        )
        self._audit(
            "verify",
            tier=str(policy.tier),
            factor=str(selector),
            username=username,
            granted=granted,
            reason=reason,
            exit_code=int(decision.exit_code),
            elapsed_ms=decision.elapsed_ms,
        )
        return decision

    def _audit(self, event: str, **fields: Any) -> None:
        if self.audit is not None:
            self.audit.record(event, **fields)

    async def availability(self) -> tuple[Availability, ...]:
        return await self.registry.probe_all()


def _replace(request: FactorRequest, **changes: Any) -> FactorRequest:
    values = {
        "factor": request.factor,
        "tier": request.tier,
        "username": request.username,
        "challenge": request.challenge,
        "voice_mode": request.voice_mode,
        "since": request.since,
        "timeout": request.timeout,
        "secret": request.secret,
    }
    values.update(changes)
    return FactorRequest(**values)
