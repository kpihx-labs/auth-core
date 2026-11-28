"""Short-lived proofs that a verification already happened.

The daemon issues one token per grant. A token is worth re-using for the same tier
or a weaker one, until ``SESSION_TTL_S`` has passed: a critical elevation therefore
does not force the operator to present a finger before every keystroke, and a
relaxed presence check can never be replayed as a standard one.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass

from auth_core import thresholds
from auth_core.errors import Denied
from auth_core.tiers import Tier, parse_tier


@dataclass(frozen=True, slots=True)
class Session:
    token: str
    tier: Tier
    username: str | None
    created_at: float
    expires_at: float

    def expired(self, now: float | None = None) -> bool:
        return (time.time() if now is None else now) >= self.expires_at

    def covers(self, tier: str | Tier) -> bool:
        return self.tier.at_least(parse_tier(tier))

    def as_dict(self, now: float | None = None) -> dict[str, object]:
        moment = time.time() if now is None else now
        return {
            "tier": str(self.tier),
            "username": self.username,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "remaining_s": max(0.0, round(self.expires_at - moment, 1)),
        }

    def public(self) -> dict[str, object]:
        """What may be logged: everything but the token itself."""
        return self.as_dict()


class SessionStore:
    """In-memory tokens. Restarting the daemon invalidates every one, by design."""

    def __init__(
        self,
        ttl: float = thresholds.SESSION_TTL_S,
        *,
        clock: Callable[[], float] = time.time,
        token_factory: Callable[[], str] | None = None,
    ) -> None:
        self.ttl = ttl
        self.clock = clock
        self._token = token_factory or (lambda: secrets.token_hex(24))
        self._items: dict[str, Session] = {}

    def issue(self, tier: str | Tier, username: str | None = None) -> Session:
        self.prune()
        now = self.clock()
        session = Session(
            token=self._token(),
            tier=parse_tier(tier),
            username=username,
            created_at=now,
            expires_at=now + self.ttl,
        )
        self._items[session.token] = session
        return session

    def resolve(self, token: str, tier: str | Tier) -> Session:
        """The session behind ``token``, if it still covers ``tier``."""
        session = self._items.get(token)
        if session is None:
            raise Denied("unknown or already revoked session")
        if session.expired(self.clock()):
            del self._items[token]
            raise Denied("session expired")
        if not session.covers(tier):
            raise Denied(f"a {session.tier} session cannot authorise {parse_tier(tier)}")
        return session

    def revoke(self, token: str) -> bool:
        self.prune()
        return self._items.pop(token, None) is not None

    def prune(self) -> None:
        now = self.clock()
        for token in [t for t, s in self._items.items() if s.expired(now)]:
            del self._items[token]

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)

    def stats(self) -> dict[str, object]:
        self.prune()
        return {"active": len(self._items), "ttl_s": self.ttl}
