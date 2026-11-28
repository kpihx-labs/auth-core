"""Sessions: a grant is reusable for a while, and never for a stronger tier."""

from __future__ import annotations

import pytest

from auth_core import thresholds
from auth_core.errors import Denied
from auth_core.session import Session, SessionStore
from auth_core.tiers import Tier


class Stepper:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def new_store(**kwargs: object) -> SessionStore:
    return SessionStore(clock=Stepper(), **kwargs)  # type: ignore[arg-type]


# -- one session -----------------------------------------------------------------
def test_a_new_session_covers_the_tier_it_was_issued_for() -> None:
    session = Session(
        token="t", tier=Tier.STANDARD, username="kpihx", created_at=1.0, expires_at=10.0
    )
    assert not session.expired(now=9.9)
    assert session.expired(now=10.0)
    assert session.covers("standard")
    assert session.covers("relaxed")
    assert not session.covers("critical")


def test_session_public_view_hides_the_token() -> None:
    session = Session(
        token="super-secret-token",
        tier=Tier.CRITICAL,
        username="kpihx",
        created_at=100.0,
        expires_at=160.0,
    )
    public = session.public()
    assert "token" not in public
    assert "super-secret-token" not in str(public)
    assert public["tier"] == "critical"
    assert public["username"] == "kpihx"
    assert public["remaining_s"] == 0.0  # far in the past by the wall clock


def test_session_as_dict_reports_remaining_time() -> None:
    session = Session(
        token="t", tier=Tier.RELAXED, username=None, created_at=100.0, expires_at=160.0
    )
    payload = session.as_dict(now=130.0)
    assert payload["remaining_s"] == 30.0
    assert payload["created_at"] == 100.0
    assert payload["expires_at"] == 160.0


# -- the store -------------------------------------------------------------------
def test_issue_stores_a_token_with_the_default_ttl() -> None:
    clock = Stepper()
    store = SessionStore(clock=clock)
    session = store.issue(Tier.STANDARD, "kpihx")
    assert session.tier is Tier.STANDARD
    assert session.username == "kpihx"
    assert session.created_at == clock.now
    assert session.expires_at == clock.now + thresholds.SESSION_TTL_S
    assert len(session.token) == 48
    assert len(store) == 1


def test_issue_accepts_a_string_tier() -> None:
    store = SessionStore(clock=Stepper())
    assert store.issue("critical").tier is Tier.CRITICAL


def test_resolve_returns_the_session_it_covers() -> None:
    store = SessionStore(clock=Stepper())
    session = store.issue(Tier.STANDARD)
    assert store.resolve(session.token, Tier.STANDARD) is session
    assert store.resolve(session.token, Tier.RELAXED) is session


def test_resolve_refuses_a_stronger_tier() -> None:
    store = SessionStore(clock=Stepper())
    relaxed = store.issue(Tier.RELAXED)
    with pytest.raises(Denied) as caught:
        store.resolve(relaxed.token, Tier.CRITICAL)
    assert "cannot authorise" in caught.value.message


def test_resolve_refuses_an_unknown_token() -> None:
    with pytest.raises(Denied) as caught:
        new_store().resolve("nope", Tier.RELAXED)
    assert "unknown" in caught.value.message


def test_resolve_drops_an_expired_session() -> None:
    clock = Stepper()
    store = SessionStore(clock=clock, ttl=10.0)
    session = store.issue(Tier.STANDARD)
    clock.advance(11.0)
    with pytest.raises(Denied) as caught:
        store.resolve(session.token, Tier.STANDARD)
    assert caught.value.message == "session expired"
    assert len(store) == 0


def test_revoke_is_idempotent_and_honest() -> None:
    store = SessionStore(clock=Stepper())
    session = store.issue(Tier.RELAXED)
    assert store.revoke(session.token) is True
    assert store.revoke(session.token) is False
    assert len(store) == 0
    with pytest.raises(Denied):
        store.resolve(session.token, Tier.RELAXED)


def test_prune_forgets_expired_tokens_only() -> None:
    clock = Stepper()
    store = SessionStore(clock=clock, ttl=10.0)
    old = store.issue(Tier.RELAXED)
    clock.advance(11.0)
    fresh = store.issue(Tier.STANDARD)
    store.prune()
    assert len(store) == 1
    assert store.resolve(fresh.token, Tier.STANDARD) is fresh
    with pytest.raises(Denied):
        store.resolve(old.token, Tier.RELAXED)


def test_clear_empties_the_store() -> None:
    store = SessionStore(clock=Stepper())
    store.issue(Tier.STANDARD)
    store.clear()
    assert len(store) == 0
    assert store.stats() == {"active": 0, "ttl_s": thresholds.SESSION_TTL_S}


def test_stats_prunes_first() -> None:
    clock = Stepper()
    store = SessionStore(clock=clock, ttl=5.0)
    store.issue(Tier.RELAXED)
    clock.advance(6.0)
    assert store.stats() == {"active": 0, "ttl_s": 5.0}


def test_injected_token_factory_is_used() -> None:
    tokens = iter(["first", "second"])
    store = SessionStore(clock=Stepper(), token_factory=lambda: next(tokens))
    assert store.issue(Tier.RELAXED).token == "first"
    assert store.issue(Tier.STANDARD).token == "second"


def test_issue_prunes_before_adding() -> None:
    clock = Stepper()
    store = SessionStore(clock=clock, ttl=5.0)
    store.issue(Tier.RELAXED)
    clock.advance(6.0)
    store.issue(Tier.STANDARD)
    assert len(store) == 1
