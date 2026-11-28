"""Challenges: minted fresh, single use, spoken once, and matched honestly."""

from __future__ import annotations

import pytest

from auth_core import thresholds
from auth_core.challenge import (
    WORDS,
    Challenge,
    ChallengeStore,
    match,
    mint,
    normalize,
    words_match,
)
from auth_core.errors import ChallengeError


class Stepper:
    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# -- normalisation ---------------------------------------------------------------
def test_normalize_lowercases_folds_accents_and_drops_punctuation() -> None:
    assert normalize("  Amber, ALLOY!  Béacon ") == ["amber", "alloy", "beacon"]


def test_normalize_splits_on_hyphens_and_underscores() -> None:
    assert normalize("well-known_phrase") == ["well", "known", "phrase"]


def test_normalize_of_empty_text_is_empty() -> None:
    assert normalize("   ... ") == []


# -- one word --------------------------------------------------------------------
def test_identical_words_always_match() -> None:
    assert words_match("ash", "ash")
    assert words_match("silver", "silver")


def test_short_words_are_exact() -> None:
    assert not words_match("ash", "ask")
    assert not words_match("orb", "ork")


def test_the_edit_boundary_is_four_characters() -> None:
    assert words_match("opal", "opel")
    assert not words_match("ash", "ask")


def test_long_words_tolerate_one_asr_letter() -> None:
    assert words_match("silver", "sylver")
    assert words_match("granite", "granit")


def test_adjacent_transposition_is_two_edits() -> None:
    assert not words_match("lantern", "lantren")


def test_long_words_reject_two_edits() -> None:
    assert not words_match("silver", "sxlvyr")
    assert not words_match("granite", "grxnxtx")


def test_edit_distance_returns_zero_for_identical_words() -> None:
    from auth_core.challenge import _distance

    assert _distance("amber", "amber", 1) == 0


def test_edit_distance_is_abandoned_early() -> None:
    assert not words_match("umbrella", "amber")


# -- a phrase --------------------------------------------------------------------
def test_match_accepts_every_word_in_any_order() -> None:
    found = match("amber alloy beacon", "the beacon was alloy, amber")
    assert found.ok
    assert set(found.matched) == {"amber", "alloy", "beacon"}
    assert found.missing == ()
    assert found.extra == ("the", "was")


def test_match_reports_a_missing_word() -> None:
    found = match("amber alloy beacon", "amber alloy")
    assert not found.ok
    assert found.missing == ("beacon",)
    assert found.ratio == pytest.approx(2 / 3)


def test_match_rejects_a_repeated_word_used_twice() -> None:
    found = match("amber amber", "amber")
    assert not found.ok
    assert found.missing == ("amber",)


def test_match_on_an_empty_phrase_is_never_a_grant() -> None:
    found = match("", "anything at all")
    assert not found.ok
    assert found.ratio == 0.0


def test_match_on_silence_reports_every_word_missing() -> None:
    found = match("amber alloy beacon", "")
    assert not found.ok
    assert len(found.missing) == 3


def test_match_tolerates_one_letter_per_long_word() -> None:
    found = match("silver lantern", "sylver lantirn")
    assert found.ok


def test_match_as_dict_is_json_shaped() -> None:
    payload = match("amber alloy", "amber").as_dict()
    assert payload["ok"] is False
    assert payload["matched"] == ["amber"]
    assert payload["missing"] == ["alloy"]
    assert payload["extra"] == []
    assert payload["ratio"] == 0.5


# -- minting ---------------------------------------------------------------------
def test_mint_draws_the_configured_number_of_words() -> None:
    minted = mint(clock=lambda: 42.0, nonce_factory=lambda: "n1")
    assert len(minted.words) == thresholds.CHALLENGE_WORDS
    assert minted.phrase == " ".join(minted.words)
    assert all(word in WORDS for word in minted.words)
    assert minted.nonce == "n1"
    assert minted.issued_at == 42.0
    assert minted.ttl == thresholds.CHALLENGE_TTL_S


def test_mint_is_deterministic_when_injected() -> None:
    minted = mint(word_count=2, rng=lambda n: "amber alloy", clock=lambda: 7.0)
    assert minted.phrase == "amber alloy"
    assert minted.expires_at() == 7.0 + thresholds.CHALLENGE_TTL_S


def test_mint_generates_a_random_nonce_by_default() -> None:
    first = mint()
    second = mint()
    assert first.nonce != second.nonce
    assert len(first.nonce) == 32


def test_mint_rejects_an_empty_phrase() -> None:
    with pytest.raises(ChallengeError):
        mint(word_count=0)


def test_mint_rejects_a_draw_that_does_not_match_the_count() -> None:
    with pytest.raises(ChallengeError) as caught:
        mint(word_count=3, rng=lambda _n: "amber alloy")
    assert "drew 2 words" in caught.value.message


def test_mint_normalises_the_drawn_words() -> None:
    minted = mint(word_count=2, rng=lambda _n: "AMBER, alloy!")
    assert minted.words == ("amber", "alloy")


# -- one challenge ---------------------------------------------------------------
def test_challenge_expiry() -> None:
    minted = Challenge(phrase="amber alloy", nonce="n", issued_at=100.0, ttl=10.0)
    assert minted.expires_at() == 110.0
    assert not minted.expired(now=109.9)
    assert minted.expired(now=111.0)


def test_challenge_check_uses_the_same_matcher() -> None:
    minted = Challenge(phrase="amber alloy", nonce="n", issued_at=0.0)
    assert minted.check("alloy amber").ok
    assert not minted.check("amber").ok


def test_challenge_as_dict_carries_everything_a_client_needs() -> None:
    minted = Challenge(phrase="amber alloy", nonce="n", issued_at=10.0, ttl=5.0)
    assert minted.as_dict() == {
        "phrase": "amber alloy",
        "nonce": "n",
        "issued_at": 10.0,
        "ttl": 5.0,
        "expires_at": 15.0,
    }


# -- the store -------------------------------------------------------------------
def test_store_put_then_take_consumes_once() -> None:
    clock = Stepper()
    store = ChallengeStore(clock=clock)
    minted = store.put(mint(clock=clock))
    assert len(store) == 1
    assert store.take(minted.nonce) is minted
    assert len(store) == 0
    with pytest.raises(ChallengeError) as caught:
        store.take(minted.nonce)
    assert "already used" in caught.value.message


def test_store_refuses_an_unknown_nonce() -> None:
    with pytest.raises(ChallengeError):
        ChallengeStore(clock=Stepper()).take("nope")


def test_store_refuses_an_expired_challenge() -> None:
    clock = Stepper()
    store = ChallengeStore(clock=clock)
    minted = store.put(mint(clock=clock, word_count=2))
    clock.advance(thresholds.CHALLENGE_TTL_S + 1)
    with pytest.raises(ChallengeError) as caught:
        store.take(minted.nonce)
    assert caught.value.message == "challenge expired"
    assert len(store) == 0


def test_peek_does_not_consume() -> None:
    clock = Stepper()
    store = ChallengeStore(clock=clock)
    minted = store.put(mint(clock=clock))
    assert store.peek(minted.nonce) is minted
    assert len(store) == 1
    assert store.take(minted.nonce) is minted


def test_peek_of_an_expired_challenge_forgets_it() -> None:
    clock = Stepper()
    store = ChallengeStore(clock=clock)
    minted = store.put(mint(clock=clock))
    clock.advance(thresholds.CHALLENGE_TTL_S + 1)
    assert store.peek(minted.nonce) is None
    assert len(store) == 0


def test_peek_of_an_unknown_nonce_is_none() -> None:
    assert ChallengeStore(clock=Stepper()).peek("missing") is None


def test_prune_drops_only_expired_nonces() -> None:
    clock = Stepper()
    store = ChallengeStore(clock=clock)
    old = store.put(Challenge(phrase="amber", nonce="old", issued_at=clock.now, ttl=5))
    clock.advance(10)
    fresh = store.put(Challenge(phrase="alloy", nonce="fresh", issued_at=clock.now, ttl=60))
    store.prune()
    assert len(store) == 1
    assert store.peek(fresh.nonce) is fresh
    assert store.peek(old.nonce) is None


def test_store_uses_crypto_nonces_by_default() -> None:
    store = ChallengeStore()
    first = store.put(mint())
    second = store.put(mint())
    assert first.nonce != second.nonce
    assert len(first.nonce) == 32
