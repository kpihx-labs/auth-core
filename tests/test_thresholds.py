"""The one file every decision number lives in: sanity, ordering, no drift."""

from __future__ import annotations

from auth_core import thresholds
from auth_core.challenge import WORDS
from auth_core.tiers import POLICIES, Tier

STAT_OCTAL = 0o777


def test_trust_floors_are_ordered_and_bounded() -> None:
    assert 0.0 < thresholds.PRESENCE_TRUST < thresholds.VERIFIED_TRUST
    assert thresholds.VERIFIED_TRUST < thresholds.CRITICAL_TRUST <= 1.0


def test_voice_evidence_window_is_short() -> None:
    assert 0.0 < thresholds.VOICE_EVIDENCE_MAX_AGE_S <= 60.0
    assert thresholds.CLOCK_SKEW_S >= 0.0


def test_challenge_parameters_are_sane() -> None:
    assert thresholds.CHALLENGE_WORDS >= 2
    assert thresholds.CHALLENGE_TTL_S > 0
    assert thresholds.CHALLENGE_MAX_EDIT_DISTANCE >= 1
    assert thresholds.CHALLENGE_EDIT_MIN_LENGTH > thresholds.CHALLENGE_MAX_EDIT_DISTANCE
    assert len(WORDS) >= 64
    assert len(set(WORDS)) == len(WORDS)
    assert all(word == word.lower() and word.isalpha() for word in WORDS)


def test_provider_timeouts_are_positive_except_the_interactive_one() -> None:
    assert thresholds.FINGERPRINT_TIMEOUT_S > 0
    assert thresholds.VOICE_TIMEOUT_S > 0
    assert thresholds.PROBE_TIMEOUT_S > 0
    assert thresholds.VOX_POLL_S > 0
    assert thresholds.VOX_QUERY_TIMEOUT_S >= thresholds.VOX_POLL_S
    assert thresholds.PASSWORD_TIMEOUT_S == 0.0


def test_vox_speaker_share_is_a_majority() -> None:
    assert 0.5 <= thresholds.VOX_MIN_SPEAKER_SHARE <= 1.0


def test_daemon_limits_are_coherent() -> None:
    assert thresholds.DAEMON_BACKLOG > 0
    assert 0 < thresholds.MAX_REQUEST_BYTES
    assert thresholds.SOCKET_MODE & STAT_OCTAL == 0o600
    assert thresholds.SOCKET_DIR_MODE & STAT_OCTAL == 0o700
    assert thresholds.AUDIT_MODE & STAT_OCTAL == 0o600
    assert thresholds.AUDIT_DIR_MODE & STAT_OCTAL == 0o700
    assert thresholds.DAEMON_CLIENT_TIMEOUT_S >= thresholds.SESSION_TTL_S
    assert thresholds.DAEMON_REQUEST_TIMEOUT_S >= thresholds.FINGERPRINT_TIMEOUT_S


def test_tiers_use_the_module_not_literals() -> None:
    assert POLICIES[Tier.RELAXED].trust == thresholds.PRESENCE_TRUST
    assert POLICIES[Tier.STANDARD].trust == thresholds.VERIFIED_TRUST
    assert POLICIES[Tier.CRITICAL].trust == thresholds.CRITICAL_TRUST


def test_pam_prompt_cap_is_small() -> None:
    assert 0 < thresholds.PAM_PROMPT_MAX <= 16
