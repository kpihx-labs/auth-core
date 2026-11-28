"""Every decision number of auth-core, in one place.

Doctrine: decision modules import from here and contain no numeric literal of
their own. Changing what "trusted enough" means is a one-line edit of this file,
never a hunt through the adapters.
"""

from __future__ import annotations

# --- Voice: how much the acoustic model must believe, per tier -----------------
# Relaxed is a presence check: the voice is recognised, nothing is asked of it.
PRESENCE_TRUST = 0.30
# Standard is an act of the agent on the operator's behalf: the voice is verified.
VERIFIED_TRUST = 0.75
# Critical elevates privilege: the voice must be as certain as the model can be.
CRITICAL_TRUST = 0.90

# --- Voice: freshness of the evidence -------------------------------------------
# A transcript older than this is not evidence of who is speaking now.
VOICE_EVIDENCE_MAX_AGE_S = 10.0
# Tolerance applied to "heard after the challenge was issued" comparisons.
CLOCK_SKEW_S = 0.5

# --- Challenge-response ---------------------------------------------------------
CHALLENGE_WORDS = 3
# A spoken word is accepted when its best edit distance is at most this much.
CHALLENGE_MAX_EDIT_DISTANCE = 1
# Words shorter than this are matched exactly: one typo on "ash" is another word.
CHALLENGE_EDIT_MIN_LENGTH = 4
# A single-use challenge dies after this long, spoken or not.
CHALLENGE_TTL_S = 60.0

# --- Providers ------------------------------------------------------------------
FINGERPRINT_TIMEOUT_S = 30.0
VOICE_TIMEOUT_S = 10.0
PASSWORD_TIMEOUT_S = 0.0  # interactive local prompt: the terminal owns the clock
PROBE_TIMEOUT_S = 2.0

# Voice: how long a leg waits for vox-core to hear the phrase, and how often it looks.
VOX_POLL_S = 0.2
VOX_QUERY_TIMEOUT_S = 2.0
# A speaker share below this is not "the one who spoke": it is a mix.
VOX_MIN_SPEAKER_SHARE = 0.5
# Password/PAM conversation: a provider that asks more than this is misbehaving.
PAM_PROMPT_MAX = 8

# --- Daemon ---------------------------------------------------------------------
SESSION_TTL_S = 120.0
DAEMON_BACKLOG = 16
DAEMON_POLL_S = 0.05
MAX_REQUEST_BYTES = 65536
SOCKET_MODE = 0o600
SOCKET_DIR_MODE = 0o700
# A client that connects and says nothing is dropped after this long.
DAEMON_CLIENT_TIMEOUT_S = 130.0
# How long the CLI waits on a daemon answer (a critical verify may take a finger).
DAEMON_REQUEST_TIMEOUT_S = 120.0
DAEMON_CONNECT_TIMEOUT_S = 5.0

# --- Audit ----------------------------------------------------------------------
# One JSON object per line, owner-only, never containing a credential.
AUDIT_MODE = 0o600
AUDIT_DIR_MODE = 0o700
