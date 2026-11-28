"""auth-core: multi-modal biometric and PAM authentication orchestrator.

The public surface is small on purpose. Everything an agent needs is here:

    from auth_core import Orchestrator, build_registry, Settings, Tier, Factor

    decision = await Orchestrator(build_registry(Settings.from_env())).verify(Tier.STANDARD)
    if not decision.granted:
        ...

No provider is touched at import time: building a registry is cheap, and a host
without a fingerprint reader simply reports it unavailable.
"""

from __future__ import annotations

from auth_core import thresholds
from auth_core.adapters import build_registry, build_source
from auth_core.config import Settings
from auth_core.errors import (
    AdapterFailure,
    AdapterUnavailable,
    AuthError,
    ChallengeError,
    DaemonError,
    Denied,
    ExitCode,
    TierError,
)
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult, Selector, VoiceMode
from auth_core.orchestrator import Decision, Orchestrator
from auth_core.session import Session, SessionStore
from auth_core.tiers import POLICIES, Leg, Policy, Tier, parse_selector, parse_tier, policy_for

__version__ = "0.1.0"

__all__ = [
    "POLICIES",
    "AdapterFailure",
    "AdapterUnavailable",
    "AuthError",
    "Availability",
    "ChallengeError",
    "DaemonError",
    "Decision",
    "Denied",
    "ExitCode",
    "Factor",
    "FactorRequest",
    "FactorResult",
    "Leg",
    "Orchestrator",
    "Policy",
    "Selector",
    "Session",
    "SessionStore",
    "Settings",
    "Tier",
    "TierError",
    "VoiceMode",
    "__version__",
    "build_registry",
    "build_source",
    "parse_selector",
    "parse_tier",
    "policy_for",
    "thresholds",
]
