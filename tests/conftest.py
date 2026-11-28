"""Fixtures shared by the whole suite.

The suite never talks to the host. The clock, the providers and the runtime
paths are injected, so a machine without a finger, a microphone or libpam runs
exactly the same tests.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fakes import FakeClock, FakeFingerprintTransport, ScriptedAdapter

from auth_core.adapters.base import Registry
from auth_core.config import Settings
from auth_core.factors import Factor


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """A Settings whose every path lives under ``tmp_path``."""
    root = tmp_path / "run"
    return Settings(
        socket_path=root / "daemon.sock",
        vox_state_paths=(root / "vox" / "state.json",),
        vox_socket_paths=(root / "vox" / "vox.sock",),
        vox_events_paths=(root / "vox" / "events.jsonl",),
        pam_service="auth-core-test",
        owner="kpihx",
        audit_path=tmp_path / "state" / "audit.jsonl",
    )


@pytest.fixture
def fingerprint_transport() -> FakeFingerprintTransport:
    return FakeFingerprintTransport()


@pytest.fixture
def registry() -> Registry:
    return Registry(
        [
            ScriptedAdapter(Factor.FINGERPRINT),
            ScriptedAdapter(Factor.VOICE),
            ScriptedAdapter(Factor.PASSWORD),
        ]
    )
