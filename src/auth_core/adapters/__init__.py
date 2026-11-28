"""The provider registry, and the default wiring of a host.

Building adapters is deliberately explicit: each one may be replaced by a fake in
a test, and nothing here reads the network, the bus or the microphone until a
method is called.
"""

from __future__ import annotations

from collections.abc import Iterable

from auth_core.adapters.base import Adapter, Registry
from auth_core.adapters.fingerprint import FingerprintAdapter, FprintdTransport
from auth_core.adapters.password import PasswordAdapter
from auth_core.adapters.voice import (
    CompositeSource,
    VoiceAdapter,
    VoxFileSource,
    VoxSocketSource,
    VoxSource,
)
from auth_core.config import Settings

__all__ = [
    "Adapter",
    "CompositeSource",
    "FingerprintAdapter",
    "FprintdTransport",
    "PasswordAdapter",
    "Registry",
    "VoxFileSource",
    "VoxSocketSource",
    "VoxSource",
    "VoiceAdapter",
    "build_registry",
    "build_source",
]


def build_source(settings: Settings) -> VoxSource:
    """The socket first (it can be asked), the state view as the fallback."""
    return CompositeSource(
        (
            VoxSocketSource(settings.vox_socket_paths),
            VoxFileSource(settings.vox_state_paths, settings.vox_events_paths),
        )
    )


def build_registry(
    settings: Settings,
    *,
    adapters: Iterable[Adapter] | None = None,
    fingerprint: Adapter | None = None,
    voice: Adapter | None = None,
    password: Adapter | None = None,
    extra_labels: Iterable[str] = (),
) -> Registry:
    """Every factor this host can offer. Real providers unless one is injected."""
    if adapters is not None:
        return Registry(adapters)
    chosen: list[Adapter] = [
        fingerprint or FingerprintAdapter(owner=settings.owner),
        voice
        or VoiceAdapter(
            build_source(settings), owner=settings.owner, extra_labels=tuple(extra_labels)
        ),
        password or PasswordAdapter(service=settings.pam_service),
    ]
    return Registry(chosen)
