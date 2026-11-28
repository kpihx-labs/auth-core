"""Wiring: the default registry, and the voice source order the host gets."""

from __future__ import annotations

from pathlib import Path

from fakes import ScriptedAdapter

from auth_core.adapters import (
    CompositeSource,
    FingerprintAdapter,
    PasswordAdapter,
    Registry,
    VoiceAdapter,
    VoxFileSource,
    VoxSocketSource,
    build_registry,
    build_source,
)
from auth_core.config import Settings
from auth_core.factors import Factor


def settings(tmp_path: Path) -> Settings:
    return Settings(
        socket_path=tmp_path / "run" / "daemon.sock",
        vox_state_paths=(tmp_path / "vox" / "state.json",),
        vox_socket_paths=(tmp_path / "vox" / "vox.sock",),
        vox_events_paths=(tmp_path / "vox" / "events.jsonl",),
        owner="kpihx",
        audit_path=tmp_path / "state" / "audit.jsonl",
    )


def test_build_source_prefers_the_socket() -> None:
    source = build_source(Settings())
    assert isinstance(source, CompositeSource)
    assert [item.name for item in source.sources] == ["socket", "file"]
    assert isinstance(source.sources[0], VoxSocketSource)
    assert isinstance(source.sources[1], VoxFileSource)


def test_build_source_uses_the_candidate_lists(tmp_path: Path) -> None:
    configured = settings(tmp_path)
    source = build_source(configured)
    socket_source = source.sources[0]
    file_source = source.sources[1]
    assert socket_source.socket_paths == configured.vox_socket_paths
    assert file_source.state_paths == configured.vox_state_paths
    assert file_source.events_paths == configured.vox_events_paths


def test_the_default_registry_offers_the_three_factors(tmp_path: Path) -> None:
    registry = build_registry(settings(tmp_path))
    assert isinstance(registry, Registry)
    assert registry.factors() == (Factor.FINGERPRINT, Factor.VOICE, Factor.PASSWORD)
    assert isinstance(registry.get(Factor.FINGERPRINT), FingerprintAdapter)
    assert isinstance(registry.get(Factor.VOICE), VoiceAdapter)
    assert isinstance(registry.get(Factor.PASSWORD), PasswordAdapter)


def test_the_default_registry_carries_the_owner(tmp_path: Path) -> None:
    registry = build_registry(settings(tmp_path))
    assert registry.get(Factor.FINGERPRINT).owner == "kpihx"
    assert registry.get(Factor.VOICE).owner == "kpihx"


def test_extra_voice_labels_reach_the_adapter(tmp_path: Path) -> None:
    registry = build_registry(settings(tmp_path), extra_labels=("KpihX", "kpi"))
    voice = registry.get(Factor.VOICE)
    assert isinstance(voice, VoiceAdapter)
    assert voice.extra_labels == ("KpihX", "kpi")


def test_injected_adapters_are_used_verbatim(tmp_path: Path) -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT)
    voice = ScriptedAdapter(Factor.VOICE)
    password = ScriptedAdapter(Factor.PASSWORD)
    registry = build_registry(
        settings(tmp_path), fingerprint=fingerprint, voice=voice, password=password
    )
    assert registry.get(Factor.FINGERPRINT) is fingerprint
    assert registry.get(Factor.VOICE) is voice
    assert registry.get(Factor.PASSWORD) is password


def test_an_explicit_adapter_list_bypasses_the_defaults(tmp_path: Path) -> None:
    voice = ScriptedAdapter(Factor.VOICE)
    registry = build_registry(settings(tmp_path), adapters=[voice])
    assert registry.factors() == (Factor.VOICE,)
    assert len(registry) == 1


def test_an_empty_adapter_list_is_respected(tmp_path: Path) -> None:
    registry = build_registry(settings(tmp_path), adapters=[])
    assert len(registry) == 0
