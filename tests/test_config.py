"""Settings: environment only, candidate lists, and no hidden defaults."""

from __future__ import annotations

import os
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from auth_core.config import (
    DEFAULT_PAM_SERVICE,
    DEFAULT_SOCKET,
    DEFAULT_VOX_RUNTIME_ROOTS,
    Settings,
)


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_STATE_HOME", raising=False)
    return tmp_path


def test_defaults_follow_the_contract(home: Path) -> None:
    settings = Settings.from_env({})
    assert settings.socket_path == DEFAULT_SOCKET
    assert settings.pam_service == DEFAULT_PAM_SERVICE
    assert settings.vox_state_paths == tuple(r / "state.json" for r in DEFAULT_VOX_RUNTIME_ROOTS)
    assert settings.vox_socket_paths == tuple(r / "vox.sock" for r in DEFAULT_VOX_RUNTIME_ROOTS)
    assert settings.vox_events_paths == tuple(r / "events.jsonl" for r in DEFAULT_VOX_RUNTIME_ROOTS)
    assert settings.audit_path == home / ".local" / "state" / "auth-core" / "audit.jsonl"


def test_from_env_reads_only_the_documented_variables(home: Path) -> None:
    env = {
        "AUTH_CORE_SOCKET": "~/run/daemon.sock",
        "AUTH_CORE_PAM_SERVICE": "kpihx-login",
        "AUTH_CORE_OWNER": "kpihx",
        "AUTH_CORE_AUDIT": "~/audit.jsonl",
        "SOCKET": "/tmp/should-not-be-read",
    }
    settings = Settings.from_env(env)
    assert settings.socket_path == home / "run" / "daemon.sock"
    assert settings.pam_service == "kpihx-login"
    assert settings.owner == "kpihx"
    assert settings.audit_path == home / "audit.jsonl"


def test_vox_roots_drive_all_three_candidate_lists(home: Path) -> None:
    env = {"AUTH_CORE_VOX_ROOTS": "/tmp/vox-core:/tmp/π"}
    settings = Settings.from_env(env)
    assert settings.vox_state_paths == (
        Path("/tmp/vox-core/state.json"),
        Path("/tmp/π/state.json"),
    )
    assert settings.vox_socket_paths == (
        Path("/tmp/vox-core/vox.sock"),
        Path("/tmp/π/vox.sock"),
    )
    assert settings.vox_events_paths == (
        Path("/tmp/vox-core/events.jsonl"),
        Path("/tmp/π/events.jsonl"),
    )


def test_explicit_candidate_lists_win(home: Path) -> None:
    env = {
        "AUTH_CORE_VOX_ROOTS": "/tmp/ignored",
        "AUTH_CORE_VOX_STATE": "/a/state.json:/b/state.json",
        "AUTH_CORE_VOX_SOCKET": "/a/vox.sock",
        "AUTH_CORE_VOX_EVENTS": "/a/events.jsonl",
    }
    settings = Settings.from_env(env)
    assert settings.vox_state_paths == (Path("/a/state.json"), Path("/b/state.json"))
    assert settings.vox_socket_paths == (Path("/a/vox.sock"),)
    assert settings.vox_events_paths == (Path("/a/events.jsonl"),)


def test_empty_list_components_are_dropped(home: Path) -> None:
    settings = Settings.from_env({"AUTH_CORE_VOX_ROOTS": f":{os.pathsep}:/tmp/x::"})
    assert settings.vox_state_paths == (Path("/tmp/x/state.json"),)


def test_empty_vox_roots_falls_back_to_the_default(home: Path) -> None:
    settings = Settings.from_env({"AUTH_CORE_VOX_ROOTS": "::"})
    assert settings.vox_state_paths[0] == DEFAULT_VOX_RUNTIME_ROOTS[0] / "state.json"


def test_xdg_state_home_is_honoured(home: Path) -> None:
    settings = Settings.from_env({"XDG_STATE_HOME": str(home / "state")})
    assert settings.audit_path == home / "state" / "auth-core" / "audit.jsonl"


def test_owner_defaults_to_the_current_user(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("auth_core.config.getpass.getuser", lambda: "kpihx")
    assert Settings.from_env({}).owner == "kpihx"


def test_owner_lookup_falls_back_to_passwd(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> str:
        raise OSError("no passwd entry")

    monkeypatch.setattr("auth_core.config.getpass.getuser", boom)
    assert Settings.from_env({}).owner


def test_settings_are_frozen(home: Path) -> None:
    settings = Settings.from_env({})
    with pytest.raises(FrozenInstanceError):
        settings.owner = "root"  # type: ignore[misc]


def test_paths_are_expanded_at_construction(home: Path) -> None:
    settings = Settings(socket_path=Path("~/run.sock"), audit_path=Path("~/a.jsonl"))
    assert settings.socket_path == home / "run.sock"
    assert settings.audit_path == home / "a.jsonl"


def test_first_existing_returns_the_first_candidate(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    second.write_text("x", encoding="utf-8")
    settings = Settings()
    assert settings.first_existing((first, second)) == second
    assert settings.first_existing((first,)) is None


def test_as_dict_reports_the_candidate_that_exists(tmp_path: Path, home: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{}", encoding="utf-8")
    settings = Settings(
        socket_path=tmp_path / "d.sock",
        vox_state_paths=(tmp_path / "absent.json", state),
        vox_socket_paths=(tmp_path / "absent.sock",),
        vox_events_paths=(tmp_path / "events.jsonl",),
        owner="kpihx",
        audit_path=tmp_path / "audit.jsonl",
    )
    payload = settings.as_dict()
    assert payload["vox_state"] == str(state)
    assert payload["vox_socket"] == ""
    assert payload["owner"] == "kpihx"
    assert payload["vox_state_paths"] == [str(tmp_path / "absent.json"), str(state)]
