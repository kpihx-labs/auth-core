"""The distribution is a promise: name, entry point, typed marker, version.

These tests fail if the packaging drifts from the package — the kind of drift that
only shows up when someone installs the wheel and nothing works.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

import auth_core
from auth_core.cli import build_parser
from auth_core.config import Settings

ROOT = Path(__file__).resolve().parents[1]


def pyproject() -> dict:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def test_the_distribution_is_named_auth_core() -> None:
    project = pyproject()["project"]
    assert project["name"] == "auth-core"
    assert project["requires-python"].startswith(">=3.14")


def test_the_module_name_matches_the_importable_package() -> None:
    backend = pyproject()["tool"]["uv"]["build-backend"]
    assert backend["module-name"] == "auth_core"
    assert (ROOT / "src" / "auth_core" / "__init__.py").is_file()


def test_the_console_script_points_at_the_cli() -> None:
    scripts = pyproject()["project"]["scripts"]
    assert scripts["auth-core"] == "auth_core.cli:main"
    # and the object exists, and parses the three contract commands
    parser = build_parser()
    for command in ("verify", "daemon", "status"):
        assert parser.parse_args([command]).command == command
    with pytest.raises(SystemExit):
        parser.parse_args(["authenticate"])


def test_the_version_has_one_source() -> None:
    assert auth_core.__version__ == pyproject()["project"]["version"]


def test_the_package_is_typed() -> None:
    assert (ROOT / "src" / "auth_core" / "py.typed").is_file()
    assert "py.typed" in (ROOT / "README.md").read_text()


def test_runtime_dependencies_are_declared_once() -> None:
    project = pyproject()["project"]
    assert project["dependencies"] == ["dbus-next>=0.2.3"]
    dev = pyproject()["dependency-groups"]["dev"]
    assert any(item.startswith("pytest>=") for item in dev)
    assert any(item.startswith("pytest-asyncio") for item in dev)
    assert any(item.startswith("pytest-cov") for item in dev)
    assert any(item.startswith("ruff") for item in dev)


def test_the_lockfile_is_committed() -> None:
    assert (ROOT / "uv.lock").is_file()
    assert ".venv" in (ROOT / ".gitignore").read_text()


def test_the_defaults_live_in_one_place() -> None:
    settings = Settings()
    assert settings.pam_service == "auth-core"
    assert str(settings.socket_path) == "/tmp/auth-core/daemon.sock"
    assert settings.vox_state_paths[0] == Path("/tmp/vox-core/state.json")
