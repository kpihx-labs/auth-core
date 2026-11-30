"""The documents are part of the product: they must not drift from the code.

The contract names the package, the binary, the tiers and the commands; the README
is what an operator reads before trusting the thing; ``packaging/`` is the only
deployment auth-core ships. Each is checked against the code, cheaply.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from auth_core.config import Settings
from auth_core.factors import Factor, Selector
from auth_core.tiers import TIER_ORDER

ROOT = Path(__file__).resolve().parents[1]


def read(name: str) -> str:
    path = ROOT / name
    assert path.is_file(), f"{name} is missing"
    return path.read_text()


# -- contract --------------------------------------------------------------------
def test_the_contract_names_the_package_and_binary() -> None:
    contract = read("CONTRACT.md")
    assert "src/auth_core/" in contract
    assert "auth-core verify" in contract
    assert "auth-core daemon" in contract
    assert "auth-core status" in contract
    assert "--tier relaxed|standard|critical" in contract


def test_the_contract_names_every_factor() -> None:
    contract = read("CONTRACT.md").lower()
    for factor in Factor:
        assert str(factor) in contract
    assert "fprintd" in contract
    assert "vox-core" in contract
    assert "pam" in contract


def test_the_contract_names_every_tier_and_its_meaning() -> None:
    contract = read("CONTRACT.md").lower()
    assert "security tiers" in contract
    for tier in TIER_ORDER:
        assert str(tier) in contract
    assert "presence" in contract
    assert "challenge" in contract


def test_agents_md_keeps_uv_and_the_test_command() -> None:
    agents = read("AGENTS.md")
    assert "uv" in agents
    assert "uv run pytest" in agents
    assert "tests/" in agents


# -- readme ----------------------------------------------------------------------
def test_the_readme_documents_the_three_commands() -> None:
    readme = read("README.md")
    for command in ("auth-core verify", "auth-core daemon", "auth-core status"):
        assert command in readme


def test_the_readme_documents_every_tier_and_factor() -> None:
    readme = read("README.md")
    for tier in TIER_ORDER:
        assert f"`{tier}`" in readme
    for factor in Factor:
        assert f"`{factor}`" in readme
    for selector in Selector:
        assert str(selector) in readme


def test_the_readme_documents_the_stable_exit_codes() -> None:
    readme = read("README.md")
    for code in range(5):
        assert f"| `{code}`" in readme


def test_the_readme_documents_every_environment_variable() -> None:
    readme = read("README.md")
    for name in (
        "AUTH_CORE_SOCKET",
        "AUTH_CORE_OWNER",
        "AUTH_CORE_PAM_SERVICE",
        "AUTH_CORE_VOX_ROOTS",
        "AUTH_CORE_VOX_STATE",
        "AUTH_CORE_VOX_SOCKET",
        "AUTH_CORE_VOX_EVENTS",
        "AUTH_CORE_AUDIT",
    ):
        assert name in readme, name
    assert "AUTH_CORE_AUDIT=off" in readme


def test_the_readme_states_the_verification_claims() -> None:
    readme = read("README.md")
    assert "Coverage is 100% of statements and branches" in readme
    assert "uv run pytest" in readme
    assert "uv run ruff check" in readme
    assert "make check" in readme


# -- deployment files ------------------------------------------------------------
def test_the_pam_policy_uses_the_default_service_name() -> None:
    policy = read("packaging/pam.d/auth-core")
    assert Settings().pam_service == "auth-core"
    assert "pam_unix.so" in policy
    assert "auth      required" in policy
    assert "account   required" in policy


@pytest.mark.parametrize("name", ["pam_permit.so", "pam_allow.so", "nullok"])
def test_the_pam_policy_never_permits_everyone(name: str) -> None:
    """A password leg that always succeeds would grant critical to anyone."""
    modules = [
        line
        for line in read("packaging/pam.d/auth-core").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert all(name not in line for line in modules)


def test_the_user_unit_runs_the_daemon_as_the_user() -> None:
    unit = read("packaging/systemd/auth-core.service")
    assert "ExecStart=%h/.local/bin/auth-core daemon" in unit
    assert "Restart=on-failure" in unit
    assert "NoNewPrivileges=yes" in unit
    assert "PrivateTmp=no" in unit
    assert "User=root" not in unit
    assert "WantedBy=graphical-session.target" in unit


def test_the_installer_installs_exactly_what_packaging_ships() -> None:
    installer = read("scripts/install.sh")
    assert "packaging/pam.d/auth-core" in installer
    assert "packaging/systemd/auth-core.service" in installer
    assert "/etc/pam.d/auth-core" in installer
    assert "--dry-run" in installer


def test_the_readme_explains_both_installs() -> None:
    readme = read("README.md")
    assert "/etc/pam.d/auth-core" in readme
    assert "systemctl --user" in readme
    assert "auth-core status" in readme
    assert "scripts/install.sh" in readme


def test_every_repository_path_the_readme_links_to_exists() -> None:
    """A README that points at a file which is not there is a broken promise."""
    targets = re.findall(r"\]\(([^)#]+)\)", read("README.md"))
    assert targets, "the README links to nothing at all"
    for target in targets:
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        assert (ROOT / target).exists(), f"README links to missing {target}"


def test_the_makefile_has_the_house_targets() -> None:
    makefile = read("Makefile")
    assert ".DEFAULT_GOAL := help" in makefile
    for target in (
        "sync",
        "status",
        "daemon",
        "verify",
        "test",
        "cover",
        "lint",
        "check",
        "build",
        "clean",
    ):
        assert f"{target}:" in makefile, target
    assert "pytest --cov=auth_core" in makefile
    assert "ruff check ." in makefile


@pytest.mark.parametrize("name", ["CONTRACT.md", "AGENTS.md", "README.md", "Makefile", "uv.lock"])
def test_the_project_ships_its_own_truth(name: str) -> None:
    assert (ROOT / name).is_file()
    assert (ROOT / name).read_text().strip()
