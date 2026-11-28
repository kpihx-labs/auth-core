"""Opt-in checks against the real host: ``uv run pytest -m live``.

They never authenticate anything and never enrol a finger: they only ask each
provider whether it is reachable, which is exactly what ``auth-core status`` does.
Run them on the machine that owns the hardware; the default suite skips them.
"""

from __future__ import annotations

import pytest

from auth_core.adapters import build_registry
from auth_core.config import Settings

pytestmark = pytest.mark.live


async def test_the_real_providers_are_all_probed_without_raising() -> None:
    settings = Settings.from_env()
    registry = build_registry(settings)
    assert len(registry) == 3
    available = await registry.probe_all()
    assert [item.factor for item in available] == [
        "fingerprint",
        "voice",
        "password",
    ]
    for item in available:
        assert item.detail, f"{item.factor} must explain itself"


async def test_the_real_policy_engine_still_describes_three_tiers() -> None:
    from auth_core.tiers import describe_policies

    described = describe_policies()
    assert [item["tier"] for item in described] == ["relaxed", "standard", "critical"]
    for policy in described:
        assert policy["alternatives"]
