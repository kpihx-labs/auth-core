"""The adapter contract and the registry that owns the adapters."""

from __future__ import annotations

import asyncio

import pytest
from fakes import ScriptedAdapter, factor_result

from auth_core.adapters.base import Adapter, Registry, probe_safely
from auth_core.errors import AdapterUnavailable
from auth_core.factors import Availability, Factor, FactorRequest


def test_adapter_is_abstract() -> None:
    with pytest.raises(TypeError):
        Adapter()  # type: ignore[abstract]


def test_registry_keeps_one_adapter_per_factor() -> None:
    registry = Registry([ScriptedAdapter(Factor.VOICE), ScriptedAdapter(Factor.PASSWORD)])
    assert len(registry) == 2
    assert registry.has(Factor.VOICE)
    assert not registry.has(Factor.FINGERPRINT)
    assert registry.factors() == (Factor.VOICE, Factor.PASSWORD)


def test_duplicate_factor_is_a_bug_at_wiring_time() -> None:
    registry = Registry([ScriptedAdapter(Factor.VOICE)])
    with pytest.raises(ValueError) as caught:
        registry.register(ScriptedAdapter(Factor.VOICE))
    assert "two adapters for voice" in str(caught.value)


def test_register_returns_the_adapter() -> None:
    registry = Registry()
    adapter = ScriptedAdapter(Factor.VOICE)
    assert registry.register(adapter) is adapter


def test_missing_adapter_is_unavailable_not_a_crash() -> None:
    with pytest.raises(AdapterUnavailable) as caught:
        Registry().get(Factor.FINGERPRINT)
    assert "no adapter registered" in caught.value.message
    assert caught.value.detail == "provider not built on this host"


def test_registry_iterates_in_registration_order() -> None:
    voice = ScriptedAdapter(Factor.VOICE)
    password = ScriptedAdapter(Factor.PASSWORD)
    registry = Registry([voice, password])
    assert list(registry) == [voice, password]


async def test_probe_all_preserves_registration_order() -> None:
    registry = Registry(
        [
            ScriptedAdapter(Factor.VOICE, detail="voice ok"),
            ScriptedAdapter(Factor.PASSWORD, detail="pam ok"),
        ]
    )
    available = await registry.probe_all()
    assert [item.factor for item in available] == [Factor.VOICE, Factor.PASSWORD]
    assert [item.detail for item in available] == ["voice ok", "pam ok"]


async def test_probe_all_of_an_empty_registry_is_empty() -> None:
    assert await Registry().probe_all() == ()


async def test_a_probe_that_raises_is_reported_unavailable() -> None:
    registry = Registry(
        [
            ScriptedAdapter(
                Factor.FINGERPRINT,
                probe_error=AdapterUnavailable("no system bus", detail="ENOENT"),
            ),
            ScriptedAdapter(Factor.VOICE, probe_error=RuntimeError("bug in the adapter")),
        ]
    )
    available = await registry.probe_all()
    assert available[0].available is False
    assert available[0].detail == "no system bus: ENOENT"
    assert available[1].available is False
    assert available[1].detail == "RuntimeError: bug in the adapter"
    assert all("elapsed_ms" in item.data for item in available)


async def test_probe_safely_returns_the_adapter_answer() -> None:
    availability = await probe_safely(ScriptedAdapter(Factor.VOICE, available=False))
    assert availability.available is False
    assert availability.detail == "fake provider ready"


def test_result_stamps_the_adapter_factor() -> None:
    adapter = ScriptedAdapter(Factor.PASSWORD)
    request = FactorRequest(factor=Factor.PASSWORD, tier="critical", username="kpihx")
    result = adapter.result(request, ok=True, reason="fine", started=0.0)
    assert result.factor is Factor.PASSWORD
    assert result.reason == "fine"
    assert result.elapsed_ms >= 0


async def test_registry_probes_concurrently() -> None:
    class Slow(ScriptedAdapter):
        async def probe(self) -> Availability:
            await asyncio.sleep(0.05)
            return await super().probe()

    started = asyncio.get_running_loop().time()
    await Registry([Slow(Factor.VOICE), Slow(Factor.PASSWORD)]).probe_all()
    elapsed = asyncio.get_running_loop().time() - started
    assert elapsed < 0.09  # sequential probes would take 0.10s


async def test_fake_scripted_adapter_records_requests() -> None:
    adapter = ScriptedAdapter(Factor.VOICE, results=[factor_result(Factor.VOICE)])
    request = FactorRequest(factor=Factor.VOICE, tier="relaxed", username=None)
    result = await adapter.verify(request)
    assert result.ok
    assert adapter.requests == [request]
