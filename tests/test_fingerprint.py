"""Fingerprint: the fprintd D-Bus surface, and the adapter that speaks it."""

from __future__ import annotations

import asyncio

import pytest
from dbus_next import MessageType
from fakes import FakeBus, FakeFingerprintTransport, FakeReply, FakeSignal, connected_bus

from auth_core.adapters import fingerprint as fingerprint_mod
from auth_core.adapters.fingerprint import (
    DEVICE_IFACE,
    FINGER_ANY,
    FPRINTD_SERVICE,
    MANAGER_IFACE,
    MANAGER_PATH,
    MATCH,
    NO_MATCH,
    FingerprintAdapter,
    FprintdTransport,
)
from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Factor, FactorRequest


def request(**overrides: object) -> FactorRequest:
    values: dict[str, object] = {
        "factor": Factor.FINGERPRINT,
        "tier": "critical",
        "username": "kpihx",
        "timeout": 5.0,
    }
    values.update(overrides)
    return FactorRequest(**values)  # type: ignore[arg-type]


# -- the wire ---------------------------------------------------------------------
async def test_connect_asks_fprintd_for_its_default_device() -> None:
    bus = connected_bus("/net/reactivated/Fprint/Device/1")
    transport = FprintdTransport(bus)
    await transport.connect()
    assert transport.device_path == "/net/reactivated/Fprint/Device/1"
    message = bus.messages[0]
    assert message.destination == FPRINTD_SERVICE
    assert message.path == MANAGER_PATH
    assert message.interface == MANAGER_IFACE
    assert message.member == "GetDefaultDevice"
    assert message.signature == ""


async def test_connect_refuses_a_manager_without_a_device() -> None:
    transport = FprintdTransport(FakeBus({"GetDefaultDevice": [FakeReply([])]}))
    with pytest.raises(AdapterUnavailable) as caught:
        await transport.connect()
    assert "no default device" in caught.value.message


async def test_connect_without_dbus_next_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fingerprint_mod, "DBUS_AVAILABLE", False)
    with pytest.raises(AdapterUnavailable) as caught:
        await FprintdTransport().connect()
    assert "dbus-next is not installed" in caught.value.message


async def test_a_call_without_dbus_next_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    transport = FprintdTransport(FakeBus())
    transport.device_path = "/net/reactivated/Fprint/Device/0"
    monkeypatch.setattr(fingerprint_mod, "DBUS_AVAILABLE", False)
    with pytest.raises(AdapterUnavailable):
        await transport.claim("kpihx")


async def test_watching_without_dbus_next_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = FprintdTransport(FakeBus())
    transport.device_path = "/net/reactivated/Fprint/Device/0"
    monkeypatch.setattr(fingerprint_mod, "DBUS_AVAILABLE", False)
    with pytest.raises(AdapterUnavailable):
        await transport._watch()


async def test_connect_reports_an_unreachable_bus(monkeypatch: pytest.MonkeyPatch) -> None:
    class DeadBus:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def connect(self) -> None:
            raise OSError("no /run/dbus/system_bus_socket")

    monkeypatch.setattr(fingerprint_mod, "MessageBus", DeadBus)
    with pytest.raises(AdapterUnavailable) as caught:
        await FprintdTransport().connect()
    assert caught.value.message == "cannot reach the system bus"
    assert "system_bus_socket" in (caught.value.detail or "")


async def test_connect_reports_a_bus_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    class SlowBus:
        def __init__(self, **_kwargs: object) -> None:
            pass

        async def connect(self) -> None:
            raise TimeoutError("too slow")

    monkeypatch.setattr(fingerprint_mod, "MessageBus", SlowBus)
    with pytest.raises(AdapterUnavailable):
        await FprintdTransport().connect()


def test_bus_property_refuses_to_be_used_before_connect() -> None:
    with pytest.raises(AdapterUnavailable) as caught:
        FprintdTransport().bus  # noqa: B018 - property access is the point
    assert "not connected" in caught.value.message


async def test_list_enrolled_sends_the_username() -> None:
    bus = connected_bus(replies={"ListEnrolledFingers": [FakeReply([["right-index-finger"]])]})
    transport = FprintdTransport(bus)
    await transport.connect()
    prints = await transport.list_enrolled("kpihx")
    assert prints == ["right-index-finger"]
    message = bus.messages[-1]
    assert message.member == "ListEnrolledFingers"
    assert message.signature == "s"
    assert message.body == ["kpihx"]
    assert message.interface == DEVICE_IFACE
    assert message.path == "/net/reactivated/Fprint/Device/0"


async def test_list_enrolled_of_nothing_is_empty() -> None:
    bus = connected_bus()
    transport = FprintdTransport(bus)
    await transport.connect()
    assert await transport.list_enrolled("kpihx") == []


async def test_claim_and_release_are_symmetric() -> None:
    bus = connected_bus()
    transport = FprintdTransport(bus)
    await transport.connect()
    await transport.claim("kpihx")
    await transport.release()
    assert bus.members()[-2:] == ["Claim", "Release"]
    claim = bus.messages[-2]
    assert claim.body == ["kpihx"]
    assert claim.signature == "s"
    assert bus.messages[-1].signature == ""


@pytest.mark.parametrize(
    ("error", "expected", "detail"),
    [
        ("org.freedesktop.DBus.Error.ServiceUnknown", AdapterUnavailable, None),
        ("org.freedesktop.DBus.Error.NameHasNoOwner", AdapterUnavailable, None),
        ("org.freedesktop.DBus.Error.Disconnected", AdapterUnavailable, None),
        ("org.freedesktop.DBus.Error.NoReply", AdapterFailure, None),
        ("org.freedesktop.DBus.Error.Timeout", AdapterFailure, None),
        ("net.reactivated.Fprint.Error.PermissionDenied", AdapterFailure, "PermissionDenied"),
    ],
)
async def test_dbus_errors_are_classified(
    error: str, expected: type[Exception], detail: str | None
) -> None:
    reply = FakeReply(["you may not"], error_name=error)
    transport = FprintdTransport(connected_bus(replies={"Claim": [reply]}))
    await transport.connect()
    with pytest.raises(expected) as caught:
        await transport.claim("kpihx")
    assert getattr(caught.value, "detail", "") is not None
    if detail:
        assert detail in str(caught.value.detail)


async def test_an_error_message_without_a_name_is_a_failure() -> None:
    reply = FakeReply([], message_type=MessageType.ERROR)
    transport = FprintdTransport(connected_bus(replies={"Release": [reply]}))
    await transport.connect()
    with pytest.raises(AdapterFailure) as caught:
        await transport.release()
    assert "Error.Failed" in (caught.value.detail or "")


async def test_a_silent_call_times_out() -> None:
    transport = FprintdTransport(connected_bus(replies={"Claim": [TimeoutError("tick")]}))
    await transport.connect()
    with pytest.raises(AdapterFailure) as caught:
        await transport.claim("kpihx")
    assert "did not answer Claim" in caught.value.message


async def test_a_dropped_bus_is_unavailable() -> None:
    transport = FprintdTransport(connected_bus(replies={"Claim": [ConnectionError("gone")]}))
    await transport.connect()
    with pytest.raises(AdapterUnavailable) as caught:
        await transport.claim("kpihx")
    assert "dropped the call" in caught.value.message


async def test_using_the_device_before_connect_is_a_failure() -> None:
    with pytest.raises(AdapterFailure) as caught:
        await FprintdTransport(FakeBus()).claim("kpihx")
    assert caught.value.message == "no fingerprint device selected"


async def test_verify_waits_for_the_match_signal() -> None:
    bus = connected_bus(
        replies={"VerifyStart": [FakeReply()], "VerifyStop": [FakeReply()]},
        signals={"VerifyStart": [FakeSignal(MATCH)]},
    )
    transport = FprintdTransport(bus)
    await transport.connect()
    assert await transport.verify(1.0) == MATCH
    assert "VerifyStart" in bus.messages[-2].member
    start = bus.messages[-2]
    assert start.body == [FINGER_ANY]
    assert bus.messages[-1].member == "VerifyStop"
    assert transport._signal_handler is None


async def test_verify_ignores_a_retry_then_accepts_the_final_result() -> None:
    bus = connected_bus(
        replies={"VerifyStart": [FakeReply()], "VerifyStop": [FakeReply()]},
        signals={
            "VerifyStart": [
                FakeSignal("verify-retry-scan", done=False),
                FakeSignal("verify-swipe-too-short", done=False),
                FakeSignal(NO_MATCH, done=True),
            ]
        },
    )
    transport = FprintdTransport(bus)
    await transport.connect()
    assert await transport.verify(1.0) == NO_MATCH


async def test_verify_times_out_without_a_signal() -> None:
    bus = connected_bus(
        replies={"VerifyStart": [FakeReply()], "VerifyStop": [FakeReply()]},
    )
    transport = FprintdTransport(bus)
    await transport.connect()
    with pytest.raises(AdapterFailure) as caught:
        await transport.verify(0.01)
    assert "no finger presented" in caught.value.message


async def test_verify_ignores_unrelated_signals() -> None:
    bus = connected_bus(
        replies={"VerifyStart": [FakeReply()], "VerifyStop": [FakeReply()]},
        signals={"VerifyStart": [FakeSignal("verify-match", member="NameOwnerChanged")]},
    )
    transport = FprintdTransport(bus)
    await transport.connect()
    with pytest.raises(AdapterFailure):
        await transport.verify(0.01)


async def test_verify_ignores_signals_from_another_device() -> None:
    bus = connected_bus(
        replies={"VerifyStart": [FakeReply()], "VerifyStop": [FakeReply()]},
        signals={"VerifyStart": [FakeSignal("verify-match", path="/other/device")]},
    )
    transport = FprintdTransport(bus)
    await transport.connect()
    with pytest.raises(AdapterFailure):
        await transport.verify(0.01)


async def test_verify_still_returns_its_result_when_verify_stop_fails() -> None:
    bus = connected_bus(
        replies={"VerifyStart": [FakeReply()], "VerifyStop": [AdapterFailure("device gone")]},
        signals={"VerifyStart": [FakeSignal(MATCH)]},
    )
    transport = FprintdTransport(bus)
    await transport.connect()
    assert await transport.verify(1.0) == MATCH
    assert transport._signal_handler is None


async def test_disconnect_removes_the_handler_and_the_bus_it_owns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bus = connected_bus()
    bus.add_message_handler(lambda message: False)

    class FakeMessageBus:
        def __init__(self, **_kwargs: object) -> None:
            self.inner = bus

        async def connect(self) -> FakeBus:
            return self.inner

    monkeypatch.setattr(fingerprint_mod, "MessageBus", FakeMessageBus)
    transport = FprintdTransport()
    await transport.connect()
    transport._signal_handler = bus.handlers[0]
    await transport.disconnect()
    assert bus.disconnected is True
    assert bus.handlers == []
    assert transport._bus is None
    assert transport.device_path is None


async def test_disconnect_leaves_an_injected_bus_open() -> None:
    bus = connected_bus()
    transport = FprintdTransport(bus)
    await transport.connect()
    await transport.disconnect()
    assert bus.disconnected is False
    assert transport._bus is None


async def test_an_injected_bus_is_reused_after_a_disconnect() -> None:
    """Dropping the reference must not make the next connect dial the system bus."""
    bus = connected_bus()
    transport = FprintdTransport(bus)
    await transport.connect()
    await transport.disconnect()
    with pytest.raises(AdapterUnavailable):
        _ = transport.bus
    await transport.connect()
    assert transport.bus is bus
    assert transport.device_path == "/net/reactivated/Fprint/Device/0"


# -- the adapter ------------------------------------------------------------------
async def test_probe_reports_a_ready_reader() -> None:
    transport = FakeFingerprintTransport(enrolled=["right-index-finger", "left-thumb"])
    adapter = FingerprintAdapter(transport, owner="kpihx")
    availability = await adapter.probe()
    assert availability.available is True
    assert availability.detail == "reader present"
    assert availability.data["enrolled"] == 2
    assert availability.data["username"] == "kpihx"
    assert transport.calls == ["connect", "list_enrolled", "disconnect"]


async def test_probe_says_when_nothing_is_enrolled() -> None:
    adapter = FingerprintAdapter(FakeFingerprintTransport(enrolled=[]), owner="kpihx")
    availability = await adapter.probe()
    assert availability.available is True
    assert "no finger enrolled" in availability.detail
    assert availability.data["enrolled"] == 0


async def test_probe_without_an_owner_does_not_list_fingers() -> None:
    transport = FakeFingerprintTransport()
    adapter = FingerprintAdapter(transport, owner=None)
    availability = await adapter.probe()
    assert availability.available is True
    assert transport.calls == ["connect", "disconnect"]
    assert "no finger enrolled" in availability.detail


async def test_probe_is_unavailable_when_the_bus_is_absent() -> None:
    adapter = FingerprintAdapter(
        FakeFingerprintTransport(connect_error=AdapterUnavailable("no bus", detail="ENOENT")),
        owner="kpihx",
    )
    availability = await adapter.probe()
    assert availability.available is False
    assert availability.detail == "ENOENT"


async def test_probe_is_unavailable_when_fprintd_errors() -> None:
    adapter = FingerprintAdapter(
        FakeFingerprintTransport(list_error=AdapterFailure("fprintd refused", detail="denied")),
        owner="kpihx",
    )
    availability = await adapter.probe()
    assert availability.available is False
    assert availability.detail == "denied"
    assert "elapsed_ms" in availability.data


async def test_verify_grants_on_a_match() -> None:
    transport = FakeFingerprintTransport(outcome=MATCH)
    result = await FingerprintAdapter(transport).verify(request())
    assert result.ok is True
    assert result.reason == "fingerprint matched"
    assert result.evidence["result"] == MATCH
    assert transport.calls == [
        "connect",
        "list_enrolled",
        "claim",
        "verify",
        "release",
        "disconnect",
    ]
    assert transport.usernames == ["kpihx", "kpihx"]


async def test_verify_needs_a_username() -> None:
    transport = FakeFingerprintTransport()
    result = await FingerprintAdapter(transport).verify(request(username=None))
    assert result.ok is False
    assert "no username" in result.reason
    assert transport.calls == []


async def test_verify_refuses_when_nothing_is_enrolled() -> None:
    transport = FakeFingerprintTransport(enrolled=[])
    result = await FingerprintAdapter(transport).verify(request())
    assert result.ok is False
    assert "no fingerprint enrolled" in result.reason
    assert "claim" not in transport.calls
    assert transport.calls[-1] == "disconnect"


async def test_verify_refuses_a_non_matching_finger() -> None:
    result = await FingerprintAdapter(FakeFingerprintTransport(outcome=NO_MATCH)).verify(request())
    assert result.ok is False
    assert result.reason == "fingerprint did not match"


async def test_verify_refuses_an_unenrolled_finger() -> None:
    transport = FakeFingerprintTransport(outcome="verify-finger-not-found")
    result = await FingerprintAdapter(transport).verify(request())
    assert result.ok is False
    assert result.reason == "that finger is not enrolled"


@pytest.mark.parametrize(
    "outcome",
    ["verify-disconnected", "verify-unknown-error", "verify-retry-scan", "verify-swipe-too-short"],
)
async def test_verify_raises_on_a_broken_exchange(outcome: str) -> None:
    adapter = FingerprintAdapter(FakeFingerprintTransport(outcome=outcome))
    with pytest.raises(AdapterFailure) as caught:
        await adapter.verify(request())
    assert outcome in str(caught.value.detail)


async def test_verify_raises_on_an_unknown_result() -> None:
    adapter = FingerprintAdapter(FakeFingerprintTransport(outcome="verify-what"))
    with pytest.raises(AdapterFailure) as caught:
        await adapter.verify(request())
    assert caught.value.message == "unexpected fingerprint result"


async def test_verify_releases_the_device_when_the_scan_breaks() -> None:
    transport = FakeFingerprintTransport(verify_error=AdapterFailure("sensor unplugged"))
    with pytest.raises(AdapterFailure):
        await FingerprintAdapter(transport).verify(request())
    assert "release" in transport.calls
    assert transport.calls[-1] == "disconnect"


async def test_verify_survives_a_failing_release() -> None:
    transport = FakeFingerprintTransport(release_error=AdapterFailure("already released"))
    result = await FingerprintAdapter(transport).verify(request())
    assert result.ok is True
    assert transport.calls[-1] == "disconnect"


async def test_verify_survives_a_failing_disconnect() -> None:
    transport = FakeFingerprintTransport()
    transport.disconnect = _failing_disconnect  # type: ignore[method-assign]
    result = await FingerprintAdapter(transport).verify(request())
    assert result.ok is True


async def test_verify_translates_a_timeout_into_a_fault() -> None:
    transport = FakeFingerprintTransport(verify_error=TimeoutError("late"))

    async def slow(_timeout: float) -> str:
        await asyncio.sleep(0)
        raise TimeoutError("late")

    transport.verify = slow  # type: ignore[method-assign]
    with pytest.raises(AdapterFailure) as caught:
        await FingerprintAdapter(transport).verify(request())
    assert "timed out" in caught.value.message


async def test_verify_uses_the_request_timeout() -> None:
    transport = FakeFingerprintTransport()
    await FingerprintAdapter(transport).verify(request(timeout=7.5))
    assert transport.timeout == 7.5


async def test_verify_falls_back_to_the_adapter_timeout() -> None:
    transport = FakeFingerprintTransport()
    await FingerprintAdapter(transport, timeout=3.0).verify(request(timeout=0.0))
    assert transport.timeout == 3.0


async def _failing_disconnect() -> None:
    raise AdapterFailure("already gone")
