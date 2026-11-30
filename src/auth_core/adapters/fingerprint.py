"""Fingerprint, through ``fprintd`` on the system bus.

``fprintd`` is the only owner of the reader (the Goodix sensor included): this
adapter claims the device for the duration of one verification, asks it to verify
any enrolled finger, and gives it back. It never touches ``/dev``, never enrols,
never stores a template.

The wire is the fprintd D-Bus API, spoken with raw messages rather than generated
proxies: the surface is four methods and one signal, and a raw message is what a
test can assert on exactly.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Protocol

from auth_core import thresholds
from auth_core.adapters.base import Adapter
from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult

# fprintd's public surface (net.reactivated.Fprint).
FPRINTD_SERVICE = "net.reactivated.Fprint"
MANAGER_PATH = "/net/reactivated/Fprint/Manager"
MANAGER_IFACE = "net.reactivated.Fprint.Manager"
DEVICE_IFACE = "net.reactivated.Fprint.Device"
FINGER_ANY = "any"

# VerifyStatus results, as fprintd spells them.
MATCH = "verify-match"
NO_MATCH = "verify-no-match"
RETRY_SCAN = "verify-retry-scan"
SWIPE_TOO_SHORT = "verify-swipe-too-short"
DISCONNECTED = "verify-disconnected"
UNKNOWN_ERROR = "verify-unknown-error"
FINGER_NOT_FOUND = "verify-finger-not-found"
RETRY_RESULTS = frozenset({RETRY_SCAN, SWIPE_TOO_SHORT})

# Error names that mean "the service is not there", not "the finger is wrong".
ABSENT_ERRORS = frozenset(
    {
        "org.freedesktop.DBus.Error.ServiceUnknown",
        "org.freedesktop.DBus.Error.NameHasNoOwner",
        "org.freedesktop.DBus.Error.Disconnected",
    }
)
TIMEOUT_ERRORS = frozenset(
    {"org.freedesktop.DBus.Error.NoReply", "org.freedesktop.DBus.Error.Timeout"}
)

try:  # pragma: no cover - exercised only when dbus-next is importable
    from dbus_next import BusType, Message, MessageType
    from dbus_next.aio import MessageBus

    DBUS_AVAILABLE = True
except Exception:  # pragma: no cover - a host without dbus-next still lists factors
    BusType = Message = MessageType = MessageBus = None  # type: ignore[assignment]
    DBUS_AVAILABLE = False


class FingerprintTransport(Protocol):
    """The four calls and the one signal this adapter is allowed to use."""

    async def connect(self) -> None: ...

    async def disconnect(self) -> None: ...

    async def list_enrolled(self, username: str) -> list[str]: ...

    async def claim(self, username: str) -> None: ...

    async def release(self) -> None: ...

    async def verify(self, timeout_s: float) -> str: ...


def _error_name(reply: Any) -> str | None:
    name = getattr(reply, "error_name", None)
    if name:
        return str(name)
    if MessageType is not None and getattr(reply, "message_type", None) == MessageType.ERROR:
        return "org.freedesktop.DBus.Error.Failed"
    return None


def _error_text(reply: Any) -> str:
    body = getattr(reply, "body", None) or []
    return str(body[0]) if body else ""


class FprintdTransport:
    """Raw D-Bus messages to fprintd. No proxy objects, no introspection XML."""

    def __init__(
        self,
        bus: Any | None = None,
        *,
        timeout: float = thresholds.FINGERPRINT_TIMEOUT_S,
        service: str = FPRINTD_SERVICE,
    ) -> None:
        self._bus = bus
        # The caller's bus, kept aside: ``disconnect`` drops our reference but
        # never closes a connection this transport did not open.
        self._injected_bus = bus
        self._owns_bus = bus is None
        self.timeout = timeout
        self.service = service
        self.device_path: str | None = None
        self._signal_handler: Any | None = None

    @property
    def bus(self) -> Any:
        if self._bus is None:
            raise AdapterUnavailable("not connected to the system bus")
        return self._bus

    async def connect(self) -> None:
        if self._bus is None:
            if self._injected_bus is not None:
                self._bus = self._injected_bus
            else:
                if not DBUS_AVAILABLE:
                    raise AdapterUnavailable(
                        "dbus-next is not installed", detail="install the dbus-next dependency"
                    )
                try:
                    bus = await asyncio.wait_for(
                        MessageBus(bus_type=BusType.SYSTEM).connect(),
                        timeout=thresholds.PROBE_TIMEOUT_S,
                    )
                except (OSError, TimeoutError) as exc:
                    raise AdapterUnavailable(
                        "cannot reach the system bus", detail=str(exc)
                    ) from exc
                self._bus = bus
        reply = await self._call(
            MANAGER_PATH, MANAGER_IFACE, "GetDefaultDevice", signature="", body=[]
        )
        path = reply.body[0] if getattr(reply, "body", None) else None
        if not isinstance(path, str) or not path:
            raise AdapterUnavailable("fprintd has no default device")
        self.device_path = path

    async def disconnect(self) -> None:
        if self._signal_handler is not None and self._bus is not None:
            try:
                self._bus.remove_message_handler(self._signal_handler)
            except Exception:  # pragma: no cover - already gone
                pass
            self._signal_handler = None
        if self._owns_bus and self._bus is not None:
            try:
                self._bus.disconnect()
            except Exception:  # pragma: no cover - already gone
                pass
        # An injected bus is the caller's: never close it, but stop using it.
        self._bus = None
        self.device_path = None

    async def _call(
        self,
        path: str,
        interface: str,
        member: str,
        signature: str = "",
        body: list[Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> Any:
        if not DBUS_AVAILABLE:
            raise AdapterUnavailable("dbus-next is not installed")
        message = Message(
            destination=self.service,
            path=path,
            interface=interface,
            member=member,
            signature=signature,
            body=body or [],
        )
        try:
            reply = await asyncio.wait_for(
                self.bus.call(message), timeout=timeout_s or self.timeout
            )
        except TimeoutError as exc:
            raise AdapterFailure(f"fprintd did not answer {member}", detail="timeout") from exc
        except OSError as exc:
            raise AdapterUnavailable("the system bus dropped the call", detail=str(exc)) from exc
        error = _error_name(reply)
        if error is not None:
            if error in ABSENT_ERRORS:
                raise AdapterUnavailable("fprintd is not running", detail=error)
            if error in TIMEOUT_ERRORS:
                raise AdapterFailure(f"fprintd timed out on {member}", detail=error)
            raise AdapterFailure(
                f"fprintd refused {member}", detail=f"{error}: {_error_text(reply)}"
            )
        return reply

    def _device(self) -> str:
        if not self.device_path:
            raise AdapterFailure("no fingerprint device selected")
        return self.device_path

    async def list_enrolled(self, username: str) -> list[str]:
        reply = await self._call(
            self._device(), DEVICE_IFACE, "ListEnrolledFingers", signature="s", body=[username]
        )
        prints = reply.body[0] if getattr(reply, "body", None) else []
        return [str(item) for item in prints or []]

    async def claim(self, username: str) -> None:
        await self._call(self._device(), DEVICE_IFACE, "Claim", signature="s", body=[username])

    async def release(self) -> None:
        await self._call(self._device(), DEVICE_IFACE, "Release")

    async def verify(self, timeout_s: float) -> str:
        """Start a verification and wait for the signal that ends it."""
        await self._watch()
        try:
            await self._call(
                self._device(), DEVICE_IFACE, "VerifyStart", signature="s", body=[FINGER_ANY]
            )
            return await self._wait_result(timeout_s)
        finally:
            try:
                await self._call(self._device(), DEVICE_IFACE, "VerifyStop")
            except AdapterFailure, AdapterUnavailable:
                pass  # the device is going back either way; Claim/Release is the guard
            if self._signal_handler is not None and self._bus is not None:
                try:
                    self._bus.remove_message_handler(self._signal_handler)
                except Exception:  # pragma: no cover
                    pass
                self._signal_handler = None

    async def _watch(self) -> None:
        if not DBUS_AVAILABLE:
            raise AdapterUnavailable("dbus-next is not installed")
        loop = asyncio.get_running_loop()
        self._result_future: asyncio.Future[str] = loop.create_future()
        device = self._device()

        def handler(message: Any) -> bool:
            if (
                getattr(message, "message_type", None) != MessageType.SIGNAL
                or getattr(message, "interface", None) != DEVICE_IFACE
                or getattr(message, "member", None) != "VerifyStatus"
            ):
                return False
            if getattr(message, "path", None) not in (None, device):
                return False
            body = list(getattr(message, "body", None) or [])
            result = str(body[0]) if body else ""
            done = bool(body[1]) if len(body) > 1 else True
            if not self._result_future.done() and (done or result not in RETRY_RESULTS):
                self._result_future.set_result(result)
            return True

        self._signal_handler = handler
        self.bus.add_message_handler(handler)

    async def _wait_result(self, timeout_s: float) -> str:
        try:
            return await asyncio.wait_for(self._result_future, timeout=timeout_s)
        except TimeoutError as exc:
            raise AdapterFailure(
                "no finger presented before the timeout", detail=f"{timeout_s:.0f}s"
            ) from exc


class FingerprintAdapter(Adapter):
    """The ``fingerprint`` leg."""

    factor = Factor.FINGERPRINT

    def __init__(
        self,
        transport: FingerprintTransport | None = None,
        *,
        owner: str | None = None,
        timeout: float = thresholds.FINGERPRINT_TIMEOUT_S,
    ) -> None:
        self.transport = transport or FprintdTransport()
        self.owner = owner
        self.timeout = timeout

    async def probe(self) -> Availability:
        started = time.monotonic()
        username = self.owner or ""
        try:
            await self.transport.connect()
        except (AdapterUnavailable, AdapterFailure) as exc:
            return Availability(
                factor=self.factor, available=False, detail=exc.detail or exc.message
            )
        try:
            prints = await self.transport.list_enrolled(username) if username else []
        except (AdapterUnavailable, AdapterFailure) as exc:
            return Availability(
                factor=self.factor,
                available=False,
                detail=exc.detail or exc.message,
                data={"elapsed_ms": int((time.monotonic() - started) * 1000)},
            )
        finally:
            await self._disconnect_quietly()
        return Availability(
            factor=self.factor,
            available=True,
            detail="reader present" + ("" if prints else "; no finger enrolled for this user"),
            data={
                "enrolled": len(prints),
                "prints": prints,
                "username": username,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            },
        )

    async def verify(self, request: FactorRequest) -> FactorResult:
        started = time.monotonic()
        username = request.username or self.owner or ""
        if not username:
            return self.result(
                request, ok=False, reason="no username to verify a finger for", started=started
            )
        limit = request.timeout or self.timeout
        claimed = False
        try:
            await self.transport.connect()
            enrolled = await self.transport.list_enrolled(username)
            if not enrolled:
                return self.result(
                    request,
                    ok=False,
                    reason=f"no fingerprint enrolled for {username!r}",
                    started=started,
                    evidence={"username": username, "enrolled": 0},
                )
            await self.transport.claim(username)
            claimed = True
            outcome = await self.transport.verify(limit)
        except TimeoutError as exc:
            raise AdapterFailure("fingerprint verification timed out", detail=str(exc)) from exc
        finally:
            if claimed:
                await self._release_quietly()
            await self._disconnect_quietly()

        evidence = {"username": username, "result": outcome, "enrolled": len(enrolled)}
        if outcome == MATCH:
            return self.result(
                request, ok=True, reason="fingerprint matched", started=started, evidence=evidence
            )
        if outcome == NO_MATCH:
            return self.result(
                request,
                ok=False,
                reason="fingerprint did not match",
                started=started,
                evidence=evidence,
            )
        if outcome == FINGER_NOT_FOUND:
            return self.result(
                request,
                ok=False,
                reason="that finger is not enrolled",
                started=started,
                evidence=evidence,
            )
        if outcome in (DISCONNECTED, UNKNOWN_ERROR) or outcome in RETRY_RESULTS:
            raise AdapterFailure("the fingerprint exchange failed", detail=outcome)
        raise AdapterFailure("unexpected fingerprint result", detail=outcome)

    async def _release_quietly(self) -> None:
        try:
            await self.transport.release()
        except AdapterFailure, AdapterUnavailable:
            pass

    async def _disconnect_quietly(self) -> None:
        try:
            await self.transport.disconnect()
        except AdapterFailure, AdapterUnavailable:
            pass
