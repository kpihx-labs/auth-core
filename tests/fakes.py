"""Fakes for every wire auth-core speaks, shared by the test modules.

Nothing here touches the host: no system bus, no libpam, no microphone, no wall
clock. Each fake records what it was asked so a test can assert on the exchange
rather than on a side effect.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable, Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from auth_core.adapters.base import Adapter
from auth_core.adapters.pam import PamResult
from auth_core.adapters.voice import VoiceReading
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult


class FakeClock:
    """A wall clock the test moves by hand."""

    def __init__(self, now: float = 1_800_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now

    def sleep(self) -> Callable[[float], Any]:
        """An ``asyncio.sleep`` replacement that advances this clock instead."""

        async def _sleep(seconds: float) -> None:
            self.advance(seconds)

        return _sleep


class ScriptedAdapter(Adapter):
    """An adapter whose answers, and failures, the test dictates."""

    def __init__(
        self,
        factor: Factor,
        *,
        results: Iterable[FactorResult | BaseException | Callable[[FactorRequest], Any]] = (),
        available: bool = True,
        detail: str = "fake provider ready",
        probe_error: BaseException | None = None,
    ) -> None:
        self.factor = factor
        self.results = list(results)
        self.available = available
        self.detail = detail
        self.probe_error = probe_error
        self.requests: list[FactorRequest] = []
        self.probe_calls = 0

    async def probe(self) -> Availability:
        self.probe_calls += 1
        if self.probe_error is not None:
            raise self.probe_error
        return Availability(factor=self.factor, available=self.available, detail=self.detail)

    async def verify(self, request: FactorRequest) -> FactorResult:
        self.requests.append(request)
        item = self.results.pop(0) if self.results else True
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(request)
        if item is True:
            return self.result(request, ok=True, reason="scripted grant", started=0.0)
        if item is False:
            return self.result(request, ok=False, reason="scripted refusal", started=0.0)
        return item


def factor_result(
    factor: Factor = Factor.VOICE,
    *,
    ok: bool = True,
    reason: str = "ok",
    evidence: dict[str, Any] | None = None,
) -> FactorResult:
    return FactorResult(
        factor=factor, ok=ok, reason=reason, evidence=dict(evidence or {}), elapsed_ms=1
    )


# -- fingerprint -----------------------------------------------------------------
class FakeFingerprintTransport:
    """The four calls and one signal of fprintd, without a bus."""

    def __init__(
        self,
        *,
        enrolled: Iterable[str] = ("right-index-finger",),
        outcome: str = "verify-match",
        connect_error: BaseException | None = None,
        list_error: BaseException | None = None,
        claim_error: BaseException | None = None,
        verify_error: BaseException | None = None,
        release_error: BaseException | None = None,
    ) -> None:
        self.enrolled = list(enrolled)
        self.outcome = outcome
        self.connect_error = connect_error
        self.list_error = list_error
        self.claim_error = claim_error
        self.verify_error = verify_error
        self.release_error = release_error
        self.calls: list[str] = []
        self.usernames: list[str] = []
        self.connected = False

    async def connect(self) -> None:
        self.calls.append("connect")
        if self.connect_error is not None:
            raise self.connect_error
        self.connected = True

    async def disconnect(self) -> None:
        self.calls.append("disconnect")
        self.connected = False

    async def list_enrolled(self, username: str) -> list[str]:
        self.calls.append("list_enrolled")
        self.usernames.append(username)
        if self.list_error is not None:
            raise self.list_error
        return list(self.enrolled)

    async def claim(self, username: str) -> None:
        self.calls.append("claim")
        self.usernames.append(username)
        if self.claim_error is not None:
            raise self.claim_error

    async def release(self) -> None:
        self.calls.append("release")
        if self.release_error is not None:
            raise self.release_error

    async def verify(self, timeout_s: float) -> str:
        self.calls.append("verify")
        self.timeout = timeout_s
        if self.verify_error is not None:
            raise self.verify_error
        return self.outcome


# -- fprintd D-Bus ---------------------------------------------------------------
class FakeReply:
    """The shape of a ``dbus_next.Message`` reply, as the transport reads it."""

    def __init__(
        self,
        body: Iterable[Any] = (),
        *,
        error_name: str | None = None,
        message_type: Any = None,
    ) -> None:
        self.body = list(body)
        self.error_name = error_name
        self.message_type = message_type


class FakeSignal:
    """A ``VerifyStatus`` signal: the second body field is "verification ended"."""

    def __init__(
        self,
        result: str = "verify-match",
        done: bool = True,
        *,
        member: str = "VerifyStatus",
        interface: str = "net.reactivated.Fprint.Device",
        path: str | None = None,
    ) -> None:
        from dbus_next import MessageType

        self.message_type = MessageType.SIGNAL
        self.interface = interface
        self.member = member
        self.path = path
        self.body = [result, done]


class FakeBus:
    """A system bus that answers from a script and records every message."""

    def __init__(
        self,
        replies: dict[str, Iterable[Any]] | None = None,
        *,
        signals: dict[str, Iterable[FakeSignal]] | None = None,
    ) -> None:
        self.replies = {member: list(items) for member, items in (replies or {}).items()}
        self.signals = {member: list(items) for member, items in (signals or {}).items()}
        self.messages: list[Any] = []
        self.handlers: list[Callable[[Any], bool]] = []
        self.disconnected = False

    def add_message_handler(self, handler: Callable[[Any], bool]) -> None:
        self.handlers.append(handler)

    def remove_message_handler(self, handler: Callable[[Any], bool]) -> None:
        if handler in self.handlers:
            self.handlers.remove(handler)

    def disconnect(self) -> None:
        self.disconnected = True

    def emit(self, signal: FakeSignal) -> list[bool]:
        return [handler(signal) for handler in list(self.handlers)]

    def _next(self, member: str) -> Any:
        script = self.replies.get(member)
        if not script:
            return FakeReply()
        item = script.pop(0) if len(script) > 1 else script[0]
        if isinstance(item, BaseException):
            raise item
        return item

    async def call(self, message: Any) -> FakeReply:
        self.messages.append(message)
        reply = self._next(message.member)
        for signal in self.signals.pop(message.member, []):
            self.emit(signal)
        return reply

    def members(self) -> list[str]:
        return [message.member for message in self.messages]


def connected_bus(device_path: str = "/net/reactivated/Fprint/Device/0", **kwargs: Any) -> FakeBus:
    """A bus that already knows the answer to ``GetDefaultDevice``."""
    replies: dict[str, Iterable[Any]] = {"GetDefaultDevice": [FakeReply([device_path])]}
    replies.update(kwargs.pop("replies", {}))
    return FakeBus(replies, **kwargs)


# -- PAM -------------------------------------------------------------------------
class FakeAuthenticator:
    """``PamAuthenticator`` with a scripted verdict, recording every password."""

    def __init__(
        self,
        *,
        code: int = 0,
        probe_result: tuple[bool, str] = (True, "libpam loaded"),
        probe_error: BaseException | None = None,
        auth_error: BaseException | None = None,
        detail: str | None = None,
    ) -> None:
        self.code = code
        self.probe_result = probe_result
        self.probe_error = probe_error
        self.auth_error = auth_error
        self.detail = detail
        self.attempts: list[tuple[str, str]] = []
        self.probes = 0

    def probe(self) -> tuple[bool, str]:
        self.probes += 1
        if self.probe_error is not None:
            raise self.probe_error
        return self.probe_result

    def authenticate(self, username: str, secret: str) -> PamResult:
        self.attempts.append((username, secret))
        if self.auth_error is not None:
            raise self.auth_error
        return PamResult(code=self.code, prompts=("Password: ",), detail=self.detail)


# -- voice -----------------------------------------------------------------------
class FakeVoxSource:
    """A ``VoxSource`` that replays scripted readings, one per call."""

    name = "fake"

    def __init__(
        self,
        *,
        name: str = "fake",
        presence: Iterable[VoiceReading | None | BaseException] = (),
        transcripts: Iterable[Iterable[VoiceReading] | BaseException] = (),
        probe_result: tuple[bool, str, dict[str, Any]] = (True, "fake voice core", {}),
        probe_error: BaseException | None = None,
        repeat_last: bool = False,
    ) -> None:
        self.name = name
        self.presence_script = list(presence)
        self.transcript_script = list(transcripts)
        self.probe_result = probe_result
        self.probe_error = probe_error
        self.repeat_last = repeat_last
        self.presence_calls = 0
        self.transcript_calls: list[float | None] = []

    async def probe(self) -> tuple[bool, str, dict[str, Any]]:
        if self.probe_error is not None:
            raise self.probe_error
        return self.probe_result

    async def presence(self) -> VoiceReading | None:
        self.presence_calls += 1
        if not self.presence_script:
            return None
        if len(self.presence_script) == 1 and self.repeat_last:
            item = self.presence_script[0]
        else:
            item = self.presence_script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    async def transcripts(self, since: float | None = None) -> list[VoiceReading]:
        self.transcript_calls.append(since)
        if not self.transcript_script:
            return []
        item = self.transcript_script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return list(item)


def reading(
    *,
    kind: str = "known",
    identity: str | None = "kpihx",
    trust: float = 0.95,
    source: str | None = "person",
    scene: str | None = "room",
    text: str = "",
    timestamp: float | None = 1_800_000_000.0,
    speaker: str | None = "v1",
    raw: dict[str, Any] | None = None,
) -> VoiceReading:
    return VoiceReading(
        kind=kind,
        identity=identity,
        trust=trust,
        source=source,
        scene=scene,
        text=text,
        timestamp=timestamp,
        speaker=speaker,
        raw=dict(raw or {}),
    )


def transcript(
    text: str, *, timestamp: float = 1_800_000_000.0, speaker: str = "kpihx"
) -> VoiceReading:
    return reading(kind="text", identity=None, text=text, timestamp=timestamp, speaker=speaker)


# -- vox-core on disk ------------------------------------------------------------
def vox_state(tmp_path: Path, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "kind": "known",
        "speaker": "v1",
        "label": "kpihx",
        "trust": 0.93,
        "p": 0.98,
        "margin": 4.2,
        "source": "person",
        "scene": "room",
        "utc": "2027-01-15T12:00:00Z",
    }
    record.update(overrides)
    return {"port": 1, "revision": 7, "now": record}


def write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def write_events(path: Path, events: Iterable[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
    return path


class FakeVoxServer:
    """A real Unix socket that speaks the vox-core line-JSON protocol.

    ``responder`` receives the decoded request and returns the object to write
    back, a raw string to write verbatim, ``None`` to close without an answer, or
    an awaitable of any of those.
    """

    def __init__(
        self,
        path: Path | str,
        responder: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.path = Path(path)
        self.responder = responder or (lambda request: {"ok": True, "result": {}})
        self.requests: list[dict[str, Any]] = []
        self._server: asyncio.AbstractServer | None = None
        self._writers: set[asyncio.StreamWriter] = set()

    async def start(self) -> FakeVoxServer:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self.path.unlink()
        self._server = await asyncio.start_unix_server(self._handle, path=str(self.path))
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for writer in list(self._writers):
            writer.close()
        self._writers.clear()
        if self.path.exists():
            self.path.unlink()

    async def __aenter__(self) -> FakeVoxServer:
        return await self.start()

    async def __aexit__(self, *exc_info: object) -> None:
        await self.stop()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writers.add(writer)
        try:
            line = await reader.readline()
            if not line:
                return
            request = json.loads(line)
            self.requests.append(request)
            answer = self.responder(request)
            if asyncio.iscoroutine(answer):
                answer = await answer
            if answer is None:
                return
            raw = answer if isinstance(answer, str) else json.dumps(answer) + "\n"
            writer.write(raw.encode())
            await writer.drain()
        except OSError, ConnectionError:  # the client hung up mid-answer
            return
        finally:
            self._writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:  # pragma: no cover - peer already gone
                pass


def state_answer(**overrides: Any) -> dict[str, Any]:
    """The socket envelope a voice core would send for a presence query."""
    record = {
        "kind": "known",
        "label": "kpihx",
        "trust": 0.97,
        "source": "person",
        "scene": "room",
        "utc": "2027-01-15T12:00:00Z",
        "speaker": "v1",
    }
    record.update(overrides)
    return {"ok": True, "result": {"now": record}}


def texts_answer(texts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    return {"ok": True, "result": {"texts": list(texts)}}


def transcript_event(
    text: str,
    *,
    written: str = "2027-01-15T12:00:00Z",
    speakers: dict[str, float] | None = None,
    **overrides: Any,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "kind": "text",
        "text": text,
        "written": written,
        "speakers": {"kpihx": 0.93} if speakers is None else speakers,
    }
    event.update(overrides)
    return event


# -- misc ------------------------------------------------------------------------
class FakeCdll:
    """A stand-in for ``ctypes.CDLL``: just enough surface for the PAM loader."""

    def __init__(self, name: str = "libfake.so") -> None:
        self.name = name
        self.pam_start = SimpleNamespace(argtypes=None, restype=None)
        self.pam_authenticate = SimpleNamespace(argtypes=None, restype=None)
        self.pam_end = SimpleNamespace(argtypes=None, restype=None)


def fake_cdll(name: str = "libfake.so") -> FakeCdll:
    return FakeCdll(name)
