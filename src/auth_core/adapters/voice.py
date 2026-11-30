"""Voice, as ``vox-core`` heard it: presence, and a spoken challenge answered.

Two transports, one reading:

* **state file** — ``state.json``, atomically rewritten every second by the voice
  core, is the *presence* source of truth (``now``: kind, label, trust, source,
  scene, timestamp);
* **Unix socket** — the voice core's local JSON socket, preferred when it answers,
  because it can be asked rather than polled.

The adapter never reads vox-core's internals: it consumes the public port and the
state view, and it re-derives nothing acoustic. Its own decision is policy-shaped
and lives here alone: was the speaker *named as the operator*, *a person* (not a
loudspeaker), *in the room* (not on a call or in a video), *recently*, and *certain
enough for this tier*. A challenge is only accepted if the phrase was decoded
after it was issued.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from auth_core import challenge, thresholds
from auth_core.adapters.base import Adapter
from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult, VoiceMode
from auth_core.tiers import parse_tier, policy_for

# vox-core's vocabulary, not ours.
PERSON = "person"
ROOM = "room"
KNOWN_KINDS = frozenset({"known", "new", "speaker"})
UNKNOWN_KINDS = frozenset({"unknown", "other", "noise", "none"})
ALLOWED_SCENES = frozenset({ROOM})
FORBIDDEN_SOURCES = frozenset({"device"})


def epoch(value: object) -> float | None:
    """A wall-clock timestamp in any shape vox-core emits, as epoch seconds.

    ``utc_now()`` writes ``2026-10-18T12:00:00Z``; port records also carry stream
    seconds (``t0``/``t1``), which are *not* wall time and are therefore ignored
    unless nothing else is available and they are plainly epoch-sized.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        return number if number > 0 else None
    text = str(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    normalized = text.replace("Z", "+00:00") if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _squash(text: str) -> str:
    return " ".join(challenge.normalize(text))


@dataclass(frozen=True, slots=True)
class VoiceReading:
    """What the voice core says about one moment."""

    kind: str
    identity: str | None
    trust: float
    source: str | None
    scene: str | None
    text: str = ""
    timestamp: float | None = None
    speaker: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "identity": self.identity,
            "trust": round(self.trust, 4),
            "source": self.source,
            "scene": self.scene,
            "text": self.text,
            "timestamp": self.timestamp,
            "speaker": self.speaker,
        }


def _first_float(payload: dict[str, Any], keys: Iterable[str]) -> float:
    for key in keys:
        value = payload.get(key)
        if isinstance(value, bool) or value is None:
            continue
        try:
            return max(0.0, min(1.0, float(value)))
        except TypeError, ValueError:
            continue
    return 0.0


def _top(value: object) -> str | None:
    """A scene may be a label or a posterior; either way a single word comes out."""
    if isinstance(value, str):
        return value or None
    if isinstance(value, dict) and value:
        best = max(
            value.items(), key=lambda item: item[1] if isinstance(item[1], (int, float)) else 0
        )
        return str(best[0]) or None
    return None


def _source_of(value: object) -> str | None:
    if isinstance(value, str):
        return value or None
    if isinstance(value, dict):
        label = value.get("is") or value.get("kind")
        return str(label) if label else None
    return None


def parse_reading(payload: dict[str, Any] | None) -> VoiceReading | None:
    """One ``state.json`` view (or a bare ``now`` record, or a socket answer)."""
    if not isinstance(payload, dict) or not payload:
        return None
    record = payload.get("now") if isinstance(payload.get("now"), dict) else payload
    assert isinstance(record, dict)
    kind = str(record.get("kind") or "").strip().lower()
    identity = None
    for key in ("label", "who", "identity", "name"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            identity = value.strip()
            break
    if not kind:
        kind = "known" if identity else "unknown"
    timestamp = (
        epoch(record.get("written")) or epoch(record.get("utc")) or epoch(record.get("timestamp"))
    )
    return VoiceReading(
        kind=kind,
        identity=identity,
        trust=_first_float(record, ("trust", "trust_p", "p", "confidence")),
        source=_source_of(record.get("source")),
        scene=_top(record.get("scene")),
        text=str(record.get("text") or ""),
        timestamp=timestamp,
        speaker=str(record["speaker"]) if record.get("speaker") else None,
        raw=dict(record),
    )


def parse_transcript(event: dict[str, Any] | None) -> VoiceReading | None:
    """One port line, if it is a text; speaker share becomes the reading's trust."""
    if not isinstance(event, dict) or event.get("kind") != "text":
        return None
    text = str(event.get("text") or "").strip()
    if not text:
        return None
    speakers = event.get("speakers")
    speaker, trust = None, 0.0
    if isinstance(speakers, dict) and speakers:
        speaker, trust = max(
            ((str(k), float(v)) for k, v in speakers.items() if isinstance(v, (int, float))),
            key=lambda item: item[1],
            default=(None, 0.0),
        )
    elif isinstance(speakers, list) and speakers:
        speaker = str(speakers[0])
    if trust <= 0.0:
        trust = _first_float(event, ("trust", "p", "confidence"))
    if event.get("speaker"):
        speaker = str(event["speaker"])
    return VoiceReading(
        kind="text",
        identity=None,
        trust=max(0.0, min(1.0, trust)),
        source=_source_of(event.get("source")),
        scene=_top(event.get("scene")),
        text=text,
        timestamp=epoch(event.get("written")) or epoch(event.get("utc")),
        speaker=speaker,
        raw=dict(event),
    )


class VoxSource(Protocol):
    """Where a voice reading comes from. Implementations may do I/O."""

    name: str

    async def probe(self) -> tuple[bool, str, dict[str, Any]]: ...

    async def presence(self) -> VoiceReading | None: ...

    async def transcripts(self, since: float | None = None) -> list[VoiceReading]: ...


class VoxFileSource:
    """``state.json`` for presence, ``events.jsonl`` (tail) for what was said."""

    name = "file"

    def __init__(
        self,
        state_paths: Iterable[Path] | Path,
        events_paths: Iterable[Path] | Path | None = None,
        *,
        tail_bytes: int = 1 << 20,
    ) -> None:
        self.state_paths = _paths(state_paths)
        source_events = events_paths if events_paths is not None else self.state_paths
        self.events_paths = _paths(source_events)
        if events_paths is None:
            self.events_paths = tuple(path.parent / "events.jsonl" for path in self.state_paths)
        self.tail_bytes = tail_bytes

    async def probe(self) -> tuple[bool, str, dict[str, Any]]:
        state = _first_existing(self.state_paths)
        if state is None:
            return False, "no vox-core state file", {"tried": [str(p) for p in self.state_paths]}
        try:
            payload = await asyncio.to_thread(_read_json, state)
        except (OSError, ValueError) as exc:
            return False, f"vox-core state unreadable: {exc}", {"path": str(state)}
        reading = parse_reading(payload)
        if reading is None:
            return False, f"vox-core state empty: {state}", {"path": str(state)}
        events = _first_existing(self.events_paths)
        return (
            True,
            f"vox-core state {state}",
            {
                "path": str(state),
                "events": str(events) if events else "",
                "now": reading.as_dict(),
            },
        )

    async def presence(self) -> VoiceReading | None:
        state = _first_existing(self.state_paths)
        if state is None:
            raise AdapterUnavailable(
                "vox-core is not running",
                detail=f"no state file among {', '.join(str(p) for p in self.state_paths)}",
            )
        try:
            payload = await asyncio.to_thread(_read_json, state)
        except FileNotFoundError as exc:  # raced with an atomic rewrite
            raise AdapterUnavailable("vox-core state vanished", detail=str(state)) from exc
        except (OSError, ValueError) as exc:
            raise AdapterFailure("vox-core state unreadable", detail=str(exc)) from exc
        return parse_reading(payload)

    async def transcripts(self, since: float | None = None) -> list[VoiceReading]:
        events_path = _first_existing(self.events_paths)
        if events_path is None:
            return []
        try:
            lines = await asyncio.to_thread(_tail, events_path, self.tail_bytes)
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise AdapterFailure("vox-core port unreadable", detail=str(exc)) from exc
        readings: list[VoiceReading] = []
        for line in lines:
            try:
                event = json.loads(line)
            except ValueError:
                continue  # a torn last line of an append-only file is not an error
            reading = parse_transcript(event)
            if reading is None:
                continue
            if since is not None and reading.timestamp is not None:
                if reading.timestamp < since - thresholds.CLOCK_SKEW_S:
                    continue
            readings.append(reading)
        return readings


class VoxSocketSource:
    """The voice core's local socket: ask, do not poll.

    The protocol is the one the contract fixes: newline-delimited JSON in, JSON
    out. We send ``{"op": "presence"}`` or ``{"op": "transcripts", "since": ...}``
    and accept an answer that is either a reading, a ``state.json``-shaped view,
    or a list of port lines. Anything else is a protocol failure, never a guess.
    """

    name = "socket"

    def __init__(
        self,
        socket_paths: Iterable[Path] | Path,
        *,
        timeout: float = thresholds.VOX_QUERY_TIMEOUT_S,
    ) -> None:
        self.socket_paths = _paths(socket_paths)
        self.timeout = timeout

    async def probe(self) -> tuple[bool, str, dict[str, Any]]:
        socket_path = _first_existing(self.socket_paths)
        if socket_path is None:
            return False, "no vox-core socket", {"tried": [str(p) for p in self.socket_paths]}
        try:
            answer = await self._query({"op": "status"})
        except (AdapterUnavailable, AdapterFailure) as exc:
            return False, _describe(exc), {"path": str(socket_path)}
        return True, f"vox-core socket {socket_path}", {"path": str(socket_path), "status": answer}

    async def presence(self) -> VoiceReading | None:
        return parse_reading(await self._query({"op": "presence"}))

    async def transcripts(self, since: float | None = None) -> list[VoiceReading]:
        payload: dict[str, Any] = {"op": "transcripts"}
        if since is not None:
            payload["since"] = since
        answer = await self._query(payload)
        rows = answer.get("texts") or answer.get("events") or []
        if not isinstance(rows, list):
            raise AdapterFailure("vox-core socket answered a malformed transcript list")
        return [reading for row in rows if (reading := parse_transcript(row)) is not None]

    async def _query(self, payload: dict[str, Any]) -> dict[str, Any]:
        socket_path = _first_existing(self.socket_paths)
        if socket_path is None:
            raise AdapterUnavailable(
                "vox-core socket absent",
                detail=f"tried {', '.join(str(p) for p in self.socket_paths)}",
            )
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(socket_path)), timeout=self.timeout
            )
        except (OSError, TimeoutError) as exc:
            raise AdapterUnavailable(
                "vox-core socket refused the connection", detail=str(exc)
            ) from exc
        try:
            writer.write((json.dumps(payload) + "\n").encode())
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
        except (OSError, TimeoutError) as exc:
            raise AdapterFailure("vox-core socket did not answer", detail=str(exc)) from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:  # pragma: no cover - peer already gone
                pass
        if not raw.strip():
            raise AdapterFailure("vox-core socket closed without an answer")
        try:
            answer = json.loads(raw)
        except ValueError as exc:
            raise AdapterFailure("vox-core socket answered non-JSON", detail=str(exc)) from exc
        if not isinstance(answer, dict):
            raise AdapterFailure("vox-core socket answered a non-object")
        if answer.get("ok") is False:
            raise AdapterFailure(
                "vox-core socket refused the query",
                detail=str(answer.get("error") or answer.get("detail") or ""),
            )
        if isinstance(answer.get("result"), dict):
            return answer["result"]
        return answer


class CompositeSource:
    """Socket first, files as the fallback; the first that answers wins."""

    name = "socket+file"

    def __init__(self, sources: Iterable[VoxSource]) -> None:
        self.sources = tuple(sources)

    async def probe(self) -> tuple[bool, str, dict[str, Any]]:
        details: dict[str, Any] = {}
        for source in self.sources:
            try:
                ok, detail, data = await source.probe()
            except Exception as exc:  # a probe is a diagnostic
                ok, detail, data = False, f"{type(exc).__name__}: {exc}", {}
            details[source.name] = {"ok": ok, "detail": detail, "data": data}
            if ok:
                return True, detail, {"transport": source.name, "transports": details}
        return False, "vox-core unreachable on every transport", {"transports": details}

    async def presence(self) -> VoiceReading | None:
        failure: Exception | None = None
        for source in self.sources:
            try:
                return await source.presence()
            except (AdapterUnavailable, AdapterFailure) as exc:
                failure = exc
        if failure is not None:
            raise failure
        return None

    async def transcripts(self, since: float | None = None) -> list[VoiceReading]:
        failure: Exception | None = None
        for source in self.sources:
            try:
                found = await source.transcripts(since)
            except (AdapterUnavailable, AdapterFailure) as exc:
                failure = exc
                continue
            if found:
                return found
            failure = None
        if failure is not None:
            raise failure
        return []


class VoiceAdapter(Adapter):
    """The ``voice`` leg: presence for relaxed, a spoken challenge above it."""

    factor = Factor.VOICE

    def __init__(
        self,
        source: VoxSource,
        *,
        owner: str | None = None,
        extra_labels: Iterable[str] = (),
        poll_s: float = thresholds.VOX_POLL_S,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], Any] = asyncio.sleep,
    ) -> None:
        self.source = source
        self.owner = (owner or "").strip() or None
        self.extra_labels = tuple(label.strip() for label in extra_labels if label.strip())
        self.poll_s = poll_s
        self.clock = clock
        self.sleep = sleep

    # -- probe -----------------------------------------------------------------
    async def probe(self) -> Availability:
        started = time.monotonic()
        ok, detail, data = await self.source.probe()
        data = dict(data)
        data["elapsed_ms"] = int((time.monotonic() - started) * 1000)
        data["owner"] = self.owner
        return Availability(factor=self.factor, available=ok, detail=detail, data=data)

    # -- verify ----------------------------------------------------------------
    async def verify(self, request: FactorRequest) -> FactorResult:
        started = time.monotonic()
        mode = request.voice_mode
        if mode is VoiceMode.CHALLENGE:
            if not request.challenge:
                raise AdapterFailure("a challenge leg arrived without a challenge phrase")
            if request.since is None:
                raise AdapterFailure("a challenge leg arrived without an issue time")
            return await self._challenge(request, started)
        return await self._presence(request, started)

    async def _presence(self, request: FactorRequest, started: float) -> FactorResult:
        deadline = self.clock() + request.timeout
        last_reason = "no voice heard"
        while True:
            reading = await self.source.presence()
            verdict = self._judge(reading, required=self._required_trust(request), now=self.clock())
            if verdict is None:
                # ``_judge`` only returns None for a reading that exists and passes.
                return self.result(
                    request,
                    ok=True,
                    reason="presence: the operator is in the room",
                    started=started,
                    evidence={"reading": reading.as_dict(), "mode": "presence"},
                )
            last_reason = verdict
            if self.clock() >= deadline:
                return self.result(
                    request,
                    ok=False,
                    reason=last_reason,
                    started=started,
                    evidence={
                        "reading": reading.as_dict() if reading else None,
                        "mode": "presence",
                        "required_trust": self._required_trust(request),
                    },
                )
            await self.sleep(self.poll_s)

    async def _challenge(self, request: FactorRequest, started: float) -> FactorResult:
        assert request.challenge is not None and request.since is not None
        deadline = self.clock() + request.timeout
        required = self._required_trust(request)
        last_reason = "the challenge was not heard"
        while True:
            reading = await self.source.presence()
            verdict = self._judge(reading, required=required, now=self.clock())
            if verdict is None:
                heard = await self.source.transcripts(since=request.since)
                for candidate in reversed(heard):
                    if candidate.timestamp is None:
                        continue
                    if candidate.timestamp < request.since - thresholds.CLOCK_SKEW_S:
                        continue
                    found = challenge.match(request.challenge, candidate.text)
                    if found.ok:
                        return self.result(
                            request,
                            ok=True,
                            reason="challenge spoken by the verified operator",
                            started=started,
                            evidence={
                                "reading": reading.as_dict(),
                                "transcript": candidate.text,
                                "match": found.as_dict(),
                                "mode": "challenge",
                                "required_trust": required,
                            },
                        )
                    last_reason = f"the phrase did not match: {found.as_dict()}"
            else:
                last_reason = verdict
            if self.clock() >= deadline:
                return self.result(
                    request,
                    ok=False,
                    reason=last_reason,
                    started=started,
                    evidence={
                        "reading": reading.as_dict() if reading else None,
                        "mode": "challenge",
                        "required_trust": required,
                    },
                )
            await self.sleep(self.poll_s)

    # -- policy of this leg ----------------------------------------------------
    def _required_trust(self, request: FactorRequest) -> float:
        return policy_for(parse_tier(request.tier)).trust

    def _judge(self, reading: VoiceReading | None, *, required: float, now: float) -> str | None:
        """``None`` when this reading passes, otherwise the sentence to report."""
        if reading is None:
            return "no voice reading available"
        kind = reading.kind.lower()
        if kind in UNKNOWN_KINDS or not kind:
            return f"the voice is not identified ({kind or 'no kind'})"
        if kind not in KNOWN_KINDS and not reading.identity:
            return f"unexpected voice kind {kind!r}"
        if not self._is_owner(reading.identity):
            return f"the voice is not the operator ({reading.identity or 'unnamed'})"
        if reading.source in FORBIDDEN_SOURCES:
            return f"the voice comes from a device ({reading.source})"
        if reading.scene is not None and reading.scene not in ALLOWED_SCENES:
            return f"the voice is not in the room ({reading.scene})"
        if reading.trust < required:
            return f"trust {reading.trust:.2f} is below the {required:.2f} required"
        if reading.timestamp is None:
            return "the voice reading carries no wall-clock time"
        age = now - reading.timestamp
        if age > thresholds.VOICE_EVIDENCE_MAX_AGE_S:
            return f"the voice was last heard {age:.1f}s ago, older than the evidence window"
        return None

    def _is_owner(self, identity: str | None) -> bool:
        if not identity:
            return False
        if self.owner is None and not self.extra_labels:
            return True  # no owner configured: any named voice, for a single-user host
        candidate = _squash(identity)
        for label in (self.owner, *self.extra_labels):
            if label and _squash(label) == candidate:
                return True
        return False


# -- helpers ---------------------------------------------------------------------
def _describe(exc: Exception) -> str:
    """The message a human needs, with the detail when there is one."""
    message = getattr(exc, "message", str(exc))
    detail = getattr(exc, "detail", None)
    return f"{message}: {detail}" if detail else str(message)


def _paths(value: Iterable[Path] | Path | str) -> tuple[Path, ...]:
    if isinstance(value, (str, Path)):
        return (Path(value),)
    return tuple(Path(item) for item in value)


def _first_existing(paths: Iterable[Path]) -> Path | None:
    for path in paths:
        if path.exists():
            return path
    return None


def _read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ValueError(f"{path} is not a JSON object")
    return payload


def _tail(path: Path, limit: int) -> list[str]:
    """The last ``limit`` bytes of an append-only file, complete lines only."""
    with path.open("rb") as handle:
        handle.seek(0, 2)
        size = handle.tell()
        start = max(0, size - limit)
        handle.seek(start)
        raw = handle.read()
    lines = raw.decode("utf-8", "replace").splitlines()
    if start > 0 and lines:
        lines = lines[1:]  # the first line of a tail is probably torn
    return lines
