"""The three voice transports: state files, the socket, and their composition."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fakes import (
    FakeVoxServer,
    FakeVoxSource,
    reading,
    state_answer,
    texts_answer,
    transcript_event,
    vox_state,
    write_events,
    write_json,
)

from auth_core.adapters import voice as voice_mod
from auth_core.adapters.voice import (
    CompositeSource,
    VoxFileSource,
    VoxSocketSource,
)
from auth_core.errors import AdapterFailure, AdapterUnavailable


# -- state.json -------------------------------------------------------------------
async def test_file_probe_without_a_state_file(tmp_path: Path) -> None:
    source = VoxFileSource(tmp_path / "missing.json")
    ok, detail, data = await source.probe()
    assert ok is False
    assert detail == "no vox-core state file"
    assert str(tmp_path / "missing.json") in data["tried"]


async def test_file_probe_surfaces_an_unreadable_state(tmp_path: Path) -> None:
    state = tmp_path / "state.json"
    state.write_text("{not json", encoding="utf-8")
    ok, detail, data = await VoxFileSource(state).probe()
    assert ok is False
    assert "state unreadable" in detail
    assert data["path"] == str(state)


async def test_file_probe_surfaces_an_empty_state(tmp_path: Path) -> None:
    state = write_json(tmp_path / "state.json", {})
    ok, detail, _ = await VoxFileSource(state).probe()
    assert ok is False
    assert "state empty" in detail


async def test_file_probe_reports_the_live_view(tmp_path: Path) -> None:
    state = write_json(tmp_path / "state.json", vox_state(tmp_path))
    events = write_events(tmp_path / "events.jsonl", [transcript_event("hello")])
    ok, detail, data = await VoxFileSource(state).probe()
    assert ok is True
    assert detail == f"vox-core state {state}"
    assert data["path"] == str(state)
    assert data["events"] == str(events)
    assert data["now"]["identity"] == "kpihx"


async def test_file_probe_accepts_a_candidate_list(tmp_path: Path) -> None:
    state = write_json(tmp_path / "state.json", vox_state(tmp_path))
    ok, _, data = await VoxFileSource([tmp_path / "absent.json", state]).probe()
    assert ok is True
    assert data["path"] == str(state)


async def test_file_presence_reads_the_now_record(tmp_path: Path) -> None:
    state = write_json(tmp_path / "state.json", vox_state(tmp_path))
    found = await VoxFileSource(state).presence()
    assert found is not None
    assert found.kind == "known"
    assert found.identity == "kpihx"
    assert found.trust == pytest.approx(0.93)


async def test_file_presence_without_a_file_is_unavailable(tmp_path: Path) -> None:
    with pytest.raises(AdapterUnavailable) as caught:
        await VoxFileSource(tmp_path / "missing.json").presence()
    assert "not running" in caught.value.message


async def test_file_presence_survives_a_vanishing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = write_json(tmp_path / "state.json", vox_state(tmp_path))

    def vanished(_path: Path) -> dict[str, object]:
        raise FileNotFoundError(_path)

    monkeypatch.setattr(voice_mod, "_read_json", vanished)
    with pytest.raises(AdapterUnavailable) as caught:
        await VoxFileSource(state).presence()
    assert "vanished" in caught.value.message


async def test_file_presence_reports_a_corrupt_state_as_a_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = write_json(tmp_path / "state.json", vox_state(tmp_path))

    def corrupt(_path: Path) -> dict[str, object]:
        raise OSError("I/O error")

    monkeypatch.setattr(voice_mod, "_read_json", corrupt)
    with pytest.raises(AdapterFailure) as caught:
        await VoxFileSource(state).presence()
    assert "unreadable" in caught.value.message


async def test_transcripts_without_an_events_file_are_empty(tmp_path: Path) -> None:
    assert await VoxFileSource(tmp_path / "state.json").transcripts() == []


async def test_transcripts_parse_the_text_events(tmp_path: Path) -> None:
    events = write_events(
        tmp_path / "events.jsonl",
        [
            {"kind": "scene", "scene": "room"},
            transcript_event("the first phrase"),
            {"kind": "text", "text": "   "},
            transcript_event("the second phrase", speakers={"kpihx": 0.8}),
        ],
    )
    found = await VoxFileSource(tmp_path / "state.json", events).transcripts()
    assert [item.text for item in found] == ["the first phrase", "the second phrase"]
    assert found[1].trust == pytest.approx(0.8)


async def test_transcripts_skip_a_torn_last_line(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    write_events(events, [transcript_event("whole")])
    with events.open("a", encoding="utf-8") as handle:
        handle.write('{"kind": "text", "text": "tor')
    found = await VoxFileSource(tmp_path / "state.json", events).transcripts()
    assert [item.text for item in found] == ["whole"]


async def test_transcripts_survive_a_port_that_vanished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events = write_events(tmp_path / "events.jsonl", [transcript_event("whole")])

    def vanish(_path: Path, _limit: int) -> list[str]:
        raise FileNotFoundError(_path)

    monkeypatch.setattr(voice_mod, "_tail", vanish)
    assert await VoxFileSource(tmp_path / "state.json", events).transcripts() == []


async def test_transcripts_honour_since_with_a_skew_tolerance(tmp_path: Path) -> None:
    events = write_events(
        tmp_path / "events.jsonl",
        [
            transcript_event("old", written="2027-01-15T11:59:00Z"),
            transcript_event("fresh", written="2027-01-15T12:00:00Z"),
            transcript_event("undated", written=""),
        ],
    )
    since = voice_mod.epoch("2027-01-15T12:00:00Z")
    found = await VoxFileSource(tmp_path / "state.json", events).transcripts(since=since - 1)
    texts = [item.text for item in found]
    assert "old" not in texts
    assert "fresh" in texts
    assert "undated" in texts  # an undated line cannot be excluded honestly


async def test_transcripts_of_a_directory_are_a_fault(tmp_path: Path) -> None:
    folder = tmp_path / "events.jsonl"
    folder.mkdir()
    with pytest.raises(AdapterFailure):
        await VoxFileSource(tmp_path / "state.json", folder).transcripts()


async def test_transcripts_only_read_the_tail(tmp_path: Path) -> None:
    events = tmp_path / "events.jsonl"
    write_events(events, [transcript_event(f"line {index:03d}") for index in range(60)])
    source = VoxFileSource(tmp_path / "state.json", events, tail_bytes=512)
    found = await source.transcripts()
    assert found
    assert all(item.text.startswith("line ") for item in found)
    assert found[-1].text == "line 059"
    assert len(found) < 60


async def test_events_path_defaults_beside_the_state(tmp_path: Path) -> None:
    state = write_json(tmp_path / "state.json", vox_state(tmp_path))
    source = VoxFileSource(state)
    assert source.events_paths == (tmp_path / "events.jsonl",)


# -- the socket -------------------------------------------------------------------
async def test_socket_probe_without_a_socket(tmp_path: Path) -> None:
    ok, detail, data = await VoxSocketSource(tmp_path / "vox.sock").probe()
    assert ok is False
    assert detail == "no vox-core socket"
    assert str(tmp_path / "vox.sock") in data["tried"]


async def test_socket_probe_asks_for_the_status(tmp_path: Path) -> None:
    server = await FakeVoxServer(
        tmp_path / "vox.sock", lambda _request: {"ok": True, "result": {"status": "listening"}}
    ).start()
    try:
        ok, detail, data = await VoxSocketSource(server.path).probe()
        assert ok is True
        assert "vox-core socket" in detail
        assert data["status"] == {"status": "listening"}
        assert server.requests == [{"op": "status"}]
    finally:
        await server.stop()


async def test_socket_probe_that_cannot_connect_is_unavailable(tmp_path: Path) -> None:
    path = tmp_path / "vox.sock"
    path.write_text("not a socket", encoding="utf-8")
    ok, detail, _ = await VoxSocketSource(path).probe()
    assert ok is False
    assert "refused the connection" in detail


async def test_socket_probe_that_gets_garbage_is_unavailable(tmp_path: Path) -> None:
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: "not json").start()
    try:
        ok, detail, _ = await VoxSocketSource(server.path).probe()
        assert ok is False
        assert "non-JSON" in detail
    finally:
        await server.stop()


async def test_socket_presence_reads_the_answer(tmp_path: Path) -> None:
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: state_answer()).start()
    try:
        found = await VoxSocketSource(server.path).presence()
        assert found is not None
        assert found.identity == "kpihx"
        assert found.trust == pytest.approx(0.97)
        assert server.requests == [{"op": "presence"}]
    finally:
        await server.stop()


async def test_socket_presence_accepts_a_bare_record(tmp_path: Path) -> None:
    server = await FakeVoxServer(
        tmp_path / "vox.sock", lambda _request: {"kind": "known", "label": "kpihx"}
    ).start()
    try:
        found = await VoxSocketSource(server.path).presence()
        assert found is not None
        assert found.identity == "kpihx"
    finally:
        await server.stop()


async def test_socket_transcripts_send_since_and_parse_texts(tmp_path: Path) -> None:
    answer = texts_answer([transcript_event("amber alloy", speakers={"kpihx": 0.9})])
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: answer).start()
    try:
        found = await VoxSocketSource(server.path).transcripts(since=1234.5)
        assert [item.text for item in found] == ["amber alloy"]
        assert found[0].speaker == "kpihx"
        assert server.requests == [{"op": "transcripts", "since": 1234.5}]
    finally:
        await server.stop()


async def test_socket_transcripts_also_accept_events(tmp_path: Path) -> None:
    server = await FakeVoxServer(
        tmp_path / "vox.sock",
        lambda _request: {"ok": True, "result": {"events": [transcript_event("amber")]}},
    ).start()
    try:
        found = await VoxSocketSource(server.path).transcripts()
        assert [item.text for item in found] == ["amber"]
        assert server.requests == [{"op": "transcripts"}]
    finally:
        await server.stop()


async def test_socket_transcripts_of_a_malformed_list_are_a_fault(tmp_path: Path) -> None:
    server = await FakeVoxServer(
        tmp_path / "vox.sock", lambda _request: {"ok": True, "result": {"texts": "nope"}}
    ).start()
    try:
        with pytest.raises(AdapterFailure):
            await VoxSocketSource(server.path).transcripts()
    finally:
        await server.stop()


async def test_socket_query_without_a_socket_is_unavailable(tmp_path: Path) -> None:
    with pytest.raises(AdapterUnavailable) as caught:
        await VoxSocketSource([tmp_path / "a.sock", tmp_path / "b.sock"]).presence()
    assert "a.sock" in (caught.value.detail or "")
    assert "b.sock" in (caught.value.detail or "")


async def test_socket_query_uses_the_first_existing_candidate(tmp_path: Path) -> None:
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: state_answer()).start()
    try:
        source = VoxSocketSource([tmp_path / "absent.sock", server.path])
        assert await source.presence() is not None
        assert len(server.requests) == 1
    finally:
        await server.stop()


async def test_socket_that_closes_without_an_answer_is_a_fault(tmp_path: Path) -> None:
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: None).start()
    try:
        with pytest.raises(AdapterFailure) as caught:
            await VoxSocketSource(server.path).presence()
        assert "without an answer" in caught.value.message
    finally:
        await server.stop()


async def test_socket_answering_a_list_is_a_fault(tmp_path: Path) -> None:
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: "[]").start()
    try:
        with pytest.raises(AdapterFailure) as caught:
            await VoxSocketSource(server.path).presence()
        assert "non-object" in caught.value.message
    finally:
        await server.stop()


async def test_socket_refusal_is_a_fault_with_its_reason(tmp_path: Path) -> None:
    server = await FakeVoxServer(
        tmp_path / "vox.sock", lambda _request: {"ok": False, "error": "no microphone"}
    ).start()
    try:
        with pytest.raises(AdapterFailure) as caught:
            await VoxSocketSource(server.path).presence()
        assert caught.value.detail == "no microphone"
    finally:
        await server.stop()


async def test_socket_timeout_is_a_fault(tmp_path: Path) -> None:
    async def slow(_request: dict[str, object]) -> dict[str, object]:
        await asyncio.sleep(1.0)
        return state_answer()

    server = await FakeVoxServer(tmp_path / "vox.sock", slow).start()
    try:
        with pytest.raises(AdapterFailure) as caught:
            await VoxSocketSource(server.path, timeout=0.01).presence()
        assert "did not answer" in caught.value.message
    finally:
        await server.stop()


async def test_socket_result_envelope_is_unwrapped(tmp_path: Path) -> None:
    server = await FakeVoxServer(tmp_path / "vox.sock", lambda _request: state_answer()).start()
    try:
        found = await VoxSocketSource(server.path).presence()
        assert found is not None
        assert found.raw["kind"] == "known"
    finally:
        await server.stop()


# -- composition ------------------------------------------------------------------
async def test_composite_prefers_the_first_transport_that_answers() -> None:
    first = FakeVoxSource(name="socket", probe_result=(False, "no socket", {"path": "/x"}))
    second = FakeVoxSource(name="file", probe_result=(True, "state file", {"path": "/y"}))
    ok, detail, data = await CompositeSource([first, second]).probe()
    assert ok is True
    assert detail == "state file"
    assert data["transport"] == "file"
    assert set(data["transports"]) == {"socket", "file"}


async def test_composite_reports_every_transport_when_all_fail() -> None:
    first = FakeVoxSource(name="socket", probe_result=(False, "no socket", {}))
    second = FakeVoxSource(name="file", probe_result=(False, "no state", {}))
    ok, detail, data = await CompositeSource([first, second]).probe()
    assert ok is False
    assert detail == "vox-core unreachable on every transport"
    assert data["transports"]["socket"]["ok"] is False


async def test_composite_survives_a_probe_that_raises() -> None:
    broken = FakeVoxSource(name="socket", probe_error=RuntimeError("bug"))
    healthy = FakeVoxSource(name="file", probe_result=(True, "state file", {}))
    ok, detail, data = await CompositeSource([broken, healthy]).probe()
    assert ok is True
    assert data["transports"]["socket"]["ok"] is False
    assert "RuntimeError" in data["transports"]["socket"]["detail"]


async def test_composite_presence_falls_back_on_a_failure() -> None:
    socket = FakeVoxSource(name="socket", presence=[AdapterUnavailable("socket gone")])
    found = reading(identity="kpihx")
    file = FakeVoxSource(name="file", presence=[found])
    assert await CompositeSource([socket, file]).presence() is found


async def test_composite_presence_surfaces_the_last_failure() -> None:
    first = FakeVoxSource(name="socket", presence=[AdapterUnavailable("socket gone")])
    second = FakeVoxSource(name="file", presence=[AdapterFailure("state corrupt")])
    with pytest.raises(AdapterFailure):
        await CompositeSource([first, second]).presence()


async def test_composite_transcripts_fall_back_when_empty() -> None:
    socket = FakeVoxSource(name="socket", transcripts=[[]])
    found = reading(kind="text", text="amber")
    file = FakeVoxSource(name="file", transcripts=[[found]])
    assert await CompositeSource([socket, file]).transcripts() == [found]


async def test_composite_transcripts_surface_a_failure_when_nothing_answers() -> None:
    socket = FakeVoxSource(name="socket", transcripts=[AdapterUnavailable("gone")])
    file = FakeVoxSource(name="file", transcripts=[AdapterFailure("corrupt")])
    with pytest.raises(AdapterFailure):
        await CompositeSource([socket, file]).transcripts()


async def test_composite_transcripts_are_empty_when_a_later_transport_answers_empty() -> None:
    socket = FakeVoxSource(name="socket", transcripts=[AdapterUnavailable("gone")])
    file = FakeVoxSource(name="file", transcripts=[[]])
    assert await CompositeSource([socket, file]).transcripts() == []


async def test_composite_without_sources_is_honest() -> None:
    assert await CompositeSource([]).presence() is None
    assert await CompositeSource([]).transcripts() == []


async def test_composite_name_names_both_transports() -> None:
    assert CompositeSource([]).name == "socket+file"


async def test_socket_requests_are_newline_delimited_json(tmp_path: Path) -> None:
    """The wire format is what the contract fixes: one JSON object per line."""
    seen: list[bytes] = []

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(await reader.readline())
        writer.write(b'{"ok": true, "result": {"now": {"kind": "known", "label": "kpihx"}}}\n')
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    path = tmp_path / "vox.sock"
    server = await asyncio.start_unix_server(handler, path=str(path))
    try:
        await VoxSocketSource(path).presence()
    finally:
        server.close()
        await server.wait_closed()
    assert seen == [b'{"op": "presence"}\n']
    assert json.loads(seen[0]) == {"op": "presence"}
