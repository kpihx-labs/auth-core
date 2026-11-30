"""The daemon: one owner-only socket, a JSON line in, a JSON line out."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import stat
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fakes import FakeClock, ScriptedAdapter

import auth_core.daemon as daemon_mod
from auth_core.adapters.base import Registry
from auth_core.audit import AuditLog
from auth_core.config import Settings
from auth_core.daemon import (
    PROTOCOL_VERSION,
    AuthDaemon,
    DaemonClient,
    _failure,
    _session_decision,
    peer_uid,
)
from auth_core.errors import DaemonError, ExitCode
from auth_core.factors import Factor, Selector
from auth_core.orchestrator import Orchestrator
from auth_core.session import SessionStore
from auth_core.tiers import Tier, policy_for

MODE_MASK = 0o777


class RecordingAudit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def record(self, event: str, **fields: Any) -> None:
        self.events.append((event, fields))

    def status(self) -> dict[str, object]:
        return {"path": "-", "enabled": True, "written": len(self.events), "last_error": None}

    def names(self) -> list[str]:
        return [name for name, _ in self.events]


def make(
    settings: Settings,
    *,
    voice: ScriptedAdapter | None = None,
    fingerprint: ScriptedAdapter | None = None,
    password: ScriptedAdapter | None = None,
    sessions: SessionStore | None = None,
    clock: Any = None,
    audit: Any = None,
) -> AuthDaemon:
    adapters = [
        fingerprint or ScriptedAdapter(Factor.FINGERPRINT),
        voice or ScriptedAdapter(Factor.VOICE),
        password or ScriptedAdapter(Factor.PASSWORD),
    ]
    orchestrator = Orchestrator(Registry(adapters), owner="kpihx")
    kwargs: dict[str, Any] = {"audit": audit}
    if sessions is not None:
        kwargs["sessions"] = sessions
    if clock is not None:
        kwargs["clock"] = clock
    return AuthDaemon(settings, orchestrator, **kwargs)


# -- the line protocol ------------------------------------------------------------
async def test_a_non_json_line_is_a_protocol_fault(settings: Settings) -> None:
    answer = await make(settings).handle_line(b"{not json")
    assert answer["ok"] is False
    assert answer["exit_code"] == ExitCode.DAEMON
    assert answer["error"]["error"] == "DaemonError"


async def test_a_non_object_request_is_refused(settings: Settings) -> None:
    answer = await make(settings).handle_line(b"[1, 2, 3]")
    assert answer["ok"] is False
    assert "not a JSON object" in answer["error"]["message"]


async def test_ping_and_hello_are_the_same_handshake(settings: Settings) -> None:
    daemon = make(settings)
    pong = await daemon.handle_line(b'{"op": "ping"}')
    hello = await daemon.handle_line(b'{"op": "hello"}')
    assert pong["ok"] is True
    assert pong["result"]["pong"] is True
    assert pong["result"]["version"]
    assert pong["result"]["protocol"] == PROTOCOL_VERSION
    assert hello["result"]["pong"] is True


async def test_status_answers_what_is_available(settings: Settings) -> None:
    daemon = make(settings, clock=lambda: 100.0)
    answer = await daemon.handle_line(b'{"op": "status"}')
    assert answer["ok"] is True
    result = answer["result"]
    assert result["pid"] == os.getpid()
    assert result["uid"] == os.geteuid()
    assert result["socket"] == str(settings.socket_path)
    assert result["protocol"] == PROTOCOL_VERSION
    assert [item["factor"] for item in result["adapters"]] == [
        "fingerprint",
        "voice",
        "password",
    ]
    assert result["sessions"] == {"active": 0, "ttl_s": 120.0}
    assert len(result["policies"]) == 3
    assert result["owner"] == "kpihx"
    assert result["audit"] is None


async def test_uptime_uses_the_injected_clock(settings: Settings) -> None:
    clock = FakeClock(now=1000.0)
    daemon = make(settings, clock=clock)
    clock.advance(42.5)
    result = await daemon.daemon_status()
    assert result["uptime_s"] == 42.5


async def test_policies_lists_the_three_tiers(settings: Settings) -> None:
    answer = await make(settings).handle_line(b'{"op": "policies"}')
    assert [item["tier"] for item in answer["result"]["policies"]] == [
        "relaxed",
        "standard",
        "critical",
    ]


async def test_an_unknown_op_is_a_protocol_fault(settings: Settings) -> None:
    answer = await make(settings).handle_line(b'{"op": "sudo"}')
    assert answer["ok"] is False
    assert answer["exit_code"] == ExitCode.DAEMON
    assert "unknown op" in answer["error"]["message"]


async def test_a_missing_op_is_a_protocol_fault(settings: Settings) -> None:
    answer = await make(settings).handle_line(b"{}")
    assert answer["ok"] is False
    assert "unknown op" in answer["error"]["message"]


async def test_a_bad_tier_is_a_usage_error(settings: Settings) -> None:
    answer = await make(settings).handle_line(b'{"op": "challenge", "tier": "root"}')
    assert answer["ok"] is False
    assert answer["exit_code"] == ExitCode.ERROR
    assert "unknown tier" in answer["error"]["message"]


# -- challenges over the socket ---------------------------------------------------
async def test_challenge_returns_a_phrase_to_speak(settings: Settings) -> None:
    audit = RecordingAudit()
    daemon = make(settings, audit=audit)
    answer = await daemon.handle_line(b'{"op": "challenge", "tier": "standard"}')
    assert answer["ok"] is True
    result = answer["result"]
    assert result["phrase"]
    assert result["nonce"]
    assert result["expires_at"] > result["issued_at"]
    assert len(daemon.orchestrator.challenges) == 1
    assert "challenge_issued" in audit.names()


# -- verify -----------------------------------------------------------------------
async def test_a_grant_issues_a_session(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    daemon = make(settings, voice=voice)
    answer = await daemon.handle_line(b'{"op": "verify", "tier": "relaxed"}')
    assert answer["ok"] is True
    result = answer["result"]
    assert result["granted"] is True
    assert result["session"]
    assert result["session_tier"] == "relaxed"
    assert result["session_expires_at"] > 0
    assert len(daemon.sessions) == 1


async def test_a_session_covers_a_second_request(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    daemon = make(settings, voice=voice)
    first = (await daemon.handle_line(b'{"op": "verify", "tier": "standard"}'))["result"]
    payload = json.dumps({"op": "verify", "tier": "standard", "token": first["session"]})
    second = await daemon.handle_line(payload.encode())
    assert second["ok"] is True
    assert second["result"]["granted"] is True
    assert second["result"]["session"] == first["session"]
    assert "covered by an existing" in second["result"]["reason"]
    assert len(daemon.sessions) == 1
    assert len(voice.requests) == 1


async def test_a_weak_session_cannot_cover_a_stronger_tier(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True, True])
    daemon = make(settings, voice=voice)
    relaxed = (await daemon.handle_line(b'{"op": "verify", "tier": "relaxed", "factor": "voice"}'))[
        "result"
    ]
    payload = json.dumps({"op": "verify", "tier": "standard", "token": relaxed["session"]})
    answer = await daemon.handle_line(payload.encode())
    assert answer["ok"] is True
    assert answer["result"]["granted"] is True
    assert answer["result"]["session"] != relaxed["session"]
    assert len(daemon.sessions) == 2


async def test_an_unknown_token_falls_back_to_a_real_verification(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    audit = RecordingAudit()
    daemon = make(settings, voice=voice, audit=audit)
    payload = json.dumps({"op": "verify", "tier": "standard", "token": "not-a-token"})
    answer = await daemon.handle_line(payload.encode())
    assert answer["ok"] is True
    assert answer["result"]["granted"] is True
    assert "session_rejected" in audit.names()


async def test_a_verify_consumes_the_challenge_once(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    daemon = make(settings, voice=voice)
    minted = (await daemon.handle_line(b'{"op": "challenge", "tier": "standard"}'))["result"]
    nonce = minted["nonce"]
    first = await daemon.handle_line(
        json.dumps(
            {"op": "verify", "tier": "standard", "factor": "voice", "challenge": nonce}
        ).encode()
    )
    assert first["ok"] is True
    assert first["result"]["granted"] is True
    assert voice.requests[0].challenge == minted["phrase"]
    second = await daemon.handle_line(
        json.dumps(
            {"op": "verify", "tier": "standard", "factor": "voice", "challenge": nonce}
        ).encode()
    )
    # A denial is a successful exchange: the nonce is dead, the decision says no.
    assert second["ok"] is True
    assert second["result"]["granted"] is False
    assert second["result"]["exit_code"] == int(ExitCode.DENIED)
    refusal = second["result"]["attempts"][0]["legs"][0]
    assert "unknown or already used" in refusal["reason"]
    assert refusal["outcome"] == "refused"


async def test_an_unknown_challenge_fails_only_the_leg_that_needs_it(
    settings: Settings,
) -> None:
    """A forged nonce cannot buy a voice grant, and cannot poison a finger either."""
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[True])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    daemon = make(settings, fingerprint=fingerprint, voice=voice)

    denied = await daemon.handle_line(
        b'{"op": "verify", "tier": "standard", "factor": "voice", "challenge": "made-up"}'
    )
    assert denied["ok"] is True
    assert denied["result"]["granted"] is False
    assert "unknown or already used" in denied["result"]["attempts"][0]["legs"][0]["reason"]
    assert voice.requests == []  # the adapter was never asked to believe a forged nonce

    granted = await daemon.handle_line(
        b'{"op": "verify", "tier": "standard", "challenge": "made-up"}'
    )
    assert granted["ok"] is True
    assert granted["result"]["granted"] is True
    assert fingerprint.requests  # the other alternative still works


async def test_a_password_must_be_a_string(settings: Settings) -> None:
    answer = await make(settings).handle_line(
        b'{"op": "verify", "tier": "critical", "password": 1234}'
    )
    assert answer["ok"] is False
    assert "password must be a string" in answer["error"]["message"]


async def test_a_password_travels_to_the_password_leg(settings: Settings) -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[False])
    voice = ScriptedAdapter(Factor.VOICE, results=[True])
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    daemon = make(settings, fingerprint=fingerprint, voice=voice, password=password)
    payload = json.dumps(
        {
            "op": "verify",
            "tier": "critical",
            "factor": "voice",
            "username": "kpihx",
            "password": "hunter2",
        }
    )
    answer = await daemon.handle_line(payload.encode())
    assert answer["ok"] is True
    assert answer["result"]["granted"] is True
    assert password.requests[0].secret == "hunter2"
    assert password.requests[0].username == "kpihx"


async def test_a_refusal_is_a_successful_exchange(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[False])
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[False])
    daemon = make(settings, voice=voice, fingerprint=fingerprint)
    answer = await daemon.handle_line(b'{"op": "verify", "tier": "standard"}')
    assert answer["ok"] is True
    assert answer["result"]["granted"] is False
    assert answer["result"]["exit_code"] == int(ExitCode.DENIED)
    assert "session" not in answer["result"]
    assert len(daemon.sessions) == 0


async def test_verify_is_audited_without_the_secret(settings: Settings) -> None:
    audit = RecordingAudit()
    daemon = make(settings, voice=ScriptedAdapter(Factor.VOICE, results=[True]), audit=audit)
    await daemon.handle_line(b'{"op": "verify", "tier": "relaxed", "username": "kpihx"}')
    assert "daemon_verify" in audit.names()
    _, fields = audit.events[-1]
    assert fields["granted"] is True
    assert "hunter2" not in str(audit.events)


# -- revoke -----------------------------------------------------------------------
async def test_revoke_needs_a_token(settings: Settings) -> None:
    answer = await make(settings).handle_line(b'{"op": "revoke"}')
    assert answer["ok"] is False
    assert "needs a token" in answer["error"]["message"]


async def test_revoke_removes_a_session(settings: Settings) -> None:
    daemon = make(settings)
    session = daemon.sessions.issue(Tier.STANDARD, "kpihx")
    payload = json.dumps({"op": "revoke", "token": session.token})
    answer = await daemon.handle_line(payload.encode())
    assert answer["ok"] is True
    assert answer["result"]["revoked"] is True
    assert answer["result"]["sessions"]["active"] == 0
    again = await daemon.handle_line(payload.encode())
    assert again["result"]["revoked"] is False


# -- the socket itself ------------------------------------------------------------
async def test_the_socket_is_owner_only(settings: Settings) -> None:
    daemon = make(settings)
    await daemon.start()
    try:
        assert stat.S_IMODE(settings.socket_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(settings.socket_path.parent.stat().st_mode) == 0o700
    finally:
        await daemon.close()


async def test_a_directory_we_do_not_own_is_never_chmod_ed(
    settings: Settings, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`--socket /tmp/x.sock` must not tighten, or chmod, a shared directory."""
    shared = tmp_path / "shared"
    shared.mkdir()
    os.chmod(shared, 0o755)
    elsewhere = replace(settings, socket_path=shared / "daemon.sock")
    monkeypatch.setattr(daemon_mod.os, "geteuid", lambda: 424242)
    daemon = make(elsewhere)
    await daemon.start()
    try:
        assert stat.S_IMODE(shared.stat().st_mode) == 0o755
        assert stat.S_IMODE(elsewhere.socket_path.stat().st_mode) == 0o600
    finally:
        await daemon.close()


async def test_the_private_directory_is_created_when_absent(settings: Settings) -> None:
    assert not settings.socket_path.parent.exists()
    daemon = make(settings)
    await daemon.start()
    try:
        assert stat.S_IMODE(settings.socket_path.parent.stat().st_mode) == 0o700
    finally:
        await daemon.close()


async def test_a_directory_we_own_but_did_not_create_keeps_its_mode(
    settings: Settings, tmp_path: Path
) -> None:
    """The daemon tightens its own root, never a directory handed to it."""
    mine = tmp_path / "mine"
    mine.mkdir()
    os.chmod(mine, 0o750)
    elsewhere = replace(settings, socket_path=mine / "daemon.sock")
    daemon = make(elsewhere)
    await daemon.start()
    try:
        assert stat.S_IMODE(mine.stat().st_mode) == 0o750
        assert stat.S_IMODE(elsewhere.socket_path.stat().st_mode) == 0o600
    finally:
        await daemon.close()


async def test_the_socket_round_trip(settings: Settings) -> None:
    voice = ScriptedAdapter(Factor.VOICE, results=[True, True, True])
    daemon = make(settings, voice=voice)
    await daemon.start()
    client = DaemonClient(settings.socket_path)
    try:
        assert (await client.ping())["pong"] is True
        status = await client.status()
        assert status["socket"] == str(settings.socket_path)
        minted = await client.challenge("relaxed")
        assert minted["nonce"]
        decision = await client.verify("relaxed")
        assert decision["granted"] is True
        revoked = await client.revoke(decision["session"])
        assert revoked["revoked"] is True
        again = await client.verify("relaxed")
        assert again["granted"] is True
        assert again["session"] != decision["session"]
    finally:
        await daemon.close()


async def test_closing_removes_the_socket(settings: Settings) -> None:
    daemon = make(settings)
    await daemon.start()
    assert settings.socket_path.exists()
    await daemon.close()
    assert not settings.socket_path.exists()
    await daemon.close()  # idempotent


async def test_two_daemons_cannot_share_a_socket(settings: Settings) -> None:
    first = make(settings)
    await first.start()
    second = make(settings)
    try:
        with pytest.raises(DaemonError) as caught:
            await second.start()
        assert "another auth-core daemon" in caught.value.message
    finally:
        await first.close()


async def test_a_stale_socket_file_is_replaced(settings: Settings) -> None:
    settings.socket_path.parent.mkdir(parents=True, exist_ok=True)
    settings.socket_path.write_text("stale", encoding="utf-8")
    daemon = make(settings)
    await daemon.start()
    try:
        assert stat.S_ISSOCK(settings.socket_path.stat().st_mode)
    finally:
        await daemon.close()


async def test_start_reports_a_socket_it_cannot_open(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def refuse(*_args: object, **_kwargs: object) -> None:
        raise OSError("permission denied")

    monkeypatch.setattr("asyncio.start_unix_server", refuse)
    with pytest.raises(DaemonError) as caught:
        await make(settings).start()
    assert caught.value.message == "cannot open the daemon socket"
    assert caught.value.detail == "permission denied"


async def test_close_survives_a_socket_it_cannot_remove(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings.socket_path.parent.mkdir(parents=True, exist_ok=True)
    settings.socket_path.write_text("left behind", encoding="utf-8")
    daemon = make(settings)

    def busy(_self: Path) -> None:
        raise OSError("device busy")

    monkeypatch.setattr(Path, "unlink", busy)
    await daemon.close()  # must not raise
    assert daemon.server is None


async def test_a_buggy_handler_does_not_kill_the_daemon(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    daemon = make(settings)

    async def kaboom(_payload: dict[str, Any], *, uid: int | None = None) -> dict[str, Any]:
        raise RuntimeError("adapter bug")

    monkeypatch.setattr(daemon, "handle", kaboom)
    answer = await daemon.handle_line(b'{"op": "ping"}')
    assert answer["ok"] is False
    assert answer["exit_code"] == ExitCode.DAEMON
    assert "RuntimeError: adapter bug" in answer["error"]["message"]


def test_peer_uid_is_none_when_the_platform_cannot_say(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(socket, "SO_PEERCRED", raising=False)
    left, right = socket.socketpair()
    try:
        assert peer_uid(left) is None
    finally:
        left.close()
        right.close()


async def test_a_client_from_another_uid_is_refused(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import auth_core.daemon as daemon_mod

    monkeypatch.setattr(daemon_mod, "peer_uid", lambda _sock: os.geteuid() + 1)
    daemon = make(settings)
    await daemon.start()
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(settings.socket_path).ping()
        assert "peer refused" in caught.value.message
    finally:
        await daemon.close()


async def test_peer_uid_reads_the_other_end_of_a_socketpair() -> None:
    left, right = socket.socketpair()
    try:
        assert peer_uid(left) == os.geteuid()
        assert peer_uid(right) == os.geteuid()
    finally:
        left.close()
        right.close()


async def test_an_oversized_request_is_refused(settings: Settings) -> None:
    daemon = make(settings)
    await daemon.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(settings.socket_path))
        writer.write(b"x" * 70_000 + b"\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.readline(), timeout=5.0)
        answer = json.loads(raw)
        assert answer["ok"] is False
        assert "too large" in answer["error"]["message"]
        writer.close()
        await writer.wait_closed()
    finally:
        await daemon.close()


async def test_a_silent_client_is_dropped(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    import auth_core.daemon as daemon_mod

    monkeypatch.setattr(daemon_mod.thresholds, "DAEMON_CLIENT_TIMEOUT_S", 0.01)
    daemon = make(settings)
    await daemon.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(settings.socket_path))
        raw = await asyncio.wait_for(reader.readline(), timeout=5.0)
        answer = json.loads(raw)
        assert answer["ok"] is False
        assert "said nothing" in answer["error"]["message"]
        writer.close()
        await writer.wait_closed()
    finally:
        await daemon.close()


async def test_serve_forever_requires_start(settings: Settings) -> None:
    with pytest.raises(DaemonError):
        await make(settings).serve_forever()


async def test_serve_forever_closes_when_cancelled(settings: Settings) -> None:
    daemon = await make(settings).start()
    task = asyncio.create_task(daemon.serve_forever())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert daemon.server is None
    assert not settings.socket_path.exists()


async def test_the_daemon_works_as_a_context_manager(settings: Settings) -> None:
    async with make(settings) as daemon:
        assert settings.socket_path.exists()
        assert daemon.server is not None
    assert not settings.socket_path.exists()


# -- the client -------------------------------------------------------------------
async def fake_server(tmp_path: Path, answer: bytes | None) -> tuple[Path, asyncio.AbstractServer]:
    path = tmp_path / "fake.sock"

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readline()
        if answer is not None:
            writer.write(answer)
            await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handler, path=str(path))
    return path, server


async def test_client_refuses_a_missing_socket(tmp_path: Path) -> None:
    with pytest.raises(DaemonError) as caught:
        await DaemonClient(tmp_path / "absent.sock").ping()
    assert "no auth-core daemon socket" in caught.value.message


async def test_client_refuses_a_socket_that_is_not_a_socket(tmp_path: Path) -> None:
    path = tmp_path / "file.sock"
    path.write_text("x", encoding="utf-8")
    with pytest.raises(DaemonError) as caught:
        await DaemonClient(path).ping()
    assert "cannot reach" in caught.value.message


async def test_client_reports_a_silent_daemon(tmp_path: Path) -> None:
    path = tmp_path / "fake.sock"

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readline()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handler, path=str(path))
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(path).ping()
        assert "without an answer" in caught.value.message
    finally:
        server.close()
        await server.wait_closed()


async def test_client_reports_non_json(tmp_path: Path) -> None:
    path = tmp_path / "fake.sock"

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.readline()
        writer.write(b"<html>no</html>\n")
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handler, path=str(path))
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(path).ping()
        assert "non-JSON" in caught.value.message
    finally:
        server.close()
        await server.wait_closed()


async def test_client_reports_a_non_object(tmp_path: Path) -> None:
    path, server = await fake_server(tmp_path, b"[]\n")
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(path).ping()
        assert "non-object" in caught.value.message
    finally:
        server.close()
        await server.wait_closed()


async def test_client_surfaces_a_refusal(tmp_path: Path) -> None:
    path, server = await fake_server(
        tmp_path, b'{"ok": false, "error": {"message": "nope", "detail": "why"}}\n'
    )
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(path).ping()
        assert caught.value.message == "nope"
        assert caught.value.detail == "why"
    finally:
        server.close()
        await server.wait_closed()


async def test_client_has_a_default_message_for_an_empty_error(tmp_path: Path) -> None:
    path, server = await fake_server(tmp_path, b'{"ok": false}\n')
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(path).ping()
        assert "refused the request" in caught.value.message
    finally:
        server.close()
        await server.wait_closed()


async def test_client_sends_only_what_was_asked(tmp_path: Path) -> None:
    seen: list[dict[str, Any]] = []
    path = tmp_path / "fake.sock"

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        seen.append(json.loads(await reader.readline()))
        writer.write(b'{"ok": true, "result": {}}\n')
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_unix_server(handler, path=str(path))
    try:
        client = DaemonClient(path)
        await client.verify("critical")
        await client.verify(
            "critical",
            factor="voice",
            username="kpihx",
            challenge="nonce",
            password="hunter2",
            token="session",
        )
    finally:
        server.close()
        await server.wait_closed()
    assert seen[0] == {"op": "verify", "tier": "critical", "factor": "any"}
    assert seen[1] == {
        "op": "verify",
        "tier": "critical",
        "factor": "voice",
        "username": "kpihx",
        "challenge": "nonce",
        "password": "hunter2",
        "token": "session",
    }


async def test_client_timeout_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "fake.sock"

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readline()
            await asyncio.sleep(0.05)
            writer.close()
            await writer.wait_closed()
        except OSError:  # pragma: no cover - the client hung up first
            pass

    server = await asyncio.start_unix_server(handler, path=str(path))
    try:
        with pytest.raises(DaemonError) as caught:
            await DaemonClient(path, timeout=0.01).ping()
        assert "did not answer" in caught.value.message
        await asyncio.sleep(0.1)
    finally:
        server.close()
        await server.wait_closed()


def test_session_decision_names_the_covering_session() -> None:
    decision = _session_decision("standard", Selector.VOICE, "kpihx", "token")
    assert decision.granted is True
    assert decision.session == "token"
    assert decision.tier is Tier.STANDARD
    assert decision.required == policy_for(Tier.STANDARD).requirement_text()
    assert decision.trust == policy_for(Tier.STANDARD).trust


def test_failure_envelope_uses_the_error_exit_code() -> None:
    payload = _failure(DaemonError("nope", detail="d"))
    assert payload["ok"] is False
    assert payload["exit_code"] == ExitCode.DAEMON
    assert payload["error"] == {"error": "DaemonError", "message": "nope", "detail": "d"}


async def test_the_daemon_audits_its_lifecycle(settings: Settings) -> None:
    audit = AuditLog(settings.audit_path)
    daemon = make(settings, audit=audit)
    await daemon.start()
    await daemon.close()
    text = settings.audit_path.read_text(encoding="utf-8")
    assert "daemon_started" in text
    assert "daemon_stopped" in text
