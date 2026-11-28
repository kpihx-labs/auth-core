"""End to end: real adapters, real orchestration, the real socket, no host."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from fakes import (
    FakeAuthenticator,
    FakeClock,
    FakeFingerprintTransport,
    FakeVoxSource,
    reading,
    transcript,
)

from auth_core.adapters import FingerprintAdapter, PasswordAdapter, VoiceAdapter
from auth_core.adapters.base import Registry
from auth_core.audit import AuditLog
from auth_core.config import Settings
from auth_core.daemon import AuthDaemon, DaemonClient
from auth_core.errors import AdapterUnavailable, ExitCode
from auth_core.factors import Factor
from auth_core.orchestrator import Orchestrator
from auth_core.tiers import Tier

NOW = 1_800_000_000.0
ROOT = Path(__file__).resolve().parents[1]


def settings(tmp_path: Path) -> Settings:
    return Settings(
        socket_path=tmp_path / "run" / "daemon.sock",
        vox_state_paths=(tmp_path / "vox" / "state.json",),
        vox_socket_paths=(tmp_path / "vox" / "vox.sock",),
        vox_events_paths=(tmp_path / "vox" / "events.jsonl",),
        owner="kpihx",
        audit_path=tmp_path / "state" / "audit.jsonl",
    )


def voice_adapter(
    clock: FakeClock, *, presence: list[object], transcripts: list[object]
) -> VoiceAdapter:
    return VoiceAdapter(
        FakeVoxSource(presence=presence, transcripts=transcripts),
        owner="kpihx",
        poll_s=0.1,
        clock=clock,
        sleep=clock.sleep(),
    )


# -- one tier at a time -----------------------------------------------------------
async def test_relaxed_through_the_real_voice_adapter() -> None:
    clock = FakeClock(now=NOW)
    adapter = voice_adapter(clock, presence=[reading(timestamp=NOW)], transcripts=[])
    decision = await Orchestrator(Registry([adapter]), owner="kpihx").verify(Tier.RELAXED)
    assert decision.granted is True
    assert decision.exit_code is ExitCode.GRANTED
    assert decision.attempts[0].legs[0].leg.label() == "voice:presence"


async def test_standard_through_a_real_spoken_challenge() -> None:
    clock = FakeClock(now=NOW)
    orchestrator = Orchestrator(Registry(), owner="kpihx")
    minted = orchestrator.issue(Tier.STANDARD)
    adapter = voice_adapter(
        clock,
        presence=[reading(timestamp=NOW)],
        transcripts=[[transcript(minted.phrase, timestamp=NOW)]],
    )
    orchestrator.registry.register(adapter)
    decision = await orchestrator.verify(Tier.STANDARD, challenge=minted)
    assert decision.granted is True
    assert decision.trust == 0.75
    evidence = decision.attempts[0].legs[0].evidence
    assert evidence["evidence"]["transcript"] == minted.phrase
    assert evidence["evidence"]["mode"] == "challenge"


async def test_critical_through_a_real_fingerprint_adapter() -> None:
    transport = FakeFingerprintTransport(outcome="verify-match")
    adapter = FingerprintAdapter(transport, owner="kpihx")
    decision = await Orchestrator(Registry([adapter]), owner="kpihx").verify(Tier.CRITICAL)
    assert decision.granted is True
    assert decision.exit_code is ExitCode.GRANTED
    assert decision.attempts[0].legs[0].evidence["evidence"]["result"] == "verify-match"


async def test_critical_falls_back_to_voice_plus_password() -> None:
    clock = FakeClock(now=NOW)
    fingerprint = FingerprintAdapter(
        FakeFingerprintTransport(connect_error=AdapterUnavailable("no reader")), owner="kpihx"
    )
    password = PasswordAdapter(FakeAuthenticator(code=0))
    orchestrator = Orchestrator(Registry([fingerprint, password]), owner="kpihx")
    minted = orchestrator.issue(Tier.CRITICAL)
    voice = voice_adapter(
        clock,
        presence=[reading(trust=0.95, timestamp=NOW)],
        transcripts=[[transcript(minted.phrase, timestamp=NOW)]],
    )
    orchestrator.registry.register(voice)
    decision = await orchestrator.verify(Tier.CRITICAL, challenge=minted, secret="hunter2")
    assert decision.granted is True
    assert decision.attempts[0].outcome == "unavailable"
    assert decision.attempts[1].ok is True
    assert [leg.leg.label() for leg in decision.attempts[1].legs] == [
        "voice:challenge",
        "password",
    ]


async def test_a_wrong_phrase_never_grants_a_critical_tier() -> None:
    clock = FakeClock(now=NOW)
    fingerprint = FingerprintAdapter(
        FakeFingerprintTransport(connect_error=AdapterUnavailable("no reader")), owner="kpihx"
    )
    voice = voice_adapter(
        clock,
        presence=[reading(trust=0.95, timestamp=NOW)],
        transcripts=[[transcript("something else", timestamp=NOW)]],
    )
    fake_password = FakeAuthenticator(code=0)
    password = PasswordAdapter(fake_password)
    orchestrator = Orchestrator(Registry([fingerprint, voice, password]), owner="kpihx")
    minted = orchestrator.issue(Tier.CRITICAL)
    decision = await orchestrator.verify(
        Tier.CRITICAL, challenge=minted, secret="hunter2", timeout_s=0.3
    )
    assert decision.granted is False
    assert fake_password.attempts == []
    assert decision.exit_code is ExitCode.DENIED


async def test_audit_records_a_full_critical_verification(tmp_path: Path) -> None:
    audit = AuditLog(tmp_path / "state" / "audit.jsonl")
    transport = FakeFingerprintTransport(outcome="verify-match")
    orchestrator = Orchestrator(
        Registry([FingerprintAdapter(transport, owner="kpihx")]), owner="kpihx", audit=audit
    )
    decision = await orchestrator.verify(Tier.CRITICAL)
    assert decision.granted is True
    text = (tmp_path / "state" / "audit.jsonl").read_text(encoding="utf-8")
    assert '"event": "verify"' in text
    assert '"granted": true' in text
    assert "***" not in text


# -- daemon, real socket, real adapters -------------------------------------------
async def test_the_daemon_serves_a_real_challenge(tmp_path: Path) -> None:
    clock = FakeClock(now=NOW)
    minted: dict[str, object] = {}

    class PhraseAwareVoice(VoiceAdapter):
        """A voice source that answers the phrase the daemon actually issued."""

        async def verify(self, request):  # type: ignore[no-untyped-def]
            minted["phrase"] = request.challenge
            return await super().verify(request)

    source = FakeVoxSource(
        presence=[reading(timestamp=NOW)],
        transcripts=[],
    )
    adapter = PhraseAwareVoice(source, owner="kpihx", poll_s=0.1, clock=clock, sleep=clock.sleep())
    # Rewrite the transcript once the client has the phrase; the fake is a queue.
    original_transcripts = source.transcripts

    async def transcripts(since=None):  # type: ignore[no-untyped-def]
        source.transcript_script = [
            [transcript(str(minted.get("phrase") or "amber alloy beacon"), timestamp=NOW)]
        ]
        return await original_transcripts(since)

    source.transcripts = transcripts  # type: ignore[method-assign]

    configured = settings(tmp_path)
    daemon = AuthDaemon(
        configured,
        Orchestrator(Registry([adapter]), owner="kpihx"),
    )
    await daemon.start()
    client = DaemonClient(configured.socket_path)
    try:
        challenge = await client.challenge("standard")
        decision = await client.verify("standard", factor="voice", challenge=challenge["nonce"])
        assert decision["granted"] is True
        assert decision["session"]
        covered = await client.verify("standard", token=decision["session"])
        assert covered["granted"] is True
        assert covered["reason"].startswith("covered by")
    finally:
        await daemon.close()


async def test_the_daemon_refuses_a_critical_verification_without_a_provider(
    tmp_path: Path,
) -> None:
    configured = settings(tmp_path)
    daemon = AuthDaemon(configured, Orchestrator(Registry(), owner="kpihx"))
    await daemon.start()
    client = DaemonClient(configured.socket_path)
    try:
        decision = await client.verify("critical")
        assert decision["granted"] is False
        assert decision["exit_code"] == int(ExitCode.UNAVAILABLE)
    finally:
        await daemon.close()


# -- the installed binary ---------------------------------------------------------
def child_env(tmp_path: Path) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "PYTHONPATH": str(ROOT / "src"),
            "AUTH_CORE_SOCKET": str(tmp_path / "run" / "daemon.sock"),
            "AUTH_CORE_AUDIT": str(tmp_path / "state" / "audit.jsonl"),
            "AUTH_CORE_VOX_ROOTS": str(tmp_path / "vox"),
            "AUTH_CORE_OWNER": "kpihx",
        }
    )
    return env


def test_the_module_reports_its_version(tmp_path: Path) -> None:
    import subprocess

    completed = subprocess.run(
        [sys.executable, "-m", "auth_core", "--version"],
        capture_output=True,
        text=True,
        timeout=30,
        env=child_env(tmp_path),
        check=False,
    )
    assert completed.returncode == 0
    assert "auth-core 0.1.0" in completed.stdout


async def test_the_daemon_binary_announces_itself_and_stops_on_sigterm(tmp_path: Path) -> None:
    socket_path = tmp_path / "run" / "daemon.sock"
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "auth_core",
        "daemon",
        "--socket",
        str(socket_path),
        "--json",
        "--no-audit",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=child_env(tmp_path),
    )
    try:
        assert process.stdout is not None
        line = await asyncio.wait_for(process.stdout.readline(), timeout=30)
        ready = json.loads(line)
        assert ready["ready"] is True
        assert Path(ready["socket"]) == socket_path
        assert ready["pid"] == process.pid
        client = DaemonClient(socket_path)
        assert (await client.ping())["pong"] is True
        status = await client.status()
        assert [item["factor"] for item in status["adapters"]] == [
            "fingerprint",
            "voice",
            "password",
        ]
        process.terminate()
        code = await asyncio.wait_for(process.wait(), timeout=30)
        assert code == 0
        assert not socket_path.exists()
    finally:
        if process.returncode is None:  # pragma: no cover - only on a hung child
            process.kill()
            await process.wait()


async def test_the_cli_binary_can_ask_a_daemon(tmp_path: Path) -> None:
    """The real CLI, the real daemon, and a scripted provider in between."""
    from fakes import ScriptedAdapter

    configured = settings(tmp_path)
    daemon = AuthDaemon(
        configured,
        Orchestrator(
            Registry([ScriptedAdapter(Factor.FINGERPRINT, results=[True, True])]),
            owner="kpihx",
        ),
    )
    await daemon.start()
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "auth_core",
            "verify",
            "--tier",
            "critical",
            "--factor",
            "fingerprint",
            "--socket",
            str(configured.socket_path),
            "--json",
            "--no-audit",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(tmp_path),
        )
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=30)
        assert process.returncode == 0, stderr.decode()
        payload = json.loads(stdout)
        assert payload["result"]["granted"] is True
        assert payload["result"]["via"] == "daemon"
    finally:
        await daemon.close()


async def test_the_cli_binary_exits_two_when_nothing_is_available(tmp_path: Path) -> None:
    configured = settings(tmp_path)
    daemon = AuthDaemon(configured, Orchestrator(Registry(), owner="kpihx"))
    await daemon.start()
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "auth_core",
            "verify",
            "--tier",
            "standard",
            "--socket",
            str(configured.socket_path),
            "--json",
            "--no-audit",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(tmp_path),
        )
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=30)
        assert process.returncode == int(ExitCode.UNAVAILABLE)
        assert json.loads(stdout)["result"]["granted"] is False
    finally:
        await daemon.close()


async def test_the_cli_status_binary_sees_the_daemon(tmp_path: Path) -> None:
    configured = settings(tmp_path)
    daemon = AuthDaemon(configured, Orchestrator(Registry(), owner="kpihx"))
    await daemon.start()
    try:
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "auth_core",
            "status",
            "--socket",
            str(configured.socket_path),
            "--json",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env(tmp_path),
        )
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=30)
        assert process.returncode == 0
        payload = json.loads(stdout)
        assert payload["daemon"]["pid"] == os.getpid()
        assert payload["daemon"]["protocol"] == 1
        assert [item["tier"] for item in payload["policies"]] == [
            "relaxed",
            "standard",
            "critical",
        ]
    finally:
        await daemon.close()
