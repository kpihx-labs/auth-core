"""The CLI: parse the wish, render the decision, and let the exit code speak."""

from __future__ import annotations

import asyncio
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from fakes import ScriptedAdapter

from auth_core import cli
from auth_core.adapters.base import Registry
from auth_core.cli import (
    _presenter,
    _print_status,
    _prompt_secret,
    _render_error,
    _render_payload,
    _settings,
    _stdin_secret,
    build_parser,
    main,
)
from auth_core.errors import DaemonError, ExitCode, TierError
from auth_core.factors import Availability, Factor
from auth_core.orchestrator import Decision
from auth_core.tiers import Selector, Tier


class FakeStdin:
    def __init__(self, data: bytes = b"", *, tty: bool = False) -> None:
        self.buffer = io.BytesIO(data)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("AUTH_CORE_SOCKET", str(tmp_path / "run" / "daemon.sock"))
    monkeypatch.setenv("AUTH_CORE_AUDIT", str(tmp_path / "state" / "audit.jsonl"))
    monkeypatch.setenv("AUTH_CORE_OWNER", "kpihx")
    monkeypatch.setenv("AUTH_CORE_VOX_ROOTS", str(tmp_path / "vox"))
    return tmp_path


@pytest.fixture
def wiring(monkeypatch: pytest.MonkeyPatch):
    def install(*adapters: ScriptedAdapter) -> Registry:
        registry = Registry(adapters)
        monkeypatch.setattr(cli, "build_registry", lambda _settings: registry)
        return registry

    return install


# -- parsing ----------------------------------------------------------------------
def test_verify_defaults_to_standard_and_any(env: Path) -> None:
    args = build_parser().parse_args(["verify"])
    assert args.command == "verify"
    assert args.tier == "standard"
    assert args.factor == "any"
    assert args.json is False
    assert args.password_stdin is False


def test_tiers_and_factors_are_constrained(env: Path) -> None:
    parser = build_parser()
    for tier in ("relaxed", "standard", "critical"):
        assert parser.parse_args(["verify", "--tier", tier]).tier == tier
    for factor in ("any", "fingerprint", "voice", "password"):
        assert parser.parse_args(["verify", "--factor", factor]).factor == factor
    with pytest.raises(SystemExit):
        parser.parse_args(["verify", "--tier", "root"])
    with pytest.raises(SystemExit):
        parser.parse_args(["verify", "--factor", "face"])


def test_a_command_is_required(env: Path) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args([])


def test_a_usage_error_exits_three(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """2 means "no provider", so argparse's own 2 must never leak out."""
    with pytest.raises(SystemExit) as caught:
        build_parser().parse_args(["verify", "--tier", "root"])
    assert caught.value.code == int(ExitCode.ERROR)
    assert "invalid choice" in capsys.readouterr().err


def test_a_non_positive_timeout_is_refused(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for bad in ("0", "-1", "soon"):
        with pytest.raises(SystemExit) as caught:
            build_parser().parse_args(["verify", "--timeout", bad])
        assert caught.value.code == int(ExitCode.ERROR)
    assert "greater than zero" in capsys.readouterr().err


def test_a_positive_timeout_is_kept(env: Path) -> None:
    assert build_parser().parse_args(["verify", "--timeout", "2.5"]).timeout == 2.5


def test_help_exits_zero(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        build_parser().parse_args(["--help"])
    assert caught.value.code == 0
    assert "verify" in capsys.readouterr().out


def test_version_is_printed_and_exits_zero(env: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        build_parser().parse_args(["--version"])
    assert caught.value.code == 0
    assert "auth-core" in capsys.readouterr().out


def test_settings_honour_the_socket_flag(env: Path) -> None:
    args = build_parser().parse_args(["verify", "--socket", "/tmp/elsewhere.sock"])
    settings = _settings(args)
    assert settings.socket_path == Path("/tmp/elsewhere.sock")
    assert settings.owner == "kpihx"


# -- local verify -----------------------------------------------------------------
def test_a_local_grant_exits_zero(env: Path, wiring, capsys: pytest.CaptureFixture[str]) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, results=[True]))
    code = main(["verify", "--tier", "relaxed", "--json", "--no-audit"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["result"]["granted"] is True
    assert payload["result"]["exit_code"] == 0


def test_a_local_denial_exits_one(env: Path, wiring, capsys: pytest.CaptureFixture[str]) -> None:
    wiring(
        ScriptedAdapter(Factor.VOICE, results=[False]),
        ScriptedAdapter(Factor.FINGERPRINT, results=[False]),
    )
    code = main(["verify", "--tier", "standard", "--json", "--no-audit"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["result"]["granted"] is False
    assert payload["result"]["trust"] == 0.0


def test_unavailable_providers_exit_two(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring()
    code = main(["verify", "--tier", "standard", "--json", "--no-audit"])
    assert code == 2
    assert json.loads(capsys.readouterr().out)["result"]["exit_code"] == 2


def test_plain_output_reads_like_a_sentence(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, results=[True]))
    assert main(["verify", "--tier", "relaxed", "--no-audit"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("GRANTED")
    assert "tier=relaxed" in out
    assert "[ok] voice:presence" in out


def test_the_factor_flag_restricts_the_proof(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    fingerprint = ScriptedAdapter(Factor.FINGERPRINT, results=[True])
    wiring(fingerprint, ScriptedAdapter(Factor.VOICE, results=[False]))
    assert main(["verify", "--tier", "standard", "--factor", "fingerprint", "--no-audit"]) == 0
    assert fingerprint.requests


def test_a_spoken_challenge_is_shown_on_stderr(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, results=[True]))
    assert main(["verify", "--tier", "standard", "--no-audit"]) == 0
    captured = capsys.readouterr()
    assert "say this phrase:" in captured.err
    assert "say this phrase:" not in captured.out


def test_the_password_can_come_from_stdin(
    env: Path, wiring, monkeypatch: pytest.MonkeyPatch
) -> None:
    password = ScriptedAdapter(Factor.PASSWORD, results=[True])
    wiring(
        ScriptedAdapter(Factor.FINGERPRINT, results=[False]),
        ScriptedAdapter(Factor.VOICE, results=[True]),
        password,
    )
    monkeypatch.setattr(sys, "stdin", FakeStdin(b"hunter2\n"))
    code = main(
        [
            "verify",
            "--tier",
            "critical",
            "--factor",
            "voice",
            "--password-stdin",
            "--no-audit",
        ]
    )
    assert code == 0
    assert password.requests[0].secret == "hunter2"


def test_a_verify_is_audited_when_enabled(env: Path, wiring) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, results=[True]))
    assert main(["verify", "--tier", "relaxed"]) == 0
    text = (env / "state" / "audit.jsonl").read_text(encoding="utf-8")
    assert '"event": "verify"' in text
    assert "kpihx" in text


# -- the daemon path --------------------------------------------------------------
class StubClient:
    instances: list[StubClient] = []
    refuse = False

    def __init__(self, socket_path: Path, **_kwargs: Any) -> None:
        self.socket_path = socket_path
        self.calls: list[tuple[str, dict[str, Any]]] = []
        StubClient.instances.append(self)

    async def challenge(self, tier: str) -> dict[str, Any]:
        if StubClient.refuse:
            raise DaemonError("no daemon here", detail="gone")
        self.calls.append(("challenge", {"tier": tier}))
        return {"phrase": "amber alloy beacon", "nonce": "nonce-1"}

    async def verify(self, tier: str, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(("verify", {"tier": tier, **kwargs}))
        return {
            "granted": True,
            "tier": tier,
            "factor": kwargs.get("factor", "any"),
            "trust": 0.75,
            "reason": "ok",
            "exit_code": 0,
            "attempts": [],
            "session": "session-token",
            "session_tier": tier,
        }


@pytest.fixture
def stub_client(monkeypatch: pytest.MonkeyPatch):
    StubClient.instances = []
    StubClient.refuse = False
    monkeypatch.setattr(cli, "DaemonClient", StubClient)
    return StubClient


def test_verify_through_a_daemon_shows_the_phrase(
    env: Path, stub_client, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["verify", "--tier", "standard", "--socket", "/tmp/d.sock", "--no-audit"])
    assert code == 0
    client = stub_client.instances[0]
    assert client.socket_path == Path("/tmp/d.sock")
    verify_call = dict(client.calls)["verify"]
    assert verify_call["challenge"] == "nonce-1"
    captured = capsys.readouterr()
    assert "say this phrase: amber alloy beacon" in captured.err
    assert "via=daemon" in captured.out


def test_a_token_request_sends_the_token(
    env: Path, stub_client, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "verify",
            "--tier",
            "relaxed",
            "--token",
            "existing",
            "--socket",
            "/tmp/d.sock",
            "--json",
            "--no-audit",
        ]
    )
    assert code == 0
    verify_call = dict(stub_client.instances[0].calls)["verify"]
    assert verify_call["token"] == "existing"
    # A session already proves the tier: no phrase is minted, and none is asked.
    assert "challenge" not in dict(stub_client.instances[0].calls)
    captured = capsys.readouterr()
    assert "say this phrase:" not in captured.err
    payload = json.loads(captured.out)
    assert payload["result"]["via"] == "daemon"


def test_a_relaxed_daemon_verify_asks_for_no_phrase(
    env: Path, stub_client, capsys: pytest.CaptureFixture[str]
) -> None:
    """Relaxed is a presence check: the contract forbids asking for a phrase."""
    assert main(["verify", "--tier", "relaxed", "--socket", "/tmp/d.sock", "--no-audit"]) == 0
    client = stub_client.instances[0]
    assert "challenge" not in dict(client.calls)
    assert dict(client.calls)["verify"]["challenge"] is None
    assert "say this phrase:" not in capsys.readouterr().err


def test_a_fingerprint_only_daemon_verify_asks_for_no_phrase(
    env: Path, stub_client, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        [
            "verify",
            "--tier",
            "standard",
            "--factor",
            "fingerprint",
            "--socket",
            "/tmp/d.sock",
            "--no-audit",
        ]
    )
    assert code == 0
    client = stub_client.instances[0]
    assert "challenge" not in dict(client.calls)
    assert dict(client.calls)["verify"]["challenge"] is None
    assert "say this phrase:" not in capsys.readouterr().err


def test_a_critical_daemon_verify_asks_for_the_password_first(
    env: Path, stub_client, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_prompt_secret", lambda _user: "hunter2")
    assert main(["verify", "--tier", "critical", "--socket", "/tmp/d.sock", "--no-audit"]) == 0
    verify_call = dict(stub_client.instances[0].calls)["verify"]
    assert verify_call["password"] == "hunter2"
    assert "critical tier" in capsys.readouterr().err


def test_a_cancelled_password_prompt_is_not_announced(
    env: Path, stub_client, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The operator declined to type: the sensor alternative is still offered."""
    monkeypatch.setattr(cli, "_prompt_secret", lambda _user: None)
    assert main(["verify", "--tier", "critical", "--socket", "/tmp/d.sock", "--no-audit"]) == 0
    verify_call = dict(stub_client.instances[0].calls)["verify"]
    assert verify_call["password"] is None
    assert "critical tier" not in capsys.readouterr().err


def test_a_critical_daemon_verify_without_a_terminal_asks_nothing(
    env: Path, stub_client, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """No tty, no prompt: the fingerprint alternative must not be held up."""
    monkeypatch.setattr(cli, "_prompt_secret", lambda _user: None)
    assert main(["verify", "--tier", "critical", "--socket", "/tmp/d.sock", "--no-audit"]) == 0
    verify_call = dict(stub_client.instances[0].calls)["verify"]
    assert verify_call["password"] is None
    assert "critical tier" not in capsys.readouterr().err


def test_a_daemon_verify_can_read_the_password_from_stdin(
    env: Path, stub_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "stdin", FakeStdin(b"hunter2\n"))
    assert (
        main(
            [
                "verify",
                "--tier",
                "standard",
                "--socket",
                "/tmp/d.sock",
                "--password-stdin",
                "--no-audit",
            ]
        )
        == 0
    )
    verify_call = dict(stub_client.instances[0].calls)["verify"]
    assert verify_call["password"] == "hunter2"


def test_a_daemon_refusal_exits_four(
    env: Path, stub_client, capsys: pytest.CaptureFixture[str]
) -> None:
    stub_client.refuse = True
    code = main(["verify", "--tier", "standard", "--socket", "/tmp/d.sock", "--json", "--no-audit"])
    assert code == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["error"]["error"] == "DaemonError"


# -- status -----------------------------------------------------------------------
def test_status_lists_adapters_and_tiers(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring(
        ScriptedAdapter(Factor.VOICE, available=True, detail="microphone ready"),
        ScriptedAdapter(Factor.PASSWORD, available=False, detail="no PAM policy"),
    )
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "daemon     not running" in out
    assert "voice        available   microphone ready" in out
    assert "password     unavailable no PAM policy" in out
    assert "relaxed" in out
    assert "critical" in out


def test_status_json_is_machine_readable(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, available=True, detail="ready"))
    assert main(["status", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == cli.__version__
    assert payload["owner"] == "kpihx"
    assert payload["daemon"] is None
    assert payload["daemon_error"] is None
    assert payload["adapters"][0]["factor"] == "voice"
    assert [item["tier"] for item in payload["policies"]] == [
        "relaxed",
        "standard",
        "critical",
    ]


def test_status_asks_a_running_daemon(
    env: Path,
    wiring,
    stub_client,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, available=True, detail="ready"))
    socket_path = Path(env / "run" / "daemon.sock")
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    socket_path.write_text("", encoding="utf-8")

    async def status(self) -> dict[str, Any]:
        return {"pid": 4242, "uptime_s": 7.0, "sessions": {"active": 2}}

    monkeypatch.setattr(stub_client, "status", status, raising=False)
    assert main(["status"]) == 0
    assert "daemon     running  pid=4242" in capsys.readouterr().out


def test_status_reports_an_unreachable_daemon(
    env: Path,
    wiring,
    stub_client,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, available=True, detail="ready"))
    socket_path = Path(env / "run" / "daemon.sock")
    socket_path.parent.mkdir(parents=True, exist_ok=True)
    socket_path.write_text("", encoding="utf-8")

    async def status(self) -> dict[str, Any]:
        raise DaemonError("connection refused")

    monkeypatch.setattr(stub_client, "status", status, raising=False)
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "daemon     unreachable" in out
    assert "connection refused" in out


def test_print_status_handles_a_daemon_without_sessions(
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = {
        "version": "0.1.0",
        "socket": "/tmp/x.sock",
        "owner": None,
        "daemon": {"pid": 1, "uptime_s": 1.0},
        "daemon_error": None,
    }
    available = (Availability(factor=Factor.VOICE, available=True, detail="ready"),)
    _print_status(payload, available)
    out = capsys.readouterr().out
    assert "sessions=0" in out
    assert "owner      -" in out


# -- rendering helpers ------------------------------------------------------------
def test_render_payload_json_returns_the_exit_code(capsys: pytest.CaptureFixture[str]) -> None:
    assert _render_payload({"granted": False, "exit_code": 3}, json_mode=True) == 3
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"ok": True, "result": {"granted": False, "exit_code": 3}}


def test_render_payload_plain_reports_each_leg(capsys: pytest.CaptureFixture[str]) -> None:
    payload = {
        "granted": True,
        "tier": "standard",
        "factor": "any",
        "trust": 0.75,
        "reason": "fine",
        "elapsed_ms": 1500,
        "exit_code": 0,
        "attempts": [{"legs": [{"ok": True, "leg": "fingerprint", "reason": "matched"}]}],
        "session": "abcdef0123456789",
        "session_tier": "standard",
    }
    assert _render_payload(payload, json_mode=False) == 0
    out = capsys.readouterr().out
    assert "GRANTED tier=standard" in out
    assert "in 1.50s" in out
    assert "[ok] fingerprint" in out
    assert "session=abcdef01…" in out


def test_render_payload_plain_denied_without_attempts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    payload = {"granted": False, "tier": "critical", "reason": "no", "elapsed_ms": 0}
    assert _render_payload(payload, json_mode=False) == int(ExitCode.DENIED)
    assert "DENIED  tier=critical" in capsys.readouterr().out


def test_render_decision_from_the_orchestrator(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring(ScriptedAdapter(Factor.VOICE, results=[True]))
    assert main(["verify", "--tier", "relaxed", "--no-audit"]) == 0
    assert "GRANTED" in capsys.readouterr().out


def test_render_error_plain(capsys: pytest.CaptureFixture[str]) -> None:
    assert _render_error(TierError("unknown tier", detail="expected relaxed"), json_mode=False) == 3
    err = capsys.readouterr().err
    assert "auth-core: unknown tier (expected relaxed)" in err


def test_render_error_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert _render_error(DaemonError("no daemon"), json_mode=True) == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 4


def test_main_translates_an_auth_error(
    env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def boom(_args: Any) -> int:
        raise DaemonError("no daemon", detail="absent")

    monkeypatch.setattr(cli, "_dispatch", boom)
    assert main(["verify", "--json"]) == 4
    payload = json.loads(capsys.readouterr().out)
    assert payload["error"]["detail"] == "absent"


def test_main_returns_130_on_interrupt(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupt(_args: Any) -> int:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_dispatch", interrupt)
    assert main(["verify"]) == 130


# -- small helpers ----------------------------------------------------------------
def test_presenter_writes_to_the_given_stream() -> None:
    stream = io.StringIO()
    _presenter(stream)("amber alloy beacon")
    assert "say this phrase: amber alloy beacon" in stream.getvalue()


def test_presenter_defaults_to_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    _presenter()("amber alloy")
    captured = capsys.readouterr()
    assert "amber alloy" in captured.err
    assert captured.out == ""


def test_prompt_secret_is_silent_on_a_non_tty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "stdin", FakeStdin(b"hunter2\n"))
    assert _prompt_secret("kpihx") is None


def test_prompt_secret_asks_when_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", FakeStdin(tty=True))
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt: "hunter2")
    assert _prompt_secret("kpihx") == "hunter2"


def test_prompt_secret_survives_an_interrupt(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(_prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr(sys, "stdin", FakeStdin(tty=True))
    monkeypatch.setattr(cli.getpass, "getpass", interrupted)
    assert _prompt_secret("kpihx") is None


def test_stdin_secret_strips_the_newline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", FakeStdin(b"hunter2\r\n"))
    assert _stdin_secret() == "hunter2"


def test_stdin_secret_of_nothing_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdin", FakeStdin(b""))
    assert _stdin_secret() is None


def test_audit_can_be_disabled_by_the_environment(
    env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUTH_CORE_AUDIT", "off")
    args = build_parser().parse_args(["verify"])
    audit = cli._audit(cli.Settings.from_env(), args)
    assert audit.enabled is False


def test_no_audit_flag_disables_the_log(env: Path) -> None:
    args = build_parser().parse_args(["verify", "--no-audit"])
    assert cli._audit(cli.Settings.from_env(), args).enabled is False


def test_a_decision_serialises_with_every_attempt(
    env: Path, wiring, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring(
        ScriptedAdapter(Factor.VOICE, results=[False]),
        ScriptedAdapter(Factor.FINGERPRINT, results=[True]),
    )
    assert main(["verify", "--tier", "standard", "--json", "--no-audit"]) == 0
    payload = json.loads(capsys.readouterr().out)["result"]
    assert len(payload["attempts"]) == 2
    assert payload["attempts"][0]["outcome"] == "refused"
    assert payload["attempts"][1]["ok"] is True


def test_dispatch_rejects_an_unknown_command() -> None:
    args = build_parser().parse_args(["status"])
    args.command = "sudo"
    with pytest.raises(AssertionError):
        asyncio.run(cli._dispatch(args))


# -- the daemon command -----------------------------------------------------------
def test_the_daemon_command_serves_until_signalled(
    env: Path,
    wiring,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    wiring()

    class FakeDaemon:
        def __init__(self, settings, orchestrator, *, sessions=None, audit=None) -> None:
            self.settings = settings
            self.sessions = sessions
            self.audit = audit
            self.started = False
            self.closed = False
            created.append(self)

        async def start(self):
            self.started = True
            return self

        async def close(self):
            self.closed = True

    class InstantEvent:
        def __init__(self) -> None:
            self.signalled = False

        def set(self) -> None:
            self.signalled = True

        async def wait(self) -> bool:
            return True

    created: list[FakeDaemon] = []
    monkeypatch.setattr(cli, "AuthDaemon", FakeDaemon)
    monkeypatch.setattr(cli.asyncio, "Event", InstantEvent)
    assert main(["daemon", "--socket", str(env / "d.sock"), "--json", "--no-audit"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is True
    assert payload["socket"] == str(env / "d.sock")
    assert created[0].started is True
    assert created[0].closed is True
    assert created[0].sessions is not None


def test_the_daemon_command_is_readable_without_json(
    env: Path, wiring, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    wiring()

    class FakeDaemon:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            pass

        async def start(self):
            return self

        async def close(self):
            return None

    class InstantEvent:
        def set(self) -> None:
            pass

        async def wait(self) -> bool:
            return True

    monkeypatch.setattr(cli, "AuthDaemon", FakeDaemon)
    monkeypatch.setattr(cli.asyncio, "Event", InstantEvent)
    assert main(["daemon", "--socket", str(env / "d.sock"), "--no-audit"]) == 0
    err = capsys.readouterr().err
    assert "listening on" in err
    assert "pid" in err


def test_python_dash_m_runs_the_cli(env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import runpy

    monkeypatch.setattr(cli, "main", lambda argv=None: 7)
    with pytest.raises(SystemExit) as caught:
        runpy.run_module("auth_core", run_name="__main__")
    assert caught.value.code == 7


def test_selector_and_tier_are_parseable_from_the_cli_values() -> None:
    assert cli.parse_tier("critical") is Tier.CRITICAL
    assert cli.parse_selector("any") is Selector.ANY


def test_a_decision_object_can_be_rendered_directly(
    env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    decision = Decision(
        granted=True,
        tier=Tier.RELAXED,
        selector=Selector.ANY,
        trust=0.3,
        reason="fine",
        username="kpihx",
    )
    assert cli._render_decision(decision, json_mode=False) == 0
    assert "GRANTED" in capsys.readouterr().out
