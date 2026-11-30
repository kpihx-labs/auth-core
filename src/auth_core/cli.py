"""``auth-core``: verify a tier, run the daemon, say what is available.

The CLI never decides policy: it parses the operator's wish, builds the real
adapters (or talks to a daemon that owns them), and renders the decision. Exit
codes are the contract, ``--json`` is for agents, and no secret ever appears on
the command line, in the environment, or in a log.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import getpass
import json
import os
import signal
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, NoReturn

from auth_core import __version__, thresholds
from auth_core.adapters import build_registry
from auth_core.audit import AuditLog
from auth_core.config import Settings
from auth_core.daemon import AuthDaemon, DaemonClient
from auth_core.errors import AuthError, ExitCode
from auth_core.factors import Availability, Selector
from auth_core.orchestrator import Decision, Orchestrator
from auth_core.session import SessionStore
from auth_core.tiers import Tier, describe_policies, parse_selector, parse_tier, policy_for

PROGRAM = "auth-core"
DISABLED = frozenset({"0", "off", "none", "false", "no"})


class Parser(argparse.ArgumentParser):
    """Usage errors exit ``ExitCode.ERROR`` (3), never 2.

    argparse's own choice, 2, collides with ``UNAVAILABLE``: a script must be able
    to tell "you typed the flag wrong" from "no provider is reachable".
    """

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"{PROGRAM}: {message}", file=sys.stderr)
        raise SystemExit(int(ExitCode.ERROR))


def positive_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number of seconds") from exc
    if seconds <= 0:
        raise argparse.ArgumentTypeError("the timeout must be greater than zero")
    return seconds


# -- argument parsing ------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog=PROGRAM,
        description="Sovereign local authentication: fingerprint, voice, password.",
        epilog="Exit codes: 0 granted, 1 denied, 2 unavailable, 3 error, 4 daemon.",
    )
    parser.add_argument("--version", action="version", version=f"{PROGRAM} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    verify = sub.add_parser("verify", help="ask for a proof and decide")
    verify.add_argument(
        "--tier",
        default=str(Tier.STANDARD),
        choices=[str(t) for t in Tier],
        help="security tier (default: standard)",
    )
    verify.add_argument(
        "--factor",
        default=str(Selector.ANY),
        choices=[str(s) for s in Selector],
        help="restrict the proof to one factor (default: any)",
    )
    verify.add_argument("--user", default=None, help="the account the proof is for")
    verify.add_argument(
        "--timeout",
        type=positive_seconds,
        default=None,
        help="seconds per leg (default: from the tier)",
    )
    verify.add_argument(
        "--socket", default=None, help="ask a running daemon instead of using local providers"
    )
    verify.add_argument("--token", default=None, help="reuse a session token issued by the daemon")
    verify.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the password from the first line of stdin (never from argv)",
    )
    verify.add_argument("--json", action="store_true", help="machine-readable decision")
    verify.add_argument("--no-audit", action="store_true", help="do not write the audit record")

    daemon = sub.add_parser("daemon", help="own the providers on a local socket")
    daemon.add_argument("--socket", default=None, help="socket path")
    daemon.add_argument("--json", action="store_true", help="one JSON line when ready")
    daemon.add_argument("--no-audit", action="store_true", help="do not write audit records")

    status = sub.add_parser("status", help="what is reachable, and what each tier demands")
    status.add_argument("--socket", default=None, help="also ask a running daemon")
    status.add_argument("--json", action="store_true", help="machine-readable status")
    return parser


# -- entry point -----------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_dispatch(args))
    except AuthError as exc:
        return _render_error(exc, json_mode=bool(getattr(args, "json", False)))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:  # pragma: no cover - a closed pipe is not our problem
        return int(ExitCode.ERROR)


async def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "verify":
        return await _verify(args)
    if args.command == "daemon":
        return await _serve(args)
    if args.command == "status":
        return await _status(args)
    raise AssertionError(f"unhandled command {args.command!r}")  # pragma: no cover


# -- settings and wiring ---------------------------------------------------------
def _settings(args: argparse.Namespace) -> Settings:
    settings = Settings.from_env()
    socket = getattr(args, "socket", None)
    if socket:
        settings = replace(settings, socket_path=Path(socket))
    return settings


def _audit(settings: Settings, args: argparse.Namespace) -> AuditLog:
    disabled = os.environ.get("AUTH_CORE_AUDIT", "").strip().lower() in DISABLED
    return AuditLog(
        settings.audit_path,
        enabled=not (args.no_audit or disabled),
    )


def _presenter(stream: Any = None) -> Any:
    """Show the phrase on stderr: stdout stays a JSON document when asked."""

    def present(phrase: str) -> None:
        where = stream if stream is not None else sys.stderr
        print(f"{PROGRAM}: say this phrase: {phrase}", file=where, flush=True)

    return present


def _prompt_secret(username: str) -> str | None:
    if not sys.stdin.isatty():
        return None
    try:
        return getpass.getpass(f"{PROGRAM}: password for {username or 'the operator'}: ")
    except EOFError, KeyboardInterrupt:
        return None


def _stdin_secret() -> str | None:
    line = sys.stdin.buffer.readline()
    return line.decode("utf-8", "replace").rstrip("\r\n") if line else None


# -- verify ----------------------------------------------------------------------
async def _verify(args: argparse.Namespace) -> int:
    tier = parse_tier(args.tier)
    selector = parse_selector(args.factor)
    username = args.user
    settings = _settings(args)
    audit = _audit(settings, args)

    if args.token or args.socket:
        return await _verify_via_daemon(args, settings, tier, selector, username)

    orchestrator = Orchestrator(
        build_registry(settings),
        owner=settings.owner,
        presenter=_presenter(),
        secret_provider=_prompt_secret,
        audit=audit,
    )
    decision = await orchestrator.verify(
        tier,
        selector=selector,
        username=username,
        timeout_s=args.timeout,
        secret=_stdin_secret() if args.password_stdin else None,
    )
    return _render_decision(decision, json_mode=args.json)


async def _verify_via_daemon(
    args: argparse.Namespace,
    settings: Settings,
    tier: Tier,
    selector: Selector,
    username: str | None,
) -> int:
    client = DaemonClient(settings.socket_path, timeout=thresholds.DAEMON_REQUEST_TIMEOUT_S)
    password: str | None = None
    if args.password_stdin:
        password = _stdin_secret()
    elif tier is Tier.CRITICAL and selector is not Selector.FINGERPRINT:
        # The daemon cannot type for the operator; ask here, once, and only when a
        # critical alternative may need it. A fingerprint would have been faster.
        password = _prompt_secret(username or settings.owner or "")
        if password is not None:
            print(
                f"{PROGRAM}: critical tier — the password is asked before the sensor; "
                "the fingerprint alternative may still be the one used",
                file=sys.stderr,
                flush=True,
            )

    nonce: str | None = None
    if not args.token and policy_for(tier).needs_voice_challenge(selector):
        minted = await client.challenge(str(tier))
        print(f"{PROGRAM}: say this phrase: {minted['phrase']}", file=sys.stderr, flush=True)
        nonce = str(minted["nonce"])

    result = await client.verify(
        str(tier),
        factor=str(selector),
        username=username,
        challenge=nonce,
        password=password,
        token=args.token,
    )
    result = dict(result)
    result["via"] = "daemon"
    return _render_payload(result, json_mode=args.json)


# -- daemon ----------------------------------------------------------------------
async def _serve(args: argparse.Namespace) -> int:
    settings = _settings(args)
    audit = _audit(settings, args)
    orchestrator = Orchestrator(
        build_registry(settings),
        owner=settings.owner,
        presenter=None,  # the client owns the operator's screen
        secret_provider=None,
        audit=None,  # the daemon records its own view, once
    )
    daemon = AuthDaemon(settings, orchestrator, sessions=SessionStore(), audit=audit)
    await daemon.start()
    ready = {
        "ready": True,
        "socket": str(settings.socket_path),
        "pid": os.getpid(),
        "version": __version__,
        "owner": settings.owner,
    }
    if args.json:
        print(json.dumps(ready), flush=True)
    else:
        print(
            f"{PROGRAM} {__version__} listening on {settings.socket_path} "
            f"(pid {os.getpid()}, owner {settings.owner})",
            file=sys.stderr,
            flush=True,
        )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await stop.wait()
    finally:
        await daemon.close()
    return int(ExitCode.GRANTED)


# -- status ----------------------------------------------------------------------
async def _status(args: argparse.Namespace) -> int:
    settings = _settings(args)
    registry = build_registry(settings)
    available = await registry.probe_all()
    daemon_view: dict[str, Any] | None = None
    daemon_error: str | None = None
    if settings.socket_path.exists():
        try:
            daemon_view = await DaemonClient(settings.socket_path).status()
        except AuthError as exc:
            daemon_error = exc.message + (f": {exc.detail}" if exc.detail else "")

    payload: dict[str, Any] = {
        "version": __version__,
        "owner": settings.owner,
        "socket": str(settings.socket_path),
        "settings": settings.as_dict(),
        "daemon": daemon_view,
        "daemon_error": daemon_error,
        "adapters": [item.as_dict() for item in available],
        "policies": describe_policies(),
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, default=str))
        return int(ExitCode.GRANTED)
    _print_status(payload, available)
    return int(ExitCode.GRANTED)


def _print_status(payload: dict[str, Any], available: tuple[Availability, ...]) -> None:
    print(f"{PROGRAM} {payload['version']}")
    daemon_view = payload.get("daemon") or {}
    if daemon_view:
        print(
            f"daemon     running  pid={daemon_view.get('pid')}  uptime={daemon_view.get('uptime_s')}s"
            f"  sessions={daemon_view.get('sessions', {}).get('active', 0)}"
        )
    elif payload.get("daemon_error"):
        print(f"daemon     unreachable  ({payload['daemon_error']})")
    else:
        print("daemon     not running")
    print(f"socket     {payload['socket']}")
    print(f"owner      {payload['owner'] or '-'}")
    print("adapters")
    for item in available:
        flag = "available  " if item.available else "unavailable"
        print(f"  {str(item.factor):<12} {flag} {item.detail}")
    print("tiers")
    for policy in describe_policies():
        alternatives = " or ".join(
            "+".join(
                leg["factor"] if leg["factor"] != "voice" else f"voice:{leg['voice_mode']}"
                for leg in alternative
            )
            for alternative in policy["alternatives"]
        )
        print(
            f"  {str(policy['tier']):<10} trust>={float(policy['trust']):.2f}  "
            f"{float(policy['timeout_s']):>5.1f}s  {alternatives}"
        )
        print(f"             {policy['description']}")


# -- rendering -------------------------------------------------------------------
def _render_decision(decision: Decision, *, json_mode: bool) -> int:
    return _render_payload(decision.as_dict(), json_mode=json_mode)


def _render_payload(payload: dict[str, Any], *, json_mode: bool) -> int:
    if json_mode:
        print(json.dumps({"ok": True, "result": payload}, sort_keys=True, default=str))
        return int(payload.get("exit_code", ExitCode.ERROR))

    granted = bool(payload.get("granted"))
    head = "GRANTED" if granted else "DENIED "
    via = f"  via={payload['via']}" if payload.get("via") else ""
    print(
        f"{head} tier={payload.get('tier')} factor={payload.get('factor')}"
        f" trust={payload.get('trust')} in {payload.get('elapsed_ms', 0) / 1000:.2f}s{via}"
    )
    print(f"  {payload.get('reason')}")
    for attempt in payload.get("attempts") or []:
        for leg in attempt.get("legs") or []:
            mark = "ok" if leg.get("ok") else "no"
            print(f"    [{mark}] {leg.get('leg'):<22} {leg.get('reason')}")
    if payload.get("session"):
        print(f"  session={payload['session'][:8]}… ({payload.get('session_tier', '')})")
    code = payload.get("exit_code")
    return int(code if code is not None else (ExitCode.GRANTED if granted else ExitCode.DENIED))


def _render_error(exc: AuthError, *, json_mode: bool) -> int:
    code = int(exc.exit_code)
    if json_mode:
        print(json.dumps({"ok": False, "error": exc.as_dict(), "exit_code": code}, sort_keys=True))
    else:
        detail = f" ({exc.detail})" if exc.detail else ""
        print(f"{PROGRAM}: {exc.message}{detail}", file=sys.stderr)
    return code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
