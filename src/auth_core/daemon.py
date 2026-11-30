"""The daemon: one owner-only Unix socket, a line of JSON in, a line of JSON out.

Why a daemon at all: a fingerprint reader and a microphone can only be held by one
process, and an agent that asks for a standard tier should not have to own the
sensor. The socket is the same policy as the CLI — the daemon calls the very same
orchestrator — so there is no second way to be authenticated.

Protocol (newline-delimited JSON, owner-only socket):

    -> {"op": "ping"}
    -> {"op": "status"}
    -> {"op": "policies"}
    -> {"op": "challenge", "tier": "standard"}
    -> {"op": "verify", "tier": "critical", "factor": "fingerprint",
        "username": "kpihx", "challenge": "<nonce>", "password": "...",
        "token": "<session>"}
    -> {"op": "revoke", "token": "<session>"}

Every answer is ``{"ok": true, "result": ...}`` or
``{"ok": false, "error": {...}, "exit_code": n}``. A denial is a successful
exchange whose result says ``granted: false``: only protocol faults are errors.
Passwords travel only over this owner-only socket, are never logged, and are
redacted from every audit record.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import socket
import struct
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from auth_core import __version__, thresholds
from auth_core.audit import AuditLog
from auth_core.config import Settings
from auth_core.errors import AuthError, DaemonError, Denied, ExitCode
from auth_core.factors import Selector
from auth_core.orchestrator import Decision, Orchestrator
from auth_core.session import SessionStore
from auth_core.tiers import describe_policies, parse_selector, parse_tier, policy_for

PROTOCOL_VERSION = 1


def peer_uid(sock: socket.socket) -> int | None:
    """The uid on the other end of a Unix socket, when the platform can say."""
    option = getattr(socket, "SO_PEERCRED", None)
    if option is None:
        return None
    try:
        raw = sock.getsockopt(socket.SOL_SOCKET, option, struct.calcsize("3i"))
        _, uid, _ = struct.unpack("3i", raw)
        return int(uid)
    except OSError:  # pragma: no cover - platform refused
        return None


class AuthDaemon:
    """Holds the socket, the sessions and the orchestrator for one process."""

    def __init__(
        self,
        settings: Settings,
        orchestrator: Orchestrator,
        *,
        sessions: SessionStore | None = None,
        clock: Callable[[], float] = time.time,
        audit: AuditLog | None = None,
    ) -> None:
        self.settings = settings
        self.orchestrator = orchestrator
        self.sessions = sessions if sessions is not None else SessionStore(clock=clock)
        self.clock = clock
        self.audit = audit
        self.started_at = clock()
        self.server: asyncio.AbstractServer | None = None
        self._closing = False
        self._verifications = asyncio.Lock()

    # -- lifecycle -------------------------------------------------------------
    @property
    def socket_path(self) -> Path:
        return self.settings.socket_path

    async def start(self) -> AuthDaemon:
        path = self.socket_path
        _prepare_directory(path.parent)
        if path.exists() or path.is_symlink():
            if await _is_live(path):
                raise DaemonError(
                    f"another auth-core daemon is listening on {path}",
                    detail="refusing to steal the socket",
                )
            path.unlink(missing_ok=True)
        try:
            self.server = await asyncio.start_unix_server(
                self._serve_client,
                path=str(path),
                limit=thresholds.MAX_REQUEST_BYTES,
                backlog=thresholds.DAEMON_BACKLOG,
            )
        except OSError as exc:
            raise DaemonError("cannot open the daemon socket", detail=str(exc)) from exc
        os.chmod(path, thresholds.SOCKET_MODE)
        self._audit("daemon_started", socket=str(path), pid=os.getpid())
        return self

    async def serve_forever(self) -> None:
        if self.server is None:
            raise DaemonError("the daemon was not started")
        try:
            async with self.server:
                await self.server.serve_forever()
        except asyncio.CancelledError:
            raise
        finally:
            await self.close()

    async def close(self) -> None:
        if self._closing:
            return
        self._closing = True
        if self.server is not None:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:  # pragma: no cover - already down
                pass
            self.server = None
        if self.socket_path.exists():
            try:
                self.socket_path.unlink()
            except OSError:  # pragma: no cover
                pass
        self._audit("daemon_stopped", socket=str(self.socket_path))

    async def __aenter__(self) -> AuthDaemon:
        return await self.start()

    async def __aexit__(self, *exc_info: object) -> None:
        await self.close()

    # -- clients ---------------------------------------------------------------
    async def _serve_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("socket")
        uid = peer_uid(peer) if peer is not None else None
        if uid is not None and uid != os.geteuid():
            await _respond(
                writer,
                _failure(
                    DaemonError(
                        "peer refused: the socket belongs to another uid",
                        detail=f"peer uid {uid}",
                    )
                ),
            )
            await _shutdown(writer)
            return
        self._audit("client_connected", peer_uid=uid)
        try:
            while not self._closing:
                try:
                    line = await asyncio.wait_for(
                        reader.readline(), timeout=thresholds.DAEMON_CLIENT_TIMEOUT_S
                    )
                except TimeoutError:
                    await _respond(
                        writer,
                        _failure(DaemonError("the client said nothing", detail="timeout")),
                    )
                    break
                except ValueError:  # request larger than MAX_REQUEST_BYTES
                    await _respond(
                        writer,
                        _failure(
                            DaemonError(
                                "request too large",
                                detail=f"limit {thresholds.MAX_REQUEST_BYTES} bytes",
                            )
                        ),
                    )
                    break
                if not line:
                    break
                answer = await self.handle_line(line, uid=uid)
                await _respond(writer, answer)
        except ConnectionResetError, BrokenPipeError:  # pragma: no cover - peer vanished
            pass
        finally:
            await _shutdown(writer)

    async def handle_line(self, line: bytes, *, uid: int | None = None) -> dict[str, Any]:
        try:
            payload = json.loads(line)
        except ValueError as exc:
            return _failure(DaemonError("request is not JSON", detail=str(exc)))
        if not isinstance(payload, dict):
            return _failure(DaemonError("request is not a JSON object"))
        try:
            result = await self.handle(payload, uid=uid)
        except AuthError as exc:
            return _failure(exc)
        except Exception as exc:  # a daemon must answer, never die on one request
            return _failure(DaemonError(f"{type(exc).__name__}: {exc}"))
        return {"ok": True, "result": result}

    async def handle(self, payload: dict[str, Any], *, uid: int | None = None) -> dict[str, Any]:
        op = str(payload.get("op") or payload.get("cmd") or "").strip().lower()
        if op in ("ping", "hello"):
            return {"pong": True, "version": __version__, "protocol": PROTOCOL_VERSION}
        if op == "status":
            return await self.daemon_status()
        if op == "policies":
            return {"policies": describe_policies()}
        if op == "challenge":
            return self._challenge(payload)
        if op == "verify":
            return await self._verify(payload, uid=uid)
        if op == "revoke":
            token = str(payload.get("token") or "")
            if not token:
                raise DaemonError("revoke needs a token")
            return {"revoked": self.sessions.revoke(token), "sessions": self.sessions.stats()}
        raise DaemonError(
            f"unknown op {op!r}", detail="expected ping/status/policies/challenge/verify/revoke"
        )

    def _challenge(self, payload: dict[str, Any]) -> dict[str, Any]:
        tier = parse_tier(str(payload.get("tier") or ""))
        minted = self.orchestrator.issue(tier)
        self._audit("challenge_issued", tier=str(tier), nonce=minted.nonce)
        return minted.as_dict()

    async def _verify(self, payload: dict[str, Any], *, uid: int | None) -> dict[str, Any]:
        tier = parse_tier(str(payload.get("tier") or ""))
        selector = parse_selector(str(payload.get("factor") or Selector.ANY))
        username = str(payload["username"]) if payload.get("username") else None
        token = str(payload["token"]) if payload.get("token") else None
        supplied = str(payload["challenge"]) if payload.get("challenge") else None
        password = payload.get("password")
        if password is not None and not isinstance(password, str):
            raise DaemonError("password must be a string")

        if token:
            try:
                session = self.sessions.resolve(token, tier)
            except Denied as exc:
                self._audit("session_rejected", tier=str(tier), reason=exc.message)
            else:
                return self._decision_payload(
                    _session_decision(tier, selector, session.username, session.token)
                )

        minted = None
        if supplied:
            # A dead or foreign nonce is not a protocol fault: the orchestrator
            # refuses that leg, and another alternative may still grant the tier.
            minted = supplied

        async with self._verifications:
            decision = await self.orchestrator.verify(
                tier,
                selector=selector,
                username=username,
                challenge=minted,
                secret=password,
            )
        payload_out = self._decision_payload(decision)
        self._audit(
            "daemon_verify",
            tier=str(tier),
            factor=str(selector),
            granted=decision.granted,
            uid=uid,
            exit_code=int(decision.exit_code),
        )
        return payload_out

    def _decision_payload(self, decision: Decision) -> dict[str, Any]:
        out = decision.as_dict()
        if decision.granted and not decision.session:
            session = self.sessions.issue(decision.tier, decision.username)
            out["session"] = session.token
            out["session_expires_at"] = session.expires_at
            out["session_tier"] = str(session.tier)
        return out

    async def daemon_status(self) -> dict[str, Any]:
        available = await self.orchestrator.availability()
        return {
            "version": __version__,
            "protocol": PROTOCOL_VERSION,
            "pid": os.getpid(),
            "uid": os.geteuid(),
            "socket": str(self.socket_path),
            "uptime_s": round(self.clock() - self.started_at, 1),
            "owner": self.settings.owner,
            "sessions": self.sessions.stats(),
            "policies": describe_policies(),
            "adapters": [item.as_dict() for item in available],
            "audit": self.audit.status() if self.audit else None,
        }

    def _audit(self, event: str, **fields: Any) -> None:
        if self.audit is not None:
            self.audit.record(event, **fields)


class DaemonClient:
    """A small, explicit client: one request, one answer, no retry magic."""

    def __init__(
        self,
        socket_path: Path | str,
        *,
        timeout: float = thresholds.DAEMON_REQUEST_TIMEOUT_S,
        connect_timeout: float = thresholds.DAEMON_CONNECT_TIMEOUT_S,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = timeout
        self.connect_timeout = connect_timeout

    async def call(self, payload: dict[str, Any], *, timeout_s: float | None = None) -> Any:
        if not self.socket_path.exists():
            raise DaemonError(
                "no auth-core daemon socket", detail=f"{self.socket_path} does not exist"
            )
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.socket_path)), timeout=self.connect_timeout
            )
        except (OSError, TimeoutError) as exc:
            raise DaemonError("cannot reach the auth-core daemon", detail=str(exc)) from exc
        try:
            writer.write((json.dumps(payload) + "\n").encode())
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), timeout=timeout_s or self.timeout)
        except (OSError, TimeoutError) as exc:
            raise DaemonError("the daemon did not answer", detail=str(exc)) from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:  # pragma: no cover
                pass
        if not raw.strip():
            raise DaemonError("the daemon closed the socket without an answer")
        try:
            answer = json.loads(raw)
        except ValueError as exc:
            raise DaemonError("the daemon answered non-JSON", detail=str(exc)) from exc
        if not isinstance(answer, dict):
            raise DaemonError("the daemon answered a non-object")
        if answer.get("ok") is not True:
            error = answer.get("error") or {}
            message = str(error.get("message") or "the daemon refused the request")
            detail = error.get("detail")
            raise DaemonError(message, detail=str(detail) if detail else None)
        return answer.get("result")

    async def ping(self) -> dict[str, Any]:
        return await self.call({"op": "ping"})

    async def status(self) -> dict[str, Any]:
        return await self.call({"op": "status"})

    async def challenge(self, tier: str) -> dict[str, Any]:
        return await self.call({"op": "challenge", "tier": str(tier)})

    async def revoke(self, token: str) -> dict[str, Any]:
        return await self.call({"op": "revoke", "token": token})

    async def verify(
        self,
        tier: str,
        *,
        factor: str = str(Selector.ANY),
        username: str | None = None,
        challenge: str | None = None,
        password: str | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"op": "verify", "tier": str(tier), "factor": factor}
        if username:
            payload["username"] = username
        if challenge:
            payload["challenge"] = challenge
        if password is not None:
            payload["password"] = password
        if token:
            payload["token"] = token
        return await self.call(payload)


# -- helpers ---------------------------------------------------------------------
def _failure(exc: AuthError) -> dict[str, Any]:
    return {
        "ok": False,
        "error": exc.as_dict(),
        "exit_code": int(exc.exit_code if exc.exit_code else ExitCode.ERROR),
    }


async def _respond(writer: asyncio.StreamWriter, payload: dict[str, Any]) -> None:
    try:
        writer.write((json.dumps(payload, default=str) + "\n").encode())
        await writer.drain()
    except ConnectionResetError, BrokenPipeError:  # pragma: no cover
        pass


async def _shutdown(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:  # pragma: no cover
        pass


def _prepare_directory(directory: Path) -> None:
    """Create the socket directory, and tighten it only when it is ours.

    A directory this process did not create is never chmod-ed: ``--socket
    /tmp/x.sock`` must not touch ``/tmp``. The socket itself is 0600, and that is
    the guarantee that matters; the directory mode is a courtesy on our own root.
    """
    if not directory.exists():
        directory.mkdir(parents=True, exist_ok=True, mode=thresholds.SOCKET_DIR_MODE)
    try:
        owned = directory.stat().st_uid == os.geteuid()
    except OSError:  # pragma: no cover - removed between the two calls
        owned = False
    if owned:
        with contextlib.suppress(OSError):  # pragma: no cover - foreign filesystem
            os.chmod(directory, thresholds.SOCKET_DIR_MODE)


async def _is_live(path: Path) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(path)), timeout=thresholds.DAEMON_CONNECT_TIMEOUT_S
        )
    except OSError, TimeoutError:
        return False
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:  # pragma: no cover
        pass
    return True


def _session_decision(tier: str, selector: Selector, username: str | None, token: str) -> Decision:
    policy = policy_for(tier)
    return Decision(
        granted=True,
        tier=policy.tier,
        selector=selector,
        trust=policy.trust,
        reason=f"covered by an existing {policy.tier} session",
        username=username,
        required=policy.requirement_text(),
        elapsed_ms=0,
        session=token,
    )
