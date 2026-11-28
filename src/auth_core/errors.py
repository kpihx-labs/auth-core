"""Failure vocabulary of the orchestrator.

Every error the CLI or the daemon can raise is one of these, so the exit code of
``auth-core`` is a total function of the failure, never a guess.
"""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Stable process exit codes. Never renumbered: agents script against them."""

    GRANTED = 0
    DENIED = 1
    UNAVAILABLE = 2
    ERROR = 3
    DAEMON = 4


class AuthError(Exception):
    """Base class. ``exit_code`` says what the process must return."""

    exit_code: ExitCode = ExitCode.ERROR

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {"error": type(self).__name__, "message": self.message}
        if self.detail:
            out["detail"] = self.detail
        return out


class TierError(AuthError):
    """An unknown tier or factor selector. A usage error, never a denial."""

    exit_code = ExitCode.ERROR


class AdapterUnavailable(AuthError):
    """The provider cannot be reached at all (no bus, no socket, no PAM)."""

    exit_code = ExitCode.UNAVAILABLE


class AdapterFailure(AuthError):
    """The provider was reached but the exchange failed (protocol, timeout, D-Bus error)."""

    exit_code = ExitCode.ERROR


class Denied(AuthError):
    """A provider or the policy said no. Not an error: a decision."""

    exit_code = ExitCode.DENIED


class DaemonError(AuthError):
    """The socket answered nothing usable, or refused the peer."""

    exit_code = ExitCode.DAEMON


class ChallengeError(AuthError):
    """A challenge was reused, expired, or never issued."""

    exit_code = ExitCode.DENIED
