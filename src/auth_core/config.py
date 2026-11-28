"""Where auth-core looks for its providers, and who it is listening for.

One object, built from the environment and nothing else: no config file to drift,
no hidden default that differs between the daemon, the CLI and a test. Every path
is a *candidate list*, because the two voice cores of the lab disagree on their
runtime root (``/tmp/vox-core`` in the contract, ``/tmp/π`` in vox-core's code);
the first candidate that exists wins, and ``status`` says which one did.
"""

from __future__ import annotations

import getpass
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

# Contract path first, then the historical runtime root of vox-core.
DEFAULT_VOX_RUNTIME_ROOTS: tuple[Path, ...] = (Path("/tmp/vox-core"), Path("/tmp/π"))
DEFAULT_SOCKET_DIR = Path("/tmp") / "auth-core"
# The daemon's own socket, beside — never on top of — the voice core's.
DEFAULT_SOCKET = DEFAULT_SOCKET_DIR / "daemon.sock"
DEFAULT_PAM_SERVICE = "auth-core"


def _split_paths(value: str) -> tuple[Path, ...]:
    """A PATH-style list of candidates, empties dropped."""
    return tuple(Path(part).expanduser() for part in value.split(os.pathsep) if part.strip())


def _state_home(env: Mapping[str, str]) -> Path:
    explicit = env.get("XDG_STATE_HOME")
    if explicit:
        return Path(explicit).expanduser()
    return Path(env.get("HOME", "~")).expanduser() / ".local" / "state"


def _current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # no passwd entry in a container: fall back to the uid's name
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_name


@dataclass(frozen=True, slots=True)
class Settings:
    """Everything auth-core needs to reach the world, resolved once."""

    socket_path: Path = DEFAULT_SOCKET
    vox_state_paths: tuple[Path, ...] = field(
        default_factory=lambda: tuple(root / "state.json" for root in DEFAULT_VOX_RUNTIME_ROOTS)
    )
    vox_socket_paths: tuple[Path, ...] = field(
        default_factory=lambda: tuple(root / "vox.sock" for root in DEFAULT_VOX_RUNTIME_ROOTS)
    )
    vox_events_paths: tuple[Path, ...] = field(
        default_factory=lambda: tuple(root / "events.jsonl" for root in DEFAULT_VOX_RUNTIME_ROOTS)
    )
    pam_service: str = DEFAULT_PAM_SERVICE
    owner: str | None = None
    audit_path: Path = Path.home() / ".local" / "state" / "auth-core" / "audit.jsonl"

    def __post_init__(self) -> None:
        for name in ("socket_path", "audit_path"):
            object.__setattr__(self, name, Path(getattr(self, name)).expanduser())
        for name in ("vox_state_paths", "vox_socket_paths", "vox_events_paths"):
            object.__setattr__(self, name, tuple(Path(p).expanduser() for p in getattr(self, name)))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        """Environment only. ``AUTH_CORE_*`` overrides, nothing else is read."""
        source = os.environ if env is None else env
        roots = DEFAULT_VOX_RUNTIME_ROOTS
        if raw_roots := source.get("AUTH_CORE_VOX_ROOTS"):
            candidates = _split_paths(raw_roots)
            if candidates:
                roots = candidates

        states = (
            _split_paths(source["AUTH_CORE_VOX_STATE"])
            if source.get("AUTH_CORE_VOX_STATE")
            else tuple(root / "state.json" for root in roots)
        )
        sockets = (
            _split_paths(source["AUTH_CORE_VOX_SOCKET"])
            if source.get("AUTH_CORE_VOX_SOCKET")
            else tuple(root / "vox.sock" for root in roots)
        )
        events = (
            _split_paths(source["AUTH_CORE_VOX_EVENTS"])
            if source.get("AUTH_CORE_VOX_EVENTS")
            else tuple(root / "events.jsonl" for root in roots)
        )
        owner = source.get("AUTH_CORE_OWNER") or _current_user()
        audit = (
            Path(source["AUTH_CORE_AUDIT"]).expanduser()
            if source.get("AUTH_CORE_AUDIT")
            else _state_home(source) / "auth-core" / "audit.jsonl"
        )
        return cls(
            socket_path=Path(source.get("AUTH_CORE_SOCKET", DEFAULT_SOCKET)),
            vox_state_paths=states,
            vox_socket_paths=sockets,
            vox_events_paths=events,
            pam_service=source.get("AUTH_CORE_PAM_SERVICE", DEFAULT_PAM_SERVICE),
            owner=owner,
            audit_path=audit,
        )

    def first_existing(self, candidates: tuple[Path, ...]) -> Path | None:
        """The first candidate that is there, or ``None``. Never creates anything."""
        for path in candidates:
            if path.exists():
                return path
        return None

    def as_dict(self) -> dict[str, object]:
        return {
            "socket_path": str(self.socket_path),
            "vox_state_paths": [str(p) for p in self.vox_state_paths],
            "vox_socket_paths": [str(p) for p in self.vox_socket_paths],
            "vox_events_paths": [str(p) for p in self.vox_events_paths],
            "vox_state": str(self.first_existing(self.vox_state_paths) or ""),
            "vox_socket": str(self.first_existing(self.vox_socket_paths) or ""),
            "pam_service": self.pam_service,
            "owner": self.owner,
            "audit_path": str(self.audit_path),
        }
