"""An append-only local record of what auth-core decided, with no credentials in it.

Audit is best-effort by design: a full disk, a read-only ``$HOME`` or a missing
directory must never turn a granted verification into an error. Failures are kept
in ``last_error`` so ``status`` can say "I am not recording", which is the honest
alternative to failing open loudly.

Redaction is by key, applied recursively before serialisation: a password, a
secret or a session token never reaches the file, even inside an adapter's
evidence dictionary.
"""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from auth_core import thresholds

REDACTED = "***"
SENSITIVE_KEYS = ("password", "secret", "passwd", "token", "credential", "authkey")


def redact(value: Any) -> Any:
    """A copy of ``value`` with every sensitive key replaced, at any depth."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if any(marker in lowered for marker in SENSITIVE_KEYS):
                out[str(key)] = REDACTED
            else:
                out[str(key)] = redact(item)
        return out
    if isinstance(value, (list, tuple)):
        return [redact(item) for item in value]
    return value


class AuditLog:
    """``~/.local/state/auth-core/audit.jsonl``, one JSON object per line, 0600."""

    def __init__(
        self,
        path: Path | str,
        *,
        clock: Callable[[], float] = time.time,
        enabled: bool = True,
    ) -> None:
        self.path = Path(path)
        self.clock = clock
        self.enabled = enabled
        self.last_error: str | None = None
        self.written = 0

    def record(self, event: str, **fields: Any) -> bool:
        if not self.enabled:
            return False
        now = self.clock()
        line = {
            "ts": datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "epoch": round(now, 3),
            "event": event,
            "pid": os.getpid(),
            "uid": os.geteuid(),
            **redact(fields),
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=thresholds.AUDIT_DIR_MODE)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(line, sort_keys=True, default=str) + "\n")
            if self.path.stat().st_mode & 0o777 != thresholds.AUDIT_MODE:
                os.chmod(self.path, thresholds.AUDIT_MODE)
        except OSError as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return False
        self.last_error = None
        self.written += 1
        return True

    def status(self) -> dict[str, object]:
        return {
            "path": str(self.path),
            "enabled": self.enabled,
            "written": self.written,
            "last_error": self.last_error,
        }
