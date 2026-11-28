"""``python -m auth_core`` is the same CLI as the ``auth-core`` binary."""

from __future__ import annotations

from auth_core.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
