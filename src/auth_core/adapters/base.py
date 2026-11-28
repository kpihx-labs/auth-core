"""The only shape a credential provider may have.

An adapter answers two questions and nothing else: *can you be used at all*
(``probe``) and *does this operator prove this leg* (``verify``). It never decides
a tier, never reads another adapter, and never retries a policy decision: the
orchestrator owns policy, the adapter owns the wire.
"""

from __future__ import annotations

import abc
import asyncio
import time
from collections.abc import Iterable

from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult, elapsed_ms


class Adapter(abc.ABC):
    """One factor, one wire. Subclasses raise, they do not return errors."""

    factor: Factor

    @abc.abstractmethod
    async def probe(self) -> Availability:
        """Can this provider be reached right now? Reachability only, never policy."""

    @abc.abstractmethod
    async def verify(self, request: FactorRequest) -> FactorResult:
        """Try to satisfy one leg. ``ok=False`` is a decision; an exception is a fault."""

    def result(
        self,
        request: FactorRequest,
        *,
        ok: bool,
        reason: str,
        started: float,
        evidence: dict[str, object] | None = None,
    ) -> FactorResult:
        """A ``FactorResult`` stamped with this adapter's factor and the elapsed time."""
        return FactorResult(
            factor=self.factor,
            ok=ok,
            reason=reason,
            evidence=dict(evidence or {}),
            elapsed_ms=elapsed_ms(started),
        )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<{type(self).__name__} factor={self.factor}>"


class Registry:
    """The set of adapters this process may use, keyed by factor.

    A missing adapter is not an error at construction time: a machine without a
    fingerprint reader still runs, and ``status`` says what is missing. Asking for
    it is what raises ``AdapterUnavailable``.
    """

    def __init__(self, adapters: Iterable[Adapter] = ()) -> None:
        self._by_factor: dict[Factor, Adapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: Adapter) -> Adapter:
        existing = self._by_factor.get(adapter.factor)
        if existing is not None:
            raise ValueError(
                f"two adapters for {adapter.factor}: {type(existing).__name__} and "
                f"{type(adapter).__name__}"
            )
        self._by_factor[adapter.factor] = adapter
        return adapter

    def get(self, factor: Factor) -> Adapter:
        try:
            return self._by_factor[factor]
        except KeyError as exc:
            raise AdapterUnavailable(
                f"no adapter registered for {factor}", detail="provider not built on this host"
            ) from exc

    def has(self, factor: Factor) -> bool:
        return factor in self._by_factor

    def factors(self) -> tuple[Factor, ...]:
        return tuple(self._by_factor)

    def __len__(self) -> int:
        return len(self._by_factor)

    def __iter__(self):
        return iter(self._by_factor.values())

    async def probe_all(self) -> tuple[Availability, ...]:
        """Every adapter's reachability, concurrently, in registration order.

        A probe that raises is reported as unavailable with the exception's text:
        ``status`` is a diagnostic, it never crashes because a device vanished.
        """
        adapters = list(self._by_factor.values())
        if not adapters:
            return ()
        results = await asyncio.gather(*(probe_safely(a) for a in adapters))
        return tuple(results)


async def probe_safely(adapter: Adapter) -> Availability:
    started = time.monotonic()
    try:
        return await adapter.probe()
    except (AdapterUnavailable, AdapterFailure) as exc:
        return Availability(
            factor=adapter.factor,
            available=False,
            detail=f"{exc.message}" + (f": {exc.detail}" if exc.detail else ""),
            data={"elapsed_ms": elapsed_ms(started)},
        )
    except Exception as exc:  # a probe is a diagnostic: never fatal
        return Availability(
            factor=adapter.factor,
            available=False,
            detail=f"{type(exc).__name__}: {exc}",
            data={"elapsed_ms": elapsed_ms(started)},
        )
