"""Classic password, checked by the host's own PAM stack.

No shadow file is parsed, no hash is read, no password is stored: the adapter is a
thin, auditable wrapper around ``pam_authenticate`` for the service this project
installs. That is the only way the local password stays the host's business.
"""

from __future__ import annotations

import asyncio
import time

from auth_core.adapters.base import Adapter
from auth_core.adapters.pam import (
    PAM_ABORT,
    PAM_AUTH_ERR,
    PAM_AUTHINFO_UNAVAIL,
    PAM_CONV_ERR,
    PAM_CRED_INSUFFICIENT,
    PAM_MAXTRIES,
    PAM_PERM_DENIED,
    PAM_SERVICE_ERR,
    PAM_SYSTEM_ERR,
    PAM_USER_UNKNOWN,
    PamAuthenticator,
)
from auth_core.config import DEFAULT_PAM_SERVICE
from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Availability, Factor, FactorRequest, FactorResult

# PAM codes that mean "the host cannot answer", not "this password is wrong".
UNAVAILABLE_CODES = frozenset({PAM_ABORT, PAM_AUTHINFO_UNAVAIL, PAM_SYSTEM_ERR})
# PAM codes that mean "the exchange itself broke".
FAULT_CODES = frozenset({PAM_CONV_ERR, PAM_SERVICE_ERR})
# PAM codes that are an ordinary refusal.
DENIAL_CODES = frozenset(
    {PAM_AUTH_ERR, PAM_CRED_INSUFFICIENT, PAM_MAXTRIES, PAM_PERM_DENIED, PAM_USER_UNKNOWN}
)


class PasswordAdapter(Adapter):
    """The ``password`` leg, validated by PAM on this host."""

    factor = Factor.PASSWORD

    def __init__(
        self,
        authenticator: PamAuthenticator | None = None,
        *,
        service: str = DEFAULT_PAM_SERVICE,
    ):
        self.authenticator = authenticator or PamAuthenticator(service=service)
        self.service = service

    async def probe(self) -> Availability:
        started = time.monotonic()
        try:
            ok, detail = await asyncio.to_thread(self.authenticator.probe)
        except AdapterUnavailable as exc:
            return Availability(
                factor=self.factor, available=False, detail=exc.detail or exc.message
            )
        except Exception as exc:
            return Availability(factor=self.factor, available=False, detail=str(exc))
        return Availability(
            factor=self.factor,
            available=ok,
            detail=detail,
            data={"service": self.service, "elapsed_ms": int((time.monotonic() - started) * 1000)},
        )

    async def verify(self, request: FactorRequest) -> FactorResult:
        started = time.monotonic()
        username = request.username or ""
        secret = request.secret
        if not username:
            return self.result(request, ok=False, reason="no username for PAM", started=started)
        if not secret:
            return self.result(request, ok=False, reason="no password supplied", started=started)
        try:
            outcome = await asyncio.to_thread(self.authenticator.authenticate, username, secret)
        except AdapterUnavailable, AdapterFailure:
            raise
        except Exception as exc:  # a broken PAM must not look like a wrong password
            raise AdapterFailure(
                "PAM authentication failed", detail=f"{type(exc).__name__}: {exc}"
            ) from exc

        evidence = {"pam": outcome.as_dict(), "username": username}
        if outcome.ok:
            return self.result(
                request,
                ok=True,
                reason="password accepted by PAM",
                started=started,
                evidence=evidence,
            )
        if outcome.code in UNAVAILABLE_CODES:
            raise AdapterUnavailable("PAM cannot check this user right now", detail=outcome.reason)
        if outcome.code in FAULT_CODES:
            raise AdapterFailure("PAM conversation failed", detail=outcome.reason)
        if outcome.code in DENIAL_CODES:
            return self.result(
                request,
                ok=False,
                reason=f"password refused: {outcome.reason}",
                started=started,
                evidence=evidence,
            )
        return self.result(
            request,
            ok=False,
            reason=f"password refused: {outcome.reason}",
            started=started,
            evidence=evidence,
        )
