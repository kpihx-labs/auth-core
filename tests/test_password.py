"""Password: a thin wrapper around PAM, and honest about which PAM code means what."""

from __future__ import annotations

import pytest
from fakes import FakeAuthenticator

from auth_core.adapters.pam import (
    PAM_ABORT,
    PAM_AUTH_ERR,
    PAM_AUTHINFO_UNAVAIL,
    PAM_CONV_ERR,
    PAM_CRED_INSUFFICIENT,
    PAM_MAXTRIES,
    PAM_PERM_DENIED,
    PAM_SERVICE_ERR,
    PAM_SUCCESS,
    PAM_SYSTEM_ERR,
    PAM_USER_UNKNOWN,
)
from auth_core.adapters.password import PasswordAdapter
from auth_core.errors import AdapterFailure, AdapterUnavailable
from auth_core.factors import Factor, FactorRequest


def request(**overrides: object) -> FactorRequest:
    values: dict[str, object] = {
        "factor": Factor.PASSWORD,
        "tier": "critical",
        "username": "kpihx",
        "secret": "hunter2",
    }
    values.update(overrides)
    return FactorRequest(**values)  # type: ignore[arg-type]


# -- probe ------------------------------------------------------------------------
async def test_probe_reports_a_working_stack() -> None:
    fake = FakeAuthenticator(probe_result=(True, "libpam loaded"))
    availability = await PasswordAdapter(fake, service="auth-core").probe()
    assert availability.available is True
    assert availability.detail == "libpam loaded"
    assert availability.data["service"] == "auth-core"
    assert fake.probes == 1


async def test_probe_reports_a_missing_policy_as_unavailable() -> None:
    fake = FakeAuthenticator(probe_result=(False, "no PAM policy"))
    availability = await PasswordAdapter(fake).probe()
    assert availability.available is False
    assert availability.detail == "no PAM policy"


async def test_probe_translates_an_adapter_error() -> None:
    fake = FakeAuthenticator(probe_error=AdapterUnavailable("libpam not found", detail="tried x"))
    availability = await PasswordAdapter(fake).probe()
    assert availability.available is False
    assert availability.detail == "tried x"


async def test_probe_never_crashes_on_a_bug() -> None:
    fake = FakeAuthenticator(probe_error=RuntimeError("ctypes exploded"))
    availability = await PasswordAdapter(fake).probe()
    assert availability.available is False
    assert availability.detail == "ctypes exploded"


# -- verify -----------------------------------------------------------------------
async def test_verify_grants_on_success() -> None:
    fake = FakeAuthenticator(code=PAM_SUCCESS)
    result = await PasswordAdapter(fake).verify(request())
    assert result.ok is True
    assert result.reason == "password accepted by PAM"
    assert result.evidence["username"] == "kpihx"
    assert result.evidence["pam"]["code"] == PAM_SUCCESS
    assert fake.attempts == [("kpihx", "hunter2")]


async def test_verify_refuses_without_a_username() -> None:
    fake = FakeAuthenticator()
    result = await PasswordAdapter(fake).verify(request(username=None))
    assert result.ok is False
    assert result.reason == "no username for PAM"
    assert fake.attempts == []


@pytest.mark.parametrize("secret", [None, ""])
async def test_verify_refuses_without_a_password(secret: str | None) -> None:
    fake = FakeAuthenticator()
    result = await PasswordAdapter(fake).verify(request(secret=secret))
    assert result.ok is False
    assert result.reason == "no password supplied"
    assert fake.attempts == []


@pytest.mark.parametrize(
    "code",
    [PAM_AUTH_ERR, PAM_CRED_INSUFFICIENT, PAM_MAXTRIES, PAM_PERM_DENIED, PAM_USER_UNKNOWN],
)
async def test_ordinary_refusals_are_decisions_not_faults(code: int) -> None:
    result = await PasswordAdapter(FakeAuthenticator(code=code)).verify(request())
    assert result.ok is False
    assert result.reason.startswith("password refused")
    assert result.evidence["pam"]["code"] == code


@pytest.mark.parametrize("code", [PAM_ABORT, PAM_AUTHINFO_UNAVAIL, PAM_SYSTEM_ERR])
async def test_codes_that_mean_the_host_cannot_answer_raise(code: int) -> None:
    with pytest.raises(AdapterUnavailable) as caught:
        await PasswordAdapter(FakeAuthenticator(code=code)).verify(request())
    assert caught.value.detail


@pytest.mark.parametrize("code", [PAM_CONV_ERR, PAM_SERVICE_ERR])
async def test_codes_that_mean_the_exchange_broke_raise(code: int) -> None:
    with pytest.raises(AdapterFailure) as caught:
        await PasswordAdapter(FakeAuthenticator(code=code)).verify(request())
    assert "conversation failed" in caught.value.message


async def test_an_unknown_code_is_still_a_refusal() -> None:
    result = await PasswordAdapter(FakeAuthenticator(code=99)).verify(request())
    assert result.ok is False
    assert "pam error 99" in result.reason


async def test_a_broken_binding_is_a_fault_not_a_denial() -> None:
    fake = FakeAuthenticator(auth_error=ValueError("bad pointer"))
    with pytest.raises(AdapterFailure) as caught:
        await PasswordAdapter(fake).verify(request())
    assert "ValueError" in str(caught.value.detail)


async def test_typed_adapter_errors_pass_through() -> None:
    fake = FakeAuthenticator(auth_error=AdapterUnavailable("pam is gone"))
    with pytest.raises(AdapterUnavailable):
        await PasswordAdapter(fake).verify(request())
