"""The failure vocabulary: one exception per outcome, one exit code per exception."""

from __future__ import annotations

import pytest

from auth_core.errors import (
    AdapterFailure,
    AdapterUnavailable,
    AuthError,
    ChallengeError,
    DaemonError,
    Denied,
    ExitCode,
    TierError,
)


def test_exit_codes_are_the_process_contract() -> None:
    assert int(ExitCode.GRANTED) == 0
    assert int(ExitCode.DENIED) == 1
    assert int(ExitCode.UNAVAILABLE) == 2
    assert int(ExitCode.ERROR) == 3
    assert int(ExitCode.DAEMON) == 4


def test_exit_codes_are_stable_and_ordered() -> None:
    assert [code.name for code in ExitCode] == [
        "GRANTED",
        "DENIED",
        "UNAVAILABLE",
        "ERROR",
        "DAEMON",
    ]


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (Denied, ExitCode.DENIED),
        (AdapterUnavailable, ExitCode.UNAVAILABLE),
        (AdapterFailure, ExitCode.ERROR),
        (TierError, ExitCode.ERROR),
        (DaemonError, ExitCode.DAEMON),
        (ChallengeError, ExitCode.DENIED),
        (AuthError, ExitCode.ERROR),
    ],
)
def test_every_error_carries_its_exit_code(error: type[AuthError], code: ExitCode) -> None:
    exc = error("nope")
    assert isinstance(exc, AuthError)
    assert exc.exit_code is code
    assert str(exc) == "nope"
    assert exc.message == "nope"
    assert exc.detail is None


def test_as_dict_without_detail() -> None:
    assert Denied("the voice is not the operator").as_dict() == {
        "error": "Denied",
        "message": "the voice is not the operator",
    }


def test_as_dict_with_detail() -> None:
    exc = TierError("unknown tier 'root'", detail="expected one of: relaxed, standard, critical")
    assert exc.as_dict() == {
        "error": "TierError",
        "message": "unknown tier 'root'",
        "detail": "expected one of: relaxed, standard, critical",
    }


def test_detail_is_keyword_only() -> None:
    with pytest.raises(TypeError):
        AdapterFailure("boom", "positional")  # type: ignore[misc]


def test_errors_can_be_chained() -> None:
    try:
        try:
            raise KeyError("missing")
        except KeyError as exc:
            raise AdapterUnavailable("provider absent", detail="no bus") from exc
    except AdapterUnavailable as raised:
        assert isinstance(raised.__cause__, KeyError)
        assert raised.exit_code is ExitCode.UNAVAILABLE
