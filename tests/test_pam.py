"""PAM: the conversation, the result vocabulary, and the loader's honesty."""

from __future__ import annotations

import ctypes
from pathlib import Path

import pytest
from fakes import FakeAuthenticator, fake_cdll

from auth_core.adapters import pam as pam_mod
from auth_core.adapters.pam import (
    CODES,
    PAM_AUTH_ERR,
    PAM_ERROR_MSG,
    PAM_MAXTRIES,
    PAM_PROMPT_ECHO_OFF,
    PAM_PROMPT_ECHO_ON,
    PAM_SUCCESS,
    PAM_TEXT_INFO,
    Conversation,
    PamAuthenticator,
    PamResult,
    describe,
    service_present,
)
from auth_core.errors import AdapterFailure, AdapterUnavailable


# -- vocabulary -------------------------------------------------------------------
def test_describe_known_codes() -> None:
    assert describe(PAM_SUCCESS) == "success"
    assert describe(PAM_AUTH_ERR) == "authentication failure"
    assert describe(PAM_MAXTRIES) == "too many tries"


def test_describe_unknown_code_is_explicit() -> None:
    assert describe(99) == "pam error 99"


def test_every_documented_code_has_a_sentence() -> None:
    for code, sentence in CODES.items():
        assert describe(code) == sentence
        assert sentence


def test_service_present_checks_every_directory(tmp_path: Path) -> None:
    (tmp_path / "auth-core").write_text("auth required pam_unix.so", encoding="utf-8")
    assert service_present("auth-core", (str(tmp_path),)) is True
    assert service_present("login", (str(tmp_path),)) is False
    assert service_present("auth-core", (str(tmp_path / "absent"), str(tmp_path))) is True


# -- the conversation -------------------------------------------------------------
def test_conversation_answers_secret_prompts_only() -> None:
    conversation = Conversation(username="kpihx", secret="hunter2")
    assert conversation.answer(PAM_PROMPT_ECHO_OFF, "Password: ") == "hunter2"
    assert conversation.answer(PAM_PROMPT_ECHO_ON, "login: ") == "kpihx"
    assert conversation.prompts == ["Password: ", "login: "]


def test_conversation_answers_nothing_to_a_status_message() -> None:
    conversation = Conversation(username="kpihx", secret="hunter2")
    assert conversation.answer(PAM_ERROR_MSG, "account locked") is None
    assert conversation.answer(PAM_TEXT_INFO, "welcome") is None
    assert conversation.prompts == ["account locked", "welcome"]
    assert conversation.refused is None


def test_conversation_gives_up_after_the_prompt_cap() -> None:
    conversation = Conversation(username="kpihx", secret="hunter2", max_prompts=2)
    assert conversation.answer(PAM_PROMPT_ECHO_OFF, "one") == "hunter2"
    assert conversation.answer(PAM_PROMPT_ECHO_OFF, "two") == "hunter2"
    assert conversation.answer(PAM_PROMPT_ECHO_OFF, "three") is None
    assert conversation.refused == "more than 2 prompts"
    assert conversation.prompts == ["one", "two"]


# -- the result -------------------------------------------------------------------
def test_pam_result_success() -> None:
    result = PamResult(code=PAM_SUCCESS, prompts=("Password: ",))
    assert result.ok is True
    assert result.reason == "success"
    assert result.as_dict() == {"code": 0, "reason": "success", "prompts": 1}


def test_pam_result_refusal_keeps_prompt_count_not_text() -> None:
    result = PamResult(code=PAM_AUTH_ERR, prompts=("Password for kpihx: ",), detail="denied")
    payload = result.as_dict()
    assert result.ok is False
    assert payload["prompts"] == 1
    assert "kpihx" not in str(payload)
    assert payload["detail"] == "denied"


# -- loading ----------------------------------------------------------------------
def test_load_library_returns_a_configured_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    library = fake_cdll("libfake-pam.so")
    names: list[str] = []

    def cdll(name: str) -> object:
        names.append(name)
        return library

    monkeypatch.setattr(pam_mod.ctypes, "CDLL", cdll)
    monkeypatch.setattr(ctypes.util, "find_library", lambda _name: None)
    authenticator = PamAuthenticator(library="libfake-pam.so")
    loaded = authenticator.load_library()
    assert loaded is library
    assert names[-1] == "libfake-pam.so"
    assert names.count("libfake-pam.so") == 1
    assert loaded.pam_start.argtypes is not None
    assert len(loaded.pam_start.argtypes) == 4
    assert loaded.pam_start.restype is ctypes.c_int
    assert loaded.pam_authenticate.restype is ctypes.c_int
    assert authenticator.load_library() is library
    assert names.count("libfake-pam.so") == 1


def test_load_library_prefers_the_one_find_library_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loaded: list[str] = []

    def cdll(name: str) -> object:
        loaded.append(name)
        return fake_cdll(name)

    def find(name: str) -> str | None:
        return "libpam.so.42" if name == "pam" else None

    monkeypatch.setattr(pam_mod.ctypes, "CDLL", cdll)
    monkeypatch.setattr(ctypes.util, "find_library", find)
    PamAuthenticator(library="/fallback/libpam.so").load_library()
    assert loaded[-1] == "libpam.so.42"
    assert "/fallback/libpam.so" not in loaded


def test_load_library_skips_empty_candidate_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    loaded: list[str] = []

    def cdll(name: str) -> object:
        loaded.append(name)
        return fake_cdll(name)

    monkeypatch.setattr(pam_mod, "LIBRARY_CANDIDATES", ("", "libpam-fake.so"))
    monkeypatch.setattr(pam_mod.ctypes, "CDLL", cdll)
    monkeypatch.setattr(ctypes.util, "find_library", lambda _name: None)
    assert PamAuthenticator().load_library().name == "libpam-fake.so"
    assert "" not in loaded


def test_load_library_reports_every_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    def cdll(name: str) -> object:
        if "pam" in name:
            raise OSError("not here")
        return fake_cdll(name)

    monkeypatch.setattr(pam_mod.ctypes, "CDLL", cdll)
    monkeypatch.setattr(ctypes.util, "find_library", lambda _name: None)
    with pytest.raises(AdapterUnavailable) as caught:
        PamAuthenticator(library="/nowhere/libpam.so").load_library()
    assert caught.value.message == "libpam not found"
    assert "/nowhere/libpam.so" in (caught.value.detail or "")


def test_probe_is_false_when_libpam_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    def cdll(name: str) -> object:
        if "pam" in name:
            raise OSError("not here")
        return fake_cdll(name)

    monkeypatch.setattr(pam_mod.ctypes, "CDLL", cdll)
    monkeypatch.setattr(ctypes.util, "find_library", lambda _name: None)
    ok, detail = PamAuthenticator(library="/nowhere/libpam.so").probe()
    assert ok is False
    assert "tried" in detail
    assert "/nowhere/libpam.so" in detail


def test_probe_is_false_without_a_service_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(pam_mod, "service_present", lambda _service: False)
    authenticator = PamAuthenticator(service="nope")
    monkeypatch.setattr(authenticator, "load_library", lambda: fake_cdll())
    ok, detail = authenticator.probe()
    assert ok is False
    assert "no PAM policy" in detail


def test_probe_is_true_when_everything_is_there(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pam_mod, "service_present", lambda _service: True)
    authenticator = PamAuthenticator(service="auth-core")
    monkeypatch.setattr(authenticator, "load_library", lambda: fake_cdll())
    ok, detail = authenticator.probe()
    assert ok is True
    assert detail == "libpam loaded, service auth-core"


# -- authentication ---------------------------------------------------------------
def test_authenticate_requires_a_username(monkeypatch: pytest.MonkeyPatch) -> None:
    authenticator = PamAuthenticator()
    monkeypatch.setattr(authenticator, "load_library", lambda: fake_cdll())
    with pytest.raises(AdapterFailure) as caught:
        authenticator.authenticate("", "hunter2")
    assert caught.value.message == "PAM needs a username"


def test_authenticate_requires_the_service_file(monkeypatch: pytest.MonkeyPatch) -> None:
    authenticator = PamAuthenticator(service="auth-core")
    monkeypatch.setattr(authenticator, "load_library", lambda: fake_cdll())
    monkeypatch.setattr(pam_mod, "service_present", lambda _service: False)
    with pytest.raises(AdapterUnavailable):
        authenticator.authenticate("kpihx", "hunter2")


def test_authenticate_wires_the_conversation_into_pam(monkeypatch: pytest.MonkeyPatch) -> None:
    authenticator = PamAuthenticator(service="auth-core", max_prompts=3)
    monkeypatch.setattr(authenticator, "load_library", lambda: fake_cdll())
    monkeypatch.setattr(pam_mod, "service_present", lambda _service: True)
    seen: dict[str, object] = {}

    def run(lib: object, libc: object, service: str, conversation: Conversation):
        seen.update(lib=lib, libc=libc, service=service, conversation=conversation)
        conversation.answer(PAM_PROMPT_ECHO_OFF, "Password: ")
        return PAM_SUCCESS, None

    monkeypatch.setattr(pam_mod, "_run", run)
    result = authenticator.authenticate("kpihx", "hunter2")
    assert result.ok is True
    assert result.prompts == ("Password: ",)
    assert result.detail is None
    conversation = seen["conversation"]
    assert isinstance(conversation, Conversation)
    assert conversation.username == "kpihx"
    assert conversation.secret == "hunter2"
    assert conversation.max_prompts == 3
    assert seen["service"] == "auth-core"


def test_authenticate_returns_the_pam_detail(monkeypatch: pytest.MonkeyPatch) -> None:
    authenticator = PamAuthenticator()
    monkeypatch.setattr(authenticator, "load_library", lambda: fake_cdll())
    monkeypatch.setattr(pam_mod, "service_present", lambda _service: True)
    monkeypatch.setattr(pam_mod, "_run", lambda *args: (PAM_MAXTRIES, "three failures"))
    result = authenticator.authenticate("kpihx", "wrong")
    assert result.code == PAM_MAXTRIES
    assert result.detail == "three failures"
    assert result.ok is False


def test_fake_authenticator_matches_the_real_surface() -> None:
    authenticator = FakeAuthenticator(code=PAM_AUTH_ERR)
    ok, detail = authenticator.probe()
    assert ok is True
    assert detail == "libpam loaded"
    result = authenticator.authenticate("kpihx", "wrong")
    assert result.code == PAM_AUTH_ERR
    assert authenticator.attempts == [("kpihx", "wrong")]
