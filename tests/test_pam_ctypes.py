"""The raw ctypes glue: a fake libpam drives the real ``_run`` conversation.

This is the one place where a bug becomes a segfault, so the callback is exercised
against a C-shaped fake rather than trusted by inspection.
"""

from __future__ import annotations

import ctypes

import pytest

from auth_core.adapters import pam as pam_mod
from auth_core.adapters.pam import (
    CONV_FUNC,
    PAM_AUTH_ERR,
    PAM_BUF_ERR,
    PAM_CONV_ERR,
    PAM_ERROR_MSG,
    PAM_PROMPT_ECHO_OFF,
    PAM_PROMPT_ECHO_ON,
    PAM_SUCCESS,
    PAM_TEXT_INFO,
    Conversation,
    PamConv,
    PamMessage,
    PamResponse,
    _run,
)

PAM_START = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(PamConv),
    ctypes.POINTER(ctypes.c_void_p),
)
PAM_AUTHENTICATE = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
PAM_END = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int)


class FakeLibc:
    """``malloc`` with Python-owned memory, so ``memmove`` stays honest."""

    def __init__(self, *, out_of_memory: bool = False) -> None:
        self.out_of_memory = out_of_memory
        self.buffers: list[ctypes.Array[ctypes.c_char]] = []

    def malloc(self, size: int) -> int:
        if self.out_of_memory:
            return 0
        buffer = ctypes.create_string_buffer(size)
        self.buffers.append(buffer)
        return ctypes.addressof(buffer)


class FakePam:
    """A C-shaped libpam: start asks the conversation, then authenticate answers."""

    def __init__(
        self,
        *,
        prompts: tuple[tuple[int, bytes], ...] = ((PAM_PROMPT_ECHO_OFF, b"Password: "),),
        code: int = PAM_SUCCESS,
        honour_conversation: bool = True,
    ) -> None:
        self.prompts = prompts
        self.code = code
        self.honour_conversation = honour_conversation
        self.service: bytes | None = None
        self.username: bytes | None = None
        self.answers: list[bytes | None] = []
        self.conversation_code: int | None = None
        self.pam_start = PAM_START(self._start)
        self.pam_authenticate = PAM_AUTHENTICATE(self._authenticate)
        self.pam_end = PAM_END(self._end)

    def _start(self, service, username, conv_ptr, handle_ptr) -> int:
        self.service = service
        self.username = username
        conv = conv_ptr.contents
        talk = CONV_FUNC(conv.conv)
        count = len(self.prompts)
        messages = (PamMessage * count)(*[PamMessage(style, text) for style, text in self.prompts])
        pointers = (ctypes.POINTER(PamMessage) * count)(
            *[ctypes.pointer(message) for message in messages]
        )
        responses = ctypes.POINTER(PamResponse)()
        code = talk(count, pointers, ctypes.byref(responses), conv.appdata_ptr)
        self.conversation_code = code
        if code == PAM_SUCCESS and responses:
            self.answers = [responses[index].resp for index in range(count)]
        handle_ptr[0] = ctypes.c_void_p(0x1)
        return code if self.honour_conversation else PAM_SUCCESS

    def _authenticate(self, handle, flags) -> int:
        return self.code

    def _end(self, handle, code) -> int:
        return PAM_SUCCESS


def test_the_conversation_answers_in_a_pam_allocated_buffer() -> None:
    lib = FakePam(
        prompts=(
            (PAM_PROMPT_ECHO_OFF, b"Password: "),
            (PAM_PROMPT_ECHO_ON, b"login: "),
            (PAM_TEXT_INFO, b"welcome"),
            (PAM_ERROR_MSG, b"hint"),
        )
    )
    libc = FakeLibc()
    conversation = Conversation(username="kpihx", secret="hunter2")
    code, detail = _run(lib, libc, "auth-core", conversation)
    assert code == PAM_SUCCESS
    assert detail is None
    assert lib.service == b"auth-core"
    assert lib.username == b"kpihx"
    assert conversation.prompts == ["Password: ", "login: ", "welcome", "hint"]
    assert lib.answers[0] == b"hunter2"
    assert lib.answers[1] == b"kpihx"
    assert lib.answers[2] is None
    assert lib.answers[3] is None
    assert libc.buffers  # PAM owns these now; they must have been C-allocated


def test_the_reply_table_is_malloc_ed_too_because_pam_frees_it() -> None:
    """PAM frees the table *and* each answer: both must come from C's allocator."""
    lib = FakePam(prompts=((PAM_PROMPT_ECHO_OFF, b"Password: "),))
    libc = FakeLibc()
    code, _ = _run(lib, libc, "auth-core", Conversation("kpihx", "hunter2"))
    assert code == PAM_SUCCESS
    assert len(libc.buffers) == 2, "one table, one answer"


def test_an_unanswered_slot_is_a_null_pointer_not_stale_memory() -> None:
    lib = FakePam(prompts=((PAM_TEXT_INFO, b"welcome"), (PAM_PROMPT_ECHO_OFF, b"Password: ")))
    libc = FakeLibc()
    code, _ = _run(lib, libc, "auth-core", Conversation("kpihx", "hunter2"))
    assert code == PAM_SUCCESS
    assert lib.answers == [None, b"hunter2"]
    assert len(libc.buffers) == 2, "the table is zeroed, so no answer is invented"


def test_pam_refusal_is_returned_without_a_detail() -> None:
    lib = FakePam(code=PAM_AUTH_ERR)
    code, detail = _run(lib, FakeLibc(), "auth-core", Conversation("kpihx", "wrong"))
    assert code == PAM_AUTH_ERR
    assert detail is None


def test_an_allocation_failure_is_reported_not_ignored() -> None:
    lib = FakePam()
    code, detail = _run(lib, FakeLibc(out_of_memory=True), "auth-core", Conversation("a", "b"))
    assert code == PAM_BUF_ERR
    assert detail == "malloc failed"


def test_an_exception_in_the_conversation_never_crosses_the_c_boundary() -> None:
    class Exploding(Conversation):
        def answer(self, style: int, message: str) -> str | None:
            raise RuntimeError("adapter bug")

    lib = FakePam()
    code, detail = _run(lib, FakeLibc(), "auth-core", Exploding("kpihx", "hunter2"))
    assert code == PAM_CONV_ERR
    assert detail is not None
    assert "RuntimeError: adapter bug" in detail


def test_a_conversation_that_exhausts_its_prompts_answers_nothing() -> None:
    lib = FakePam(
        prompts=(
            (PAM_PROMPT_ECHO_OFF, b"one"),
            (PAM_PROMPT_ECHO_OFF, b"two"),
            (PAM_PROMPT_ECHO_OFF, b"three"),
        )
    )
    conversation = Conversation(username="kpihx", secret="hunter2", max_prompts=2)
    code, _ = _run(lib, FakeLibc(), "auth-core", conversation)
    assert code == PAM_SUCCESS
    assert conversation.refused == "more than 2 prompts"
    assert lib.answers == [b"hunter2", b"hunter2", None]


def test_pam_start_failure_stops_before_authenticate() -> None:
    lib = FakePam(code=PAM_AUTH_ERR, honour_conversation=False)
    lib.prompts = ()
    lib.pam_start = PAM_START(lambda *args: PAM_AUTH_ERR)
    code, detail = _run(lib, FakeLibc(), "auth-core", Conversation("kpihx", "hunter2"))
    assert code == PAM_AUTH_ERR
    assert detail is None


def test_run_is_not_confused_by_a_null_message_entry() -> None:
    lib = FakePam(prompts=())
    lib.pam_start = PAM_START(_start_with_null_message)
    code, _ = _run(lib, FakeLibc(), "auth-core", Conversation("kpihx", "hunter2"))
    assert code == PAM_SUCCESS


def _start_with_null_message(service, username, conv_ptr, handle_ptr) -> int:
    conv = conv_ptr.contents
    talk = CONV_FUNC(conv.conv)
    messages = (ctypes.POINTER(PamMessage) * 1)()
    responses = ctypes.POINTER(PamResponse)()
    code = talk(1, messages, ctypes.byref(responses), conv.appdata_ptr)
    handle_ptr[0] = ctypes.c_void_p(0x1)
    return code


def test_the_callback_guard_is_real() -> None:
    """The callback is registered as a C function pointer, not called directly."""
    assert pam_mod.CONV_FUNC is CONV_FUNC
    with pytest.raises(TypeError):
        CONV_FUNC(None)
