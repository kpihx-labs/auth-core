"""A small, honest libpam binding: start, converse, authenticate, end.

PAM is a C library whose conversation callback is a function pointer, so it is
bound with ``ctypes`` and no third-party dependency. The rules kept here:

* the authenticator never invents a password — it answers only ``ECHO_OFF``
  prompts (and the username on ``ECHO_ON``), and gives up after
  ``thresholds.PAM_PROMPT_MAX`` prompts;
* every buffer handed to PAM is ``malloc``-ed by us, because PAM frees it at
  ``pam_end``; handing it Python-owned memory would crash the process;
* a library that cannot be loaded is ``AdapterUnavailable``, not a denial.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from dataclasses import dataclass, field

from auth_core import thresholds
from auth_core.errors import AdapterFailure, AdapterUnavailable

PAM_SUCCESS = 0
PAM_SERVICE_ERR = 3
PAM_SYSTEM_ERR = 4
PAM_BUF_ERR = 5
PAM_PERM_DENIED = 6
PAM_AUTH_ERR = 7
PAM_CRED_INSUFFICIENT = 8
PAM_AUTHINFO_UNAVAIL = 9
PAM_USER_UNKNOWN = 10
PAM_MAXTRIES = 11
PAM_CONV_ERR = 19
PAM_AUTHTOK_ERR = 20
PAM_IGNORE = 25
PAM_ABORT = 26

# What a conversation may be asked.
PAM_PROMPT_ECHO_OFF = 1
PAM_PROMPT_ECHO_ON = 2
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4

CODES: dict[int, str] = {
    PAM_SUCCESS: "success",
    PAM_SERVICE_ERR: "service error",
    PAM_SYSTEM_ERR: "system error",
    PAM_BUF_ERR: "buffer error",
    PAM_PERM_DENIED: "permission denied",
    PAM_AUTH_ERR: "authentication failure",
    PAM_CRED_INSUFFICIENT: "insufficient credentials",
    PAM_AUTHINFO_UNAVAIL: "authentication information unavailable",
    PAM_USER_UNKNOWN: "unknown user",
    PAM_MAXTRIES: "too many tries",
    PAM_CONV_ERR: "conversation error",
    PAM_AUTHTOK_ERR: "authentication token error",
    PAM_IGNORE: "ignored",
    PAM_ABORT: "aborted",
}

PAM_DIRS: tuple[str, ...] = ("/etc/pam.d",)
LIBRARY_CANDIDATES: tuple[str, ...] = (
    "libpam.so.0",
    "libpam.so",
    "/usr/lib/x86_64-linux-gnu/libpam.so.0",
    "/usr/lib/aarch64-linux-gnu/libpam.so.0",
    "/usr/lib/libpam.so.0",
)


class PamMessage(ctypes.Structure):
    _fields_ = [("msg_style", ctypes.c_int), ("msg", ctypes.c_char_p)]


class PamResponse(ctypes.Structure):
    _fields_ = [("resp", ctypes.c_char_p), ("resp_retcode", ctypes.c_int)]


class PamConv(ctypes.Structure):
    _fields_ = [("conv", ctypes.c_void_p), ("appdata_ptr", ctypes.c_void_p)]


CONV_FUNC = ctypes.CFUNCTYPE(
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.POINTER(PamMessage)),
    ctypes.POINTER(ctypes.POINTER(PamResponse)),
    ctypes.c_void_p,
)


def describe(code: int) -> str:
    return CODES.get(code, f"pam error {code}")


def service_present(service: str, directories: tuple[str, ...] = PAM_DIRS) -> bool:
    """Is there a policy file for this service? A missing one is a config fault."""
    return any(os.path.exists(os.path.join(directory, service)) for directory in directories)


@dataclass(slots=True)
class Conversation:
    """The answers this process is willing to give PAM, and what it was asked."""

    username: str
    secret: str
    max_prompts: int = thresholds.PAM_PROMPT_MAX
    prompts: list[str] = field(default_factory=list)
    refused: str | None = None

    def answer(self, style: int, message: str) -> str | None:
        if len(self.prompts) >= self.max_prompts:
            self.refused = f"more than {self.max_prompts} prompts"
            return None
        self.prompts.append(message)
        if style == PAM_PROMPT_ECHO_OFF:
            return self.secret
        if style == PAM_PROMPT_ECHO_ON:
            return self.username
        return None  # error and info messages ask nothing


@dataclass(frozen=True, slots=True)
class PamResult:
    code: int
    prompts: tuple[str, ...] = ()
    detail: str | None = None

    @property
    def ok(self) -> bool:
        return self.code == PAM_SUCCESS

    @property
    def reason(self) -> str:
        return describe(self.code)

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {"code": self.code, "reason": self.reason}
        if self.detail:
            out["detail"] = self.detail
        # Count only: prompt texts can quote a password policy, never the answer.
        out["prompts"] = len(self.prompts)
        return out


class PamAuthenticator:
    """The real thing. Tests never call ``authenticate``; they inject a fake."""

    def __init__(
        self,
        service: str = "auth-core",
        *,
        library: str | None = None,
        max_prompts: int = thresholds.PAM_PROMPT_MAX,
    ) -> None:
        self.service = service
        self.max_prompts = max_prompts
        self._library = library
        self._lib: ctypes.CDLL | None = None
        self._libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6")

    # -- loading ---------------------------------------------------------------
    def load_library(self) -> ctypes.CDLL:
        if self._lib is not None:
            return self._lib
        candidates = (self._library,) if self._library else LIBRARY_CANDIDATES
        found = ctypes.util.find_library("pam")
        if found:
            candidates = (found, *candidates)
        for name in candidates:
            if not name:
                continue
            try:
                lib = ctypes.CDLL(name)
            except OSError:
                continue
            lib.pam_start.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.POINTER(PamConv),
                ctypes.POINTER(ctypes.c_void_p),
            ]
            lib.pam_start.restype = ctypes.c_int
            lib.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.pam_authenticate.restype = ctypes.c_int
            lib.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
            lib.pam_end.restype = ctypes.c_int
            self._lib = lib
            return lib
        raise AdapterUnavailable(
            "libpam not found",
            detail=f"tried: {', '.join(n for n in candidates if n)}",
        )

    def probe(self) -> tuple[bool, str]:
        """Reachability, without authenticating anything."""
        try:
            self.load_library()
        except AdapterUnavailable as exc:
            return False, exc.detail or exc.message
        if not service_present(self.service):
            return False, f"no PAM policy for {self.service!r} (expected /etc/pam.d/{self.service})"
        return True, f"libpam loaded, service {self.service}"

    # -- authentication --------------------------------------------------------
    def authenticate(self, username: str, secret: str) -> PamResult:
        lib = self.load_library()
        if not username:
            raise AdapterFailure("PAM needs a username")
        if not service_present(self.service):
            raise AdapterUnavailable(
                f"no PAM policy for {self.service!r}",
                detail=f"expected /etc/pam.d/{self.service}",
            )
        conversation = Conversation(username=username, secret=secret, max_prompts=self.max_prompts)
        code, detail = _run(lib, self._libc, self.service, conversation)
        return PamResult(code=code, prompts=tuple(conversation.prompts), detail=detail)


def _run(lib, libc, service: str, conversation: Conversation) -> tuple[int, str | None]:
    """Wire the ctypes conversation to ``Conversation`` and call PAM once."""
    error: list[str] = []

    def callback(count, messages, responses, _data):  # pragma: no cover - needs libpam
        try:
            # The reply table is malloc-ed, not Python-owned: PAM frees both the
            # table and every answer itself at the end of the conversation.
            table_size = ctypes.sizeof(PamResponse) * count
            table_buffer = libc.malloc(table_size)
            if not table_buffer:
                error.append("malloc failed")
                return PAM_BUF_ERR
            ctypes.memset(table_buffer, 0, table_size)
            table = ctypes.cast(table_buffer, ctypes.POINTER(PamResponse))
            for index in range(count):
                entry = messages[index]
                if not entry:
                    continue
                message = entry.contents.msg or b""
                style = entry.contents.msg_style
                answer = conversation.answer(style, message.decode("utf-8", "replace"))
                if answer is None:
                    continue
                raw = answer.encode("utf-8")
                buffer = libc.malloc(len(raw) + 1)
                if not buffer:
                    error.append("malloc failed")
                    return PAM_BUF_ERR
                ctypes.memmove(buffer, raw + b"\0", len(raw) + 1)
                table[index].resp = ctypes.cast(buffer, ctypes.c_char_p)
                table[index].resp_retcode = 0
            responses[0] = table
            return PAM_SUCCESS
        except Exception as exc:  # never let an exception cross the C boundary
            error.append(f"{type(exc).__name__}: {exc}")
            return PAM_CONV_ERR

    conv_func = CONV_FUNC(callback)
    conv = PamConv(conv=ctypes.cast(conv_func, ctypes.c_void_p), appdata_ptr=None)
    handle = ctypes.c_void_p()
    code = lib.pam_start(
        service.encode(), conversation.username.encode(), ctypes.byref(conv), ctypes.byref(handle)
    )
    if code != PAM_SUCCESS:
        return code, error[0] if error else None
    try:
        code = lib.pam_authenticate(handle, 0)
    finally:
        lib.pam_end(handle, code)
    return code, error[0] if error else None
