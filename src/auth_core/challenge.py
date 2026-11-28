"""The dynamic verbal challenge: what is said, and how saying it is recognised.

The challenge is the part of the protocol a recording cannot replay. Three
properties are enforced here, and nowhere else:

* **fresh** — minted at request time, single use, dead after ``CHALLENGE_TTL_S``;
* **unpredictable** — drawn from a cryptographic RNG by default, never from
  ``random`` seeded by the clock;
* **spoken, not typed** — matched token by token against what ``vox-core`` decoded,
  in the room, after the challenge was issued (the adapter checks the timestamp).

Matching tolerates the one thing an ASR always does — a letter off — and nothing
else: short words are matched exactly, because one typo on ``ash`` is another
word, and a missing word fails the challenge.
"""

from __future__ import annotations

import secrets
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field

from auth_core import thresholds
from auth_core.errors import ChallengeError

# Neutral, phonetically spread words. No minimal pairs, nothing that a language
# model would predict from the word before it: a phrase is a nonce, not a sentence.
WORDS: tuple[str, ...] = (
    "alloy",
    "amber",
    "anchor",
    "apple",
    "apron",
    "balloon",
    "banjo",
    "barrel",
    "beacon",
    "bishop",
    "blanket",
    "bracket",
    "bronze",
    "bundle",
    "cactus",
    "candle",
    "canvas",
    "captain",
    "carrot",
    "castle",
    "cattle",
    "celery",
    "chalk",
    "cinder",
    "cobalt",
    "copper",
    "coral",
    "cotton",
    "crane",
    "crystal",
    "dagger",
    "delta",
    "denim",
    "diesel",
    "dolphin",
    "dragon",
    "ember",
    "engine",
    "falcon",
    "fennel",
    "fiber",
    "fossil",
    "galaxy",
    "garnet",
    "ginger",
    "glacier",
    "granite",
    "gravity",
    "hammer",
    "harbor",
    "helmet",
    "hollow",
    "indigo",
    "island",
    "ivory",
    "jacket",
    "jasper",
    "jungle",
    "kettle",
    "kitten",
    "ladder",
    "lantern",
    "lattice",
    "lemon",
    "magnet",
    "marble",
    "meadow",
    "mercury",
    "mosaic",
    "nectar",
    "nickel",
    "nugget",
    "oasis",
    "oboe",
    "onion",
    "opal",
    "orbit",
    "oyster",
    "paddle",
    "pepper",
    "planet",
    "plaster",
    "pocket",
    "pollen",
    "potato",
    "puzzle",
    "quartz",
    "rabbit",
    "radish",
    "ribbon",
    "rocket",
    "saddle",
    "saffron",
    "salmon",
    "sandal",
    "sapphire",
    "scarlet",
    "shadow",
    "silver",
    "socket",
    "spindle",
    "spiral",
    "statue",
    "summit",
    "syrup",
    "tandem",
    "teapot",
    "thimble",
    "thunder",
    "timber",
    "tinsel",
    "tomato",
    "tower",
    "tunnel",
    "turkey",
    "turtle",
    "umbrella",
    "vacuum",
    "velvet",
    "violet",
    "walnut",
    "wander",
    "willow",
    "window",
    "winter",
    "wizard",
    "yarrow",
    "yogurt",
    "zephyr",
    "zigzag",
)


def normalize(text: str) -> list[str]:
    """Lowercase, accent-folded, punctuation-free tokens. The only accepted form."""
    folded = unicodedata.normalize("NFKD", text.casefold())
    stripped = "".join(ch for ch in folded if not unicodedata.combining(ch))
    cleaned = "".join(ch if ch.isalnum() else " " for ch in stripped)
    return cleaned.split()


def _distance(a: str, b: str, ceiling: int) -> int:
    """Levenshtein distance, abandoned once it provably exceeds ``ceiling``."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > ceiling:
        return ceiling + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        best = i
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            best = min(best, value)
        if best > ceiling:
            return ceiling + 1
        previous = current
    return previous[-1]


def words_match(expected: str, heard: str) -> bool:
    """One spoken word against one expected word.

    Exact below ``CHALLENGE_EDIT_MIN_LENGTH`` characters; at most
    ``CHALLENGE_MAX_EDIT_DISTANCE`` edits at or above it.
    """
    if expected == heard:
        return True
    if min(len(expected), len(heard)) < thresholds.CHALLENGE_EDIT_MIN_LENGTH:
        return False
    return _distance(expected, heard, thresholds.CHALLENGE_MAX_EDIT_DISTANCE) <= (
        thresholds.CHALLENGE_MAX_EDIT_DISTANCE
    )


@dataclass(frozen=True, slots=True)
class ChallengeMatch:
    ok: bool
    matched: tuple[str, ...]
    missing: tuple[str, ...]
    extra: tuple[str, ...]
    ratio: float

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "matched": list(self.matched),
            "missing": list(self.missing),
            "extra": list(self.extra),
            "ratio": round(self.ratio, 3),
        }


def match(expected: str, heard: str) -> ChallengeMatch:
    """Every expected word must be heard once. Extra words are evidence, not failure."""
    wanted = normalize(expected)
    spoken = normalize(heard)
    unused = list(spoken)
    matched: list[str] = []
    missing: list[str] = []
    for word in wanted:
        for candidate in unused:
            if words_match(word, candidate):
                unused.remove(candidate)
                matched.append(word)
                break
        else:
            missing.append(word)
    ratio = len(matched) / len(wanted) if wanted else 0.0
    return ChallengeMatch(
        ok=bool(wanted) and not missing,
        matched=tuple(matched),
        missing=tuple(missing),
        extra=tuple(unused),
        ratio=ratio,
    )


@dataclass(frozen=True, slots=True)
class Challenge:
    """One issued phrase. ``nonce`` is the handle the operator hands back."""

    phrase: str
    nonce: str
    issued_at: float
    words: tuple[str, ...] = ()
    ttl: float = thresholds.CHALLENGE_TTL_S

    def expires_at(self) -> float:
        return self.issued_at + self.ttl

    def expired(self, now: float | None = None) -> bool:
        return (now if now is not None else time.time()) > self.expires_at()

    def check(self, heard: str) -> ChallengeMatch:
        return match(self.phrase, heard)

    def as_dict(self) -> dict[str, object]:
        return {
            "phrase": self.phrase,
            "nonce": self.nonce,
            "issued_at": self.issued_at,
            "ttl": self.ttl,
            "expires_at": self.expires_at(),
        }


def mint(
    *,
    word_count: int | None = None,
    rng: Callable[[int], str] | None = None,
    clock: Callable[[], float] = time.time,
    nonce_factory: Callable[[], str] | None = None,
) -> Challenge:
    """Draw a phrase. ``rng``/``clock``/``nonce_factory`` exist for deterministic tests."""
    count = thresholds.CHALLENGE_WORDS if word_count is None else word_count
    if count < 1:
        raise ChallengeError("a challenge needs at least one word")
    draw = rng or (lambda n: " ".join(secrets.choice(WORDS) for _ in range(n)))
    words = normalize(draw(count))
    if len(words) != count:
        raise ChallengeError(f"challenge drew {len(words)} words, expected {count}")
    nonce = (nonce_factory or (lambda: secrets.token_hex(16)))()
    return Challenge(
        phrase=" ".join(words),
        nonce=nonce,
        issued_at=clock(),
        words=tuple(words),
    )


@dataclass
class ChallengeStore:
    """Single-use nonces, held by the daemon for the length of one verification.

    Consuming a nonce is atomic with respect to the request that asks for it: a
    second request bearing the same nonce is refused, which is what makes a
    replayed socket frame worthless.
    """

    clock: Callable[[], float] = time.time
    _items: dict[str, Challenge] = field(default_factory=dict)

    def put(self, challenge: Challenge) -> Challenge:
        self.prune()
        self._items[challenge.nonce] = challenge
        return challenge

    def take(self, nonce: str) -> Challenge:
        challenge = self._items.pop(nonce, None)
        if challenge is None:
            raise ChallengeError("unknown or already used challenge", detail=nonce)
        if challenge.expired(self.clock()):
            raise ChallengeError("challenge expired", detail=nonce)
        return challenge

    def peek(self, nonce: str) -> Challenge | None:
        """Look at a nonce without consuming it; ``None`` if unknown or expired.

        The daemon needs this to bind a client's nonce to a phrase it issued
        earlier; consumption still happens inside ``take``, once.
        """
        challenge = self._items.get(nonce)
        if challenge is None:
            return None
        if challenge.expired(self.clock()):
            del self._items[nonce]
            return None
        return challenge

    def prune(self) -> None:
        now = self.clock()
        for nonce in [n for n, c in self._items.items() if c.expired(now)]:
            del self._items[nonce]

    def __len__(self) -> int:
        return len(self._items)
