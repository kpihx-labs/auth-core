# auth-core

Sovereign, agnostic **local authentication orchestrator** for KπX. It answers one
question — *does this operator prove this security tier, right now?* — by combining
three providers behind a single policy engine:

| Factor        | Transport                                              | Used for                          |
| ------------- | ------------------------------------------------------ | --------------------------------- |
| `fingerprint` | `fprintd` on the system bus (raw D-Bus messages)       | standard, critical                |
| `voice`       | `vox-core` Unix socket and/or `state.json` + `events.jsonl` | presence, dynamic challenge   |
| `password`    | the host's own PAM stack (`pam_authenticate`)          | critical second leg               |

See [`CONTRACT.md`](CONTRACT.md) for the identity and policy this project implements.

## Security tiers

A tier is a **disjunction of alternatives**; an alternative is a **conjunction of
legs** that must all succeed. No other code path decides what "critical" means.

| Tier       | Trust floor | Alternatives                                                    |
| ---------- | ----------- | --------------------------------------------------------------- |
| `relaxed`  | `0.30`      | voice presence only                                             |
| `standard` | `0.75`      | voice answering a dynamic challenge **or** fingerprint           |
| `critical` | `0.90`      | fingerprint **or** voice challenge **+** password re-entry      |

A password never satisfies a tier alone. A `relaxed` session can never authorise a
`standard` or `critical` request; a `critical` session can stand in for a weaker one
until it expires (`SESSION_TTL_S`).

## Install

The project is managed exclusively with [`uv`](https://docs.astral.sh/uv/):

```sh
uv sync                 # runtime + dev dependencies
uv tool install .       # put `auth-core` on PATH (~/.local/bin)
uv run auth-core status # what this host can actually do
```

Requires Python ≥ 3.14 (see `.python-version`). The package ships `py.typed`, so
downstream code type-checks against the real signatures.

Then install the two host-side pieces this project ships:

```sh
./scripts/install.sh --dry-run   # show what would happen, change nothing
./scripts/install.sh             # the systemd user unit (no root)
./scripts/install.sh --pam       # the PAM stack (the only step that needs root)
```

- `packaging/pam.d/auth-core` → `/etc/pam.d/auth-core`: the verification-only stack
  the password leg authenticates against;
- `packaging/systemd/auth-core.service` → `~/.config/systemd/user/`: keeps the daemon
  up under the operator's own account (`NoNewPrivileges=yes`), started with
  `systemctl --user enable --now auth-core.service`.

Without the PAM stack auth-core still runs and says so: `status` reports the
password factor unavailable, and a finger alone satisfies `critical`. The installer
never calls `sudo` for you: it prints the exact command when it is not root.

The same operations through `make`:

```sh
make sync      # uv sync
make status    # adapters, tiers, daemon
make daemon    # own the providers on /tmp/auth-core/daemon.sock
make verify TIER=critical FACTOR=fingerprint
make check     # ruff + the covered suite (100% statements)
```

## CLI

```sh
auth-core verify [--tier relaxed|standard|critical] [--factor any|fingerprint|voice|password] \
                 [--user NAME] [--timeout SECONDS] [--socket PATH] [--token TOKEN] \
                 [--password-stdin] [--json] [--no-audit]
auth-core daemon [--socket PATH] [--json] [--no-audit]
auth-core status [--socket PATH] [--json]
```

Examples:

```sh
# Is a known voice in the room? (no challenge, nothing typed)
auth-core verify --tier relaxed

# Prove a standard action using a finger, machine-readable
auth-core verify --tier standard --factor fingerprint --json

# Critical elevation through voice: say the phrase printed on stderr,
# then re-enter the account password on the terminal
auth-core verify --tier critical

# Password from a pipe, never from argv
printf '%s\n' "$PASSWORD" | auth-core verify --tier critical --password-stdin

# Ask a running daemon (it owns the sensor), reusing a session
auth-core verify --tier standard --socket /tmp/auth-core/daemon.sock
auth-core verify --tier relaxed --token "$TOKEN"
```

The phrase for a challenge is printed **on stderr**, so `--json` keeps stdout a
single JSON document. Secrets are only ever read from a terminal prompt or stdin.

### Exit codes (stable, script against them)

| Code | Meaning                                                        |
| ---- | -------------------------------------------------------------- |
| `0`  | granted                                                        |
| `1`  | denied (a provider or the policy said no)                       |
| `2`  | unavailable (no reachable provider can satisfy the request)     |
| `3`  | error (usage error, or a provider exchange failed)              |
| `4`  | daemon (socket missing, refused, or answered garbage)           |

argparse's own usage code (`2`) is remapped to `3`, so `2` always means *no
provider is reachable*, never *you typed a flag wrong*.

`auth-core status` always exits `0`: it is a diagnostic.

## Daemon protocol

One request per line, one answer per line, newline-delimited JSON over an
owner-only Unix socket (`0600`, directory `0700`). Only the same uid may connect.

```
-> {"op": "ping"}
-> {"op": "status"}
-> {"op": "policies"}
-> {"op": "challenge", "tier": "standard"}
-> {"op": "verify", "tier": "critical", "factor": "voice",
    "username": "kpihx", "challenge": "<nonce>", "password": "...",
    "token": "<session>"}
-> {"op": "revoke", "token": "<session>"}
```

Every answer is `{"ok": true, "result": ...}` or
`{"ok": false, "error": {"error", "message", "detail"}, "exit_code": n}`.
A denial is a *successful* exchange whose result says `granted: false`; only
protocol faults are errors. A granted verification returns a short-lived session
token, reusable for the same tier or a weaker one.

Challenges are single-use: `challenge` mints a nonce, `verify` consumes it once.
A replayed frame is worthless.

## Configuration

Environment only — no config file to drift:

| Variable                | Default                                      |
| ----------------------- | -------------------------------------------- |
| `AUTH_CORE_SOCKET`      | `/tmp/auth-core/daemon.sock`                 |
| `AUTH_CORE_OWNER`       | the current user                             |
| `AUTH_CORE_PAM_SERVICE` | `auth-core` (needs `/etc/pam.d/auth-core`)   |
| `AUTH_CORE_VOX_ROOTS`   | `/tmp/vox-core:/tmp/π` (candidate roots)     |
| `AUTH_CORE_VOX_STATE`   | `<root>/state.json` per root                 |
| `AUTH_CORE_VOX_SOCKET`  | `<root>/vox.sock` per root                   |
| `AUTH_CORE_VOX_EVENTS`  | `<root>/events.jsonl` per root               |
| `AUTH_CORE_AUDIT`       | `$XDG_STATE_HOME/auth-core/audit.jsonl`      |

Every vox-core path is a **candidate list**: the first candidate that exists wins,
and `status` says which one was used. Set `AUTH_CORE_AUDIT=off` to disable the
audit log for a process.

### PAM service

The password leg authenticates against the service named by
`AUTH_CORE_PAM_SERVICE` and refuses to guess. The stack this project ships is
[`packaging/pam.d/auth-core`](packaging/pam.d/auth-core):

```
auth      required  pam_unix.so
account   required  pam_unix.so
```

It is verification-only on purpose: no `session`, no `password`, no `nullok`, and
never `pam_permit.so` — a password leg that always succeeds would grant `critical`
to anyone. `scripts/install.sh --pam` installs it (as root); a test in the suite
fails if that file ever grows a module that permits.

Until that file exists, `status` reports the password factor unavailable
(`no PAM policy for 'auth-core'`) and `critical` can only be satisfied by a finger.

## Architecture

```
src/auth_core/
  factors.py       value objects: Availability, FactorRequest, FactorResult
  tiers.py         the three policies, the selectors, the only place policy lives
  thresholds.py    every decision number (trust floors, timeouts, TTLs)
  challenge.py     minting, normalisation, edit-distance matching, single-use store
  orchestrator.py  alternatives → legs → one Decision with a stable exit code
  session.py       short-lived proofs that a verification already happened
  adapters/base.py the two-method adapter contract and the registry
  adapters/fingerprint.py  fprintd D-Bus: claim, verify any finger, release
  adapters/voice.py        vox-core socket/state/events, presence and challenge
  adapters/pam.py          ctypes libpam binding + conversation
  adapters/password.py     the password leg, classified PAM codes
  daemon.py        owner-only socket, JSON lines, sessions
  cli.py           verify / daemon / status, human and JSON rendering
  audit.py         append-only, redacted, best-effort local record

packaging/
  pam.d/auth-core          the verification-only PAM stack the password leg uses
  systemd/auth-core.service  user unit that keeps the daemon up
scripts/install.sh         installs both; only the PAM step needs root
```

Design rules enforced by the suite:

- an adapter answers **reachability** and **one leg**, and never decides a tier;
- a failed alternative never poisons the next one (no reader ⇒ voice still works);
- a denial, a fault, and unavailability are three different outcomes (exit `1/3/2`);
- a challenge is minted at request time, shown once, single-use, and only accepted
  if the phrase was decoded *after* it was issued;
- no credential ever reaches argv, the environment, a log, or the audit file.

## Tests

```sh
uv run pytest                                    # the whole hermetic suite (no host access)
uv run pytest -m live                            # opt-in: probe the real fprintd / vox-core / PAM
uv run pytest --cov=auth_core --cov-report=term-missing   # 100% of statements and branches
uv run ruff check                                # lint, source and tests
make check                                       # both of the above
```

The suite never touches the host: the clock, the providers, the system bus, PAM and
vox-core are injected or faked, so a machine without a finger, a microphone, or
libpam runs exactly the same tests. Coverage is 100% of statements and branches, and
`[tool.coverage.report] fail_under = 100` keeps it there.

What the suite pins, beyond behaviour: the three tiers' shape (no password alone, no
weaker alternative standing in for a stronger one), the exit-code total function,
challenge single-use and expiry, the daemon's peer-uid refusal and `0600` socket,
redaction of every credential from the audit log, the packaging contract, and the
documents themselves (`tests/test_docs.py` fails if the README, CONTRACT or
`packaging/` drift from the code).

## Planned voice backend migration

The intended voice backend is [pi-ear on GitHub](https://github.com/kpihx-labs/pi-ear), mirrored on [GitLab](https://gitlab.com/kpihx-labs/ai/pi-ear) and included as the `voice/ear` submodule of [Pi](https://github.com/kpihx-labs/pi). pi-ear is to provide reusable local voice services, transcription, speaker recognition, vocabulary, and a daemon for clients including auth-core.

The current auth-core voice adapter still expects the existing vox-core socket and state schema. Connecting it to pi-ear, reconciling its protocol and configuration, and validating real presence and spoken challenges are pending implementation. This migration plan does not assert interoperability.
