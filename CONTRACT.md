# CONTRACT: auth-core (Agnostic Authentication & Multi-Modal MFA Orchestrator)

## 1. Vision & Identity
`auth-core` is the sovereign, agnostic local authentication orchestrator for KπX.
It mediates credential validation and privilege elevation across multi-factor providers:
- **Fingerprint**: Local `fprintd` / Goodix driver via D-Bus / PAM.
- **Voiceprint**: Real-time acoustic speaker verification via `vox-core` IPC socket/state (`/tmp/vox-core/state.json` or `/tmp/vox-core/vox.sock`).
- **Classic**: Local password fallback (PAM / shadow).

## 2. Core Policies & Security Tiers
- **Tier 0: Relaxed** (Presence check / Agent notification): Voice presence detected by `vox-core` without challenge.
- **Tier 1: Standard** (Agent read/write actions): Voice verification with dynamic verbal challenge-response or fingerprint.
- **Tier 2: Critical** (Elevations, `sudo`, credential reads, destructive ops): Fingerprint mandatory (Goodix sensor) or Voice verification + Dynamic Challenge + Secondary confirmation.

## 3. Architecture & CLI
- Module package: `src/auth_core/`
- Binary CLI: `auth-core`
- Commands:
  - `auth-core verify [--tier relaxed|standard|critical] [--factor any|fingerprint|voice|password]`
  - `auth-core daemon [--socket /tmp/auth-core/auth.sock]`
  - `auth-core status`

The daemon's built-in default is `/tmp/auth-core/daemon.sock`; `--socket` and
`AUTH_CORE_SOCKET` override it. A denial exits `1`, unavailability `2`, a fault or
usage error `3`, and a daemon fault `4` (see `README.md`).
