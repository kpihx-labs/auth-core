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
