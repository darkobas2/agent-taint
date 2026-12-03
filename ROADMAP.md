# taintd Roadmap

This roadmap tracks upcoming capabilities for `agent-taint`, `agent-gate`, and `taintd cloud`, focused on closing gaps beyond user-space harness hooks.

## Defense Beyond Hooks

### 1. System-Wide Managed Settings (`agent-taint install --system`)
- Generate root-owned enterprise/managed harness configurations (e.g., `/etc/claude-code/managed-settings.json` on Linux, `/Library/Application Support/ClaudeCode/managed-settings.json` on macOS with `allowManagedHooksOnly: true`, plus MDM templates for Cursor and VS Code).
- Prevents users or untrusted repositories from disabling, shadowing, or bypassing `agent-taint` / `agent-gate` hooks in any directory.

### 2. Workspace-Jailed Harness Wrapper (`agent-taint wrap <harness>`)
- Launch the coding harness itself inside an OS sandbox (`bwrap` on Linux, Seatbelt on macOS) with only the active repository bind-mounted read-write.
- Hides sibling repositories, `~/.ssh`, `~/.aws`, `~/.kube`, and other sensitive directories from the mount namespace — works for **any** CLI or agent harness, even ones without native hook support.

### 3. Fleet Cloud Drift & Unhooked Harness Alerts
- Alert via Slack / Mattermost / Discord webhooks when `agent-taint discover` detects an installed coding harness without active `agent-taint` or `agent-gate` hooks.
- Alert when an enrolled developer workstation or standalone agent stops syncing past a configurable heartbeat threshold.

### 4. Kernel-Enforced Path & Egress Boundaries (Linux Landlock / eBPF)
- Optional Linux Landlock LSM filesystem restriction and eBPF egress enforcement so child processes spawned by an agent cannot escape workspace or host allowlists even if binaries are renamed, statically compiled, or invoked outside `bwrap`.

## Completed Milestones
- Deterministic runtime taint & reverse-trifecta tracking across Claude Code, Cursor, VS Code Copilot, Antigravity, and OpenCode.
- Per-repo capability profiles with `*`/`**` path globs and `*.subdomain` host wildcards.
- `agent-taint sandbox` (`bwrap` / macOS Seatbelt) with secret environment scrubbing.
- `agent-gate` GPG/SSH signed repo configs, static skill risk profiling, and automatic `agent-taint` binary/hook pinning.
- `taintd cloud`: zero-token one-time join enrollment with per-machine Ed25519 keys in macOS Keychain / Linux `systemd-creds`, Developers vs. Standalone Agents (`--kind agent` cloud-only lockdown), Learn → Confirm → Enforce synthesis, Shadow MCP discovery, remote single-use grants, and E2EE `age`/GPG audit sync.
