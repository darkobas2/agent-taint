# taintd Roadmap

This roadmap tracks upcoming capabilities for `agent-taint`, `agent-gate`, and `taintd cloud`, focused on closing gaps beyond user-space harness hooks.

## Defense Beyond Hooks

### 1. Workspace-Jailed Harness Wrapper (`agent-taint wrap <harness>`)
- Launch the coding harness itself inside an OS sandbox (`bwrap` on Linux, Seatbelt on macOS) with only the active repository bind-mounted read-write.
- Hides sibling repositories, `~/.ssh`, `~/.aws`, `~/.kube`, and other sensitive directories from the mount namespace — works for **any** CLI or agent harness, even ones without native hook support.

### 2. Fleet Cloud Drift & Unhooked Harness Alerts
- Alert via Slack / Mattermost / Discord webhooks when `agent-taint discover` detects an installed coding harness without active `agent-taint` or `agent-gate` hooks.
- Alert when an enrolled developer workstation or standalone agent stops syncing past a configurable heartbeat threshold.

### 3. eBPF Per-Host Egress Enforcement
- Optional eBPF egress enforcement for fine-grained per-host allowlists at the kernel socket layer beyond Landlock ABI v4 TCP port blocking and `bwrap --unshare-net`.

## Completed Milestones
- Deterministic runtime taint & reverse-trifecta tracking across Claude Code, Cursor, VS Code Copilot, Antigravity, and OpenCode.
- Taint-triggered auto-sandboxing (`--auto-sandbox` / `auto_sandbox_on_taint`) via Claude Code `PreToolUse` `updatedInput`.
- System-wide managed settings (`agent-taint install <harness> --system`) with `allowManagedHooksOnly: true` for Claude Code plus MDM templates for Cursor and VS Code.
- Per-repo capability profiles with `*`/`**` path globs and `*.subdomain` host wildcards.
- `agent-taint sandbox`: `$HOME` tmpfs isolation, repo `.env*` masking, secret env scrubbing, Linux `bwrap` + native Linux **Landlock LSM** fallback, and macOS Seatbelt.
- `agent-gate` GPG/SSH signed repo configs, static skill risk profiling, and automatic `agent-taint` binary/hook pinning.
- `taintd cloud`: zero-token one-time join enrollment with per-machine Ed25519 keys in macOS Keychain / Linux `systemd-creds`, Developers vs. Standalone Agents (`--kind agent` cloud-only lockdown), Learn → Confirm → Enforce synthesis, Shadow MCP discovery, remote single-use grants, and E2EE `age`/GPG audit sync.
