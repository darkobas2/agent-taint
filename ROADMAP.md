# taintd Roadmap

This roadmap tracks upcoming capabilities for `agent-taint`, `agent-gate`, and `taintd cloud`, focused on closing gaps beyond user-space harness hooks.

## Completed Milestones
- **eBPF Per-Host Egress Enforcement** (`--allow-host <host>`, `--allow-policy-hosts`, `agent-taint ebpf check`): pure-Rust Linux cgroup v2 `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` (`connect4`/`connect6`/`sendmsg4`/`sendmsg6`) socket-level IP allowlisting with automatic dual-stack `::ffff:` mapping and `/etc/resolv.conf` port-53 DNS scoping — zero external `clang`/LLVM/libbpf build dependencies.
- Deterministic runtime taint & reverse-trifecta tracking across Claude Code, Cursor, VS Code Copilot, Antigravity, and OpenCode.
- Taint-triggered auto-sandboxing (`--auto-sandbox` / `auto_sandbox_on_taint`) via Claude Code `PreToolUse` `updatedInput`.
- Workspace-jailed harness wrapper (`agent-taint wrap <harness>`): launches any coding harness (`claude`, `codex`, `opencode`, `agy`, `aider`, etc.) inside `bwrap` / Landlock / Seatbelt with only the active repo + target harness config RW and all sibling repos & credentials hidden.
- System-wide managed settings (`agent-taint install <harness> --system`) with `allowManagedHooksOnly: true` for Claude Code plus MDM templates for Cursor and VS Code.
- Fleet Cloud unhooked-harness & heartbeat drift webhook alerts (`ALERT_WEBHOOK_URL` + `DRIFT_HEARTBEAT_MINUTES`).
- Per-repo capability profiles with `*`/`**` path globs and `*.subdomain` host wildcards.
- `agent-taint sandbox`: `$HOME` tmpfs isolation, repo `.env*` masking, secret env scrubbing, Linux `bwrap` + native Linux **Landlock LSM** fallback, and macOS Seatbelt.
- `agent-gate` GPG/SSH signed repo configs, static skill risk profiling, and automatic `agent-taint` binary/hook pinning.
- `taintd cloud`: zero-token one-time join enrollment with per-machine Ed25519 keys in macOS Keychain / Linux `systemd-creds`, Developers vs. Standalone Agents (`--kind agent` cloud-only lockdown), Learn → Confirm → Enforce synthesis, Shadow MCP discovery, remote single-use grants, and E2EE `age`/GPG audit sync.
