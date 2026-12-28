# agent-taint

[![crates.io](https://img.shields.io/crates/v/agent-taint.svg)](https://crates.io/crates/agent-taint)
[![CI](https://github.com/darkobas2/agent-taint/actions/workflows/ci.yml/badge.svg)](https://github.com/darkobas2/agent-taint/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](Cargo.toml)

Runtime session taint-tracking guard for AI coding agents (**Claude Code**, **Cursor**, **VS Code / Copilot**, **Antigravity**, **OpenCode**, **Codex CLI**, **Gemini CLI**).

Instead of trying to regex-detect prompt injection text, `agent-taint` tracks **information flow** per session: once untrusted external content enters the context, it tightens what later tool calls are allowed — breaking the *untrusted input + credentials + network egress* lethal trifecta.

![agent-taint live attack-chain demo](docs/demo.svg)

Try the safe offline demo yourself:

```sh
bash examples/demo.sh
```

## How it works

1. **`PostToolUse` (`post`)** watches for **taint sources**:
   - Web & browser tools (`WebFetch`, `WebSearch`, `search_web`, `browser_*`, etc.)
   - MCP tools (`mcp__*` / `mcp_*`, configurable via `taint_all_mcp`)
   - Shell commands fetching external data (`curl`, `wget`, `git pull`, `git fetch`, `gh issue/pr view`, `gh api`)
   - Reading untrusted paths (`node_modules/`, `/tmp/`, `vendor/`)
   - Also tracks **credential reads** in clean sessions (reverse trifecta: if a session reads secrets first, later web/egress tools are blocked).

2. **`PreToolUse` (`pre`)** enforces restrictions once a session is tainted:
   - **Credential reads → `DENY`**: blocks reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.env*`, `*.key`, `*.pem`, `env`/`printenv`, and secret env vars.
   - **Network egress & obfuscated exec → `DENY`**: blocks `curl`, `wget`, `nc`/`socat`, `ssh`/`scp`/`rsync`, `cargo/npm publish`, `/dev/tcp/`, `base64 -d | sh`, `eval $(...)`, inline `python`/`node` HTTP/socket calls, and side-effecting MCP/web tools.
   - **Persistence / agent config writes → `DENY`**: blocks edits to `~/.bashrc`, `~/.zshrc`, `~/.claude/`, `~/.codex/`, `~/.gemini/`, `~/.config/opencode/`, `authorized_keys`, `crontab`.
   - **Subagent laundering guard → `ASK`**: requires confirmation before spawning subagents (`Agent`, `invoke_subagent`, `Task`, `swarm`, `run_workflow`) from a tainted session.
   - **`git push` / `gh pr|issue` → `ASK`** (`ask_on_git_push: true` by default): prompts for confirmation in Antigravity (`force_ask`) or blocks until cleared in Claude Code / OpenCode.
   - **Strict mode (`--strict`)**: downgrades *all* shell execution in a tainted session to `force_ask` (Antigravity) or `deny` (Claude Code / OpenCode).
   - **Self-protection, in every session (tainted or not):** writes to agent-taint's own state, log, policy and binary, to agent-gate's config, and to harness hook/settings files, plus `agent-taint clear`/`mode`/allowlist changes, `agent-gate approve`/`install` and `cargo (un)install` of either tool, ask for confirmation (tainted sessions deny the file writes outright). A clean agent can't switch the guard off before it reads something untrusted. A corrupt or unreadable session file loads as tainted.
   - **Fails closed (Claude Code):** the installed `PreToolUse` hook turns any failure (binary missing, crash) into a block; `agent-taint install claude` upgrades an older hook in place. OpenCode's plugin already blocks on failure.
   - **Untrusted repos:** mark any cloned/third-party repo with `agent-taint untrusted-repo add <path>` so sessions inside it start tainted automatically.

## Install

```sh
# Homebrew (macOS & Linux):
brew install darkobas2/tap/agent-taint

# Or build from crates.io:
cargo install agent-taint

# Or prebuilt binary (Linux/macOS x86_64 & arm64, SHA256-verified):
curl -fsSL https://taintd.dev/install.sh | bash

# Install or refresh global PreToolUse + PostToolUse hooks across detected harnesses:
agent-taint install                   # refresh all already-installed harnesses (or auto-detect on first install)
agent-taint install --all             # install/refresh across all detected harnesses on this machine
agent-taint install claude            # merges into ~/.claude/settings.json
agent-taint install cursor            # merges into ~/.cursor/hooks.json (failClosed)
agent-taint install vscode            # installs ~/.copilot/hooks/agent-taint.json (VS Code / Copilot)
agent-taint install agy               # installs native plugin to ~/.gemini/config/plugins/agent-taint/
agent-taint install opencode          # installs plugin to ~/.config/opencode/plugins/agent-taint.ts
agent-taint install codex             # installs ~/.codex/hooks.json + enables codex_hooks in config.toml
agent-taint install gemini            # merges BeforeTool + AfterTool hooks into ~/.gemini/settings.json
agent-taint doctor                    # verify hooks, policy, binary pinning, sandbox & sync health

# Or enable taint-triggered kernel auto-sandboxing for Claude Code Bash calls:
agent-taint install claude --auto-sandbox

# Or install root-owned system-wide managed settings (allowManagedHooksOnly: true):
sudo agent-taint install claude --system

# Or enable strict shell confirmation when tainted:
agent-taint install agy --strict
```

Standalone plugin bundles are also shipped in `plugins/claude-code/`, `plugins/antigravity/`, and `plugins/opencode/`.

For Claude Code's built-in plugin marketplace (requires the `agent-taint` binary on `PATH`):

```text
/plugin marketplace add darkobas2/agent-taint
/plugin install agent-taint@agent-taint
```

## Smooth onboarding (guided setup & in-harness checklists)

`agent-taint install <harness>` installs both hooks and the `/taint-setup` + `/taint-review` commands, then runs a short guided setup wizard (pass `--no-setup` to skip).

Inside Claude Code or Antigravity, you can manage everything via interactive checklists without typing shell commands:
- `/taint-setup` — discover local MCPs & SSH hosts, pick mode (`enforce`/`audit`), and optionally add read-only `gh api` prefixes.
- `/taint-review` — review recent taint events & blocked hosts/MCPs/`gh api` prefixes and check off what to allowlist.

Or from the CLI:

```sh
# 1. Discover your local stdio MCP servers, Shadow MCPs, and ~/.ssh/config hosts (read-only)
agent-taint discover
agent-taint discover --json   # structured JSON output for MDM / fleet inventory

# Optionally trust discovered local MCPs and/or explicit SSH hosts
agent-taint discover --apply-local-mcp --apply-ssh

# 2. Switch enforcement mode (`taintd`, `enforce`, `confirm`, `guard`, or `audit`)
agent-taint mode audit      # learn mode — log without blocking
agent-taint review          # shows which MCPs/hosts/gh-api prefixes your workflow hit
agent-taint mode taintd     # full permission authority — overrides harness Allow-All/Auto/Ask modes (respects plan mode)
agent-taint mode enforce    # session taint tracking + hard blocking (default)
agent-taint mode confirm    # session taint tracking + inline Ask for egress/web/MCP/credentials
agent-taint mode guard      # stateless per-call blocking (no session tainting)
```

## Managing session taint & allowlists

```sh
# List tracked sessions and their taint state
agent-taint status

# Inspect why a specific session was tainted
agent-taint status <session-id>

# Explicitly taint a session (e.g. after pasting untrusted text)
agent-taint taint <session-id> --reason "pasted external issue"

# Trust a local MCP server so it does not taint sessions (e.g. local memory MCP)
agent-taint trusted-mcp add plur
agent-taint trusted-mcp list

# Allow specific destination hosts, *.domain wildcards, or host/org/repo/ subpaths for ssh/scp/rsync/curl/wget & WebFetch even when tainted
# (localhost, 127.0.0.1, ::1 are allowed by default; credential reads stay blocked)
agent-taint allow-host add my-dev-box
agent-taint allow-host add raw.githubusercontent.com/myorg/myrepo/
agent-taint allow-host list

# Allow read-only `gh api` GETs for specific endpoint prefixes when tainted
# (mutating `gh api` calls and `gh auth token`/`secret`/`repo delete` stay hard-denied)
agent-taint allow-gh-api add repos/myorg/
agent-taint allow-gh-api list

# Mark a third-party repo as untrusted (sessions inside it start tainted)
agent-taint untrusted-repo add /path/to/cloned-repo
agent-taint untrusted-repo list

# Or define a per-project capability profile (stored in ~/.config/agent-taint/policy.json, never in the repo)
agent-taint repo-profile set ~/work/infra --allow-gh-api repos/myorg/ --allow-host 10.0.0.10
agent-taint repo-profile set /tmp/stranger-repo --untrusted --deny-network --strict-shell true
agent-taint repo-profile list

# Strict allowlist mode (`strict_shell: true`): only read-only `allow_commands` pass without confirmation
agent-taint allow-cmd add "kubectl get"
agent-taint allow-cmd list

# Kernel-level OS sandbox (Linux `bwrap` / macOS `sandbox-exec` Seatbelt):
# unshares/denies network, hides ~/.ssh ~/.aws ~/.kube ~/.vault-token & hook configs, scrubs secret env vars
agent-taint sandbox -- cargo test
agent-taint sandbox --print -- bash -c 'cat ~/.ssh/id_rsa'

# Transparent MCP security proxy (stdio OR remote Streamable HTTP/SSE) with SHA-256 schema pinning & RFC 7523 WAG
agent-taint mcp-proxy [--strict-pins] -- <mcp-server-cmd...>
agent-taint mcp-proxy --url https://mcp.example.com/mcp --listen 127.0.0.1:8787 --strict-pins

# Workload Authorization Grants (`oauth-wag+jwt` / RFC 7523): mint or verify EdDSA workload assertions
agent-taint wag mint --audience https://mcp.example.com --ttl 120
agent-taint wag verify <jwt> --issuer https://taint.example.com --audience https://mcp.example.com --jwks https://taint.example.com/.well-known/jwks.json

# Pull & verify an Ed25519-signed fleet policy + org MCP & agent-gate (`gate-pins:v1`) pin catalogs (and ship discover/skill/audit snapshots)
agent-taint sync --server https://taint.example.com --pubkey <base64-ed25519-pubkey> --push-discover --push-audit --sync-mcp-pins

# Submit a `device:v2`-signed break-glass approval request (`allow_once` or `clear_taint`) and wait for Autopilot / ChatOps grant
agent-taint request --session-id <session-id> --tool Bash --rule "network egress" --target api.internal.example --wait 5

# Manage your `agent-taint-cloud` control plane via MCP (`systemd-creds` encrypted token; mutating tools hard-blocked when tainted)
agent-taint cloud-mcp --store-token
agent-taint cloud-mcp --server https://taint.example.com --print-config
agent-taint trusted-mcp add -g taintd

# Explicitly lift taint after manual review
agent-taint clear <session-id>
agent-taint clear --here
agent-taint clear --older-than 24
agent-taint clear --all

# Customize or inspect effective policy & per-entry provenance (~/.config/agent-taint/policy.json)
agent-taint init-policy
agent-taint policy --explain
agent-taint policy --explain -C ~/work/infra --skill deploy
```

Pairs cleanly with [`agent-gate`](https://github.com/darkobas2/agent-gate) (which verifies repo agent configs before and during sessions):

### Signed skill & instruction permission manifests (`agent-gate` → `agent-taint`)

Skills (`SKILL.md`), subagents (`.claude/agents/*.md`), and repo instructions (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) can declare narrow `permissions:` (`tools`, `destinations`, `mcps`, `gh_api`, optional `scope: repo | skill`) in YAML frontmatter, ```` ```permissions ```` blocks, or `## Agent Permissions` sections. Once validated and signed with `agent-gate approve --sign gpg|ssh` (or distributed via `taintd cloud` `org-pins.json` `gate-pins:v1`), `agent-taint` verifies both the offline cryptographic signature (`gpgv` / `ssh-keygen -Y verify` / Ed25519) and live BLAKE3 file hashes on disk before automatically folding those grants into the repo's effective runtime policy — isolating `scope: skill` grants per spawned subagent while propagating parent↔child taint, and never weakening credential-read, obfuscated-exec, `deny_network`, `untrusted_repos`, or `taintd` control-plane blocks.

## Teams & Enterprise

The single-developer CLI is open source (MIT / Apache-2.0). If your engineering or security team is rolling out Claude Code, Cursor, VS Code / Copilot, Antigravity, OpenCode, Codex CLI, or Gemini CLI and needs:

- **Fleet-wide signed policies** with Policy Impact Preview, tag-staged canary rollouts, and monotonic rollback
- **Skills, runtime `permissions:` review & `agent-gate` config drift tracking** with privilege-widening diffs, Ed25519-signed `gate-pins:v1` catalogs, and active-skill audit attribution
- **Workload Authorization Grants (`oauth-wag+jwt` / RFC 7523)** issuer (`/.well-known/jwks.json`) & OIDC relying-party enrollment
- **Built-in Security Autopilot** (`/api/v1/autopilot/*` + endpoint `auto_request_on_block`) for live `allow_once` request triage and corroborated additive `auto_publish` policy learning (prompt-injection hardened, zero mode graduation)
- **Taint-guarded Cloud Management MCP** (`POST /mcp` + `agent-taint cloud-mcp`) with 26 operator/admin tools and 3-tier RBAC
- **Automated SOC 2 & ISO 27001 compliance & posture reporting** (`compliance-evidence:v1` Ed25519-signed evidence bundles, standalone PDF/CSV/JSON/HTML exports, and daily/weekly scheduled Shadow MCP & posture digests)
- **Interactive ChatOps break-glass approvals** in Slack, Mattermost, and Microsoft Teams
- **Shadow MCP discovery & signed org MCP pin catalog** across developer machines
- **Centralized audit log streaming** (OTLP, Datadog, Splunk, Elastic, S3) for SOC2 / ISO 27001
- **Custom repo profiles, sandbox hardening, or 30-day hardening pilot support**

See [taintd.dev](https://taintd.dev) or email [hello@taintd.dev](mailto:hello@taintd.dev) to get in touch.
