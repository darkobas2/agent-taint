# agent-taint

Runtime session taint-tracking guard for AI coding agents (**Claude Code**, **Antigravity**, **OpenCode**).

Instead of trying to regex-detect prompt injection text, `agent-taint` tracks **information flow** per session: once untrusted external content enters the context, it tightens what later tool calls are allowed — breaking the *untrusted input + credentials + network egress* trifecta.

## How it works

1. **`PostToolUse` (`post`)** watches for **taint sources**:
   - Web & browser tools (`WebFetch`, `WebSearch`, `search_web`, `browser_*`, etc.)
   - MCP tools (`mcp__*` / `mcp_*`, configurable via `taint_all_mcp`)
   - Shell commands fetching external data (`curl`, `wget`, `git pull`, `git fetch`, `gh issue/pr view`, `gh api`)
   - Reading untrusted paths (`node_modules/`, `/tmp/`, `vendor/`)
   - Also tracks **credential reads** in clean sessions (reverse trifecta: if a session reads secrets first, later web/egress tools are blocked).

2. **`PreToolUse` (`pre`)** enforces restrictions once a session is tainted:
   - **Credential reads → `DENY`**: blocks reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `.env*`, `*.key`, `*.pem`, `env`/`printenv`, and secret env vars.
   - **Network egress → `DENY`**: blocks `curl`, `wget`, `nc`/`socat`, `ssh`/`scp`/`rsync`, `git push`, `gh pr/issue comment`, `cargo/npm publish`, `/dev/tcp/`, inline `python`/`node` HTTP/socket calls, and side-effecting MCP/web tools.
   - **Persistence / agent config writes → `DENY`**: blocks edits to `~/.bashrc`, `~/.zshrc`, `~/.claude/`, `~/.gemini/`, `~/.config/opencode/`, `authorized_keys`, `crontab`.
   - **Strict mode (`--strict`)**: downgrades *all* shell execution in a tainted session to `force_ask` (Antigravity) or `deny` (Claude Code / OpenCode).

## Install

```sh
cargo install agent-taint

# Install global PreToolUse + PostToolUse hooks for your harness:
agent-taint install claude            # merges into ~/.claude/settings.json
agent-taint install agy               # installs native plugin to ~/.gemini/config/plugins/agent-taint/
agent-taint install opencode          # installs plugin to ~/.config/opencode/plugins/agent-taint.ts

# Or enable strict shell confirmation when tainted:
agent-taint install agy --strict
```

Standalone plugin bundles are also shipped in `plugins/claude-code/`, `plugins/antigravity/`, and `plugins/opencode/`.

## Managing session taint

```sh
# List tracked sessions and their taint state
agent-taint status

# Inspect why a specific session was tainted
agent-taint status <session-id>

# Explicitly lift taint after manual review
agent-taint clear <session-id>
agent-taint clear --all

# Customize policy (~/.config/agent-taint/policy.json)
agent-taint init-policy
```

Pairs cleanly with [`agent-gate`](https://github.com/darkobas2/agent-gate) (which verifies repo agent configs before and during sessions).
