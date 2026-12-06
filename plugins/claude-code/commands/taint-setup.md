---
description: Guided first-time setup for agent-taint allowlists and mode via interactive checklist
---

Run `agent-taint discover --json` (read-only) to inspect local MCP servers, `~/.ssh/config` hosts, and current policy settings.

1. Use `AskUserQuestion` to walk the user through initial configuration with checklists:
   - **Local stdio MCP servers** (`local_mcps`, excluding any already in `trusted_mcp_prefixes`): multi-select which local MCPs to trust (`agent-taint trusted-mcp add <srv>`). Keep remote HTTP/SSE MCPs (`remote_mcps`) untrusted by default.
   - **SSH hosts** (`ssh_hosts`, excluding any already in `allowed_hosts`): multi-select which hosts to allow when tainted. Ask whether to scope them **per-project (recommended)** using `agent-taint repo-profile set <cwd> --allow-host <host>` (so project servers aren't exposed globally) or globally via `agent-taint allow-host add <host>`.
   - **Mode**: ask whether to run in `enforce` (recommended — session taint tracking + hard blocking), `confirm` (taint tracking + inline Ask for egress/web/MCP/credentials), `guard` (stateless per-call blocking without tainting the session), or `audit` (learn mode — logs without blocking for a day, then run `/taint-review`).
   - **GitHub `gh api` (optional)**: ask if they want to allowlist read-only `gh api` GETs for any GitHub org/repo prefix (e.g. `repos/<org>/`, `orgs/<org>/`), reminding them that mutating `gh api` calls and `gh auth token`/`secret`/`repo delete` always stay hard-denied.
2. Apply only the selections the user confirmed via `agent-taint trusted-mcp add`, `agent-taint repo-profile set` (or `allow-host add`), `agent-taint allow-gh-api add`, and `agent-taint mode` — chaining multiple commands with `&&` in a single shell invocation.
3. Show a brief summary of the active policy.
