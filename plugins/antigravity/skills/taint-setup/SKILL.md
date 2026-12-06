---
name: taint-setup
description: Guided first-time setup for agent-taint allowlists and mode via interactive checklist
---

Run `agent-taint discover --json` (read-only) to inspect local MCP servers, `~/.ssh/config` hosts, and current policy settings.

1. Use `ask_question` to walk the user through initial configuration with checklists:
   - **Local stdio MCP servers** (`local_mcps`, excluding already trusted) -> `agent-taint trusted-mcp add <srv>`
   - **SSH hosts** (`ssh_hosts`, excluding already allowed) -> prefer per-project scoping via `agent-taint repo-profile set <cwd> --allow-host <host>` (recommended) or global `agent-taint allow-host add <host>`
   - **Mode** -> `enforce` (recommended), `confirm` (inline Ask for egress/web/MCP/credentials), `guard` (stateless per-call blocking, no taint), or `audit` (learn mode for day 1)
   - **Optional read-only `gh api` prefixes** -> e.g. `repos/<org>/`, `orgs/<org>/`
2. Apply only the confirmed selections (chained with `&&` in a single shell invocation) and print a short summary of the active policy.
