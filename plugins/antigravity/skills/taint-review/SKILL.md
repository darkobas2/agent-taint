---
name: taint-review
description: Review agent-taint audit events, session status, and approve allowlists via interactive checklist
---

Run `agent-taint status`, `agent-taint review`, and `agent-taint review --json` (all read-only).

1. **Always show the log & session status directly in chat first**:
   - Print the active sessions from `agent-taint status` (highlighting any `tainted=true` or `secrets=true` sessions).
   - Print the readable output of `agent-taint review` verbatim (or note if `audit.jsonl` has `0` events).
2. If `total_events` is `0` (or there are no allowlist candidates in `mcp_servers`, `blocked_hosts`, `blocked_gh_api_prefixes`), stop after showing the status and log.
3. Otherwise, use `ask_question` (`is_multi_select: true`) for any non-empty allowlist candidates:
   - **MCP servers** (`mcp_servers`) -> `agent-taint trusted-mcp add <srv>` (recommend keeping external messaging/web MCPs untrusted)
   - **Blocked hosts** (`blocked_hosts`) -> prefer per-project `agent-taint repo-profile set <cwd> --allow-host <host>` (recommended) or global `agent-taint allow-host add <host>`
   - **Blocked read-only `gh api` prefixes** (`blocked_gh_api_prefixes`) -> `agent-taint allow-gh-api add <prefix>`
4. Apply only the checked items sequentially (chained with `&&` in a single shell command so a tainted session only prompts once), then ask whether to run `agent-taint review --clear`.
