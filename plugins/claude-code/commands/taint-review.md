---
description: Review agent-taint audit events, session status, and approve allowlists via interactive checklist
---

Run `agent-taint status`, `agent-taint review`, and `agent-taint review --json` (all read-only).

1. **Always show the log & session status directly in chat first**:
   - Print the active sessions from `agent-taint status` (highlighting any `tainted=true` or `secrets=true` sessions; if there are tainted sessions, you can also run `agent-taint status <id>` for the current/latest one to show why it was tainted).
   - Print the readable output of `agent-taint review` verbatim (or note if `audit.jsonl` has `0` events).
2. If `total_events` is `0` (or there are no allowlist candidates in `mcp_servers`, `blocked_hosts`, `blocked_gh_api_prefixes`), stop after showing the status and log.
3. Otherwise, build multi-select questions using `AskUserQuestion` (multiSelect: true) for any non-empty allowlist candidates:
   - **MCP servers** (`mcp_servers`): ask which ones to trust (`agent-taint trusted-mcp add <srv>`). Note that local memory/tools are usually safe to trust, while external channels (Discord, Slack, GitHub, web) should stay untrusted.
   - **Blocked hosts** (`blocked_hosts`): ask which ones to allow, preferring per-project scoping via `agent-taint repo-profile set <cwd> --allow-host <host>` (recommended) or global `agent-taint allow-host add <host>`.
   - **Blocked read-only `gh api` prefixes** (`blocked_gh_api_prefixes`): ask which prefixes to allow for read-only GETs (`agent-taint allow-gh-api add <prefix>`). Note that ORG/repo-admin mutations always remain hard-denied.
4. Apply only the checked items sequentially (e.g. chained with `&&` in a single shell command — if this session is tainted, the harness will show a single native confirmation prompt for the user to approve).
5. Ask if they want to clear the audit log (`agent-taint review --clear`), and run it if confirmed.
