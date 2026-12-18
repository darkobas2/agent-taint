---
description: Review agent-taint audit events, session status, and approve allowlists via interactive checklist
---

Run `agent-taint status`, `agent-taint review`, and `agent-taint review --json` (all read-only).

1. **Always show the log & session status directly in chat first**:
   - Print the active sessions from `agent-taint status` (highlighting any `tainted=true` or `secrets=true` sessions; if there are tainted sessions, you can also run `agent-taint status <id>` for the current/latest one to show why it was tainted).
   - Print the readable output of `agent-taint review` verbatim (or note if `audit.jsonl` has `0` events).
2. **Filter to unconfigured allowlist candidates & resolve target project(s) from the audit log**:
   - Ignore any candidate in `review --json` where `"configured": true`.
   - If `total_events` is `0` or no unconfigured candidates remain across `mcp_servers`, `blocked_hosts`, `blocked_gh_api_prefixes`, and `strict_shell_commands`, stop after showing the status and log.
   - For each candidate, determine `<targets>` from the audit log (`unconfigured_projects` if non-empty, otherwise `projects`) — **never** assume the current shell `$PWD` when the audit log recorded a different project.
3. Build multi-select questions using `AskUserQuestion` (multiSelect: true) for any non-empty unconfigured candidates, showing `<targets>` explicitly on every option label (e.g. `` `host` (3x) — project `~/fieldapp` ``, or `--global` when `<targets>` is empty / cross-project):
   - **MCP servers** (`mcp_servers`): ask which ones to trust via `agent-taint trusted-mcp add <srv> --project "<proj>"` (for each `<proj>` in `<targets>`, or `--global`). Note that local memory/tools are usually safe to trust, while external channels (Discord, Slack, GitHub, web) should stay untrusted.
   - **Blocked hosts** (`blocked_hosts`): ask which ones to allow, preferring per-project `agent-taint allow-host add <host> --project "<proj>"` for each `<proj>` in `<targets>` (recommended) or `agent-taint allow-host add <host> --global`.
   - **Blocked read-only `gh api` prefixes** (`blocked_gh_api_prefixes`): ask which prefixes to allow for read-only GETs, preferring per-project `agent-taint allow-gh-api add <prefix> --project "<proj>"` for each `<proj>` in `<targets>` (recommended) or `agent-taint allow-gh-api add <prefix> --global`. Note that ORG/repo-admin mutations always remain hard-denied.
   - **Strict-shell unallowed commands** (`strict_shell_commands`, if any): ask which commands to allow via `agent-taint allow-cmd add "<cmd>" --project "<proj>"` (or `--global`).
4. Apply only the checked items sequentially (e.g. chained with `&&` in a single shell command — if this session is tainted, the harness will show a single native confirmation prompt for the user to approve).
5. Ask if they want to clear the audit log (`agent-taint review --clear`), and run it if confirmed.
