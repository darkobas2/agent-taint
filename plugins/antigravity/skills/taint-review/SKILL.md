---
name: taint-review
description: Review agent-taint audit events, session status, and approve allowlists via interactive checklist
---

Run `agent-taint status`, `agent-taint review`, and `agent-taint review --json` (all read-only).

1. **Always show the log & session status directly in chat first**:
   - Print the active sessions from `agent-taint status` (highlighting any `tainted=true` or `secrets=true` sessions).
   - Print the readable output of `agent-taint review` verbatim (or note if `audit.jsonl` has `0` events).
2. **Filter to unconfigured allowlist candidates & resolve target project(s) from the audit log**:
   - Ignore any candidate in `review --json` where `"configured": true`.
   - If `total_events` is `0` or no unconfigured candidates remain across `mcp_servers`, `blocked_hosts`, `blocked_gh_api_prefixes`, `strict_shell_commands`, and `rememberable`, stop after showing the status and log.
   - For each candidate, determine `<targets>` from the audit log (`unconfigured_projects` if non-empty, otherwise `projects`) — **never** assume the current shell `$PWD` when the audit log recorded a different project.
3. Use `ask_question` (`is_multi_select: true`) for the unconfigured allowlist candidates, showing `<targets>` explicitly on every option label (e.g. `` `host` (3x) — project `~/fieldapp` ``, or `--global` when `<targets>` is empty / cross-project):
   - **MCP servers** (`mcp_servers`) -> `agent-taint trusted-mcp add <srv> --project "<proj>"` (one per `<proj>` in `<targets>`, or `--global`; recommend keeping external messaging/web MCPs untrusted)
   - **Blocked hosts** (`blocked_hosts`) -> prefer per-project `agent-taint allow-host add <host> --project "<proj>"` for each `<proj>` in `<targets>` (recommended) or `agent-taint allow-host add <host> --global`
   - **Blocked read-only `gh api` prefixes** (`blocked_gh_api_prefixes`) -> prefer per-project `agent-taint allow-gh-api add <prefix> --project "<proj>"` for each `<proj>` in `<targets>` (recommended) or `agent-taint allow-gh-api add <prefix> --global`
   - **Strict-shell unallowed commands** (`strict_shell_commands`, if any) -> `agent-taint allow-cmd add "<cmd>" --project "<proj>"` (or `--global`)
   - **Allow forever (clean sessions only)** (`rememberable`, entries without `"configured": true`) -> never run `agent-taint allow` yourself and keep these out of the checklist; show each entry's `command` for the user to run themselves (grants are operator-only, apply only to untainted sessions, and are listed/removed with `agent-taint allow --list` / `--remove <spec>`)
4. Apply only the checked items sequentially (chained with `&&` in a single shell command so a tainted session only prompts once), then ask whether to run `agent-taint review --clear`.
