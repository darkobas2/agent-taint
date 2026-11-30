---
name: taint-review
description: Review agent-taint audit events and approve allowlists via interactive checklist
---

Run `agent-taint review --json` (read-only) to inspect recent taint events and blocked calls.

1. If `total_events` is `0`, tell the user there are no pending audit events and stop.
2. Briefly summarize `other_taints` and `other_blocks` (if any) in plain language.
3. Use `ask_question` (`is_multi_select: true`) for any non-empty allowlist candidates:
   - **MCP servers** (`mcp_servers`) -> `agent-taint trusted-mcp add <srv>` (recommend keeping external messaging/web MCPs untrusted)
   - **Blocked hosts** (`blocked_hosts`) -> `agent-taint allow-host add <host>`
   - **Blocked read-only `gh api` prefixes** (`blocked_gh_api_prefixes`) -> `agent-taint allow-gh-api add <prefix>`
4. Apply only the checked items (the harness confirmation prompt will guard any policy change if the session is tainted), then ask whether to run `agent-taint review --clear`.
