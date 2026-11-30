---
description: Review agent-taint audit events and approve allowlists via interactive checklist
---

Run `agent-taint review --json` (read-only) to inspect recent taint events and blocked calls.

1. If `total_events` is `0`, tell the user there are no pending audit events and stop.
2. Briefly summarize `other_taints` and `other_blocks` (if any) in plain language so the user sees what tainted sessions and why calls were blocked.
3. Build multi-select questions using `AskUserQuestion` (multiSelect: true) for any non-empty allowlist candidates:
   - **MCP servers** (`mcp_servers`): ask which ones to trust (`agent-taint trusted-mcp add <srv>`). Note that local memory/tools are usually safe to trust, while external channels (Discord, Slack, GitHub, web) should stay untrusted.
   - **Blocked hosts** (`blocked_hosts`): ask which ones to allow (`agent-taint allow-host add <host>`).
   - **Blocked read-only `gh api` prefixes** (`blocked_gh_api_prefixes`): ask which prefixes to allow for read-only GETs (`agent-taint allow-gh-api add <prefix>`). Note that mutating `gh api` calls always remain hard-denied.
4. For each item the user checked, run the corresponding `agent-taint` command (if this session is tainted, the harness will show a native confirmation prompt for the user to approve).
5. Ask if they want to clear the audit log (`agent-taint review --clear`), and run it if confirmed.
