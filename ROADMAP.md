# taintd Roadmap

This roadmap tracks capabilities across OSS (`agent-taint`, `agent-gate`) and Commercial Fleet Cloud (`taintd cloud`).

## Next Phase — OSS (`agent-taint` & `agent-gate`)

### 1. Windows Support (Optional Mixed-OS Fleets)
- PowerShell hook adapter + AppContainer / Job Object sandboxing for mixed-OS enterprise fleets.

## Next Phase — Commercial Fleet Cloud (`taintd cloud`)

### 1. Scale & Enterprise Storage (500+ Endpoints)
- Optional PostgreSQL backend alongside SQLite for multi-replica HA, plus S3/GCS backend for `ZeroTrustBlobStore` E2EE audit blobs.
- Scoped team RBAC (operators restricted to assigned profiles/tags) and configurable audit retention/pruning.

### 2. Compliance & Posture Reporting
- Scheduled SOC2 / ISO 27001 fleet posture and Shadow MCP digests (CSV/JSON/PDF) with automated evidence bundles.

## Completed Milestones — OSS (`agent-taint` & `agent-gate`)
- **Native Hook Support for Codex CLI & Gemini CLI**: added `codex` (`~/.codex/hooks.json` fail-closed `PreToolUse` / `PostToolUse`) and `gemini` (`~/.gemini/settings.json` `BeforeTool` / `AfterTool`) native hook adapters, `agent-taint install <codex|gemini>`, discovery in `agent-taint discover` / `doctor`, self-protection for hook configs, and 7-harness E2E test coverage.
- **MCP Proxy v2 — Remote Streamable HTTP & SSE Transports (`agent-taint mcp-proxy --url <url>`)**: supports both stdio-to-Streamable-HTTP bridging and local HTTP reverse proxying (`--listen 127.0.0.1:8787`), preserving `Mcp-Session-Id`, forwarding custom `--header` auth, inspecting `tools/call` against taint/policy, and enforcing SHA-256 schema pins / org-signed pin catalogs across both JSON and `text/event-stream` (SSE) responses.
- **Security Hardening & Supply-Chain Verification**: hardened default policy/state path resolution against untrusted repo `HOME`/`XDG_CONFIG_HOME`/`XDG_CACHE_HOME` overrides via OS passwd DB lookup (`getpwuid`) and XDG path validation; pinned canonical absolute binary paths in installed hooks across all 5 harnesses (preventing repo `PATH` hijacking); added integration E2E tests covering all 5 harnesses, parallel `flock` session-lock stress, env-poisoning resistance, and macOS Seatbelt verification; expanded `run_cases.py` with `--harness all --check-parity`; and added `macos-15` CI, `rustsec/audit-check`, keyless Cosign `SHA256SUMS.bundle` signing, and SLSA build provenance attestations (`actions/attest-build-provenance`).
- **Org-Synced MCP Pin Enforcement (`agent-taint sync --sync-mcp-pins` → `mcp-proxy`)**: fetches and Ed25519-verifies the signed `/api/v1/mcp-pins` catalog from `taintd cloud` into `org-mcp-pins.json`; `agent-taint mcp-proxy` automatically loads and strictly enforces org-signed pins read-only without local TOFU overrides.
- **Diagnostics & Shell UX (`agent-taint doctor` + Literal Command-Var Resolution)**: single-command read-only health check (`--json` supported) covering binary/PATH, policy/fleet version, hooked vs. unhooked harnesses & fail-closed status, `agent-gate` pairing, `bwrap`/Landlock/Seatbelt, eBPF/`--proxy-egress`, and active/tainted sessions; plus safe resolution of unambiguous literal `VAR=value` command shorthands (eliminating false-positive prompts while hard-blocking obfuscated `$a$b` egress).
- **Dynamic eBPF DNS Refresh & Cross-Platform Local Egress Proxy (`--proxy-egress`)**: background DNS TTL refresh for rotating CDN IPs in Linux eBPF hash maps (`AGENT_TAINT_EBPF_DNS_REFRESH_SECS`), plus a pure-Rust local HTTP/HTTPS CONNECT egress proxy supporting `*.domain` wildcards on macOS and unprivileged Linux without `CAP_BPF`.
- **Unprivileged Linux eBPF via Kernel BPF Tokens (Linux 6.9+)**: `BPF_TOKEN_CREATE` delegation (`AGENT_TAINT_BPFFS` / `/sys/fs/bpf`) and readiness probe in `agent-taint ebpf check`.
- **MCP Security Proxy (`agent-taint mcp-proxy`)**: transparent stdio JSON-RPC proxy with local Trust-On-First-Use (TOFU) or `--strict-pins` SHA-256 schema pinning against rug-pull description poisoning and runtime taint/policy enforcement on unhooked harnesses.
- **CI / Autonomous Bot Guard (`agent-taint ci`)**: GitHub Actions & GitLab CI auto-detection with untrusted-PR lockdown, `--harness` workspace jail, `--proxy-egress` / eBPF `--allow-host`, and `--generate-github-action` workflow generator.
- **eBPF Per-Host Egress Enforcement** (`--allow-host <host>`, `--allow-policy-hosts`, `agent-taint ebpf check`): pure-Rust Linux cgroup v2 `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` (`connect4`/`connect6`/`sendmsg4`/`sendmsg6`) socket-level IP allowlisting with dual-stack `::ffff:` mapping and `/etc/resolv.conf` port-53 DNS scoping.
- **Workspace-Jailed Harness Wrapper (`agent-taint wrap <harness>`)**: launches any coding harness (`claude`, `codex`, `opencode`, `agy`, `aider`, etc.) inside `bwrap` / Landlock / Seatbelt with only the active repo + target harness config RW and all sibling repos & credentials hidden.
- **System-wide Managed Settings (`agent-taint install <harness> --system`)**: root-owned managed configs with `allowManagedHooksOnly: true` for Claude Code plus MDM templates for Cursor and VS Code.
- **Taint-Triggered Auto-Sandboxing (`--auto-sandbox` / `auto_sandbox_on_taint`)**: rewrites Claude Code `Bash` calls in tainted sessions via `PreToolUse` `updatedInput`.
- **Deterministic Runtime Taint & Reverse-Trifecta Tracking** across Claude Code, Cursor, VS Code Copilot, Antigravity, and OpenCode, with per-repo capability profiles (`*`/`**` path globs, `*.subdomain` host wildcards).
- **`agent-gate`**: GPG/SSH signed repo configs, static skill risk profiling, and automatic `agent-taint` binary/hook pinning.

## Completed Milestones — Commercial Fleet Cloud (`taintd cloud`)
- **Interactive ChatOps Break-Glass Approvals**: native Slack Block Kit (`X-Slack-Signature` HMAC-SHA256 verified), Mattermost Interactive Actions, and Microsoft Teams Adaptive Card (`HMAC` verified) Approve/Deny callbacks minting Ed25519-signed 5-minute `allow_once` / `clear_taint` grants directly from chat.
- **Staged Canary Rollouts & Monotonic Rollback**: tag-staged policy rollouts (`POST /api/v1/policy/rollout`, `promote`, `abort`), per-machine tag-aware policy delivery, version history (`GET /api/v1/policy/history`), and one-click monotonic rollback (`POST /api/v1/policy/rollback`) with dashboard controls.
- **Policy Impact Preview (`POST /api/v1/policy/preview`)**: dry-run replay of draft policies/overlays against recent fleet audit events for bound endpoints, surfacing audit→enforce / `strict_shell` transitions, newly blocked vs. newly allowed targets & event counts, and merged effective policy preview in the dashboard before signing.
- **Fleet-Scale Tuning (10–50+ Endpoints, Zero Clutter)**: atomic `POST /api/v1/machines/bulk` (profiles, tags, kind) with multi-select + sticky Bulk Action Bar; instant search, profile/tag/health facets, sorting, collapsible grouping, and slide-over endpoint detail drawer; triage-first Overview & collapsible templates; multi-scope Learn (`?machines=`, `?profile=`, `?tag=`, `?since=`) with baseline subtraction, `*.domain` wildcard collapse, `top_rules` chips, and bulk promotion; plus `--scale 50` fleet seed script and expanded API/RBAC/MCP-pin tests.
- **Enterprise SSO (OIDC), RBAC & SIEM Streaming**: `TAINTD_TIER=enterprise` / license gate, OIDC group-to-role RBAC (`admin`, `operator`, `viewer`), and live audit streaming in OTLP JSON, Splunk HEC, Datadog Logs, and JSONL (`SIEM_WEBHOOK_URL` + `SIEM_FORMAT`).
- **Org-Wide Signed MCP Pin Catalog (`/api/v1/mcp-pins`)**: centrally managed, Ed25519-signed MCP tool schema allowlists so endpoints verify against org-approved hashes rather than local TOFU.
- **Fleet Posture, Unhooked-Harness & Heartbeat Drift Alerts**: webhook alerts (`ALERT_WEBHOOK_URL` + `DRIFT_HEARTBEAT_MINUTES`) for unhooked harnesses and stale endpoints.
- **Zero-Token Enrollment & Governance**: one-time join tokens with per-machine Ed25519 keys in OS Keychain / `systemd-creds`, Developers vs. Standalone Agents (`--kind agent`), Learn → Confirm → Enforce synthesis, Shadow MCP inventory, remote single-use grants, and E2EE `age`/GPG audit sync.
