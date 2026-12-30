mod audit;
mod ci;
mod cloud_mcp;
mod config_cmd;
mod discover;
mod doctor;
mod ebpf;
mod explain;
mod gate_grants;
mod git_index;
mod grants;
mod hooks;
mod install;
mod mcp_proxy;
mod policy;
mod provenance;
mod proxy;
mod sandbox;
mod state;
mod statusline;
mod supervise;
mod sync;
mod ui;
mod wag;
#[cfg(test)]
mod detection_benchmark_tests;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::audit::{
    print_nudge, print_review, print_skill_manifest_suggestions, run_interactive_review,
};
use crate::cloud_mcp::{CloudMcpOptions, run_cloud_mcp};
use crate::config_cmd::{
    ConfigKey, apply_config_mutation, build_core_config_view, print_core_config,
    run_interactive_config,
};
use crate::discover::run_discover;
use crate::hooks::{HookHarness, HookPhase, run_hook};
use crate::install::{
    Harness, install_system_managed, install_targets, run_interactive_setup,
    uninstall_system_managed, uninstall_targets,
};
use crate::policy::{
    Policy, PolicyMode, default_policy_path, fleet_policy_path_for, load_policy, save_policy,
    update_policy,
};
use crate::sandbox::{run_sandbox, run_wrap};
use crate::state::{
    TaintEvent, clear_all_sessions, clear_session, clear_sessions_for_cwd, cwd_matches_prefix,
    default_state_dir, list_sessions_with_mtime, load_session, now_unix, prune_stale_sessions,
    save_session,
};
use crate::supervise::{SuperviseOptions, run_supervise};
use crate::sync::{run_enroll, run_sync};

#[derive(Parser)]
#[command(
    name = "agent-taint",
    version,
    about = "Session taint-tracking guard for AI coding agents — blocks credential reads and network egress after untrusted content enters context"
)]
struct Cli {
    /// Directory for per-session taint state (default: ~/.cache/agent-taint/sessions)
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,

    /// Path to policy JSON (default: ~/.config/agent-taint/policy.json)
    #[arg(long, global = true)]
    policy: Option<PathBuf>,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run as a lifecycle hook (reads harness JSON from stdin)
    Hook {
        /// Target harness protocol
        #[arg(value_enum)]
        harness: HookHarness,
        /// Hook phase (pre = enforce, post = record taint/secret events)
        #[arg(value_enum)]
        phase: HookPhase,
        /// Override strict_shell=true (require confirmation/block on ALL shell commands when tainted)
        #[arg(long)]
        strict: bool,
        /// Override audit_only=true (log would-be blocks to audit.jsonl without blocking)
        #[arg(long)]
        audit: bool,
    },
    /// Show taint status for all active sessions or a specific session ID
    Status {
        /// Optional session / conversation ID
        session_id: Option<String>,
        /// Only show sessions whose last working directory is under the current directory
        #[arg(long)]
        here: bool,
    },
    /// Remember an operator grant for a rememberable runtime block (clean sessions only)
    ///
    /// Grantable: `egress:<exact.hostname>` and `path:</tmp/or/var/tmp/prefix>` (test fixtures).
    /// Home config, keys, guard binaries/config, setuid and process env can never be granted.
    Allow {
        /// `egress:<host>` or `path:<prefix>`; omit with --list
        spec: Option<String>,
        /// Path grants: also allow writes/creates/truncates (default read-only)
        #[arg(long)]
        write: bool,
        /// Apply everywhere instead of only in the current repo
        #[arg(long)]
        global: bool,
        /// List remembered grants
        #[arg(long, conflicts_with_all = ["spec", "remove"])]
        list: bool,
        /// Remove a remembered grant (`egress:<host>` / `path:<prefix>`)
        #[arg(long, value_name = "SPEC", conflicts_with = "spec")]
        remove: Option<String>,
    },
    /// One-line live status for harness status bars (reads Claude Code `statusLine` JSON on stdin)
    Statusline {
        /// Print without ANSI colors
        #[arg(long)]
        no_color: bool,
    },
    /// Manually mark a session as tainted (e.g. after pasting untrusted text)
    Taint {
        /// Session / conversation ID to mark tainted
        session_id: String,
        /// Reason recorded in the taint audit trail
        #[arg(long, default_value = "manually marked tainted")]
        reason: String,
    },
    /// Clear taint state for a session (or --all / --here / --older-than) after manual review
    Clear {
        /// Session / conversation ID to clear
        session_id: Option<String>,
        /// Clear all stored session states
        #[arg(long)]
        all: bool,
        /// Clear sessions whose last working directory is under the current directory
        #[arg(long)]
        here: bool,
        /// Prune stale sessions inactive for more than this many hours (e.g. --older-than 24)
        #[arg(long, value_name = "HOURS")]
        older_than: Option<u64>,
    },
    /// Manage repositories always treated as untrusted (sessions inside them start tainted)
    UntrustedRepo {
        #[command(subcommand)]
        action: UntrustedRepoAction,
    },
    /// Manage per-repository capability profiles (scoped hosts, gh api prefixes, lockdown)
    RepoProfile {
        #[command(subcommand)]
        action: RepoProfileAction,
    },
    /// Manage trusted local MCP server prefixes that do not taint sessions (e.g. `plur`)
    TrustedMcp {
        #[command(subcommand)]
        action: TrustedMcpAction,
    },
    /// Manage destination hosts/IPs allowed for ssh/scp/rsync/curl/wget when tainted
    AllowHost {
        #[command(subcommand)]
        action: AllowHostAction,
    },
    /// Manage trusted remote hosts whose documentation/API responses do not taint sessions (and are egress-allowed)
    #[command(name = "trust-host")]
    TrustHost {
        #[command(subcommand)]
        action: TrustHostAction,
    },
    /// Manage trusted GitHub/GitLab orgs whose repositories, member PRs, and CI checks do not taint sessions
    #[command(name = "trust-org")]
    TrustOrg {
        #[command(subcommand)]
        action: TrustOrgAction,
    },
    /// Manage read-only `gh api` endpoint prefixes allowed when tainted (e.g. `repos/acme-org/`)
    AllowGhApi {
        #[command(subcommand)]
        action: AllowGhApiAction,
    },
    /// Manage safe read-only shell command prefixes allowed without confirmation in `--strict` mode
    #[command(name = "allow-cmd")]
    AllowCommand {
        #[command(subcommand)]
        action: AllowCmdAction,
    },
    /// Exempt non-sensitive false-positive file paths/globs from credential detection (never exempts host SSH/AWS/GPG/vault keys)
    #[command(name = "allow-secret", visible_alias = "exempt-secret")]
    AllowSecret {
        #[command(subcommand)]
        action: AllowSecretAction,
    },
    /// Run a command inside an OS-level bubblewrap (`bwrap`) sandbox (no network, credentials hidden, secret env scrubbed)
    Sandbox {
        /// Allow unrestricted network access inside the sandbox (default: --unshare-net, no network)
        #[arg(long)]
        allow_net: bool,
        /// Enforce a Linux kernel eBPF cgroup v2 per-host egress allowlist (repeatable, e.g. `--allow-host api.github.com`)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Also include `allowed_hosts` from policy.json (and matching repo profile) in the eBPF/proxy egress allowlist
        #[arg(long)]
        allow_policy_hosts: bool,
        /// Enforce `--allow-host` via a local HTTP/HTTPS CONNECT egress proxy (supports `*.domain` wildcards; works on macOS & unprivileged Linux without CAP_BPF)
        #[arg(long)]
        proxy_egress: bool,
        /// Print the generated `bwrap` command (and eBPF/proxy allowlist) without executing it
        #[arg(long)]
        print: bool,
        /// Command and arguments to execute inside the sandbox (pass after `--`)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Launch a coding harness inside a workspace-jailed OS sandbox (only active repo RW; sibling repos & credentials hidden)
    Wrap {
        /// Harness command to launch (e.g. `claude`, `codex`, `opencode`, `agy`, `aider`, or any binary)
        harness: String,
        /// Also block network access inside the jail (useful for local-model agents)
        #[arg(long)]
        no_net: bool,
        /// Enforce a Linux kernel eBPF cgroup v2 per-host egress allowlist (repeatable, e.g. `--allow-host api.anthropic.com`)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Also include `allowed_hosts` from policy.json (and matching repo profile) in the eBPF/proxy egress allowlist
        #[arg(long)]
        allow_policy_hosts: bool,
        /// Enforce `--allow-host` via a local HTTP/HTTPS CONNECT egress proxy (supports `*.domain` wildcards; works on macOS & unprivileged Linux without CAP_BPF)
        #[arg(long)]
        proxy_egress: bool,
        /// Expose repo-local .env* files inside the jail (default: masked with /dev/null)
        #[arg(long)]
        expose_env: bool,
        /// Print the generated sandbox command (and eBPF/proxy allowlist) without executing it
        #[arg(long)]
        print: bool,
        /// Extra arguments passed to the wrapped harness (pass after `--`)
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Run a command under the Linux unprivileged `seccomp_unotify` runtime syscall & network supervisor
    Supervise {
        /// Extra destination host/wildcard/IP/CIDR to allow in addition to `policy.json` `allowed_hosts` (repeatable)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Allow unrestricted network egress while still enforcing credential-read & persistence-write rules
        #[arg(long)]
        allow_net: bool,
        /// Log policy violations to `audit.jsonl` without returning `EACCES`
        #[arg(long)]
        audit_only: bool,
        /// Session ID recorded in `audit.jsonl` when runtime blocks occur
        #[arg(long)]
        session_id: Option<String>,
        /// Working directory for the supervised command (default: current directory)
        #[arg(long, short = 'C')]
        workdir: Option<PathBuf>,
        /// Command and arguments to execute under supervision (pass after `--`)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Transparent stdio MCP security proxy: pins tool schemas against rug-pull poisoning and enforces taint/policy on unhooked harnesses
    #[command(name = "mcp-proxy")]
    McpProxy {
        /// Logical MCP server name used for pin keys and policy matching (e.g. `github`)
        #[arg(long, default_value = "mcp")]
        server_name: String,
        /// Remote Streamable HTTP / SSE MCP server URL (enables remote transport proxy instead of stdio child)
        #[arg(long)]
        url: Option<String>,
        /// Optional local HTTP listen address when proxying `--url` (e.g. `127.0.0.1:8787`; omits for stdio bridge)
        #[arg(long)]
        listen: Option<String>,
        /// Extra HTTP header to forward to `--url` (repeatable, e.g. `--header "Authorization: Bearer ..."`)
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Custom path for the MCP tool schema pin file (default: ~/.local/state/agent-taint/mcp-pins.json)
        #[arg(long)]
        pin_file: Option<PathBuf>,
        /// Reject unpinned tools instead of Trust-On-First-Use (TOFU) pinning
        #[arg(long)]
        strict_pins: bool,
        /// Session ID used for taint state tracking
        #[arg(long, default_value = "mcp-proxy")]
        session: String,
        /// Inbound WAG verification (on `--listen`): trusted platform `iss`
        #[arg(long)]
        wag_issuer: Option<String>,
        /// Inbound WAG JWKS URL or local file path
        #[arg(long)]
        wag_jwks: Option<String>,
        /// Inbound WAG expected `aud` claim
        #[arg(long)]
        wag_audience: Option<String>,
        /// Outbound RFC 7523 `jwt-bearer` token endpoint for `--url`
        #[arg(long)]
        wag_token_endpoint: Option<String>,
        /// Env var holding `oauth-wag+jwt` assertion for outbound token exchange
        #[arg(long)]
        wag_assertion_env: Option<String>,
        /// Shell command printing `oauth-wag+jwt` assertion to stdout (e.g. `agent-taint wag mint --audience ...`)
        #[arg(long)]
        wag_assertion_cmd: Option<String>,
        /// Optional OAuth `scope` requested during outbound WAG token exchange
        #[arg(long)]
        wag_scope: Option<String>,
        /// MCP server command and arguments to wrap for stdio transport (pass after `--`)
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Workload Authorization Grants (WAG, `oauth-wag+jwt` / RFC 7523): mint or verify agent assertions
    Wag {
        #[command(subcommand)]
        action: WagAction,
    },
    /// CI / autonomous PR bot guard: wraps coding agents in GitHub Actions / GitLab CI with untrusted-PR lockdown & egress allowlists
    Ci {
        /// Coding harness to launch inside the workspace jail (e.g. `claude`, `codex`, `aider`)
        #[arg(long)]
        harness: Option<String>,
        /// Allowlisted egress host (repeatable, e.g. `--allow-host api.anthropic.com`)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Enforce `--allow-host` via the local SNI/CONNECT egress proxy (unprivileged; supports `*.domain` wildcards)
        #[arg(long)]
        proxy_egress: bool,
        /// Force untrusted-PR lockdown mode even outside pull_request CI events
        #[arg(long)]
        untrusted_pr: bool,
        /// Print the generated sandbox command without executing it
        #[arg(long)]
        print: bool,
        /// Print a ready-to-use `.github/workflows/agent-guard.yml` workflow template
        #[arg(long)]
        generate_github_action: bool,
        /// Command and arguments to execute (pass after `--`)
        #[arg(last = true)]
        cmd: Vec<String>,
    },
    /// Check Linux kernel eBPF cgroup v2 per-host egress readiness
    Ebpf {
        #[command(subcommand)]
        action: EbpfAction,
    },
    /// Run a read-only health check of hooks, policy, agent-gate, sandbox, eBPF/egress, and sessions
    Doctor {
        /// Output structured JSON diagnostics
        #[arg(long)]
        json: bool,
    },
    /// Discover local MCP servers and ~/.ssh/config hosts for easier onboarding
    Discover {
        /// Add discovered local stdio MCP servers to trusted_mcp_prefixes
        #[arg(long)]
        apply_local_mcp: bool,
        /// Add discovered explicit ~/.ssh/config hosts to allowed_hosts
        #[arg(long)]
        apply_ssh: bool,
        /// Output discovered items and current policy as JSON
        #[arg(long)]
        json: bool,
    },
    /// Summarize audit.jsonl (tainting MCPs, hosts, gh api prefixes & blocks) to tune your allowlists
    Review {
        /// Clear audit.jsonl after printing the summary
        #[arg(long)]
        clear: bool,
        /// Output structured JSON (used by in-harness /taint-review checklist)
        #[arg(long)]
        json: bool,
        /// Interactively approve/skip frequent unapproved taints & blocks (project vs global)
        #[arg(long, short = 'i')]
        interactive: bool,
        /// Print a 1-line startup reminder if frequent unapproved taints/blocks exist (silent otherwise)
        #[arg(long)]
        nudge: bool,
        /// Emit ready-to-sign `agent-gate` `permissions:` YAML manifests synthesized from audit.jsonl
        #[arg(long)]
        to_skill: bool,
        /// Filter `--to-skill` output to a specific skill name (or attribute repo events to this skill)
        #[arg(long)]
        skill: Option<String>,
        /// Filter `--to-skill` events to a specific project directory (default: current project scope)
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Switch strictness mode (audit, relaxed, standard, strict, lockdown) in policy.json
    Mode {
        #[arg(value_enum)]
        mode: RunMode,
    },
    /// Show or interactively toggle core enforcement & sandbox switches (without verbose command arrays)
    Config {
        /// Launch interactive numbered toggle menu (`[1]`..`[9]`)
        #[arg(long, short = 'i')]
        interactive: bool,
        /// Show per-entry provenance across fleet policy, local policy, repo profiles, grants, and signed skill manifests
        #[arg(long)]
        explain: bool,
        /// Output structured JSON summary of core switches and workspace overrides
        #[arg(long)]
        json: bool,
        /// Explicit project directory for `repo.*` workspace overrides (default: auto-detect from $PWD)
        #[arg(long)]
        project: Option<PathBuf>,
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },
    /// Inspect effective policy & per-entry grant provenance (`fleet-policy.json`, `policy.json`, `repo_profiles`, `agent-gate` manifests)
    Policy {
        /// Show per-entry provenance across fleet policy, local policy, repo profiles, grants, and signed skill manifests
        #[arg(long)]
        explain: bool,
        /// Target working directory to evaluate (default: current directory, or `--session`'s last_cwd)
        #[arg(long, short = 'C')]
        cwd: Option<PathBuf>,
        /// Evaluate in the context of a specific session ID (active skills, taint/secret state, managed zone)
        #[arg(long)]
        session: Option<String>,
        /// Simulate activating one or more `scope: skill` permission manifests (repeatable)
        #[arg(long = "skill")]
        skills: Vec<String>,
        /// List all built-in default command entries individually in terminal output
        #[arg(long, short = 'v')]
        verbose: bool,
        /// Output structured JSON provenance report
        #[arg(long)]
        json: bool,
    },
    /// Write a starter policy JSON file with the built-in defaults
    InitPolicy {
        /// Output path (default: ~/.config/agent-taint/policy.json)
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Run the interactive guided setup walkthrough to configure mode, folders, MCPs, and hosts
    Setup,
    /// Install or refresh user-level (or --system managed) PreToolUse + PostToolUse hooks and /taint-review, /taint-setup commands
    Install {
        /// Target AI coding harness (omit to refresh installed harnesses, or pass `all` / `--all` for all detected harnesses)
        #[arg(value_enum)]
        harness: Option<Harness>,
        /// Install/refresh hooks across all detected AI coding harnesses on this machine
        #[arg(long)]
        all: bool,
        /// Enable --strict mode in the installed hooks
        #[arg(long)]
        strict: bool,
        /// Enable taint-triggered auto-sandboxing (`auto_sandbox_on_taint: true`) for Claude Code Bash commands
        #[arg(long)]
        auto_sandbox: bool,
        /// Install root-owned system-wide managed settings (e.g. /etc/claude-code/managed-settings.json with allowManagedHooksOnly: true)
        #[arg(long)]
        system: bool,
        /// Custom output path for --system managed settings (useful for MDM template generation)
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Skip the interactive guided setup wizard after installing
        #[arg(long)]
        no_setup: bool,
    },
    /// Remove user-level (or --system managed) agent-taint hooks and plugins while preserving co-installed agent-gate or user settings
    Uninstall {
        /// Target AI coding harness (omit or pass `all` / `--all` to remove from all installed harnesses)
        #[arg(value_enum)]
        harness: Option<Harness>,
        /// Remove agent-taint hooks from all installed AI coding harnesses on this machine
        #[arg(long)]
        all: bool,
        /// Remove from root-owned system-wide managed settings (e.g. /etc/claude-code/managed-settings.json)
        #[arg(long)]
        system: bool,
        /// Custom target path for --system managed settings
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
    },
    /// Enroll this endpoint with a one-time join token and store its Ed25519 device key in OS secret storage
    Enroll {
        /// Control plane base URL (e.g. https://taint.example.com)
        #[arg(long)]
        server: String,
        /// One-time join token (`atj_...`) generated in the control plane (or set AGENT_TAINT_JOIN_TOKEN)
        #[arg(long)]
        join_token: Option<String>,
        /// Endpoint entity kind (`developer` workstation or `agent` standalone bot/service)
        #[arg(long)]
        kind: Option<String>,
        /// Optional machine/agent identifier override (default: system hostname)
        #[arg(long)]
        machine: Option<String>,
        /// Allow 0600 file key fallback on containers/headless hosts without systemd-creds, Keychain, or secret-tool
        #[arg(long)]
        allow_file_key: bool,
    },
    /// Verify & pull an Ed25519-signed fleet policy and optionally ship discover + audit snapshots
    Sync {
        /// Control plane base URL (omit if enrolled via `agent-taint enroll`)
        #[arg(long)]
        server: Option<String>,
        /// Base64-encoded Ed25519 public key used to verify signed policies (omit if enrolled)
        #[arg(long)]
        pubkey: Option<String>,
        /// Optional legacy Bearer API token (or set AGENT_TAINT_TOKEN env var; not needed when enrolled)
        #[arg(long)]
        token: Option<String>,
        /// Optional fleet policy profile name (e.g. `audit`, `laptop`; omit to use server-assigned profile)
        #[arg(long)]
        profile: Option<String>,
        /// Endpoint entity kind (`developer` workstation or `agent` standalone bot/service)
        #[arg(long)]
        kind: Option<String>,
        /// Optional machine/agent identifier override (default: system hostname)
        #[arg(long)]
        machine: Option<String>,
        /// Also push local discover posture & Shadow MCP snapshot to the control plane
        #[arg(long)]
        push_discover: bool,
        /// Also push local audit.jsonl events to the control plane
        #[arg(long)]
        push_audit: bool,
        /// Encrypt audit.jsonl client-side to an `age1...` or GPG recipient and push to /api/v1/ingest/encrypted-audit
        #[arg(long)]
        encrypt_audit: Option<String>,
        /// Fetch, Ed25519-verify, and apply approved remote command/taint-clear grants for local sessions
        #[arg(long)]
        apply_grants: bool,
        /// Fetch and Ed25519-verify the org-wide signed MCP tool schema pin catalog (/api/v1/mcp-pins)
        #[arg(long)]
        sync_mcp_pins: bool,
        /// Verify signature without modifying local policy.json or uploading data
        #[arg(long)]
        dry_run: bool,
    },
    /// Submit a `device:v2`-signed break-glass approval request (`allow_once` or `clear_taint`) to `taintd cloud` and optionally wait for Autopilot / ChatOps approval
    Request {
        /// Local session ID requesting approval
        #[arg(long)]
        session_id: String,
        /// Grant kind (`allow_once` or `clear_taint`)
        #[arg(long, default_value = "allow_once")]
        kind: String,
        /// Tool name for `allow_once` grants (e.g. `Bash`, `WebFetch`, `mcp__github__create_issue`)
        #[arg(long)]
        tool: Option<String>,
        /// Policy block reason or normalized rule substring for `allow_once` grants (>= 6 chars)
        #[arg(long)]
        rule: Option<String>,
        /// Destination host or MCP server target (e.g. `api.stripe.com`)
        #[arg(long)]
        target: Option<String>,
        /// Harness identifier recorded on the request
        #[arg(long, default_value = "cli")]
        harness: String,
        /// Seconds to poll for Autopilot or ChatOps approval and apply the Ed25519-signed grant (`0` = submit only)
        #[arg(long, default_value_t = 5)]
        wait: u64,
        /// Output structured JSON response
        #[arg(long)]
        json: bool,
    },
    /// Run a local stdio MCP server bridging to `agent-taint-cloud` (`/mcp`), using `systemd-creds` / OS keyring auth and tainted-session self-protection
    #[command(name = "cloud-mcp")]
    CloudMcp {
        /// Control plane base URL (defaults to `TAINTD_URL`, `AGENT_TAINT_SERVER`, or enrolled `cloud.json`)
        #[arg(long)]
        server: Option<String>,
        /// Read the Bearer token from stdin/TTY and store it encrypted via `systemd-creds --user` (`~/.config/agent-taint/admin.token.cred`), macOS Keychain, or `secret-tool`
        #[arg(long, alias = "set-token")]
        store_token: bool,
        /// Path to a `systemd-creds` encrypted credential file (default: `~/.config/agent-taint/admin.token.cred`)
        #[arg(long)]
        cred_file: Option<PathBuf>,
        /// Environment variable name holding the Bearer token (for CI/ephemeral containers)
        #[arg(long)]
        token_env: Option<String>,
        /// Path to a plaintext 0600 token file (refused unless `--allow-file-key` is also set)
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Allow 0600 plaintext file token fallback on containers/headless hosts without `systemd-creds`, Keychain, or `secret-tool`
        #[arg(long)]
        allow_file_key: bool,
        /// Restrict the MCP bridge strictly to read-only posture/audit/skills/policy-preview tools
        #[arg(long)]
        read_only: bool,
        /// Optional local session ID to enforce taint checks directly inside the stdio bridge
        #[arg(long)]
        session: Option<String>,
        /// Print a ready-to-paste `mcpServers` JSON config snippet (with zero plaintext secrets) and exit
        #[arg(long)]
        print_config: bool,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Show core switches, workspace overrides, sandbox readiness, and allowlist counts
    Show {
        /// Output structured JSON
        #[arg(long)]
        json: bool,
        /// Explicit project directory for workspace overrides
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Set a core switch (`mode`, `auto-sandbox`, `strict-shell`, `taint-all-mcp`, `ask-on-git-push`, `audit-omit-detail`, `repo.untrusted`, `repo.strict-shell`, `repo.deny-network`)
    Set {
        /// Option name or number (`1`..`9`, e.g. `auto-sandbox`, `mode`, `strict-shell`, `repo.deny-network`)
        key: String,
        /// Value (`on`/`off`, `true`/`false`, `toggle`, or `enforce`/`confirm`/`guard`/`audit` for `mode`)
        value: String,
        /// Explicit project directory for `repo.*` overrides
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Flip a core boolean switch (or cycle `mode` / `repo.strict-shell`) in one command
    Toggle {
        /// Option name or number (`1`..`9`, e.g. `auto-sandbox`, `2`, `strict-shell`)
        key: String,
        /// Explicit project directory for `repo.*` overrides
        #[arg(long)]
        project: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum UntrustedRepoAction {
    /// Add a repository path to the untrusted list
    Add {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// Remove a repository path from the untrusted list
    Remove {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// List configured untrusted repositories
    List,
}

#[derive(Subcommand)]
enum RepoProfileAction {
    /// Create or update a per-repo capability profile in ~/.config/agent-taint/policy.json
    Set {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Start sessions inside this repo as tainted automatically
        #[arg(long)]
        untrusted: bool,
        /// Override strict_shell inside this repo (true/false)
        #[arg(long)]
        strict_shell: Option<bool>,
        /// Deny all network egress when tainted (ignores global allowlists)
        #[arg(long)]
        deny_network: bool,
        /// Allow destination host(s) only inside this repo (repeatable)
        #[arg(long = "allow-host")]
        allow_hosts: Vec<String>,
        /// Trust remote source host(s) only inside this repo so reads do not taint (repeatable)
        #[arg(long = "trust-host")]
        trust_hosts: Vec<String>,
        /// Trust GitHub/GitLab org(s) only inside this repo (repeatable)
        #[arg(long = "trust-org")]
        trust_orgs: Vec<String>,
        /// Allow read-only `gh api` prefix(es) only inside this repo (repeatable)
        #[arg(long = "allow-gh-api")]
        allow_gh_api: Vec<String>,
        /// Trust MCP server prefix(es) only inside this repo (repeatable)
        #[arg(long = "trust-mcp")]
        trust_mcp: Vec<String>,
        /// Exempt false-positive credential path/glob(s) only inside this repo (repeatable)
        #[arg(long = "allow-secret")]
        allow_secrets: Vec<String>,
    },
    /// Remove a per-repo capability profile
    Remove {
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// List configured per-repo capability profiles
    List,
}

#[derive(Subcommand)]
enum TrustedMcpAction {
    /// Trust an MCP server name or tool prefix (scopes to current project/repo by default; pass --global for all projects)
    Add {
        prefix: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove a trusted MCP server prefix (from current project by default, or --global)
    Remove {
        prefix: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured trusted MCP server prefixes (global + current project)
    List,
}

#[derive(Subcommand)]
enum AllowHostAction {
    /// Allow a destination host or IP when tainted (scopes to current project/repo by default; pass --global for all projects)
    Add {
        host: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove an allowed destination host (from current project by default, or --global)
    Remove {
        host: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured allowed hosts (global + current project)
    List,
}

#[derive(Subcommand)]
enum TrustHostAction {
    /// Trust a remote host so reads do not taint sessions and egress is allowed (scopes to current project by default; pass --global for all projects)
    Add {
        host: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove a trusted source host (from current project by default, or --global)
    Remove {
        host: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured trusted source hosts (global + current project + built-in CVE registries)
    List,
}

#[derive(Subcommand)]
enum TrustOrgAction {
    /// Trust a GitHub/GitLab org or user so repo reads & member PRs do not taint sessions (scopes to current project by default; pass --global for all projects)
    Add {
        org: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove a trusted GitHub/GitLab org (from current project by default, or --global)
    Remove {
        org: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured trusted GitHub/GitLab orgs (global + current project)
    List,
}

#[derive(Subcommand)]
enum AllowGhApiAction {
    /// Allow read-only `gh api` GETs matching an endpoint prefix (scopes to current project/repo by default; pass --global for all projects)
    Add {
        prefix: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove an allowed `gh api` prefix (from current project by default, or --global)
    Remove {
        prefix: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured allowed `gh api` prefixes (global + current project)
    List,
}

#[derive(Subcommand)]
enum AllowCmdAction {
    /// Allow a read-only shell command prefix in `strict_shell` mode (scopes to current project/repo by default; pass --global for all projects)
    Add {
        prefix: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove an allowed command prefix (from current project by default, or --global)
    Remove {
        prefix: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured `allow_commands` prefixes (global + current project)
    List,
}

#[derive(Subcommand)]
enum AllowSecretAction {
    /// Exempt a false-positive path, subpath, or glob from credential detection (scopes to current project/repo by default; pass --global for all projects)
    Add {
        pattern: String,
        /// Apply globally instead of scoping to the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly scope to a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// Remove an exempted credential path/glob (from current project by default, or --global)
    Remove {
        pattern: String,
        /// Remove from global policy instead of the current project
        #[arg(long, short = 'g')]
        global: bool,
        /// Explicitly target a specific project directory
        #[arg(long)]
        project: Option<PathBuf>,
    },
    /// List configured `allowed_credential_paths` exemptions (global + current project)
    List,
}

#[derive(Subcommand)]
enum EbpfAction {
    /// Probe cgroup v2 mount, writable cgroup parent, and CAP_BPF/CAP_NET_ADMIN capabilities
    Check {
        /// Output diagnostics as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WagAction {
    /// Request a short-lived `oauth-wag+jwt` assertion from `taintd cloud` using this machine's Ed25519 identity
    Mint {
        /// Target audience (`aud`) of the Workload Authorization Grant (e.g. `https://mcp.example.com`)
        #[arg(long)]
        audience: String,
        /// Optional OAuth scope claim
        #[arg(long)]
        scope: Option<String>,
        /// Assertion lifetime in seconds (capped at 300s by server)
        #[arg(long, default_value_t = 120)]
        ttl: u64,
        /// Override `taintd cloud` server URL (defaults to enrolled server)
        #[arg(long)]
        server: Option<String>,
    },
    /// Verify an `oauth-wag+jwt` assertion against a JWKS URL or local file
    Verify {
        /// The `oauth-wag+jwt` token string to verify
        token: String,
        /// Expected issuer (`iss`)
        #[arg(long)]
        issuer: String,
        /// Expected audience (`aud`)
        #[arg(long)]
        audience: String,
        /// JWKS URL (`https://.../.well-known/jwks.json`) or local file path
        #[arg(long)]
        jwks: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RunMode {
    /// 0. Observe & Learn: records what would be blocked, never blocks
    Audit,
    /// 1. Laptop Daily Driver: full permission authority, integrity-only clean supervise, trusts CVE/docs & workspace org
    Relaxed,
    /// 2. Team Default (recommended): full permission authority, prompts & saves unfamiliar hosts/MCPs once, trusts org members
    Standard,
    /// 3. Headless Bots / CI: strict shell + auto-sandbox when tainted, converts interactive Ask to DENY
    Strict,
    /// 4. Zero-Trust Code Audit: turn-0 strict containment even in clean sessions
    Lockdown,
    /// Legacy alias for `standard`
    Taintd,
    /// Legacy alias for `strict`
    Enforce,
    /// Legacy alias for `relaxed`
    Confirm,
    /// Legacy alias for `lockdown`
    Guard,
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("agent-taint error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    let state_dir = match cli.state_dir {
        Some(p) => p,
        None => default_state_dir()?,
    };
    let explicit_policy = cli.policy.is_some();
    let policy_path = match cli.policy {
        Some(p) => p,
        None => default_policy_path()?,
    };

    match cli.command {
        Cmd::Hook {
            harness,
            phase,
            strict,
            audit,
        } => Ok(run_hook(harness, phase, &state_dir, &policy_path, strict, audit)),
        Cmd::Allow {
            spec,
            write,
            global,
            list,
            remove,
        } => run_allow(&policy_path, spec, write, global, list, remove),
        Cmd::Statusline { no_color } => {
            println!("{}", statusline::run(&state_dir, &policy_path, !no_color));
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Status { session_id, here } => {
            let st = ui::Style::stdout();
            let now = now_unix();
            if let Some(id) = session_id {
                let s = load_session(&state_dir, &id);
                println!("{}          {}", st.bold("Session:"), s.session_id);
                if let Some(ref h) = s.harness {
                    println!("{}          {h}", st.bold("Harness:"));
                }
                if let Some(ref c) = s.last_cwd {
                    println!("{}        {}", st.bold("Directory:"), shorten_home_path(c));
                }
                let last = s.effective_last_seen(None);
                if last > 0 {
                    println!("{}    {}", st.bold("Last activity:"), format_age(last, now));
                }
                let taint_val = if s.tainted {
                    st.red("TAINTED")
                } else {
                    st.green("CLEAN")
                };
                let sec_val = if s.secrets_accessed {
                    st.yellow("YES")
                } else {
                    st.green("no")
                };
                println!("{}          {taint_val}", st.bold("Tainted:"));
                println!("{} {sec_val}", st.bold("Secrets accessed:"));
                if !s.taint_events.is_empty() {
                    println!("\n{}", st.bold(&format!("Taint events ({}):", s.taint_events.len())));
                    for e in &s.taint_events {
                        println!(
                            "  {} {} {}",
                            st.dim(&format!("[{}]", e.timestamp_unix)),
                            st.cyan(&e.tool),
                            e.reason
                        );
                    }
                }
                if !s.secret_refs.is_empty() {
                    println!(
                        "\n{}",
                        st.bold(&format!(
                            "Secret references ({}, mentioned by supervised commands, not read):",
                            s.secret_refs.len()
                        ))
                    );
                    for e in &s.secret_refs {
                        println!(
                            "  {} {} {}",
                            st.dim(&format_age(e.timestamp_unix, now)),
                            st.dim(&e.tool),
                            st.dim(&e.reason)
                        );
                    }
                }
                if !s.secret_events.is_empty() {
                    println!("\n{}", st.bold(&format!("Secret events ({}):", s.secret_events.len())));
                    for e in &s.secret_events {
                        println!(
                            "  {} {} {}",
                            st.dim(&format_age(e.timestamp_unix, now)),
                            st.yellow(&e.tool),
                            e.reason
                        );
                    }
                }
            } else {
                let cwd_filter = if here {
                    std::env::current_dir()
                        .ok()
                        .map(|p| fs::canonicalize(&p).unwrap_or(p))
                        .map(|p| p.to_string_lossy().to_string())
                } else {
                    None
                };
                let sessions: Vec<_> = list_sessions_with_mtime(&state_dir)?
                    .into_iter()
                    .filter(|(s, _)| match &cwd_filter {
                        Some(prefix) => s
                            .last_cwd
                            .as_deref()
                            .is_some_and(|c| cwd_matches_prefix(c, prefix)),
                        None => true,
                    })
                    .collect();
                if sessions.is_empty() {
                    if let Some(ref prefix) = cwd_filter {
                        println!("{}", st.dim(&format!("No tracked sessions under {}", shorten_home_path(prefix))));
                    } else {
                        println!("{}", st.dim(&format!("No tracked sessions in {}", state_dir.display())));
                    }
                } else {
                    for (s, mtime) in sessions {
                        let age = format_age(s.effective_last_seen(mtime), now);
                        let harness = s.harness.as_deref().unwrap_or("-");
                        let dir = s
                            .last_cwd
                            .as_deref()
                            .map(shorten_home_path)
                            .unwrap_or_else(|| "-".to_string());
                        let state_badge = if s.tainted {
                            st.red("TAINTED")
                        } else {
                            st.green("CLEAN  ")
                        };
                        let sec_badge = if s.secrets_accessed {
                            st.yellow("secrets=yes")
                        } else {
                            st.dim("secrets=no ")
                        };
                        println!(
                            "{state_badge}  {}  {}  {harness:>8}  {sec_badge}  {}  {}",
                            st.cyan(&s.session_id),
                            st.dim(&format!("{age:>7}")),
                            st.dim(&format!("events={:<3}", s.taint_events.len())),
                            dir
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Taint { session_id, reason } => {
            let mut s = load_session(&state_dir, &session_id);
            s.tainted = true;
            s.taint_events.push(TaintEvent {
                timestamp_unix: now_unix(),
                tool: "manual".to_string(),
                reason,
            });
            save_session(&state_dir, &s)?;
            println!("Marked session `{session_id}` as tainted");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Clear {
            session_id,
            all,
            here,
            older_than,
        } => {
            if all {
                let n = clear_all_sessions(&state_dir)?;
                println!("Cleared {n} session(s) from {}", state_dir.display());
            } else if let Some(hours) = older_than {
                let n = prune_stale_sessions(&state_dir, hours.saturating_mul(3600))?;
                println!(
                    "Pruned {n} stale session(s) older than {hours}h from {}",
                    state_dir.display()
                );
            } else if here {
                let cwd = std::env::current_dir()?;
                let canon = fs::canonicalize(&cwd).unwrap_or(cwd);
                let s = canon.to_string_lossy().to_string();
                let n = clear_sessions_for_cwd(&state_dir, &s)?;
                println!(
                    "Cleared {n} session(s) under {}",
                    shorten_home_path(&s)
                );
            } else if let Some(id) = session_id {
                if clear_session(&state_dir, &id)? {
                    println!("Cleared taint state for session `{id}`");
                } else {
                    println!("No stored taint state for session `{id}`");
                }
            } else {
                anyhow::bail!("pass <session_id>, --here, --older-than <HOURS>, or --all");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::UntrustedRepo { action } => {
            match action {
                UntrustedRepoAction::Add { path } => {
                    let abs = fs::canonicalize(&path).unwrap_or(path);
                    let s = abs.to_string_lossy().to_string();
                    let added = update_policy(&policy_path, |pol| {
                        if !pol.untrusted_repos.contains(&s) {
                            pol.untrusted_repos.push(s.clone());
                            Ok((true, true))
                        } else {
                            Ok((false, false))
                        }
                    })?;
                    if added {
                        println!("Added untrusted repo `{s}` to {}", policy_path.display());
                    } else {
                        println!("Untrusted repo `{s}` already configured");
                    }
                }
                UntrustedRepoAction::Remove { path } => {
                    let abs = fs::canonicalize(&path).unwrap_or(path);
                    let s = abs.to_string_lossy().to_string();
                    let removed = update_policy(&policy_path, |pol| {
                        let before = pol.untrusted_repos.len();
                        pol.untrusted_repos.retain(|r| r != &s);
                        let changed = pol.untrusted_repos.len() != before;
                        Ok((changed, changed))
                    })?;
                    if removed {
                        println!("Removed untrusted repo `{s}` from {}", policy_path.display());
                    } else {
                        println!("Untrusted repo `{s}` was not in {}", policy_path.display());
                    }
                }
                UntrustedRepoAction::List => {
                    let pol = load_policy(&policy_path)?;
                    if pol.untrusted_repos.is_empty() {
                        println!("No untrusted repositories configured");
                    } else {
                        for r in &pol.untrusted_repos {
                            println!("{r}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::RepoProfile { action } => {
            match action {
                RepoProfileAction::Set {
                    path,
                    untrusted,
                    strict_shell,
                    deny_network,
                    allow_hosts,
                    trust_hosts,
                    trust_orgs,
                    allow_gh_api,
                    trust_mcp,
                    allow_secrets,
                } => {
                    let mut validated_orgs = Vec::new();
                    for o in trust_orgs {
                        let clean = policy::normalize_github_org(&o).map_err(anyhow::Error::msg)?;
                        validated_orgs.push(clean);
                    }
                    let mut validated_secrets = Vec::new();
                    for s in allow_secrets {
                        let clean = policy::validate_allowed_credential_path(&s)
                            .map_err(anyhow::Error::msg)?;
                        validated_secrets.push(clean);
                    }
                    let expanded = expand_tilde_pathbuf(&path);
                    let abs = fs::canonicalize(&expanded).unwrap_or(expanded);
                    let key = abs.to_string_lossy().to_string();
                    update_policy(&policy_path, |pol| {
                        let entry = pol.repo_profiles.entry(key.clone()).or_default();
                        if untrusted {
                            entry.untrusted = true;
                        }
                        if let Some(s) = strict_shell {
                            entry.strict_shell = Some(s);
                        }
                        if deny_network {
                            entry.deny_network = true;
                        }
                        for h in allow_hosts {
                            let clean = h.trim().to_ascii_lowercase();
                            if !clean.is_empty()
                                && !entry.allowed_hosts.iter().any(|x| x.eq_ignore_ascii_case(&clean))
                            {
                                entry.allowed_hosts.push(clean);
                            }
                        }
                        for h in trust_hosts {
                            let clean = h.trim().to_ascii_lowercase();
                            if !clean.is_empty()
                                && !entry.trusted_hosts.iter().any(|x| x.eq_ignore_ascii_case(&clean))
                            {
                                entry.trusted_hosts.push(clean);
                            }
                        }
                        for o in validated_orgs {
                            if !entry
                                .trusted_github_orgs
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(&o))
                            {
                                entry.trusted_github_orgs.push(o);
                            }
                        }
                        for p in allow_gh_api {
                            let clean = p.trim().trim_start_matches('/').to_ascii_lowercase();
                            if !clean.is_empty()
                                && !entry
                                    .allowed_gh_api_prefixes
                                    .iter()
                                    .any(|x| x.trim_start_matches('/').eq_ignore_ascii_case(&clean))
                            {
                                entry.allowed_gh_api_prefixes.push(clean);
                            }
                        }
                        for m in trust_mcp {
                            let clean = m.trim().to_ascii_lowercase();
                            if !clean.is_empty()
                                && !entry
                                    .trusted_mcp_prefixes
                                    .iter()
                                    .any(|x| x.eq_ignore_ascii_case(&clean))
                            {
                                entry.trusted_mcp_prefixes.push(clean);
                            }
                        }
                        for s in validated_secrets {
                            if !entry
                                .allowed_credential_paths
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(&s))
                            {
                                entry.allowed_credential_paths.push(s);
                            }
                        }
                        Ok((true, ()))
                    })?;
                    println!(
                        "Updated repo profile `{key}` in {}",
                        policy_path.display()
                    );
                }
                RepoProfileAction::Remove { path } => {
                    let expanded = expand_tilde_pathbuf(&path);
                    let abs = fs::canonicalize(&expanded).unwrap_or(expanded);
                    let key = abs.to_string_lossy().to_string();
                    let removed = update_policy(&policy_path, |pol| {
                        let changed = pol.repo_profiles.remove(&key).is_some();
                        Ok((changed, changed))
                    })?;
                    if removed {
                        println!(
                            "Removed repo profile `{key}` from {}",
                            policy_path.display()
                        );
                    } else {
                        println!("No repo profile for `{key}` in {}", policy_path.display());
                    }
                }
                RepoProfileAction::List => {
                    let pol = load_policy(&policy_path)?;
                    if pol.repo_profiles.is_empty() {
                        println!("No per-repo capability profiles configured");
                    } else {
                        println!("{}", serde_json::to_string_pretty(&pol.repo_profiles)?);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::TrustedMcp { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                TrustedMcpAction::Add {
                    prefix,
                    global,
                    project,
                } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("MCP prefix must not be empty");
                    }
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let list = match &scope {
                            Some(repo) => &mut pol.repo_profiles.entry(repo.clone()).or_default().trusted_mcp_prefixes,
                            None => &mut pol.trusted_mcp_prefixes,
                        };
                        if !list.iter().any(|p| p.eq_ignore_ascii_case(&clean)) {
                            list.push(clean.clone());
                            Ok((true, (true, scope)))
                        } else {
                            Ok((false, (false, scope)))
                        }
                    })?;
                    print_scoped_add("Trusted MCP prefix", &clean, added, scope.as_deref(), &policy_path);
                }
                TrustedMcpAction::Remove {
                    prefix,
                    global,
                    project,
                } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.trusted_mcp_prefixes.len();
                                rp.trusted_mcp_prefixes
                                    .retain(|p| !p.eq_ignore_ascii_case(&clean));
                                rp.trusted_mcp_prefixes.len() != before
                            }),
                            None => {
                                let before = pol.trusted_mcp_prefixes.len();
                                pol.trusted_mcp_prefixes
                                    .retain(|p| !p.eq_ignore_ascii_case(&clean));
                                pol.trusted_mcp_prefixes.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove("Trusted MCP prefix", &clean, removed, scope.as_deref(), &policy_path);
                }
                TrustedMcpAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.trusted_mcp_prefixes.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "trusted MCP prefixes",
                        &pol.trusted_mcp_prefixes,
                        scope.as_deref(),
                        proj_items,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowHost { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                AllowHostAction::Add {
                    host,
                    global,
                    project,
                } => {
                    let clean = host.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("host must not be empty");
                    }
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let list = match &scope {
                            Some(repo) => &mut pol.repo_profiles.entry(repo.clone()).or_default().allowed_hosts,
                            None => &mut pol.allowed_hosts,
                        };
                        if !list.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
                            list.push(clean.clone());
                            Ok((true, (true, scope)))
                        } else {
                            Ok((false, (false, scope)))
                        }
                    })?;
                    print_scoped_add("Allowed host", &clean, added, scope.as_deref(), &policy_path);
                }
                AllowHostAction::Remove {
                    host,
                    global,
                    project,
                } => {
                    let clean = host.trim().to_ascii_lowercase();
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.allowed_hosts.len();
                                rp.allowed_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                                rp.allowed_hosts.len() != before
                            }),
                            None => {
                                let before = pol.allowed_hosts.len();
                                pol.allowed_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                                pol.allowed_hosts.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove("Host", &clean, removed, scope.as_deref(), &policy_path);
                }
                AllowHostAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.allowed_hosts.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "allowed hosts",
                        &pol.allowed_hosts,
                        scope.as_deref(),
                        proj_items,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::TrustHost { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                TrustHostAction::Add {
                    host,
                    global,
                    project,
                } => {
                    let clean = host.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("trusted host must not be empty");
                    }
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let list = match &scope {
                            Some(repo) => {
                                &mut pol
                                    .repo_profiles
                                    .entry(repo.clone())
                                    .or_default()
                                    .trusted_hosts
                            }
                            None => &mut pol.trusted_hosts,
                        };
                        if !list.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
                            list.push(clean.clone());
                            Ok((true, (true, scope)))
                        } else {
                            Ok((false, (false, scope)))
                        }
                    })?;
                    print_scoped_add(
                        "Trusted source host",
                        &clean,
                        added,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                TrustHostAction::Remove {
                    host,
                    global,
                    project,
                } => {
                    let clean = host.trim().to_ascii_lowercase();
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.trusted_hosts.len();
                                rp.trusted_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                                rp.trusted_hosts.len() != before
                            }),
                            None => {
                                let before = pol.trusted_hosts.len();
                                pol.trusted_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                                pol.trusted_hosts.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove(
                        "Trusted source host",
                        &clean,
                        removed,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                TrustHostAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.trusted_hosts.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "trusted source hosts (`trusted_hosts`)",
                        &pol.trusted_hosts,
                        scope.as_deref(),
                        proj_items,
                    );
                    if pol.effective_mode().allows_implicit_cve_trust() {
                        let st = ui::Style::stdout();
                        println!(
                            "  {}",
                            st.dim(&format!(
                                "(+ built-in CVE/advisory hosts in `{}` mode: {})",
                                pol.effective_mode().as_str(),
                                Policy::builtin_trusted_cve_hosts().join(", ")
                            ))
                        );
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::TrustOrg { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                TrustOrgAction::Add {
                    org,
                    global,
                    project,
                } => {
                    let clean = policy::normalize_github_org(&org).map_err(anyhow::Error::msg)?;
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let list = match &scope {
                            Some(repo) => {
                                &mut pol
                                    .repo_profiles
                                    .entry(repo.clone())
                                    .or_default()
                                    .trusted_github_orgs
                            }
                            None => &mut pol.trusted_github_orgs,
                        };
                        if !list.iter().any(|o| o.eq_ignore_ascii_case(&clean)) {
                            list.push(clean.clone());
                            Ok((true, (true, scope)))
                        } else {
                            Ok((false, (false, scope)))
                        }
                    })?;
                    print_scoped_add(
                        "Trusted GitHub/GitLab org",
                        &clean,
                        added,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                TrustOrgAction::Remove {
                    org,
                    global,
                    project,
                } => {
                    let clean = policy::normalize_github_org(&org).map_err(anyhow::Error::msg)?;
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.trusted_github_orgs.len();
                                rp.trusted_github_orgs
                                    .retain(|o| !o.eq_ignore_ascii_case(&clean));
                                rp.trusted_github_orgs.len() != before
                            }),
                            None => {
                                let before = pol.trusted_github_orgs.len();
                                pol.trusted_github_orgs
                                    .retain(|o| !o.eq_ignore_ascii_case(&clean));
                                pol.trusted_github_orgs.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove(
                        "Trusted GitHub/GitLab org",
                        &clean,
                        removed,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                TrustOrgAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.trusted_github_orgs.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "trusted GitHub/GitLab orgs (`trusted_github_orgs`)",
                        &pol.trusted_github_orgs,
                        scope.as_deref(),
                        proj_items,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowGhApi { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                AllowGhApiAction::Add {
                    prefix,
                    global,
                    project,
                } => {
                    let clean = prefix.trim().trim_start_matches('/').to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("gh api prefix must not be empty");
                    }
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let list = match &scope {
                            Some(repo) => &mut pol.repo_profiles.entry(repo.clone()).or_default().allowed_gh_api_prefixes,
                            None => &mut pol.allowed_gh_api_prefixes,
                        };
                        if !list
                            .iter()
                            .any(|p| p.trim_start_matches('/').eq_ignore_ascii_case(&clean))
                        {
                            list.push(clean.clone());
                            Ok((true, (true, scope)))
                        } else {
                            Ok((false, (false, scope)))
                        }
                    })?;
                    print_scoped_add(
                        "Allowed read-only `gh api` prefix",
                        &clean,
                        added,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                AllowGhApiAction::Remove {
                    prefix,
                    global,
                    project,
                } => {
                    let clean = prefix.trim().trim_start_matches('/').to_ascii_lowercase();
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.allowed_gh_api_prefixes.len();
                                rp.allowed_gh_api_prefixes.retain(|p| {
                                    !p.trim_start_matches('/').eq_ignore_ascii_case(&clean)
                                });
                                rp.allowed_gh_api_prefixes.len() != before
                            }),
                            None => {
                                let before = pol.allowed_gh_api_prefixes.len();
                                pol.allowed_gh_api_prefixes.retain(|p| {
                                    !p.trim_start_matches('/').eq_ignore_ascii_case(&clean)
                                });
                                pol.allowed_gh_api_prefixes.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove(
                        "`gh api` prefix",
                        &clean,
                        removed,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                AllowGhApiAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.allowed_gh_api_prefixes.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "allowed `gh api` prefixes",
                        &pol.allowed_gh_api_prefixes,
                        scope.as_deref(),
                        proj_items,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowCommand { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                AllowCmdAction::Add {
                    prefix,
                    global,
                    project,
                } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("command prefix must not be empty");
                    }
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let mut changed = false;
                        match &scope {
                            Some(repo) => {
                                let had_global_ask = pol
                                    .ask_commands
                                    .iter()
                                    .any(|c| c.eq_ignore_ascii_case(&clean));
                                let rp = pol.repo_profiles.entry(repo.clone()).or_default();
                                if !rp.allow_commands.iter().any(|c| c.eq_ignore_ascii_case(&clean))
                                {
                                    rp.allow_commands.push(clean.clone());
                                    changed = true;
                                }
                                let before_ask = rp.ask_commands.len();
                                rp.ask_commands.retain(|c| !c.eq_ignore_ascii_case(&clean));
                                if rp.ask_commands.len() != before_ask {
                                    changed = true;
                                }
                                if had_global_ask
                                    && !rp
                                        .skip_ask_commands
                                        .iter()
                                        .any(|c| c.eq_ignore_ascii_case(&clean))
                                {
                                    rp.skip_ask_commands.push(clean.clone());
                                    changed = true;
                                }
                            }
                            None => {
                                if !pol
                                    .allow_commands
                                    .iter()
                                    .any(|c| c.eq_ignore_ascii_case(&clean))
                                {
                                    pol.allow_commands.push(clean.clone());
                                    changed = true;
                                }
                                let before_ask = pol.ask_commands.len();
                                pol.ask_commands.retain(|c| !c.eq_ignore_ascii_case(&clean));
                                if pol.ask_commands.len() != before_ask {
                                    changed = true;
                                }
                            }
                        }
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_add(
                        "Allowed command prefix",
                        &clean,
                        added,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                AllowCmdAction::Remove {
                    prefix,
                    global,
                    project,
                } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.allow_commands.len();
                                rp.allow_commands
                                    .retain(|c| !c.eq_ignore_ascii_case(&clean));
                                rp.allow_commands.len() != before
                            }),
                            None => {
                                let before = pol.allow_commands.len();
                                pol.allow_commands
                                    .retain(|c| !c.eq_ignore_ascii_case(&clean));
                                pol.allow_commands.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove(
                        "Command prefix",
                        &clean,
                        removed,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                AllowCmdAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.allow_commands.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "allowed command prefixes",
                        &pol.allow_commands,
                        scope.as_deref(),
                        proj_items,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowSecret { action } => {
            let cwd = std::env::current_dir().ok();
            match action {
                AllowSecretAction::Add {
                    pattern,
                    global,
                    project,
                } => {
                    let clean = policy::validate_allowed_credential_path(&pattern)
                        .map_err(anyhow::Error::msg)?;
                    let (added, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let list = match &scope {
                            Some(repo) => {
                                &mut pol
                                    .repo_profiles
                                    .entry(repo.clone())
                                    .or_default()
                                    .allowed_credential_paths
                            }
                            None => &mut pol.allowed_credential_paths,
                        };
                        if !list.iter().any(|p| p.eq_ignore_ascii_case(&clean)) {
                            list.push(clean.clone());
                            Ok((true, (true, scope)))
                        } else {
                            Ok((false, (false, scope)))
                        }
                    })?;
                    print_scoped_add(
                        "Exempted credential path",
                        &clean,
                        added,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                AllowSecretAction::Remove {
                    pattern,
                    global,
                    project,
                } => {
                    let clean = pattern.trim().to_string();
                    let (removed, scope) = update_policy(&policy_path, |pol| {
                        let scope =
                            detect_project_scope(pol, cwd.as_deref(), global, project.as_deref());
                        let changed = match &scope {
                            Some(repo) => pol.repo_profiles.get_mut(repo).is_some_and(|rp| {
                                let before = rp.allowed_credential_paths.len();
                                rp.allowed_credential_paths
                                    .retain(|p| !p.eq_ignore_ascii_case(&clean));
                                rp.allowed_credential_paths.len() != before
                            }),
                            None => {
                                let before = pol.allowed_credential_paths.len();
                                pol.allowed_credential_paths
                                    .retain(|p| !p.eq_ignore_ascii_case(&clean));
                                pol.allowed_credential_paths.len() != before
                            }
                        };
                        Ok((changed, (changed, scope)))
                    })?;
                    print_scoped_remove(
                        "Exempted credential path",
                        &clean,
                        removed,
                        scope.as_deref(),
                        &policy_path,
                    );
                }
                AllowSecretAction::List => {
                    let pol = load_policy(&policy_path)?;
                    let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                    let proj_items = scope
                        .as_deref()
                        .and_then(|k| pol.repo_profiles.get(k))
                        .map(|rp| rp.allowed_credential_paths.as_slice())
                        .unwrap_or(&[]);
                    print_scoped_list(
                        "exempted credential paths (`allowed_credential_paths`)",
                        &pol.allowed_credential_paths,
                        scope.as_deref(),
                        proj_items,
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Sandbox {
            allow_net,
            mut allow_hosts,
            allow_policy_hosts,
            proxy_egress,
            print,
            cmd,
        } => {
            if allow_policy_hosts {
                let pol = load_policy(&policy_path)?;
                let cwd = std::env::current_dir()
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                let effective = pol.effective_for_cwd(cwd.as_deref());
                allow_hosts.extend(effective.all_allowed_egress_hosts());
            }
            run_sandbox(allow_net, &allow_hosts, proxy_egress, print, &cmd)
        }
        Cmd::Wrap {
            harness,
            no_net,
            mut allow_hosts,
            allow_policy_hosts,
            proxy_egress,
            expose_env,
            print,
            args,
        } => {
            if allow_policy_hosts {
                let pol = load_policy(&policy_path)?;
                let cwd = std::env::current_dir()
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                let effective = pol.effective_for_cwd(cwd.as_deref());
                allow_hosts.extend(effective.all_allowed_egress_hosts());
            }
            run_wrap(&harness, no_net, expose_env, &allow_hosts, proxy_egress, print, &args)
        }
        Cmd::Supervise {
            mut allow_hosts,
            allow_net,
            audit_only,
            session_id,
            workdir,
            cmd,
        } => {
            let cwd = match workdir {
                Some(w) => fs::canonicalize(&w).unwrap_or(w),
                None => std::env::current_dir()?,
            };
            let resolved = policy::load_policy_for_context(
                &policy_path,
                cwd.to_str(),
                None,
                false,
            )?;
            // Operator grants and gpg signing apply to clean sessions only (egress grants also need
            // no credential access). Fail closed: without a hook-supplied session id, or when this
            // supervisor was itself started inside a seccomp-filtered (supervised) process, the
            // caller's taint state is unknown, so treat it as tainted.
            let (tainted, secrets, active_session_grants, clean_fetched_urls) =
                match session_id.as_deref() {
                    Some(sid) if !already_seccomp_filtered() => {
                        let s = load_session(&state_dir, sid);
                        (
                            s.tainted,
                            s.secrets_accessed,
                            s.active_supervise_grants(now_unix()),
                            s.clean_fetched_urls,
                        )
                    }
                    _ => (true, true, Vec::new(), Vec::new()),
                };
            let (grant_hosts, path_grants) =
                grants::active(&resolved.policy.grants, &cwd, tainted, secrets);
            for h in grant_hosts {
                if !allow_hosts.contains(&h) {
                    allow_hosts.push(h);
                }
            }
            for sg in &active_session_grants {
                let h = sg.target.trim();
                if !h.is_empty()
                    && h != "-"
                    && policy::is_valid_host(h)
                    && !allow_hosts.iter().any(|existing| existing.eq_ignore_ascii_case(h))
                {
                    allow_hosts.push(h.to_string());
                }
            }
            if !secrets
                && resolved.policy.effective_mode().is_relaxed()
                && let Some(hosts) = policy::hosts_for_pure_readonly_fetch_supervise_argv(&cmd)
            {
                for h in hosts {
                    if !allow_hosts.iter().any(|existing| existing.eq_ignore_ascii_case(&h)) {
                        allow_hosts.push(h);
                    }
                }
            } else if !secrets
                && !clean_fetched_urls.is_empty()
                && let Some(hosts) =
                    policy::hosts_for_exact_clean_refetch_supervise_argv(&cmd, &clean_fetched_urls)
            {
                for h in hosts {
                    if !allow_hosts.iter().any(|existing| existing.eq_ignore_ascii_case(&h)) {
                        allow_hosts.push(h);
                    }
                }
            }
            let in_trusted_repo =
                policy::cwd_is_untrusted_repo(cwd.to_str(), &resolved.policy).is_none();
            let clean_untainted_session = !tainted
                && !secrets
                && in_trusted_repo
                && !resolved.policy.effective_mode().is_stateless_lockdown();
            run_supervise(SuperviseOptions {
                state_dir: &state_dir,
                policy: &resolved.policy,
                cwd: &cwd,
                session_id: session_id.as_deref(),
                extra_allow_hosts: &allow_hosts,
                path_grants: &path_grants,
                session_grants: &active_session_grants,
                untainted_session: !tainted && in_trusted_repo,
                allow_gpg_signing: in_trusted_repo,
                allow_all_net: allow_net || clean_untainted_session,
                audit_only,
                cmd: &cmd,
            })
        }
        Cmd::McpProxy {
            server_name,
            url,
            listen,
            headers,
            pin_file,
            strict_pins,
            session,
            wag_issuer,
            wag_jwks,
            wag_audience,
            wag_token_endpoint,
            wag_assertion_env,
            wag_assertion_cmd,
            wag_scope,
            cmd,
        } => {
            let pol = load_policy(&policy_path)?;
            if let Some(remote_url) = url {
                let wag_cfg = mcp_proxy::WagProxyConfig {
                    inbound_issuer: wag_issuer,
                    inbound_jwks: wag_jwks,
                    inbound_audience: wag_audience,
                    token_endpoint: wag_token_endpoint,
                    assertion_env: wag_assertion_env,
                    assertion_cmd: wag_assertion_cmd,
                    scope: wag_scope,
                };
                mcp_proxy::run_remote_mcp_proxy(
                    &server_name,
                    &remote_url,
                    listen.as_deref(),
                    &headers,
                    pin_file.as_deref(),
                    strict_pins,
                    &session,
                    &state_dir,
                    &pol,
                    &wag_cfg,
                )
            } else {
                mcp_proxy::run_mcp_proxy(
                    &server_name,
                    pin_file.as_deref(),
                    strict_pins,
                    &session,
                    &state_dir,
                    &pol,
                    &cmd,
                )
            }
        }
        Cmd::Wag { action } => match action {
            WagAction::Mint {
                audience,
                scope,
                ttl,
                server,
            } => {
                let assertion = sync::request_wag_mint(
                    &policy_path,
                    server.as_deref(),
                    &audience,
                    scope.as_deref(),
                    ttl,
                )?;
                println!("{assertion}");
                Ok(ExitCode::SUCCESS)
            }
            WagAction::Verify {
                token,
                issuer,
                audience,
                jwks,
            } => {
                let st = ui::Style::stdout();
                let doc = wag::load_jwks(&jwks)?;
                let claims =
                    wag::verify_wag_jwt(&token, &issuer, &audience, &doc, now_unix(), None)?;
                println!(
                    "{} Valid {} (sub={}, iss={}, jti={})",
                    st.ok(),
                    st.cyan("oauth-wag+jwt"),
                    st.bold(&claims.sub),
                    claims.iss,
                    st.dim(&claims.jti)
                );
                Ok(ExitCode::SUCCESS)
            }
        },
        Cmd::Ci {
            harness,
            allow_hosts,
            proxy_egress,
            untrusted_pr,
            print,
            generate_github_action,
            cmd,
        } => ci::run_ci(
            harness.as_deref(),
            &allow_hosts,
            proxy_egress,
            untrusted_pr,
            print,
            generate_github_action,
            &cmd,
        ),
        Cmd::Ebpf { action } => match action {
            EbpfAction::Check { json } => {
                let diag = ebpf::check_support();
                if json {
                    println!("{}", serde_json::to_string_pretty(&diag)?);
                } else {
                    let st = ui::Style::stdout();
                    let ok_tag = st.ok();
                    let fail_tag = st.fail();
                    let opt_tag = st.opt();

                    println!("{}\n", st.bold("Linux eBPF Per-Host Egress Check"));
                    println!(
                        "  {} {:<23} {}",
                        if diag.supported_os { &ok_tag } else { &fail_tag },
                        "OS supported",
                        if diag.supported_os { "Linux" } else { std::env::consts::OS }
                    );
                    println!(
                        "  {} {:<23} {}",
                        if diag.cgroup_v2_mounted { &ok_tag } else { &fail_tag },
                        "cgroup v2 mounted",
                        if diag.cgroup_v2_mounted { "/sys/fs/cgroup" } else { "not mounted" }
                    );
                    println!(
                        "  {} {:<23} {}",
                        if diag.writable_cgroup_parent.is_some() { &ok_tag } else { &fail_tag },
                        "Writable cgroup parent",
                        diag.writable_cgroup_parent.as_deref().unwrap_or("none")
                    );
                    println!(
                        "  {} {:<23} {}",
                        if diag.bpf_syscall_available { &ok_tag } else { &fail_tag },
                        "BPF syscall",
                        if diag.bpf_syscall_available {
                            "available"
                        } else {
                            diag.bpf_error.as_deref().unwrap_or("unavailable")
                        }
                    );
                    println!(
                        "  {} {:<23} {}",
                        if diag.bpf_token_available { &ok_tag } else { &opt_tag },
                        "BPF token (Linux 6.9+)",
                        if diag.bpf_token_available { "available" } else { "not configured (optional)" }
                    );

                    if diag.ready {
                        println!("\n{} {}", st.bold("Status:"), st.green("READY"));
                    } else {
                        println!(
                            "\n{} {} {}",
                            st.bold("Status:"),
                            st.red("NOT READY"),
                            st.dim("(eBPF unavailable; --proxy-egress still works)")
                        );
                        if !diag.supported_os {
                            println!(
                                "\n{}\n  Use {} for unprivileged per-host filtering on {}.",
                                st.bold("Next step:"),
                                st.cyan("--proxy-egress"),
                                std::env::consts::OS
                            );
                        } else if !diag.cgroup_v2_mounted {
                            println!(
                                "\n{}\n  Mount cgroup v2 at /sys/fs/cgroup (unified cgroup hierarchy).",
                                st.bold("Next step:")
                            );
                        } else {
                            println!("\n{}", st.bold("Options (pick one):"));
                            println!("  {} No privileges needed (recommended):", st.green("1."));
                            println!("     {}", st.cyan("agent-taint wrap <harness> --proxy-egress --allow-host <host>"));
                            println!("  {} Grant eBPF capabilities once:", st.green("2."));
                            println!("     {}", st.cyan("sudo setcap cap_bpf,cap_net_admin,cap_dac_override+ep $(which agent-taint)"));
                            println!("  {} Or run with sudo / Linux 6.9+ delegated bpffs ({})", st.green("3."), st.dim("AGENT_TAINT_BPFFS=/path/to/bpffs"));
                        }
                    }
                }
                Ok(if diag.ready {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                })
            }
        },
        Cmd::Doctor { json } => {
            let ok = doctor::run_doctor(&policy_path, &state_dir, json)?;
            Ok(if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Cmd::Discover {
            apply_local_mcp,
            apply_ssh,
            json,
        } => {
            let mut pol = load_policy(&policy_path)?;
            run_discover(&policy_path, &mut pol, apply_local_mcp, apply_ssh, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Review {
            clear,
            json,
            interactive,
            nudge,
            to_skill,
            skill,
            project,
        } => {
            if nudge {
                print_nudge(&state_dir, &policy_path)?;
            } else if to_skill {
                let pol = load_policy(&policy_path).ok();
                let cwd = std::env::current_dir().ok();
                let proj_scope = match project {
                    Some(p) => Some(
                        fs::canonicalize(&p)
                            .unwrap_or(p)
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    None => pol
                        .as_ref()
                        .and_then(|p| detect_project_scope(p, cwd.as_deref(), false, None)),
                };
                print_skill_manifest_suggestions(
                    &state_dir,
                    proj_scope.as_deref(),
                    skill.as_deref(),
                    json,
                )?;
            } else if interactive {
                let pol = load_policy(&policy_path)?;
                let cwd = std::env::current_dir().ok();
                let scope = detect_project_scope(&pol, cwd.as_deref(), false, None);
                run_interactive_review(&state_dir, &policy_path, scope.as_deref())?;
            } else {
                let pol = load_policy(&policy_path).ok();
                let cwd = std::env::current_dir().ok();
                let scope = pol
                    .as_ref()
                    .and_then(|p| detect_project_scope(p, cwd.as_deref(), false, None));
                print_review(&state_dir, pol.as_ref(), scope.as_deref(), clear, json)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Mode { mode } => {
            let st = ui::Style::stdout();
            let policy_mode = match mode {
                RunMode::Audit => PolicyMode::Audit,
                RunMode::Relaxed => PolicyMode::Relaxed,
                RunMode::Standard => PolicyMode::Standard,
                RunMode::Strict => PolicyMode::Strict,
                RunMode::Lockdown => PolicyMode::Lockdown,
                RunMode::Taintd => PolicyMode::Taintd,
                RunMode::Enforce => PolicyMode::Enforce,
                RunMode::Confirm => PolicyMode::Confirm,
                RunMode::Guard => PolicyMode::Guard,
            };
            let scrubbed = update_policy(&policy_path, |pol| {
                let cleaned = policy::sanitize_polluted_policy(pol);
                if policy_mode.is_v07_tier() {
                    pol.set_mode_with_defaults(policy_mode);
                } else {
                    pol.set_mode(policy_mode);
                }
                Ok((true, cleaned))
            })?;
            let (badge, desc) = match policy_mode {
                PolicyMode::Audit => (st.yellow("audit"), "0. observe & learn — logs without blocking"),
                PolicyMode::Relaxed => (
                    st.green("relaxed"),
                    "1. laptop daily driver — zero clean supervise/sandbox, trusts CVE/docs, local MCPs, SSH/Ansible hosts & workspace org",
                ),
                PolicyMode::Standard => (
                    st.green("standard"),
                    "2. team default — full permission authority, prompts & saves unfamiliar hosts/MCPs once, trusts org members",
                ),
                PolicyMode::Strict => (
                    st.cyan("strict"),
                    "3. headless bots / CI — strict shell + auto-sandbox when tainted, converts interactive Ask to DENY",
                ),
                PolicyMode::Lockdown => (
                    st.cyan("lockdown"),
                    "4. zero-trust code audit — turn-0 strict containment even in clean sessions",
                ),
                PolicyMode::Taintd => (
                    st.green("taintd"),
                    "legacy alias for `standard` — full permission authority + session taint tracking",
                ),
                PolicyMode::Enforce => (
                    st.green("enforce"),
                    "legacy alias for `strict` — session taint tracking + hard blocking",
                ),
                PolicyMode::Confirm => (
                    st.yellow("confirm"),
                    "legacy alias for `relaxed` — session taint tracking + inline Ask",
                ),
                PolicyMode::Guard => (
                    st.cyan("guard"),
                    "legacy alias for `lockdown` — stateless per-call blocking",
                ),
            };
            println!(
                "{} Mode set to {badge} — {desc}\n  {}",
                st.ok(),
                st.dim(&policy_path.display().to_string())
            );
            if scrubbed > 0 {
                println!(
                    "  {} Scrubbed {scrubbed} invalid/legacy review entry(ies) from policy.json",
                    st.ok()
                );
            }
            let merged = load_policy(&policy_path)?;
            let eff_mode = merged.effective_mode();
            if eff_mode != policy_mode {
                println!(
                    "  {} Warning: fleet-policy.json enforces a stricter mode floor (`{}`); effective mode remains `{}`",
                    st.warn(),
                    eff_mode.as_str(),
                    eff_mode.as_str()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Policy {
            explain: _,
            cwd,
            session,
            skills,
            verbose,
            json,
        } => {
            explain::print_policy_explain(
                &policy_path,
                &state_dir,
                &explain::PolicyExplainOptions {
                    cwd,
                    session_id: session,
                    extra_skills: skills,
                    verbose,
                    json,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Config {
            interactive,
            explain,
            json,
            project,
            action,
        } => {
            if explain && action.is_none() && !interactive {
                explain::print_policy_explain(
                    &policy_path,
                    &state_dir,
                    &explain::PolicyExplainOptions {
                        cwd: project,
                        session_id: None,
                        extra_skills: Vec::new(),
                        verbose: false,
                        json,
                    },
                )?;
                return Ok(ExitCode::SUCCESS);
            }
            let cwd = std::env::current_dir().ok();
            let resolve_scope = |proj_override: Option<&Path>| -> Result<Option<String>> {
                let pol = load_policy(&policy_path)?;
                Ok(detect_project_scope(
                    &pol,
                    cwd.as_deref(),
                    false,
                    proj_override.or(project.as_deref()),
                ))
            };
            match action {
                None => {
                    let scope = resolve_scope(None)?;
                    if interactive {
                        run_interactive_config(&policy_path, scope.as_deref())?;
                    } else {
                        print_core_config(&policy_path, scope.as_deref(), json)?;
                    }
                }
                Some(ConfigAction::Show {
                    json: sub_json,
                    project: sub_proj,
                }) => {
                    let scope = resolve_scope(sub_proj.as_deref())?;
                    print_core_config(&policy_path, scope.as_deref(), json || sub_json)?;
                }
                Some(ConfigAction::Set {
                    key,
                    value,
                    project: sub_proj,
                }) => {
                    let Some(parsed_key) = ConfigKey::parse(&key) else {
                        anyhow::bail!(
                            "unknown config key `{key}` (valid keys: `mode`, `auto-sandbox`, `strict-shell`, `taint-all-mcp`, `ask-on-git-push`, `audit-omit-detail`, `runtime-supervise`, `repo.untrusted`, `repo.strict-shell`, `repo.deny-network`, or `1`..`10`)"
                        );
                    };
                    let scope = resolve_scope(sub_proj.as_deref())?;
                    let st = ui::Style::stdout();
                    let new_val = apply_config_mutation(
                        &policy_path,
                        scope.as_deref(),
                        parsed_key,
                        &value,
                    )?;
                    let (view, _) = build_core_config_view(&policy_path, scope.as_deref())?;
                    let floor_warn = match parsed_key {
                        ConfigKey::Mode if view.mode != view.local_mode => {
                            Some(view.mode.as_str())
                        }
                        ConfigKey::AutoSandbox
                            if view.auto_sandbox_on_taint != view.local_auto_sandbox_on_taint =>
                        {
                            Some(if view.auto_sandbox_on_taint { "on" } else { "off" })
                        }
                        ConfigKey::StrictShell
                            if view.strict_shell != view.local_strict_shell =>
                        {
                            Some(if view.strict_shell { "on" } else { "off" })
                        }
                        ConfigKey::TaintAllMcp
                            if view.taint_all_mcp != view.local_taint_all_mcp =>
                        {
                            Some(if view.taint_all_mcp { "on" } else { "off" })
                        }
                        ConfigKey::AskOnGitPush
                            if view.ask_on_git_push != view.local_ask_on_git_push =>
                        {
                            Some(if view.ask_on_git_push { "on" } else { "off" })
                        }
                        ConfigKey::AuditOmitDetail
                            if view.audit_omit_detail != view.local_audit_omit_detail =>
                        {
                            Some(if view.audit_omit_detail { "on" } else { "off" })
                        }
                        ConfigKey::RuntimeSupervise
                            if view.runtime_supervise != view.local_runtime_supervise =>
                        {
                            Some(if view.runtime_supervise { "on" } else { "off" })
                        }
                        _ => None,
                    };
                    println!(
                        "{} {} -> {}  {}",
                        st.ok(),
                        st.bold(parsed_key.canonical_name()),
                        st.cyan(&new_val),
                        st.dim(&format!("({})", policy_path.display()))
                    );
                    if let Some(eff_str) = floor_warn {
                        println!(
                            "  {} fleet-policy.json floor currently keeps effective value at `{eff_str}`",
                            st.warn()
                        );
                    }
                }
                Some(ConfigAction::Toggle {
                    key,
                    project: sub_proj,
                }) => {
                    let Some(parsed_key) = ConfigKey::parse(&key) else {
                        anyhow::bail!(
                            "unknown config key `{key}` (valid keys: `mode`, `auto-sandbox`, `strict-shell`, `taint-all-mcp`, `ask-on-git-push`, `audit-omit-detail`, `runtime-supervise`, `repo.untrusted`, `repo.strict-shell`, `repo.deny-network`, or `1`..`10`)"
                        );
                    };
                    let scope = resolve_scope(sub_proj.as_deref())?;
                    let st = ui::Style::stdout();
                    let new_val = apply_config_mutation(
                        &policy_path,
                        scope.as_deref(),
                        parsed_key,
                        "toggle",
                    )?;
                    println!(
                        "{} {} -> {}  {}",
                        st.ok(),
                        st.bold(parsed_key.canonical_name()),
                        st.cyan(&new_val),
                        st.dim(&format!("({})", policy_path.display()))
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::InitPolicy { out } => {
            let path = out.unwrap_or(policy_path);
            save_policy(&path, &Policy::default())?;
            println!("Wrote default policy to {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Setup => {
            run_interactive_setup(&policy_path)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Install {
            harness,
            all,
            strict,
            auto_sandbox,
            system,
            output,
            no_setup,
        } => {
            if system {
                let Some(h) = harness.filter(|&h| h != Harness::All && !all) else {
                    anyhow::bail!(
                        "--system requires an explicit target harness (`claude`, `cursor`, or `vscode`)"
                    );
                };
                install_system_managed(h, strict, output.as_deref())?;
            } else {
                install_targets(harness, all, strict, auto_sandbox, &policy_path, no_setup)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Uninstall {
            harness,
            all,
            system,
            output,
        } => {
            if system {
                let Some(h) = harness.filter(|&h| h != Harness::All && !all) else {
                    anyhow::bail!(
                        "--system requires an explicit target harness (`claude`, `cursor`, or `vscode`)"
                    );
                };
                uninstall_system_managed(h, output.as_deref())?;
            } else {
                uninstall_targets(harness, all)?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Enroll {
            server,
            join_token,
            kind,
            machine,
            allow_file_key,
        } => {
            let tok = join_token
                .or_else(|| std::env::var("AGENT_TAINT_JOIN_TOKEN").ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "missing --join-token (or AGENT_TAINT_JOIN_TOKEN env var)"
                    )
                })?;
            run_enroll(
                &server,
                &tok,
                kind.as_deref(),
                machine.as_deref(),
                &policy_path,
                allow_file_key,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Sync {
            server,
            pubkey,
            token,
            profile,
            kind,
            machine,
            push_discover,
            push_audit,
            encrypt_audit,
            apply_grants,
            sync_mcp_pins,
            dry_run,
        } => {
            let resolved_token = token.or_else(|| std::env::var("AGENT_TAINT_TOKEN").ok());
            let sync_target = if explicit_policy {
                policy_path
            } else {
                fleet_policy_path_for(&policy_path)
            };
            run_sync(
                server.as_deref(),
                pubkey.as_deref(),
                resolved_token.as_deref(),
                profile.as_deref(),
                kind.as_deref(),
                machine.as_deref(),
                &sync_target,
                &state_dir,
                push_discover,
                push_audit,
                encrypt_audit.as_deref(),
                apply_grants,
                sync_mcp_pins,
                dry_run,
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Request {
            session_id,
            kind,
            tool,
            rule,
            target,
            harness,
            wait,
            json,
        } => {
            sync::run_request(
                &policy_path,
                &state_dir,
                sync::CliApprovalRequest {
                    session_id: &session_id,
                    kind: &kind,
                    tool: tool.as_deref(),
                    rule: rule.as_deref(),
                    target: target.as_deref(),
                    harness: &harness,
                    wait_secs: wait,
                    json_output: json,
                },
            )?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::CloudMcp {
            server,
            store_token,
            cred_file,
            token_env,
            token_file,
            allow_file_key,
            read_only,
            session,
            print_config,
        } => run_cloud_mcp(
            CloudMcpOptions {
                server,
                store_token,
                cred_file,
                token_env,
                token_file,
                allow_file_key,
                read_only,
                session,
                print_config,
            },
            &state_dir,
            &policy_path,
        ),
    }
}

fn expand_tilde_pathbuf(p: &Path) -> PathBuf {
    let raw = p.to_string_lossy();
    let trimmed = raw.trim();
    let home = crate::state::trusted_home_dir()
        .ok()
        .or_else(|| std::env::var("HOME").ok().filter(|h| !h.is_empty()).map(PathBuf::from));
    if let Some(home_dir) = home {
        if trimmed == "~" || trimmed == "~/" {
            return home_dir;
        }
        if let Some(rest) = trimmed.strip_prefix("~/") {
            return home_dir.join(rest);
        }
    }
    p.to_path_buf()
}

fn detect_project_scope(
    pol: &Policy,
    cwd: Option<&Path>,
    global: bool,
    project: Option<&Path>,
) -> Option<String> {
    if global {
        return None;
    }
    if let Some(p) = project {
        let expanded = expand_tilde_pathbuf(p);
        let abs = fs::canonicalize(&expanded).unwrap_or(expanded);
        return Some(abs.to_string_lossy().to_string());
    }
    let cwd = cwd?;
    let abs_cwd = fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    let cwd_str = abs_cwd.to_string_lossy();

    if let Some(existing) = pol
        .repo_profiles
        .keys()
        .filter(|repo| {
            !repo.is_empty()
                && (cwd_str.as_ref() == repo.as_str()
                    || cwd_str.starts_with(&format!("{repo}/")))
        })
        .max_by_key(|repo| repo.len())
    {
        return Some(existing.clone());
    }

    let mut cur: Option<&Path> = Some(abs_cwd.as_path());
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return Some(dir.to_string_lossy().to_string());
        }
        cur = dir.parent();
    }
    None
}

fn print_scoped_add(
    label: &str,
    value: &str,
    added: bool,
    scope: Option<&str>,
    policy_path: &Path,
) {
    match (added, scope) {
        (true, Some(repo)) => println!(
            "{label} `{value}` for project `{repo}` in {} (use --global to apply everywhere)",
            policy_path.display()
        ),
        (true, None) => println!(
            "{label} `{value}` globally in {}",
            policy_path.display()
        ),
        (false, Some(repo)) => {
            println!("{label} `{value}` is already configured for project `{repo}`")
        }
        (false, None) => println!("{label} `{value}` is already configured globally"),
    }
}

fn print_scoped_remove(
    label: &str,
    value: &str,
    removed: bool,
    scope: Option<&str>,
    policy_path: &Path,
) {
    match (removed, scope) {
        (true, Some(repo)) => println!(
            "Removed {label} `{value}` from project `{repo}` in {}",
            policy_path.display()
        ),
        (true, None) => println!(
            "Removed {label} `{value}` globally from {}",
            policy_path.display()
        ),
        (false, Some(repo)) => println!(
            "{label} `{value}` was not configured for project `{repo}` (pass --global to remove from global)"
        ),
        (false, None) => println!(
            "{label} `{value}` was not in global {}",
            policy_path.display()
        ),
    }
}

fn print_scoped_list(
    label: &str,
    global_items: &[String],
    project_scope: Option<&str>,
    project_items: &[String],
) {
    if global_items.is_empty() && project_items.is_empty() {
        println!("No {label} configured");
        return;
    }
    println!("[global]");
    if global_items.is_empty() {
        println!("  (none)");
    } else {
        for item in global_items {
            println!("  {item}");
        }
    }
    if let Some(repo) = project_scope {
        println!("[project: {repo}]");
        if project_items.is_empty() {
            println!("  (none)");
        } else {
            for item in project_items {
                println!("  {item}");
            }
        }
    }
}

fn format_age(ts_unix: u64, now: u64) -> String {
    if ts_unix == 0 {
        return "-".to_string();
    }
    let delta = now.saturating_sub(ts_unix);
    if delta < 60 {
        format!("{delta}s ago")
    } else if delta < 3600 {
        format!("{}m ago", delta / 60)
    } else if delta < 86400 {
        format!("{}h ago", delta / 3600)
    } else {
        format!("{}d ago", delta / 86400)
    }
}

fn already_seccomp_filtered() -> bool {
    fs::read_to_string("/proc/self/status")
        .map(|s| seccomp_mode_is_filter(&s))
        .unwrap_or(false)
}

fn seccomp_mode_is_filter(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp:"))
        .is_some_and(|v| v.trim() == "2")
}

fn repo_scope_for_cwd() -> Result<String> {
    let cwd = std::env::current_dir()?;
    let cwd = fs::canonicalize(&cwd).unwrap_or(cwd);
    let root = cwd
        .ancestors()
        .find(|a| a.join(".git").exists())
        .unwrap_or(&cwd)
        .to_path_buf();
    Ok(root.to_string_lossy().into_owned())
}

fn run_allow(
    policy_path: &Path,
    spec: Option<String>,
    write: bool,
    global: bool,
    list: bool,
    remove: Option<String>,
) -> Result<ExitCode> {
    if list || (spec.is_none() && remove.is_none()) {
        let pol = load_policy(policy_path)?;
        if pol.grants.is_empty() {
            println!("No remembered grants.");
        }
        for g in &pol.grants {
            let valid = grants::validate(&g.kind, &g.target).is_ok();
            println!(
                "{}:{}{}  scope={}{}",
                g.kind,
                g.target,
                if g.write { " (write)" } else { "" },
                g.scope.as_deref().map(shorten_home_path).unwrap_or_else(|| "global".into()),
                if valid { "" } else { "  [IGNORED: not grantable]" }
            );
        }
        return Ok(ExitCode::SUCCESS);
    }
    if let Some(r) = remove {
        let (kind, target) = r
            .split_once(':')
            .map(|(k, t)| (k.trim().to_ascii_lowercase(), t.trim().to_string()))
            .ok_or_else(|| anyhow::anyhow!("expected `egress:<host>` or `path:<prefix>`"))?;
        let removed = update_policy(policy_path, |p| {
            let before = p.grants.len();
            p.grants.retain(|g| !(g.kind == kind && g.target.eq_ignore_ascii_case(&target)));
            let n = before - p.grants.len();
            Ok((n > 0, n))
        })?;
        println!("Removed {removed} grant(s) for {kind}:{target}");
        return Ok(ExitCode::SUCCESS);
    }
    let spec = spec.unwrap_or_default();
    let (kind, target) = match grants::parse_spec(&spec) {
        Ok(v) => v,
        Err(why) => {
            eprintln!("agent-taint: not grantable: {why}");
            return Ok(ExitCode::from(2));
        }
    };
    if write && kind != "path" {
        eprintln!("agent-taint: --write only applies to path grants");
        return Ok(ExitCode::from(2));
    }
    if write && !grants::is_temp_grant_target(&target) {
        eprintln!("agent-taint: --write path grants are only permitted under /tmp/ and /var/tmp/");
        return Ok(ExitCode::from(2));
    }
    let scope = if global { None } else { Some(repo_scope_for_cwd()?) };
    let grant = grants::Grant {
        kind: kind.clone(),
        target: target.clone(),
        write,
        scope: scope.clone(),
        created_unix: now_unix(),
    };
    update_policy(policy_path, |p| {
        p.grants.retain(|g| !(g.kind == grant.kind && g.target == grant.target && g.scope == grant.scope));
        p.grants.push(grant);
        Ok((true, ()))
    })?;
    let note = if kind == "egress" {
        "clean sessions that haven't touched credentials"
    } else {
        "untainted sessions"
    };
    println!(
        "Allowed {kind}:{target}{} for {note}, scope {}",
        if write { " (write)" } else { "" },
        scope.as_deref().map(shorten_home_path).unwrap_or_else(|| "global".into())
    );
    Ok(ExitCode::SUCCESS)
}

fn shorten_home_path(path: &str) -> String {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && let Some(rest) = path.strip_prefix(&home)
    {
        return format!("~{rest}");
    }
    path.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::RepoProfile;

    #[test]
    fn detect_project_scope_prefers_existing_profile_then_git_root_and_respects_flags() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-scope-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("workspace");
        let nested_repo = ws.join("subrepo");
        let nested_sub = nested_repo.join("src");
        let standalone = base.join("standalone");
        let standalone_sub = standalone.join("pkg");
        let plain = base.join("plain");
        fs::create_dir_all(&nested_sub).unwrap();
        fs::create_dir_all(nested_repo.join(".git")).unwrap();
        fs::create_dir_all(&standalone_sub).unwrap();
        fs::create_dir_all(standalone.join(".git")).unwrap();
        fs::create_dir_all(&plain).unwrap();

        let ws_canon = fs::canonicalize(&ws).unwrap().to_string_lossy().to_string();
        let standalone_canon = fs::canonicalize(&standalone)
            .unwrap()
            .to_string_lossy()
            .to_string();

        let mut pol = Policy::default();
        pol.repo_profiles
            .insert(ws_canon.clone(), RepoProfile::default());

        assert_eq!(
            detect_project_scope(&pol, Some(&nested_sub), false, None).as_deref(),
            Some(ws_canon.as_str())
        );

        assert_eq!(
            detect_project_scope(&pol, Some(&standalone_sub), false, None).as_deref(),
            Some(standalone_canon.as_str())
        );

        assert_eq!(detect_project_scope(&pol, Some(&standalone_sub), true, None), None);

        assert_eq!(
            detect_project_scope(&pol, Some(&plain), false, Some(&standalone)).as_deref(),
            Some(standalone_canon.as_str())
        );

        assert_eq!(detect_project_scope(&pol, Some(&plain), false, None), None);

        if let Ok(home) = crate::state::trusted_home_dir() {
            let tilde_proj = PathBuf::from("~/nonexistent-taint-proj-check");
            let expected = home
                .join("nonexistent-taint-proj-check")
                .to_string_lossy()
                .to_string();
            assert_eq!(
                detect_project_scope(&pol, Some(&plain), false, Some(&tilde_proj)).as_deref(),
                Some(expected.as_str())
            );
        }

        let _ = fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod supervise_guard_tests {
    #[test]
    fn seccomp_filter_mode_detection() {
        assert!(super::seccomp_mode_is_filter("Name:\tsh\nSeccomp:\t2\nSeccomp_filters:\t1\n"));
        assert!(!super::seccomp_mode_is_filter("Name:\tsh\nSeccomp:\t0\n"));
        assert!(!super::seccomp_mode_is_filter("Name:\tsh\n"));
    }
}
