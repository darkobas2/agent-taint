mod audit;
mod discover;
mod hooks;
mod install;
mod policy;
mod sandbox;
mod state;
mod sync;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::audit::print_review;
use crate::discover::run_discover;
use crate::hooks::{HookHarness, HookPhase, run_hook};
use crate::install::{Harness, install_harness};
use crate::policy::{Policy, default_policy_path, load_policy, save_policy, update_policy};
use crate::sandbox::run_sandbox;
use crate::state::{
    TaintEvent, clear_all_sessions, clear_session, default_state_dir, list_sessions, load_session,
    now_unix, save_session,
};
use crate::sync::run_sync;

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
    },
    /// Manually mark a session as tainted (e.g. after pasting untrusted text)
    Taint {
        /// Session / conversation ID to mark tainted
        session_id: String,
        /// Reason recorded in the taint audit trail
        #[arg(long, default_value = "manually marked tainted")]
        reason: String,
    },
    /// Clear taint state for a session (or --all) after manual review
    Clear {
        /// Session / conversation ID to clear
        session_id: Option<String>,
        /// Clear all stored session states
        #[arg(long)]
        all: bool,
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
    /// Manage read-only `gh api` endpoint prefixes allowed when tainted (e.g. `repos/ethersphere/`)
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
    /// Run a command inside an OS-level bubblewrap (`bwrap`) sandbox (no network, credentials hidden, secret env scrubbed)
    Sandbox {
        /// Allow network access inside the sandbox (default: --unshare-net, no network)
        #[arg(long)]
        allow_net: bool,
        /// Print the generated `bwrap` command without executing it
        #[arg(long)]
        print: bool,
        /// Command and arguments to execute inside the sandbox (pass after `--`)
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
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
    },
    /// Switch between enforce and audit (learn) mode in policy.json
    Mode {
        #[arg(value_enum)]
        mode: RunMode,
    },
    /// Write a starter policy JSON file with the built-in defaults
    InitPolicy {
        /// Output path (default: ~/.config/agent-taint/policy.json)
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Install user-level PreToolUse + PostToolUse hooks and /taint-review, /taint-setup commands
    Install {
        /// Target AI coding harness
        #[arg(value_enum)]
        harness: Harness,
        /// Enable --strict mode in the installed hooks
        #[arg(long)]
        strict: bool,
        /// Skip the interactive guided setup wizard after installing
        #[arg(long)]
        no_setup: bool,
    },
    /// Verify & pull an Ed25519-signed fleet policy and optionally ship discover + audit snapshots
    Sync {
        /// Control plane base URL (e.g. https://taint.example.com)
        #[arg(long)]
        server: String,
        /// Base64-encoded Ed25519 public key used to verify signed policies
        #[arg(long)]
        pubkey: String,
        /// Optional Bearer API token (or set AGENT_TAINT_TOKEN env var)
        #[arg(long)]
        token: Option<String>,
        /// Also push local discover posture & Shadow MCP snapshot to the control plane
        #[arg(long)]
        push_discover: bool,
        /// Also push local audit.jsonl events to the control plane
        #[arg(long)]
        push_audit: bool,
        /// Verify signature without modifying local policy.json or uploading data
        #[arg(long)]
        dry_run: bool,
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
        /// Allow read-only `gh api` prefix(es) only inside this repo (repeatable)
        #[arg(long = "allow-gh-api")]
        allow_gh_api: Vec<String>,
        /// Trust MCP server prefix(es) only inside this repo (repeatable)
        #[arg(long = "trust-mcp")]
        trust_mcp: Vec<String>,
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
    /// Trust an MCP server name or tool prefix (e.g. `plur` or `mcp__plur__`)
    Add { prefix: String },
    /// Remove a trusted MCP server prefix
    Remove { prefix: String },
    /// List configured trusted MCP server prefixes
    List,
}

#[derive(Subcommand)]
enum AllowHostAction {
    /// Allow a destination host or IP for ssh/scp/rsync/curl/wget when tainted
    Add { host: String },
    /// Remove an allowed destination host
    Remove { host: String },
    /// List configured allowed hosts
    List,
}

#[derive(Subcommand)]
enum AllowGhApiAction {
    /// Allow read-only `gh api` GETs matching an endpoint prefix (e.g. `repos/ethersphere/`)
    Add { prefix: String },
    /// Remove an allowed `gh api` prefix
    Remove { prefix: String },
    /// List configured allowed `gh api` prefixes
    List,
}

#[derive(Subcommand)]
enum AllowCmdAction {
    /// Allow a read-only shell command prefix in `strict_shell` mode (e.g. `"kubectl get"`)
    Add { prefix: String },
    /// Remove an allowed command prefix from `allow_commands`
    Remove { prefix: String },
    /// List configured `allow_commands` prefixes
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RunMode {
    /// Block credential reads and untrusted egress when tainted
    Enforce,
    /// Log would-be blocks to audit.jsonl without blocking (day-1 learning)
    Audit,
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
        } => {
            let mut pol = load_policy(&policy_path)?;
            if strict {
                pol.strict_shell = true;
            }
            if audit {
                pol.audit_only = true;
            }
            Ok(run_hook(harness, phase, &state_dir, &pol))
        }
        Cmd::Status { session_id } => {
            if let Some(id) = session_id {
                let s = load_session(&state_dir, &id);
                println!("Session:          {}", s.session_id);
                println!("Tainted:          {}", s.tainted);
                println!("Secrets accessed: {}", s.secrets_accessed);
                if !s.taint_events.is_empty() {
                    println!("Taint events ({}):", s.taint_events.len());
                    for e in &s.taint_events {
                        println!("  [{}] {} — {}", e.timestamp_unix, e.tool, e.reason);
                    }
                }
                if !s.secret_events.is_empty() {
                    println!("Secret events ({}):", s.secret_events.len());
                    for e in &s.secret_events {
                        println!("  [{}] {} — {}", e.timestamp_unix, e.tool, e.reason);
                    }
                }
            } else {
                let sessions = list_sessions(&state_dir)?;
                if sessions.is_empty() {
                    println!("No tracked sessions in {}", state_dir.display());
                } else {
                    for s in sessions {
                        println!(
                            "{}  tainted={}  secrets={}  events={}",
                            s.session_id,
                            s.tainted,
                            s.secrets_accessed,
                            s.taint_events.len()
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
        Cmd::Clear { session_id, all } => {
            if all {
                let n = clear_all_sessions(&state_dir)?;
                println!("Cleared {n} session(s) from {}", state_dir.display());
            } else if let Some(id) = session_id {
                if clear_session(&state_dir, &id)? {
                    println!("Cleared taint state for session `{id}`");
                } else {
                    println!("No stored taint state for session `{id}`");
                }
            } else {
                anyhow::bail!("pass <session_id> or --all");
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
                    allow_gh_api,
                    trust_mcp,
                } => {
                    let abs = fs::canonicalize(&path).unwrap_or(path);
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
                        Ok((true, ()))
                    })?;
                    println!(
                        "Updated repo profile `{key}` in {}",
                        policy_path.display()
                    );
                }
                RepoProfileAction::Remove { path } => {
                    let abs = fs::canonicalize(&path).unwrap_or(path);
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
            match action {
                TrustedMcpAction::Add { prefix } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("MCP prefix must not be empty");
                    }
                    let added = update_policy(&policy_path, |pol| {
                        if !pol.trusted_mcp_prefixes.iter().any(|p| p.eq_ignore_ascii_case(&clean)) {
                            pol.trusted_mcp_prefixes.push(clean.clone());
                            Ok((true, true))
                        } else {
                            Ok((false, false))
                        }
                    })?;
                    if added {
                        println!("Trusted MCP prefix `{clean}` in {}", policy_path.display());
                    } else {
                        println!("Trusted MCP prefix `{clean}` already configured");
                    }
                }
                TrustedMcpAction::Remove { prefix } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    let removed = update_policy(&policy_path, |pol| {
                        let before = pol.trusted_mcp_prefixes.len();
                        pol.trusted_mcp_prefixes
                            .retain(|p| !p.eq_ignore_ascii_case(&clean));
                        let changed = pol.trusted_mcp_prefixes.len() != before;
                        Ok((changed, changed))
                    })?;
                    if removed {
                        println!(
                            "Removed trusted MCP prefix `{clean}` from {}",
                            policy_path.display()
                        );
                    } else {
                        println!(
                            "Trusted MCP prefix `{clean}` was not in {}",
                            policy_path.display()
                        );
                    }
                }
                TrustedMcpAction::List => {
                    let pol = load_policy(&policy_path)?;
                    if pol.trusted_mcp_prefixes.is_empty() {
                        println!("No trusted MCP prefixes configured");
                    } else {
                        for p in &pol.trusted_mcp_prefixes {
                            println!("{p}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowHost { action } => {
            match action {
                AllowHostAction::Add { host } => {
                    let clean = host.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("host must not be empty");
                    }
                    let added = update_policy(&policy_path, |pol| {
                        if !pol.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
                            pol.allowed_hosts.push(clean.clone());
                            Ok((true, true))
                        } else {
                            Ok((false, false))
                        }
                    })?;
                    if added {
                        println!("Allowed host `{clean}` in {}", policy_path.display());
                    } else {
                        println!("Host `{clean}` is already allowed");
                    }
                }
                AllowHostAction::Remove { host } => {
                    let clean = host.trim().to_ascii_lowercase();
                    let removed = update_policy(&policy_path, |pol| {
                        let before = pol.allowed_hosts.len();
                        pol.allowed_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                        let changed = pol.allowed_hosts.len() != before;
                        Ok((changed, changed))
                    })?;
                    if removed {
                        println!("Removed host `{clean}` from {}", policy_path.display());
                    } else {
                        println!("Host `{clean}` was not in {}", policy_path.display());
                    }
                }
                AllowHostAction::List => {
                    let pol = load_policy(&policy_path)?;
                    if pol.allowed_hosts.is_empty() {
                        println!("No allowed hosts configured");
                    } else {
                        for h in &pol.allowed_hosts {
                            println!("{h}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowGhApi { action } => {
            match action {
                AllowGhApiAction::Add { prefix } => {
                    let clean = prefix.trim().trim_start_matches('/').to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("gh api prefix must not be empty");
                    }
                    let added = update_policy(&policy_path, |pol| {
                        if !pol
                            .allowed_gh_api_prefixes
                            .iter()
                            .any(|p| p.trim_start_matches('/').eq_ignore_ascii_case(&clean))
                        {
                            pol.allowed_gh_api_prefixes.push(clean.clone());
                            Ok((true, true))
                        } else {
                            Ok((false, false))
                        }
                    })?;
                    if added {
                        println!(
                            "Allowed read-only `gh api` prefix `{clean}` in {}",
                            policy_path.display()
                        );
                    } else {
                        println!("`gh api` prefix `{clean}` is already allowed");
                    }
                }
                AllowGhApiAction::Remove { prefix } => {
                    let clean = prefix.trim().trim_start_matches('/').to_ascii_lowercase();
                    let removed = update_policy(&policy_path, |pol| {
                        let before = pol.allowed_gh_api_prefixes.len();
                        pol.allowed_gh_api_prefixes
                            .retain(|p| !p.trim_start_matches('/').eq_ignore_ascii_case(&clean));
                        let changed = pol.allowed_gh_api_prefixes.len() != before;
                        Ok((changed, changed))
                    })?;
                    if removed {
                        println!(
                            "Removed `gh api` prefix `{clean}` from {}",
                            policy_path.display()
                        );
                    } else {
                        println!(
                            "`gh api` prefix `{clean}` was not in {}",
                            policy_path.display()
                        );
                    }
                }
                AllowGhApiAction::List => {
                    let pol = load_policy(&policy_path)?;
                    if pol.allowed_gh_api_prefixes.is_empty() {
                        println!("No allowed `gh api` prefixes configured");
                    } else {
                        for p in &pol.allowed_gh_api_prefixes {
                            println!("{p}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::AllowCommand { action } => {
            match action {
                AllowCmdAction::Add { prefix } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("command prefix must not be empty");
                    }
                    let added = update_policy(&policy_path, |pol| {
                        if !pol
                            .allow_commands
                            .iter()
                            .any(|c| c.eq_ignore_ascii_case(&clean))
                        {
                            pol.allow_commands.push(clean.clone());
                            Ok((true, true))
                        } else {
                            Ok((false, false))
                        }
                    })?;
                    if added {
                        println!(
                            "Allowed command prefix `{clean}` in {}",
                            policy_path.display()
                        );
                    } else {
                        println!("Command prefix `{clean}` is already allowed");
                    }
                }
                AllowCmdAction::Remove { prefix } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    let removed = update_policy(&policy_path, |pol| {
                        let before = pol.allow_commands.len();
                        pol.allow_commands
                            .retain(|c| !c.eq_ignore_ascii_case(&clean));
                        let changed = pol.allow_commands.len() != before;
                        Ok((changed, changed))
                    })?;
                    if removed {
                        println!(
                            "Removed command prefix `{clean}` from {}",
                            policy_path.display()
                        );
                    } else {
                        println!(
                            "Command prefix `{clean}` was not in {}",
                            policy_path.display()
                        );
                    }
                }
                AllowCmdAction::List => {
                    let pol = load_policy(&policy_path)?;
                    if pol.allow_commands.is_empty() {
                        println!("No allowed command prefixes configured");
                    } else {
                        for c in &pol.allow_commands {
                            println!("{c}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Sandbox {
            allow_net,
            print,
            cmd,
        } => run_sandbox(allow_net, print, &cmd),
        Cmd::Discover {
            apply_local_mcp,
            apply_ssh,
            json,
        } => {
            let mut pol = load_policy(&policy_path)?;
            run_discover(&policy_path, &mut pol, apply_local_mcp, apply_ssh, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Review { clear, json } => {
            print_review(&state_dir, clear, json)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Mode { mode } => {
            let audit = mode == RunMode::Audit;
            update_policy(&policy_path, |pol| {
                pol.audit_only = audit;
                Ok((true, ()))
            })?;
            let label = if audit {
                "audit (logging only — no blocks)"
            } else {
                "enforce (blocking active)"
            };
            println!("Switched agent-taint to {label} in {}", policy_path.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::InitPolicy { out } => {
            let path = out.unwrap_or(policy_path);
            save_policy(&path, &Policy::default())?;
            println!("Wrote default policy to {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Install {
            harness,
            strict,
            no_setup,
        } => {
            install_harness(harness, strict, &policy_path, no_setup)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Sync {
            server,
            pubkey,
            token,
            push_discover,
            push_audit,
            dry_run,
        } => {
            let resolved_token = token.or_else(|| std::env::var("AGENT_TAINT_TOKEN").ok());
            run_sync(
                &server,
                &pubkey,
                resolved_token.as_deref(),
                &policy_path,
                &state_dir,
                push_discover,
                push_audit,
                dry_run,
            )?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
