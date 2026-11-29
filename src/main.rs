mod audit;
mod discover;
mod hooks;
mod install;
mod policy;
mod state;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::audit::print_review;
use crate::discover::run_discover;
use crate::hooks::{HookHarness, HookPhase, run_hook};
use crate::install::{Harness, install_harness};
use crate::policy::{Policy, default_policy_path, load_policy};
use crate::state::{
    TaintEvent, clear_all_sessions, clear_session, default_state_dir, list_sessions, load_session,
    now_unix, save_session,
};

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
    /// Discover local MCP servers and ~/.ssh/config hosts for easier onboarding
    Discover {
        /// Add discovered local stdio MCP servers to trusted_mcp_prefixes
        #[arg(long)]
        apply_local_mcp: bool,
        /// Add discovered explicit ~/.ssh/config hosts to allowed_hosts
        #[arg(long)]
        apply_ssh: bool,
    },
    /// Summarize audit.jsonl (tainting MCPs & blocked hosts) to tune your allowlists
    Review {
        /// Clear audit.jsonl after printing the summary
        #[arg(long)]
        clear: bool,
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
    /// Install user-level PreToolUse + PostToolUse hooks for Claude Code, Antigravity, or OpenCode
    Install {
        /// Target AI coding harness
        #[arg(value_enum)]
        harness: Harness,
        /// Enable --strict mode in the installed hooks
        #[arg(long)]
        strict: bool,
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
            let mut pol = load_policy(&policy_path)?;
            match action {
                UntrustedRepoAction::Add { path } => {
                    let abs = fs::canonicalize(&path).unwrap_or(path);
                    let s = abs.to_string_lossy().to_string();
                    if !pol.untrusted_repos.contains(&s) {
                        pol.untrusted_repos.push(s.clone());
                        if let Some(parent) = policy_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
                        println!("Added untrusted repo `{s}` to {}", policy_path.display());
                    } else {
                        println!("Untrusted repo `{s}` already configured");
                    }
                }
                UntrustedRepoAction::Remove { path } => {
                    let abs = fs::canonicalize(&path).unwrap_or(path);
                    let s = abs.to_string_lossy().to_string();
                    let before = pol.untrusted_repos.len();
                    pol.untrusted_repos.retain(|r| r != &s);
                    if pol.untrusted_repos.len() != before {
                        fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
                        println!("Removed untrusted repo `{s}` from {}", policy_path.display());
                    } else {
                        println!("Untrusted repo `{s}` was not in {}", policy_path.display());
                    }
                }
                UntrustedRepoAction::List => {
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
        Cmd::TrustedMcp { action } => {
            let mut pol = load_policy(&policy_path)?;
            match action {
                TrustedMcpAction::Add { prefix } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("MCP prefix must not be empty");
                    }
                    if !pol.trusted_mcp_prefixes.iter().any(|p| p.eq_ignore_ascii_case(&clean)) {
                        pol.trusted_mcp_prefixes.push(clean.clone());
                        if let Some(parent) = policy_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
                        println!("Trusted MCP prefix `{clean}` in {}", policy_path.display());
                    } else {
                        println!("Trusted MCP prefix `{clean}` already configured");
                    }
                }
                TrustedMcpAction::Remove { prefix } => {
                    let clean = prefix.trim().to_ascii_lowercase();
                    let before = pol.trusted_mcp_prefixes.len();
                    pol.trusted_mcp_prefixes
                        .retain(|p| !p.eq_ignore_ascii_case(&clean));
                    if pol.trusted_mcp_prefixes.len() != before {
                        fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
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
            let mut pol = load_policy(&policy_path)?;
            match action {
                AllowHostAction::Add { host } => {
                    let clean = host.trim().to_ascii_lowercase();
                    if clean.is_empty() {
                        anyhow::bail!("host must not be empty");
                    }
                    if !pol.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&clean)) {
                        pol.allowed_hosts.push(clean.clone());
                        if let Some(parent) = policy_path.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
                        println!("Allowed host `{clean}` in {}", policy_path.display());
                    } else {
                        println!("Host `{clean}` is already allowed");
                    }
                }
                AllowHostAction::Remove { host } => {
                    let clean = host.trim().to_ascii_lowercase();
                    let before = pol.allowed_hosts.len();
                    pol.allowed_hosts.retain(|h| !h.eq_ignore_ascii_case(&clean));
                    if pol.allowed_hosts.len() != before {
                        fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
                        println!("Removed host `{clean}` from {}", policy_path.display());
                    } else {
                        println!("Host `{clean}` was not in {}", policy_path.display());
                    }
                }
                AllowHostAction::List => {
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
        Cmd::Discover {
            apply_local_mcp,
            apply_ssh,
        } => {
            let mut pol = load_policy(&policy_path)?;
            run_discover(&policy_path, &mut pol, apply_local_mcp, apply_ssh)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Review { clear } => {
            print_review(&state_dir, clear)?;
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Mode { mode } => {
            let mut pol = load_policy(&policy_path)?;
            pol.audit_only = mode == RunMode::Audit;
            if let Some(parent) = policy_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&policy_path, serde_json::to_vec_pretty(&pol)?)?;
            let label = if pol.audit_only {
                "audit (logging only — no blocks)"
            } else {
                "enforce (blocking active)"
            };
            println!("Switched agent-taint to {label} in {}", policy_path.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::InitPolicy { out } => {
            let path = out.unwrap_or(policy_path);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, serde_json::to_vec_pretty(&Policy::default())?)?;
            println!("Wrote default policy to {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Install { harness, strict } => {
            install_harness(harness, strict)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}
