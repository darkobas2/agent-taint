use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::state::now_unix;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_unix: u64,
    pub session_id: String,
    pub phase: String,
    pub tool: String,
    pub action: String,
    pub audit_only: bool,
    pub mcp_server: Option<String>,
    pub target_host: Option<String>,
    pub reason: String,
}

pub fn audit_log_path(state_dir: &Path) -> PathBuf {
    state_dir
        .parent()
        .map(|p| p.join("audit.jsonl"))
        .unwrap_or_else(|| state_dir.join("audit.jsonl"))
}

pub fn append_audit(state_dir: &Path, entry: &AuditEntry) {
    let path = audit_log_path(state_dir);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if let Ok(line) = serde_json::to_string(entry)
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path)
    {
        let _ = writeln!(f, "{line}");
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

pub fn record_taint(
    state_dir: &Path,
    session_id: &str,
    tool: &str,
    mcp_server: Option<String>,
    reason: &str,
    audit_only: bool,
) {
    append_audit(
        state_dir,
        &AuditEntry {
            timestamp_unix: now_unix(),
            session_id: session_id.to_string(),
            phase: "post".to_string(),
            tool: tool.to_string(),
            action: "taint".to_string(),
            audit_only,
            mcp_server,
            target_host: None,
            reason: reason.to_string(),
        },
    );
}

pub fn record_block(
    state_dir: &Path,
    session_id: &str,
    tool: &str,
    action: &str,
    target_host: Option<String>,
    reason: &str,
    audit_only: bool,
) {
    append_audit(
        state_dir,
        &AuditEntry {
            timestamp_unix: now_unix(),
            session_id: session_id.to_string(),
            phase: "pre".to_string(),
            tool: tool.to_string(),
            action: action.to_string(),
            audit_only,
            mcp_server: None,
            target_host,
            reason: reason.to_string(),
        },
    );
}

pub fn print_review(state_dir: &Path, clear: bool) -> Result<()> {
    let path = audit_log_path(state_dir);
    if !path.exists() {
        println!("No audit events recorded yet ({}).", path.display());
        return Ok(());
    }

    let raw = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut entries = Vec::new();
    for line in raw.lines() {
        if let Ok(e) = serde_json::from_str::<AuditEntry>(line) {
            entries.push(e);
        }
    }

    if entries.is_empty() {
        println!("Audit log is empty ({}).", path.display());
        return Ok(());
    }

    let mut mcp_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut host_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut other_blocks: BTreeMap<String, usize> = BTreeMap::new();

    for e in &entries {
        if let Some(ref srv) = e.mcp_server {
            *mcp_counts.entry(srv.clone()).or_insert(0) += 1;
        }
        if let Some(ref host) = e.target_host {
            *host_counts.entry(host.clone()).or_insert(0) += 1;
        } else if e.phase == "pre" {
            let key = format!("{} ({})", e.tool, e.action);
            *other_blocks.entry(key).or_insert(0) += 1;
        }
    }

    println!("Audit log: {} ({} event(s))\n", path.display(), entries.len());

    if !mcp_counts.is_empty() {
        println!("MCP servers that tainted sessions:");
        for (srv, n) in &mcp_counts {
            println!("  {srv} ({n}x)  ->  agent-taint trusted-mcp add {srv}");
        }
        println!();
    }

    if !host_counts.is_empty() {
        println!("Blocked destination hosts:");
        for (host, n) in &host_counts {
            println!("  {host} ({n}x)  ->  agent-taint allow-host add {host}");
        }
        println!();
    }

    if !other_blocks.is_empty() {
        println!("Other blocked/asked tool calls:");
        for (k, n) in &other_blocks {
            println!("  {k}: {n}x");
        }
        println!();
    }

    if clear {
        fs::remove_file(&path)?;
        println!("Cleared audit log {}", path.display());
    } else {
        println!("Tip: run `agent-taint review --clear` after updating your allowlists.");
    }

    Ok(())
}
