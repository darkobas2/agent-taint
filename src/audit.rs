use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::policy::is_valid_host;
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

fn normalize_block_reason(reason: &str) -> String {
    let mut s = reason.trim();
    if let Some(rest) = s.strip_prefix("agent-taint: BLOCKED ") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("agent-taint (strict): ") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("agent-taint: ") {
        s = rest;
    }
    for marker in [
        " (session `",
        " (working inside untrusted repo `",
        " (clear with `",
    ] {
        if let Some(idx) = s.find(marker) {
            s = &s[..idx];
        }
    }
    s = s.trim();
    if s.starts_with('(') && s.ends_with(')') && s.len() > 2 {
        s = &s[1..s.len() - 1];
    }
    s.trim().to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct CountItem {
    pub value: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaintSourceItem {
    pub tool: String,
    pub reason: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockItem {
    pub tool: String,
    pub action: String,
    pub reason: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewSummary {
    pub audit_log: String,
    pub total_events: usize,
    pub mcp_servers: Vec<CountItem>,
    pub other_taints: Vec<TaintSourceItem>,
    pub blocked_hosts: Vec<CountItem>,
    pub blocked_gh_api_prefixes: Vec<CountItem>,
    pub other_blocks: Vec<BlockItem>,
}

fn extract_suggested_gh_api_prefix(reason: &str) -> Option<String> {
    let marker = "agent-taint allow-gh-api add ";
    let idx = reason.find(marker)?;
    let rest = &reason[idx + marker.len()..];
    let prefix = rest.split(['`', ')', ' ']).next()?.trim();
    if prefix.is_empty() {
        None
    } else {
        Some(prefix.to_string())
    }
}

pub fn summarize_review(path: &Path, entries: &[AuditEntry]) -> ReviewSummary {
    let mut mcp_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut other_taints: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut host_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut gh_api_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut other_blocks: BTreeMap<(String, String, String), usize> = BTreeMap::new();

    for e in entries {
        if let Some(ref srv) = e.mcp_server {
            *mcp_counts.entry(srv.clone()).or_insert(0) += 1;
        } else if e.phase == "post" {
            let reason = if e.reason.trim().is_empty() {
                "(unspecified)".to_string()
            } else {
                e.reason.trim().to_string()
            };
            *other_taints.entry((e.tool.clone(), reason)).or_insert(0) += 1;
        }

        if let Some(ref host) = e.target_host
            && is_valid_host(host)
        {
            *host_counts.entry(host.clone()).or_insert(0) += 1;
        } else if e.phase == "pre" {
            if let Some(prefix) = extract_suggested_gh_api_prefix(&e.reason) {
                *gh_api_counts.entry(prefix).or_insert(0) += 1;
            } else {
                let reason = normalize_block_reason(&e.reason);
                *other_blocks
                    .entry((e.tool.clone(), e.action.clone(), reason))
                    .or_insert(0) += 1;
            }
        }
    }

    ReviewSummary {
        audit_log: path.display().to_string(),
        total_events: entries.len(),
        mcp_servers: mcp_counts
            .into_iter()
            .map(|(value, count)| CountItem { value, count })
            .collect(),
        other_taints: other_taints
            .into_iter()
            .map(|((tool, reason), count)| TaintSourceItem {
                tool,
                reason,
                count,
            })
            .collect(),
        blocked_hosts: host_counts
            .into_iter()
            .map(|(value, count)| CountItem { value, count })
            .collect(),
        blocked_gh_api_prefixes: gh_api_counts
            .into_iter()
            .map(|(value, count)| CountItem { value, count })
            .collect(),
        other_blocks: other_blocks
            .into_iter()
            .map(|((tool, action, reason), count)| BlockItem {
                tool,
                action,
                reason,
                count,
            })
            .collect(),
    }
}

pub fn format_review(path: &Path, entries: &[AuditEntry]) -> String {
    let summary = summarize_review(path, entries);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Audit log: {} ({} event(s))\n",
        summary.audit_log, summary.total_events
    );

    if !summary.mcp_servers.is_empty() {
        let _ = writeln!(out, "MCP servers that tainted sessions:");
        for item in &summary.mcp_servers {
            let _ = writeln!(
                out,
                "  {} ({}x)  ->  agent-taint trusted-mcp add {}",
                item.value, item.count, item.value
            );
        }
        out.push('\n');
    }

    if !summary.other_taints.is_empty() {
        let _ = writeln!(out, "Other taint sources (non-MCP):");
        for item in &summary.other_taints {
            let _ = writeln!(out, "  {} — {} ({}x)", item.tool, item.reason, item.count);
        }
        out.push('\n');
    }

    if !summary.blocked_hosts.is_empty() {
        let _ = writeln!(out, "Blocked destination hosts:");
        for item in &summary.blocked_hosts {
            let _ = writeln!(
                out,
                "  {} ({}x)  ->  agent-taint allow-host add {}",
                item.value, item.count, item.value
            );
        }
        out.push('\n');
    }

    if !summary.blocked_gh_api_prefixes.is_empty() {
        let _ = writeln!(out, "Blocked read-only `gh api` prefixes:");
        for item in &summary.blocked_gh_api_prefixes {
            let _ = writeln!(
                out,
                "  {} ({}x)  ->  agent-taint allow-gh-api add {}",
                item.value, item.count, item.value
            );
        }
        out.push('\n');
    }

    if !summary.other_blocks.is_empty() {
        let _ = writeln!(out, "Other blocked/asked tool calls:");
        for item in &summary.other_blocks {
            if item.reason.is_empty() {
                let _ = writeln!(out, "  {} ({}): {}x", item.tool, item.action, item.count);
            } else {
                let _ = writeln!(
                    out,
                    "  {} ({}) — {} ({}x)",
                    item.tool, item.action, item.reason, item.count
                );
            }
        }
        out.push('\n');
    }

    out
}

pub fn print_review(state_dir: &Path, clear: bool, json_out: bool) -> Result<()> {
    let path = audit_log_path(state_dir);
    let mut entries = Vec::new();
    if path.exists() {
        let raw =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        for line in raw.lines() {
            if let Ok(e) = serde_json::from_str::<AuditEntry>(line) {
                entries.push(e);
            }
        }
    }

    if json_out {
        let summary = summarize_review(&path, &entries);
        println!("{}", serde_json::to_string_pretty(&summary)?);
        if clear && path.exists() {
            fs::remove_file(&path)?;
        }
        return Ok(());
    }

    if !path.exists() {
        println!("No audit events recorded yet ({}).", path.display());
        return Ok(());
    }
    if entries.is_empty() {
        println!("Audit log is empty ({}).", path.display());
        return Ok(());
    }

    print!("{}", format_review(&path, &entries));

    if clear {
        fs::remove_file(&path)?;
        println!("Cleared audit log {}", path.display());
    } else {
        println!("Tip: run `agent-taint review --clear` after updating your allowlists.");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_lists_non_mcp_taints_block_reasons_and_filters_invalid_hosts() {
        let entries = vec![
            AuditEntry {
                timestamp_unix: 1,
                session_id: "s1".into(),
                phase: "post".into(),
                tool: "Bash".into(),
                action: "taint".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "shell command retrieves external git/GitHub content".into(),
            },
            AuditEntry {
                timestamp_unix: 2,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: BLOCKED (outbound publish/API command blocked in tainted session) (session `s1` tainted via `Bash` [1 event(s)]; or lift once with `agent-taint clear s1`)".into(),
            },
            AuditEntry {
                timestamp_unix: 3,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("${levels".into()),
                reason: "agent-taint: BLOCKED (network egress (`curl`) to untrusted host `${levels` blocked in tainted session) (session `s1` tainted via `Bash` [1 event(s)])".into(),
            },
            AuditEntry {
                timestamp_unix: 4,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("198.51.100.10".into()),
                reason: "agent-taint: BLOCKED (network egress (`wget`) to untrusted host `198.51.100.10` blocked in tainted session) (session `s1` tainted via `Bash` [1 event(s)])".into(),
            },
        ];

        let summary = format_review(Path::new("/tmp/audit.jsonl"), &entries);
        assert!(summary.contains("Other taint sources (non-MCP):"));
        assert!(summary.contains("Bash — shell command retrieves external git/GitHub content (1x)"));
        assert!(summary.contains("198.51.100.10 (1x)  ->  agent-taint allow-host add 198.51.100.10"));
        assert!(!summary.contains("allow-host add ${levels"));
        assert!(summary.contains(
            "Bash (deny) — outbound publish/API command blocked in tainted session (1x)"
        ));
    }
}
