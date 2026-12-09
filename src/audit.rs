use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::{
    Policy, extract_url_allow_suggestion, is_valid_host_or_url_prefix, load_policy, update_policy,
};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Present when `fleet-policy.json` is workspace-scoped (`managed_paths` / `managed_remotes`).
    /// Events with `Some(false)` come from unmanaged personal folders and are never synced to cloud.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_managed: Option<bool>,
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
        && let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)
    {
        let _ = writeln!(f, "{line}");
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

/// Extract a compact, single-line, secret-redacted summary of a tool invocation's arguments
/// (command line, file path, URL, or subagent role) so `agent-taint review` shows *what* was blocked.
pub fn summarize_invocation_detail(args: &Value) -> Option<String> {
    let raw = [
        "command",
        "CommandLine",
        "cmd",
        "script",
        "file_path",
        "filePath",
        "file",
        "path",
        "Path",
        "AbsolutePath",
        "TargetFile",
        "url",
        "query",
        "description",
        "Role",
        "subagent_type",
    ]
    .iter()
    .find_map(|k| args.get(*k).and_then(Value::as_str))
    .map(str::trim)
    .filter(|s| !s.is_empty())?;

    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let redacted = redact_secrets(&collapsed);
    Some(truncate_chars(&redacted, 120))
}

fn redact_secrets(s: &str) -> String {
    let mut out_tokens = Vec::new();
    let mut redact_next = false;
    for tok in s.split(' ') {
        if redact_next {
            out_tokens.push("<REDACTED>".to_string());
            redact_next = false;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" {
            out_tokens.push(tok.to_string());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if kl.contains("token")
                || kl.contains("secret")
                || kl.contains("password")
                || kl.contains("passwd")
                || kl.contains("api_key")
                || kl.contains("apikey")
            {
                out_tokens.push(format!("{k}=<REDACTED>"));
                continue;
            }
        }
        if tok.starts_with("ghp_")
            || tok.starts_with("gho_")
            || tok.starts_with("github_pat_")
            || tok.starts_with("sk-")
            || tok.starts_with("xoxb-")
            || tok.starts_with("xoxp-")
            || tok.starts_with("AKIA")
        {
            out_tokens.push("<REDACTED>".to_string());
            continue;
        }
        out_tokens.push(tok.to_string());
    }
    out_tokens.join(" ")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn shorten_home(path: &str) -> String {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && let Some(rest) = path.strip_prefix(&home)
    {
        return format!("~{rest}");
    }
    path.to_string()
}

#[allow(clippy::too_many_arguments)]
pub fn record_taint(
    state_dir: &Path,
    session_id: &str,
    tool: &str,
    mcp_server: Option<String>,
    reason: &str,
    audit_only: bool,
    cwd: Option<String>,
    detail: Option<String>,
    skill: Option<String>,
    harness: Option<String>,
    fleet_managed: Option<bool>,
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
            cwd,
            detail,
            skill,
            harness,
            fleet_managed,
        },
    );
}

#[allow(clippy::too_many_arguments)]
pub fn record_block(
    state_dir: &Path,
    session_id: &str,
    tool: &str,
    action: &str,
    target_host: Option<String>,
    reason: &str,
    audit_only: bool,
    cwd: Option<String>,
    detail: Option<String>,
    skill: Option<String>,
    harness: Option<String>,
    fleet_managed: Option<bool>,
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
            cwd,
            detail,
            skill,
            harness,
            fleet_managed,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaintSourceItem {
    pub tool: String,
    pub reason: String,
    pub count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockItem {
    pub tool: String,
    pub action: String,
    pub reason: String,
    pub count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillActivityItem {
    pub skill: String,
    pub events: usize,
    pub taints: usize,
    pub blocks: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReviewSummary {
    pub audit_log: String,
    pub total_events: usize,
    pub mcp_servers: Vec<CountItem>,
    pub other_taints: Vec<TaintSourceItem>,
    pub blocked_hosts: Vec<CountItem>,
    pub blocked_gh_api_prefixes: Vec<CountItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub asked_commands: Vec<CountItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strict_shell_commands: Vec<CountItem>,
    pub other_blocks: Vec<BlockItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skill_activity: Vec<SkillActivityItem>,
}

fn format_example(cwd: Option<&str>, detail: Option<&str>) -> Option<String> {
    match (cwd.filter(|s| !s.is_empty()), detail.filter(|s| !s.is_empty())) {
        (Some(c), Some(d)) => Some(format!("[{}] {}", shorten_home(c), d)),
        (None, Some(d)) => Some(d.to_string()),
        (Some(c), None) => Some(format!("[{}]", shorten_home(c))),
        (None, None) => None,
    }
}

fn push_unique_capped(list: &mut Vec<String>, sample: Option<String>, cap: usize) {
    if let Some(s) = sample
        && list.len() < cap
        && !list.iter().any(|x| x == &s)
    {
        list.push(s);
    }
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

fn extract_web_tool_host_fallback(reason: &str, detail: Option<&str>) -> Option<String> {
    if !reason.contains("web/browser tool") {
        return None;
    }
    extract_url_allow_suggestion(detail?.trim())
}

fn extract_asked_command(reason: &str) -> Option<String> {
    let marker = "command `";
    let idx = reason.find(marker)?;
    let rest = &reason[idx + marker.len()..];
    let end = rest.find('`')?;
    let after = &rest[end + 1..];
    if !after.contains("requires confirmation") {
        return None;
    }
    let cmd = rest[..end].trim();
    if cmd.is_empty() {
        None
    } else {
        Some(cmd.to_string())
    }
}

fn extract_strict_shell_command(reason: &str, detail: Option<&str>) -> Option<String> {
    if !reason.contains("shell command not in allow_commands") {
        return None;
    }
    let cmdline = detail?.trim();
    // Walk tokens of the first segment to find the leading executable name (skipping env assignments).
    for tok in cmdline.split_whitespace() {
        if matches!(tok, "&&" | "||" | ";" | "|") {
            break;
        }
        if tok.contains('=') && !tok.starts_with('-') {
            continue;
        }
        let clean = tok.trim_matches(|c| matches!(c, '\'' | '"' | '(' | ')'));
        if clean.is_empty() || clean.starts_with('$') || clean.starts_with('-') {
            return None;
        }
        let base = clean.rsplit('/').next().unwrap_or(clean);
        if base.is_empty() {
            return None;
        }
        return Some(base.to_string());
    }
    None
}

pub fn summarize_review(path: &Path, entries: &[AuditEntry]) -> ReviewSummary {
    let mut mcp_counts: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    let mut other_taints: BTreeMap<(String, String), (usize, Vec<String>)> = BTreeMap::new();
    let mut host_counts: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    let mut gh_api_counts: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    let mut asked_cmd_counts: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    let mut strict_cmd_counts: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    #[derive(Default)]
    struct SkillAgg {
        events: usize,
        taints: usize,
        blocks: usize,
        tools: BTreeSet<String>,
        hosts: BTreeSet<String>,
    }

    let mut other_blocks: BTreeMap<(String, String, String), (usize, Vec<String>)> =
        BTreeMap::new();
    let mut skill_map: BTreeMap<String, SkillAgg> = BTreeMap::new();

    for e in entries {
        if let Some(ref skill) = e.skill
            && !skill.trim().is_empty()
        {
            let slot = skill_map.entry(skill.clone()).or_default();
            slot.events += 1;
            if e.phase == "post" {
                slot.taints += 1;
            } else if e.phase == "pre" {
                slot.blocks += 1;
            }
            if !e.tool.is_empty() {
                slot.tools.insert(e.tool.clone());
            }
            if let Some(ref host) = e.target_host
                && is_valid_host_or_url_prefix(host)
            {
                slot.hosts.insert(host.clone());
            }
        }
        let short_cwd = e
            .cwd
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(shorten_home);
        let example = format_example(e.cwd.as_deref(), e.detail.as_deref());

        if let Some(ref srv) = e.mcp_server {
            let slot = mcp_counts.entry(srv.clone()).or_default();
            slot.0 += 1;
            if let Some(ref c) = short_cwd {
                slot.1.insert(c.clone());
            }
        } else if e.phase == "post" {
            let reason = if e.reason.trim().is_empty() {
                "(unspecified)".to_string()
            } else {
                e.reason.trim().to_string()
            };
            let slot = other_taints.entry((e.tool.clone(), reason)).or_default();
            slot.0 += 1;
            push_unique_capped(&mut slot.1, example.clone(), 3);
        }

        if let Some(host) = e
            .target_host
            .as_deref()
            .filter(|h| is_valid_host_or_url_prefix(h))
            .map(String::from)
            .or_else(|| {
                if e.phase == "pre" {
                    extract_web_tool_host_fallback(&e.reason, e.detail.as_deref())
                } else {
                    None
                }
            })
        {
            let slot = host_counts.entry(host).or_default();
            slot.0 += 1;
            if let Some(ref c) = short_cwd {
                slot.1.insert(c.clone());
            }
        } else if e.phase == "pre" {
            if let Some(prefix) = extract_suggested_gh_api_prefix(&e.reason) {
                let slot = gh_api_counts.entry(prefix).or_default();
                slot.0 += 1;
                if let Some(ref c) = short_cwd {
                    slot.1.insert(c.clone());
                }
            } else if let Some(cmd) = extract_asked_command(&e.reason) {
                let slot = asked_cmd_counts.entry(cmd).or_default();
                slot.0 += 1;
                if let Some(ref c) = short_cwd {
                    slot.1.insert(c.clone());
                }
            } else if let Some(cmd) = extract_strict_shell_command(&e.reason, e.detail.as_deref()) {
                let slot = strict_cmd_counts.entry(cmd).or_default();
                slot.0 += 1;
                if let Some(ref c) = short_cwd {
                    slot.1.insert(c.clone());
                }
            } else {
                let reason = normalize_block_reason(&e.reason);
                let slot = other_blocks
                    .entry((e.tool.clone(), e.action.clone(), reason))
                    .or_default();
                slot.0 += 1;
                push_unique_capped(&mut slot.1, example, 3);
            }
        }
    }

    ReviewSummary {
        audit_log: path.display().to_string(),
        total_events: entries.len(),
        mcp_servers: mcp_counts
            .into_iter()
            .map(|(value, (count, projects))| CountItem {
                value,
                count,
                projects: projects.into_iter().collect(),
            })
            .collect(),
        other_taints: other_taints
            .into_iter()
            .map(|((tool, reason), (count, examples))| TaintSourceItem {
                tool,
                reason,
                count,
                examples,
            })
            .collect(),
        blocked_hosts: host_counts
            .into_iter()
            .map(|(value, (count, projects))| CountItem {
                value,
                count,
                projects: projects.into_iter().collect(),
            })
            .collect(),
        blocked_gh_api_prefixes: gh_api_counts
            .into_iter()
            .map(|(value, (count, projects))| CountItem {
                value,
                count,
                projects: projects.into_iter().collect(),
            })
            .collect(),
        asked_commands: asked_cmd_counts
            .into_iter()
            .map(|(value, (count, projects))| CountItem {
                value,
                count,
                projects: projects.into_iter().collect(),
            })
            .collect(),
        strict_shell_commands: strict_cmd_counts
            .into_iter()
            .map(|(value, (count, projects))| CountItem {
                value,
                count,
                projects: projects.into_iter().collect(),
            })
            .collect(),
        other_blocks: other_blocks
            .into_iter()
            .map(|((tool, action, reason), (count, examples))| BlockItem {
                tool,
                action,
                reason,
                count,
                examples,
            })
            .collect(),
        skill_activity: skill_map
            .into_iter()
            .map(|(skill, agg)| SkillActivityItem {
                skill,
                events: agg.events,
                taints: agg.taints,
                blocks: agg.blocks,
                tools: agg.tools.into_iter().collect(),
                hosts: agg.hosts.into_iter().collect(),
            })
            .collect(),
    }
}

fn format_projects_tag(projects: &[String]) -> String {
    if projects.is_empty() {
        String::new()
    } else {
        format!(" [{}]", projects.join(", "))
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
            let proj = format_projects_tag(&item.projects);
            let _ = writeln!(
                out,
                "  {} ({}x){}  ->  agent-taint trusted-mcp add {}",
                item.value, item.count, proj, item.value
            );
        }
        out.push('\n');
    }

    if !summary.other_taints.is_empty() {
        let _ = writeln!(out, "Other taint sources (non-MCP):");
        for item in &summary.other_taints {
            let _ = writeln!(out, "  {} — {} ({}x)", item.tool, item.reason, item.count);
            for ex in &item.examples {
                let _ = writeln!(out, "      e.g. {ex}");
            }
        }
        out.push('\n');
    }

    if !summary.blocked_hosts.is_empty() {
        let _ = writeln!(out, "Blocked destination hosts:");
        for item in &summary.blocked_hosts {
            let proj = format_projects_tag(&item.projects);
            let _ = writeln!(
                out,
                "  {} ({}x){}  ->  agent-taint allow-host add {}",
                item.value, item.count, proj, item.value
            );
        }
        out.push('\n');
    }

    if !summary.blocked_gh_api_prefixes.is_empty() {
        let _ = writeln!(out, "Blocked read-only `gh api` prefixes:");
        for item in &summary.blocked_gh_api_prefixes {
            let proj = format_projects_tag(&item.projects);
            let _ = writeln!(
                out,
                "  {} ({}x){}  ->  agent-taint allow-gh-api add {}",
                item.value, item.count, proj, item.value
            );
        }
        out.push('\n');
    }

    if !summary.asked_commands.is_empty() {
        let _ = writeln!(out, "Asked commands (`ask_commands` prompts):");
        for item in &summary.asked_commands {
            let proj = format_projects_tag(&item.projects);
            let _ = writeln!(
                out,
                "  {} ({}x){}  ->  agent-taint review -i",
                item.value, item.count, proj
            );
        }
        out.push('\n');
    }

    if !summary.strict_shell_commands.is_empty() {
        let _ = writeln!(out, "Strict-shell unallowed commands:");
        for item in &summary.strict_shell_commands {
            let proj = format_projects_tag(&item.projects);
            let _ = writeln!(
                out,
                "  {} ({}x){}  ->  agent-taint allow-cmd add \"{}\"",
                item.value, item.count, proj, item.value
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
            for ex in &item.examples {
                let _ = writeln!(out, "      e.g. {ex}");
            }
        }
        out.push('\n');
    }

    if !summary.skill_activity.is_empty() {
        let _ = writeln!(out, "Skill activity (observed):");
        for item in &summary.skill_activity {
            let mut details = vec![format!("{} taint(s), {} block(s)", item.taints, item.blocks)];
            if !item.tools.is_empty() {
                details.push(format!("tools: {}", item.tools.join(", ")));
            }
            if !item.hosts.is_empty() {
                details.push(format!("hosts: {}", item.hosts.join(", ")));
            }
            let _ = writeln!(out, "  {} ({}x) — {}", item.skill, item.events, details.join("; "));
        }
        out.push('\n');
    }

    out
}

pub fn load_audit_entries(state_dir: &Path) -> Result<(PathBuf, Vec<AuditEntry>)> {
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
    Ok((path, entries))
}

/// Build a concise 1-line startup nudge for recurring unapproved MCPs, hosts, or `gh api` prefixes.
/// Returns `None` when nothing actionable is pending (silent on clean sessions).
pub fn format_startup_nudge(
    path: &Path,
    entries: &[AuditEntry],
    policy: &Policy,
    cwd: Option<&str>,
) -> Option<String> {
    let eff = policy.effective_for_cwd(cwd);
    let summary = summarize_review(path, entries);
    let mut items: Vec<(usize, String)> = Vec::new();

    for m in summary.mcp_servers {
        if m.count >= 2
            && !eff
                .trusted_mcp_prefixes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&m.value))
        {
            items.push((m.count, format!("mcp:{} ({}x)", m.value, m.count)));
        }
    }
    for h in summary.blocked_hosts {
        if h.count >= 2
            && !eff
                .allowed_hosts
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&h.value))
        {
            items.push((h.count, format!("host:{} ({}x)", h.value, h.count)));
        }
    }
    for p in summary.blocked_gh_api_prefixes {
        if p.count >= 2
            && !eff
                .allowed_gh_api_prefixes
                .iter()
                .any(|x| x.trim_start_matches('/').eq_ignore_ascii_case(&p.value))
        {
            items.push((p.count, format!("gh-api:{} ({}x)", p.value, p.count)));
        }
    }

    if items.is_empty() {
        return None;
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let top: Vec<String> = items.into_iter().take(4).map(|(_, s)| s).collect();
    Some(format!(
        "agent-taint: frequent unapproved taints/blocks ({}) — run `/taint-review` or `agent-taint review -i` to allow them",
        top.join(", ")
    ))
}

pub fn print_nudge(state_dir: &Path, policy_path: &Path) -> Result<()> {
    let (path, entries) = load_audit_entries(state_dir)?;
    if entries.is_empty() {
        return Ok(());
    }
    let pol = load_policy(policy_path)?;
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    if let Some(msg) = format_startup_nudge(&path, &entries, &pol, cwd.as_deref()) {
        println!("{msg}");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReviewKind {
    Mcp,
    Host,
    GhApi,
    AskedCmd,
    StrictCmd,
}

fn is_review_item_configured(pol: &Policy, kind: ReviewKind, value: &str, cwd: Option<&str>) -> bool {
    let eff = pol.effective_for_cwd(cwd);
    match kind {
        ReviewKind::Mcp => eff
            .trusted_mcp_prefixes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(value)),
        ReviewKind::Host => eff
            .allowed_hosts
            .iter()
            .any(|x| x.eq_ignore_ascii_case(value)),
        ReviewKind::GhApi => eff
            .allowed_gh_api_prefixes
            .iter()
            .any(|x| x.trim_start_matches('/').eq_ignore_ascii_case(value)),
        ReviewKind::AskedCmd => !eff
            .ask_commands
            .iter()
            .any(|x| x.eq_ignore_ascii_case(value)),
        ReviewKind::StrictCmd => eff
            .allow_commands
            .iter()
            .any(|x| x.eq_ignore_ascii_case(value)),
    }
}

/// Determine which project(s) an unapproved audit item still needs configuration for.
/// Prefers the actual project(s) recorded on the audit events; only falls back to `default_project`
/// (the caller's cwd) when the audit events had no recorded project.
/// Returns `None` if the item is already configured everywhere it was observed.
fn unconfigured_projects_for_item(
    pol: &Policy,
    kind: ReviewKind,
    value: &str,
    observed_projects: &[String],
    default_project: Option<&str>,
) -> Option<Vec<String>> {
    if !observed_projects.is_empty() {
        let missing: Vec<String> = observed_projects
            .iter()
            .filter(|proj| !is_review_item_configured(pol, kind, value, Some(proj.as_str())))
            .cloned()
            .collect();
        if missing.is_empty() {
            None
        } else {
            Some(missing)
        }
    } else if is_review_item_configured(pol, kind, value, default_project) {
        None
    } else {
        Some(
            default_project
                .map(|p| vec![p.to_string()])
                .unwrap_or_default(),
        )
    }
}

pub fn run_interactive_review(
    state_dir: &Path,
    policy_path: &Path,
    default_project: Option<&str>,
) -> Result<()> {
    let (path, entries) = load_audit_entries(state_dir)?;
    if entries.is_empty() {
        println!("No audit events recorded yet ({}).", path.display());
        return Ok(());
    }
    let pol = load_policy(policy_path)?;
    let summary = summarize_review(&path, &entries);

    struct Candidate {
        kind: ReviewKind,
        value: String,
        count: usize,
        projects: Vec<String>,
    }

    let mut candidates = Vec::new();
    for m in summary.mcp_servers {
        if let Some(missing) = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Mcp,
            &m.value,
            &m.projects,
            default_project,
        ) {
            candidates.push(Candidate {
                kind: ReviewKind::Mcp,
                value: m.value,
                count: m.count,
                projects: missing,
            });
        }
    }
    for h in summary.blocked_hosts {
        if let Some(missing) = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Host,
            &h.value,
            &h.projects,
            default_project,
        ) {
            candidates.push(Candidate {
                kind: ReviewKind::Host,
                value: h.value,
                count: h.count,
                projects: missing,
            });
        }
    }
    for p in summary.blocked_gh_api_prefixes {
        if let Some(missing) = unconfigured_projects_for_item(
            &pol,
            ReviewKind::GhApi,
            &p.value,
            &p.projects,
            default_project,
        ) {
            candidates.push(Candidate {
                kind: ReviewKind::GhApi,
                value: p.value,
                count: p.count,
                projects: missing,
            });
        }
    }
    for c in summary.asked_commands {
        if let Some(missing) = unconfigured_projects_for_item(
            &pol,
            ReviewKind::AskedCmd,
            &c.value,
            &c.projects,
            default_project,
        ) {
            candidates.push(Candidate {
                kind: ReviewKind::AskedCmd,
                value: c.value,
                count: c.count,
                projects: missing,
            });
        }
    }
    for c in summary.strict_shell_commands {
        if let Some(missing) = unconfigured_projects_for_item(
            &pol,
            ReviewKind::StrictCmd,
            &c.value,
            &c.projects,
            default_project,
        ) {
            candidates.push(Candidate {
                kind: ReviewKind::StrictCmd,
                value: c.value,
                count: c.count,
                projects: missing,
            });
        }
    }
    candidates.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));

    if candidates.is_empty() {
        println!(
            "All recurring MCPs, hosts, `gh api` prefixes, and commands in audit.jsonl are already configured."
        );
        return Ok(());
    }

    let st = crate::ui::Style::stdout();
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut approved = 0usize;

    println!(
        "{} {} {}\n",
        st.bold(&format!("Reviewing {} unapproved item(s)", candidates.len())),
        st.dim("from"),
        st.dim(&path.display().to_string())
    );

    for cand in &candidates {
        let kind_label = match cand.kind {
            ReviewKind::Mcp => "MCP server",
            ReviewKind::Host => "Host",
            ReviewKind::GhApi => "gh api prefix",
            ReviewKind::AskedCmd => "Asked command",
            ReviewKind::StrictCmd => "Strict-shell command",
        };
        let prompt_verb = match cand.kind {
            ReviewKind::AskedCmd => "Stop asking?",
            _ => "Allow?",
        };
        let proj_tag = format_projects_tag(&cand.projects);
        println!(
            "  {} {} {} {}",
            st.bold(kind_label),
            st.cyan(&format!("`{}`", cand.value)),
            st.yellow(&format!("({}x)", cand.count)),
            st.dim(proj_tag.trim_start())
        );
        if cand.projects.len() == 1 {
            print!(
                "  {prompt_verb} {} ({}) / {} / {} / {} {}: ",
                st.green("[p]roject"),
                shorten_home(&cand.projects[0]),
                st.yellow("[g]lobal"),
                st.dim("[s]kip"),
                st.dim("[q]uit"),
                st.dim("[s]")
            );
        } else if cand.projects.len() > 1 {
            let short_list: Vec<String> = cand.projects.iter().map(|p| shorten_home(p)).collect();
            print!(
                "  {prompt_verb} {} ({}) / {} / {} / {} {}: ",
                st.green("[p]rojects"),
                short_list.join(", "),
                st.yellow("[g]lobal"),
                st.dim("[s]kip"),
                st.dim("[q]uit"),
                st.dim("[s]")
            );
        } else {
            print!(
                "  {prompt_verb} {} / {} / {} {}: ",
                st.yellow("[g]lobal"),
                st.dim("[s]kip"),
                st.dim("[q]uit"),
                st.dim("[s]")
            );
        }
        io::stdout().flush()?;

        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let choice = line.trim().to_ascii_lowercase();
        if choice == "q" || choice == "quit" {
            break;
        }
        let target_projects: Option<Vec<String>> = match choice.as_str() {
            "p" | "project" | "projects" => {
                if cand.projects.is_empty() {
                    println!("  {}\n", st.dim("(no project detected for cwd or audit event — skipped)"));
                    continue;
                }
                Some(cand.projects.clone())
            }
            "g" | "global" => None,
            _ => {
                println!();
                continue;
            }
        };

        let val = cand.value.clone();
        let kind = cand.kind;
        let targets_clone = target_projects.clone();
        update_policy(policy_path, |pol| match (kind, &targets_clone) {
            (ReviewKind::AskedCmd, Some(repos)) => {
                let mut changed = false;
                for repo in repos {
                    let prof = pol.repo_profiles.entry(repo.clone()).or_default();
                    let prev_ask_len = prof.ask_commands.len();
                    prof.ask_commands
                        .retain(|x| !x.eq_ignore_ascii_case(&val));
                    if prof.ask_commands.len() != prev_ask_len {
                        changed = true;
                    }
                    if !prof
                        .skip_ask_commands
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(&val))
                    {
                        prof.skip_ask_commands.push(val.clone());
                        changed = true;
                    }
                }
                Ok((changed, ()))
            }
            (ReviewKind::AskedCmd, None) => {
                let prev_len = pol.ask_commands.len();
                pol.ask_commands
                    .retain(|x| !x.eq_ignore_ascii_case(&val));
                Ok((pol.ask_commands.len() != prev_len, ()))
            }
            (_, Some(repos)) => {
                let mut changed = false;
                for repo in repos {
                    let prof = pol.repo_profiles.entry(repo.clone()).or_default();
                    let list = match kind {
                        ReviewKind::Mcp => &mut prof.trusted_mcp_prefixes,
                        ReviewKind::Host => &mut prof.allowed_hosts,
                        ReviewKind::GhApi => &mut prof.allowed_gh_api_prefixes,
                        ReviewKind::StrictCmd => &mut prof.allow_commands,
                        ReviewKind::AskedCmd => unreachable!(),
                    };
                    if !list.iter().any(|x| x.eq_ignore_ascii_case(&val)) {
                        list.push(val.clone());
                        changed = true;
                    }
                }
                Ok((changed, ()))
            }
            (_, None) => {
                let list = match kind {
                    ReviewKind::Mcp => &mut pol.trusted_mcp_prefixes,
                    ReviewKind::Host => &mut pol.allowed_hosts,
                    ReviewKind::GhApi => &mut pol.allowed_gh_api_prefixes,
                    ReviewKind::StrictCmd => &mut pol.allow_commands,
                    ReviewKind::AskedCmd => unreachable!(),
                };
                if !list.iter().any(|x| x.eq_ignore_ascii_case(&val)) {
                    list.push(val);
                    Ok((true, ()))
                } else {
                    Ok((false, ()))
                }
            }
        })?;
        approved += 1;
        let done_verb = match kind {
            ReviewKind::AskedCmd => "Stopped asking",
            _ => "Allowed",
        };
        match target_projects {
            Some(repos) if repos.len() == 1 => {
                println!(
                    "  {} for project `{}`\n",
                    st.green(&format!("-> {done_verb}")),
                    shorten_home(&repos[0])
                )
            }
            Some(repos) => {
                let short_list: Vec<String> = repos.iter().map(|r| shorten_home(r)).collect();
                println!(
                    "  {} for projects `{}`\n",
                    st.green(&format!("-> {done_verb}")),
                    short_list.join(", ")
                )
            }
            None => println!("  {}\n", st.green(&format!("-> {done_verb} globally"))),
        }
    }

    if approved > 0 {
        print!(
            "{} Clear audit.jsonl now? [y/N]: ",
            st.bold(&format!("Applied {approved} rule(s)."))
        );
        io::stdout().flush()?;
        let mut line = String::new();
        if reader.read_line(&mut line)? > 0
            && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        {
            fs::remove_file(&path)?;
            println!("{} Cleared {}", st.ok(), st.dim(&path.display().to_string()));
        }
    }
    Ok(())
}

pub fn print_review(state_dir: &Path, clear: bool, json_out: bool) -> Result<()> {
    let (path, entries) = load_audit_entries(state_dir)?;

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
        println!(
            "Tip: run `agent-taint review -i` to approve interactively, or `agent-taint review --clear` after updating allowlists."
        );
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
                cwd: Some("/tmp/repo-a".into()),
                detail: Some("gh pr view 123".into()),
                skill: Some("pr-review".into()),
                harness: None,
                fleet_managed: None,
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
                cwd: Some("/tmp/repo-a".into()),
                detail: Some("cargo publish".into()),
                skill: Some("pr-review".into()),
                harness: None,
                fleet_managed: None,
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
                cwd: None,
                detail: None,
                skill: None,
                harness: None,
                fleet_managed: None,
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
                cwd: Some("/tmp/repo-b".into()),
                detail: Some("wget http://198.51.100.10/status".into()),
                skill: Some("pr-review".into()),
                harness: None,
                fleet_managed: None,
            },
        ];

        let summary = format_review(Path::new("/tmp/audit.jsonl"), &entries);
        assert!(summary.contains("Other taint sources (non-MCP):"));
        assert!(summary.contains("Bash — shell command retrieves external git/GitHub content (1x)"));
        assert!(summary.contains("e.g. [/tmp/repo-a] gh pr view 123"));
        assert!(summary.contains(
            "198.51.100.10 (1x) [/tmp/repo-b]  ->  agent-taint allow-host add 198.51.100.10"
        ));
        assert!(!summary.contains("allow-host add ${levels"));
        assert!(summary.contains(
            "Bash (deny) — outbound publish/API command blocked in tainted session (1x)"
        ));
        assert!(summary.contains("e.g. [/tmp/repo-a] cargo publish"));
        assert!(summary.contains("Skill activity (observed):"));
        assert!(summary.contains("pr-review (3x)"));
        assert!(summary.contains("hosts: 198.51.100.10"));
    }

    #[test]
    fn summarize_invocation_detail_redacts_secrets_and_collapses_newlines() {
        let d = summarize_invocation_detail(&serde_json::json!({
            "command": "curl -H 'Authorization: Bearer topsecret123'\n  https://api.example.com?token=abc123 ghp_deadbeef"
        }))
        .unwrap();
        assert!(!d.contains("topsecret123"));
        assert!(!d.contains("abc123"));
        assert!(!d.contains("ghp_deadbeef"));
        assert!(d.contains("Bearer <REDACTED>"));
        assert!(d.contains("<REDACTED>"));
        assert!(!d.contains('\n'));
    }

    #[test]
    fn startup_nudge_surfaces_frequent_unapproved_items_and_skips_allowed() {
        let mut entries = Vec::new();
        for i in 0..3 {
            entries.push(AuditEntry {
                timestamp_unix: i,
                session_id: "s1".into(),
                phase: "post".into(),
                tool: "mcp__grafana__query".into(),
                action: "taint".into(),
                audit_only: false,
                mcp_server: Some("grafana".into()),
                target_host: None,
                reason: "MCP tool".into(),
                cwd: Some("/tmp/proj".into()),
                detail: None,
                skill: None,
                harness: None,
                fleet_managed: None,
            });
        }
        let mut pol = Policy::default();
        let nudge = format_startup_nudge(Path::new("/tmp/a.jsonl"), &entries, &pol, Some("/tmp/proj"))
            .expect("should nudge for 3x grafana");
        assert!(nudge.contains("mcp:grafana (3x)"));
        assert!(nudge.contains("agent-taint review -i"));

        pol.trusted_mcp_prefixes.push("grafana".into());
        assert!(
            format_startup_nudge(Path::new("/tmp/a.jsonl"), &entries, &pol, Some("/tmp/proj"))
                .is_none()
        );
    }

    #[test]
    fn summarize_review_extracts_asked_and_strict_shell_commands() {
        let entries = vec![
            AuditEntry {
                timestamp_unix: 1,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: command `ansible-playbook` requires confirmation in tainted session".into(),
                cwd: Some("/tmp/ansible".into()),
                detail: Some("ansible-playbook -i inventory site.yml".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 2,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint (strict): shell command not in allow_commands requires confirmation".into(),
                cwd: Some("/tmp/repo".into()),
                detail: Some("FOO=1 /usr/bin/jq .foo bar.json".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
        ];
        let summary = summarize_review(Path::new("/tmp/a.jsonl"), &entries);
        assert_eq!(summary.asked_commands.len(), 1);
        assert_eq!(summary.asked_commands[0].value, "ansible-playbook");
        assert_eq!(summary.strict_shell_commands.len(), 1);
        assert_eq!(summary.strict_shell_commands[0].value, "jq");
        assert!(summary.other_blocks.is_empty());

        let formatted = format_review(Path::new("/tmp/a.jsonl"), &entries);
        assert!(formatted.contains("Asked commands (`ask_commands` prompts):"));
        assert!(formatted.contains("ansible-playbook (1x)"));
        assert!(formatted.contains("Strict-shell unallowed commands:"));
        assert!(formatted.contains("agent-taint allow-cmd add \"jq\""));
    }

    #[test]
    fn interactive_review_scopes_to_observed_projects_not_caller_cwd() {
        let mut pol = Policy::default();
        // Observed in /home/u/acmeorg/infra while caller runs `review -i` from /home/u/fieldapp
        let missing = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Host,
            "api.gateway.ethswarm.org",
            &["/home/u/acmeorg/infra".to_string()],
            Some("/home/u/fieldapp"),
        );
        assert_eq!(missing, Some(vec!["/home/u/acmeorg/infra".to_string()]));

        // Once allowed in /home/u/acmeorg/infra, it must not be re-prompted from /home/u/fieldapp
        pol.repo_profiles
            .entry("/home/u/acmeorg/infra".to_string())
            .or_default()
            .allowed_hosts
            .push("api.gateway.ethswarm.org".to_string());
        assert_eq!(
            unconfigured_projects_for_item(
                &pol,
                ReviewKind::Host,
                "api.gateway.ethswarm.org",
                &["/home/u/acmeorg/infra".to_string()],
                Some("/home/u/fieldapp"),
            ),
            None
        );

        // Multi-project item keeps only projects where it is still unconfigured
        let multi = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Host,
            "api.gateway.ethswarm.org",
            &[
                "/home/u/acmeorg/infra".to_string(),
                "/home/u/other".to_string(),
            ],
            Some("/home/u/fieldapp"),
        );
        assert_eq!(multi, Some(vec!["/home/u/other".to_string()]));

        // Legacy audit entry without recorded cwd falls back to caller's cwd
        let fallback = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Host,
            "api.example.com",
            &[],
            Some("/home/u/fieldapp"),
        );
        assert_eq!(fallback, Some(vec!["/home/u/fieldapp".to_string()]));
    }

    #[test]
    fn append_audit_opens_with_0600_mode() {
        use std::os::unix::fs::MetadataExt;
        let base = std::env::temp_dir().join(format!("agent-taint-audit-perm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("sessions");
        record_taint(
            &state_dir,
            "s1",
            "WebFetch",
            None,
            "external fetch",
            false,
            None,
            None,
            None,
            Some("claude".into()),
            None,
        );
        let log_path = audit_log_path(&state_dir);
        assert_eq!(fs::metadata(&log_path).unwrap().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&base);
    }
}
