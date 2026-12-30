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
    Policy, extract_url_allow_suggestion, is_bogus_review_host, is_invalid_repo_profile_root,
    is_valid_host_or_url_prefix, is_valid_learnable_command_prefix, load_policy,
    sanitize_polluted_policy, update_policy,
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

    let unwrapped = crate::policy::unwrap_supervised_command(raw);
    let effective_raw = unwrapped.as_deref().unwrap_or(raw);
    let collapsed = effective_raw.split_whitespace().collect::<Vec<_>>().join(" ");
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
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return format!("~{rest}");
    }
    path.to_string()
}

fn expand_tilde_repo_key(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/")
        && let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return format!("{}/{rest}", home.trim_end_matches('/'));
    }
    path.to_string()
}

fn collapse_project_cwd(raw_cwd: &str) -> String {
    let trimmed = raw_cwd.trim().trim_end_matches('/');
    if trimmed.is_empty() || is_invalid_repo_profile_root(trimmed) {
        return String::new();
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let home_clean = home.trim_end_matches('/');
    let p = Path::new(trimmed);
    if p.is_absolute() && p.exists() {
        let mut cur: Option<&Path> = Some(p);
        while let Some(dir) = cur {
            let ds = dir.to_string_lossy();
            if dir.parent().is_none()
                || (!home_clean.is_empty() && ds == home_clean)
                || is_invalid_repo_profile_root(&ds)
                || matches!(ds.as_ref(), "/tmp" | "/var" | "/home" | "/Users" | "/root")
            {
                break;
            }
            if dir.join(".git").exists()
                || dir.join(".claude").exists()
                || dir.join(".agents").exists()
                || dir.join("CLAUDE.md").exists()
                || dir.join("AGENTS.md").exists()
            {
                return shorten_home(&ds);
            }
            cur = dir.parent();
        }
    }
    if is_invalid_repo_profile_root(trimmed) {
        String::new()
    } else {
        shorten_home(trimmed)
    }
}

fn dedup_ancestor_projects(projects: BTreeSet<String>) -> Vec<String> {
    let all: Vec<String> = projects.into_iter().collect();
    all.iter()
        .filter(|cand| {
            !all.iter().any(|other| {
                other.len() < cand.len()
                    && cand
                        .strip_prefix(other.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
        })
        .cloned()
        .collect()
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

fn has_matching_outer_parens(s: &str) -> bool {
    if !(s.starts_with('(') && s.ends_with(')') && s.len() >= 2) {
        return false;
    }
    let mut depth = 0i32;
    let mut in_backticks = false;
    for (idx, ch) in s.char_indices() {
        if ch == '`' {
            in_backticks = !in_backticks;
            continue;
        }
        if in_backticks {
            continue;
        }
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 && idx + ch.len_utf8() < s.len() {
                return false;
            }
            if depth < 0 {
                return false;
            }
        }
    }
    depth == 0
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
        " (guard mode",
        " (confirm mode",
        " (enforce mode",
        " (audit mode",
    ] {
        if let Some(idx) = s.find(marker) {
            s = &s[..idx];
        }
    }
    s = s.trim();
    while has_matching_outer_parens(s) {
        s = s[1..s.len() - 1].trim();
    }
    if s.starts_with("shell write to persistence path `") && s.ends_with('`') {
        return "shell write to persistence path".to_string();
    }
    s.to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct CountItem {
    pub value: String,
    pub count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unconfigured_projects: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub configured: bool,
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
pub struct RememberableItem {
    pub spec: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub write: bool,
    pub count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    pub command: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub configured: bool,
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rememberable: Vec<RememberableItem>,
}

fn rememberable_items(entries: &[AuditEntry]) -> Vec<RememberableItem> {
    let mut agg: BTreeMap<(String, String, bool), (usize, BTreeSet<String>)> = BTreeMap::new();
    for e in entries {
        if e.action != "deny" || e.audit_only {
            continue;
        }
        let Some(key) = crate::grants::suggestion_for_block(
            e.harness.as_deref(),
            e.target_host.as_deref(),
            &e.reason,
            e.detail.as_deref(),
        ) else {
            continue;
        };
        let slot = agg.entry(key).or_default();
        slot.0 += 1;
        if let Some(cwd) = e.cwd.as_deref().filter(|c| !c.trim().is_empty()) {
            slot.1.insert(shorten_home(&collapse_project_cwd(cwd)));
        }
    }
    let mut merged: BTreeMap<(String, String, bool), (usize, BTreeSet<String>)> = BTreeMap::new();
    type Agg = ((String, String, bool), (usize, BTreeSet<String>));
    let mut paths: Vec<Agg> = Vec::new();
    for (k, v) in agg {
        if k.0 == "path" {
            paths.push((k, v));
        } else {
            merged.insert(k, v);
        }
    }
    paths.sort_by(|a, b| a.0.1.cmp(&b.0.1));
    let mut groups: Vec<(String, bool, usize, BTreeSet<String>)> = Vec::new();
    for ((_, target, write), (count, projects)) in paths {
        if let Some(last) = groups.last_mut() {
            let lcp: String = last
                .0
                .chars()
                .zip(target.chars())
                .take_while(|(a, b)| a == b)
                .map(|(a, _)| a)
                .collect();
            let cut = lcp.rfind(['-', '_']).map(|i| &lcp[..=i]).unwrap_or("");
            if !cut.is_empty() && crate::grants::validate("path", cut).is_ok() {
                last.0 = cut.to_string();
                last.1 |= write;
                last.2 += count;
                last.3.extend(projects);
                continue;
            }
        }
        groups.push((target, write, count, projects));
    }
    for (target, write, count, projects) in groups {
        merged.insert(("path".to_string(), target, write), (count, projects));
    }
    let mut items: Vec<RememberableItem> = merged
        .into_iter()
        .map(|((kind, target, write), (count, projects))| {
            let projects: Vec<String> = projects.into_iter().collect();
            let w = if write { " --write" } else { "" };
            let spec = format!("{kind}:{target}");
            let command = match projects.as_slice() {
                [one] => format!("cd {} && agent-taint allow {spec}{w}", shell_project_arg(one)),
                _ => format!("agent-taint allow {spec}{w} --global"),
            };
            RememberableItem {
                spec,
                write,
                count,
                projects,
                command,
                configured: false,
            }
        })
        .collect();
    items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.spec.cmp(&b.spec)));
    items
}

fn format_example(cwd: Option<&str>, detail: Option<&str>) -> Option<String> {
    let proj = cwd
        .filter(|s| !s.trim().is_empty())
        .map(collapse_project_cwd)
        .filter(|s| !s.is_empty());
    let det = detail.map(str::trim).filter(|s| !s.is_empty());
    let raw = match (proj, det) {
        (Some(c), Some(d)) => format!("[{c}] {d}"),
        (None, Some(d)) => d.to_string(),
        (Some(c), None) => format!("[{c}]"),
        (None, None) => return None,
    };
    Some(truncate_chars(&raw, 108))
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

fn extract_strict_shell_command(
    tool: &str,
    reason: &str,
    detail: Option<&str>,
) -> Option<String> {
    if !reason.contains("shell command not in allow_commands") {
        return None;
    }
    if !tool.is_empty()
        && !matches!(
            tool.to_ascii_lowercase().as_str(),
            "bash" | "sh" | "run_command" | "run_terminal_cmd" | "execute_command" | "shell"
        )
    {
        return None;
    }
    let cmdline = detail?.trim();
    if cmdline.starts_with('#') {
        return None;
    }
    for tok in cmdline.split_whitespace() {
        if matches!(tok, "&&" | "||" | ";" | "|") {
            break;
        }
        if tok.contains('=') && !tok.starts_with('-') {
            continue;
        }
        if tok.contains('…') {
            return None;
        }
        let clean = tok.trim_matches(|c| matches!(c, '\'' | '"' | '(' | ')'));
        if clean.is_empty() || clean.starts_with('$') || clean.starts_with('-') {
            return None;
        }
        let base = clean.rsplit('/').next().unwrap_or(clean);
        if base.is_empty() || !is_valid_learnable_command_prefix(base) {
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
                && !is_bogus_review_host(host)
            {
                slot.hosts.insert(host.clone());
            }
        }
        let short_cwd = e
            .cwd
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(collapse_project_cwd)
            .filter(|s| !s.is_empty());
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
            .filter(|h| is_valid_host_or_url_prefix(h) && !is_bogus_review_host(h))
            .map(String::from)
            .or_else(|| {
                if e.phase == "pre" {
                    extract_web_tool_host_fallback(&e.reason, e.detail.as_deref())
                        .filter(|h| !is_bogus_review_host(h))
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
            } else if let Some(cmd) =
                extract_strict_shell_command(&e.tool, &e.reason, e.detail.as_deref())
            {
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

    let to_sorted_counts = |map: BTreeMap<String, (usize, BTreeSet<String>)>| -> Vec<CountItem> {
        let mut items: Vec<CountItem> = map
            .into_iter()
            .map(|(value, (count, projects))| CountItem {
                value,
                count,
                projects: dedup_ancestor_projects(projects),
                unconfigured_projects: Vec::new(),
                configured: false,
            })
            .collect();
        items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
        items
    };

    let mut other_taint_items: Vec<TaintSourceItem> = other_taints
        .into_iter()
        .map(|((tool, reason), (count, examples))| TaintSourceItem {
            tool,
            reason,
            count,
            examples,
        })
        .collect();
    other_taint_items.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.tool.cmp(&b.tool))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    let mut other_block_items: Vec<BlockItem> = other_blocks
        .into_iter()
        .map(|((tool, action, reason), (count, examples))| BlockItem {
            tool,
            action,
            reason,
            count,
            examples,
        })
        .collect();
    other_block_items.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.action.cmp(&a.action))
            .then_with(|| a.reason.cmp(&b.reason))
            .then_with(|| a.tool.cmp(&b.tool))
    });

    let mut skill_items: Vec<SkillActivityItem> = skill_map
        .into_iter()
        .map(|(skill, agg)| SkillActivityItem {
            skill,
            events: agg.events,
            taints: agg.taints,
            blocks: agg.blocks,
            tools: agg.tools.into_iter().collect(),
            hosts: agg.hosts.into_iter().collect(),
        })
        .collect();
    skill_items.sort_by(|a, b| b.events.cmp(&a.events).then_with(|| a.skill.cmp(&b.skill)));

    ReviewSummary {
        audit_log: path.display().to_string(),
        total_events: entries.len(),
        mcp_servers: to_sorted_counts(mcp_counts),
        other_taints: other_taint_items,
        blocked_hosts: to_sorted_counts(host_counts),
        blocked_gh_api_prefixes: to_sorted_counts(gh_api_counts),
        asked_commands: to_sorted_counts(asked_cmd_counts),
        strict_shell_commands: to_sorted_counts(strict_cmd_counts),
        other_blocks: other_block_items,
        skill_activity: skill_items,
        rememberable: rememberable_items(entries),
    }
}

pub fn summarize_review_with_policy(
    path: &Path,
    entries: &[AuditEntry],
    policy: Option<&Policy>,
    default_project: Option<&str>,
) -> ReviewSummary {
    let mut summary = summarize_review(path, entries);
    let Some(pol) = policy else {
        return summary;
    };
    let annotate = |items: &mut [CountItem], kind: ReviewKind| {
        for item in items {
            match unconfigured_projects_for_item(
                pol,
                kind,
                &item.value,
                &item.projects,
                default_project,
            ) {
                None => {
                    item.configured = true;
                    item.unconfigured_projects.clear();
                }
                Some(missing) => {
                    item.configured = false;
                    item.unconfigured_projects =
                        missing.into_iter().map(|p| shorten_home(&p)).collect();
                }
            }
        }
    };
    annotate(&mut summary.mcp_servers, ReviewKind::Mcp);
    annotate(&mut summary.blocked_hosts, ReviewKind::Host);
    annotate(&mut summary.blocked_gh_api_prefixes, ReviewKind::GhApi);
    annotate(&mut summary.asked_commands, ReviewKind::AskedCmd);
    annotate(&mut summary.strict_shell_commands, ReviewKind::StrictCmd);
    for item in &mut summary.rememberable {
        if let Some((kind, target)) = item.spec.split_once(':') {
            item.configured = crate::grants::is_granted(&pol.grants, kind, target, item.write);
        }
    }
    summary
}

fn shell_project_arg(proj: &str) -> String {
    if proj
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '~' | '/' | '.' | '_' | '-' | '+' | ':'))
    {
        proj.to_string()
    } else {
        format!("\"{}\"", proj.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

fn format_scoped_suggestion(base_cmd: &str, item: &CountItem) -> String {
    let targets = if !item.unconfigured_projects.is_empty() {
        &item.unconfigured_projects
    } else {
        &item.projects
    };
    if targets.len() == 1 {
        format!("{base_cmd} --project {}", shell_project_arg(&targets[0]))
    } else {
        format!("{base_cmd} --global")
    }
}

fn format_projects_tag(projects: &[String]) -> String {
    if projects.is_empty() {
        String::new()
    } else {
        format!(" [{}]", projects.join(", "))
    }
}

#[cfg(test)]
pub fn format_review(path: &Path, entries: &[AuditEntry]) -> String {
    format_review_with_style(path, entries, None, None, crate::ui::Style::plain())
}

fn format_review_with_style(
    path: &Path,
    entries: &[AuditEntry],
    policy: Option<&Policy>,
    default_project: Option<&str>,
    st: crate::ui::Style,
) -> String {
    let summary = summarize_review_with_policy(path, entries, policy, default_project);
    let mut taint_total = 0usize;
    let mut ask_total = 0usize;
    let mut deny_total = 0usize;
    for e in entries {
        if e.phase == "post" || e.action == "taint" {
            taint_total += 1;
        } else if e.action == "ask" {
            ask_total += 1;
        } else if e.action == "deny" {
            deny_total += 1;
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "{}", st.section("Audit Review"));
    let _ = writeln!(
        out,
        "  {}   {}",
        st.dim("Log:   "),
        st.bold(&summary.audit_log)
    );
    let _ = writeln!(
        out,
        "  {}   {} total · {} · {} · {}\n",
        st.dim("Events:"),
        st.bold(&summary.total_events.to_string()),
        st.cyan(&format!("{taint_total} taint")),
        st.yellow(&format!("{ask_total} ask")),
        if deny_total > 0 {
            st.red(&format!("{deny_total} deny"))
        } else {
            st.dim("0 deny")
        }
    );

    let has_candidates = !summary.mcp_servers.is_empty()
        || !summary.blocked_hosts.is_empty()
        || !summary.blocked_gh_api_prefixes.is_empty()
        || !summary.asked_commands.is_empty()
        || !summary.strict_shell_commands.is_empty();

    if has_candidates {
        let _ = writeln!(out, "{}", st.section("Allowlist Candidates"));
        let write_candidate_group =
            |out: &mut String,
             heading: &str,
             items: &[CountItem],
             suggest_cmd: &dyn Fn(&CountItem) -> String| {
                if items.is_empty() {
                    return;
                }
                let _ = writeln!(
                    out,
                    "  {} {}",
                    st.bold(heading),
                    st.dim(&format!("({}):", items.len()))
                );
                let val_w = items
                    .iter()
                    .map(|i| i.value.chars().count())
                    .max()
                    .unwrap_or(0)
                    .min(40);
                let proj_strings: Vec<String> = items
                    .iter()
                    .map(|i| {
                        if i.projects.is_empty() {
                            String::new()
                        } else {
                            format!("[{}]", i.projects.join(", "))
                        }
                    })
                    .collect();
                let proj_w = proj_strings
                    .iter()
                    .map(|p| p.chars().count())
                    .max()
                    .unwrap_or(0)
                    .min(38);

                for (item, proj_str) in items.iter().zip(proj_strings.iter()) {
                    let count_col = st.yellow(&format!("{:>4}", format!("{}x", item.count)));
                    let val_pad = format!("{:<width$}", item.value, width = val_w);
                    let val_col = st.cyan(&val_pad);
                    let proj_col = if proj_w == 0 {
                        String::new()
                    } else {
                        format!(
                            "  {}",
                            st.dim(&format!("{:<width$}", proj_str, width = proj_w))
                        )
                    };
                    let hint = if item.configured {
                        st.green("[configured]")
                    } else {
                        format!("{}  {}", st.dim("->"), st.dim(&suggest_cmd(item)))
                    };
                    let _ = writeln!(out, "    {count_col}  {val_col}{proj_col}  {hint}");
                }
                out.push('\n');
            };

        write_candidate_group(
            &mut out,
            "MCP servers that tainted sessions",
            &summary.mcp_servers,
            &|item| format_scoped_suggestion(&format!("agent-taint trusted-mcp add {}", item.value), item),
        );
        write_candidate_group(
            &mut out,
            "Blocked destination hosts",
            &summary.blocked_hosts,
            &|item| format_scoped_suggestion(&format!("agent-taint allow-host add {}", item.value), item),
        );
        write_candidate_group(
            &mut out,
            "Blocked read-only `gh api` prefixes",
            &summary.blocked_gh_api_prefixes,
            &|item| format_scoped_suggestion(&format!("agent-taint allow-gh-api add {}", item.value), item),
        );
        write_candidate_group(
            &mut out,
            "Asked commands (`ask_commands` prompts)",
            &summary.asked_commands,
            &|_| "agent-taint review -i".to_string(),
        );
        write_candidate_group(
            &mut out,
            "Strict-shell unallowed commands",
            &summary.strict_shell_commands,
            &|item| format_scoped_suggestion(&format!("agent-taint allow-cmd add \"{}\"", item.value), item),
        );
    }

    if !summary.other_blocks.is_empty() {
        #[derive(Default)]
        struct GroupedBlock {
            count: usize,
            tools: BTreeSet<String>,
            examples: Vec<String>,
        }
        let mut grouped: BTreeMap<(String, String), GroupedBlock> = BTreeMap::new();
        for item in &summary.other_blocks {
            let reason = if item.reason.is_empty() {
                "(unspecified)".to_string()
            } else {
                item.reason.clone()
            };
            let slot = grouped
                .entry((item.action.clone(), reason))
                .or_default();
            slot.count += item.count;
            if !item.tool.is_empty() {
                slot.tools.insert(item.tool.clone());
            }
            for ex in &item.examples {
                push_unique_capped(&mut slot.examples, Some(ex.clone()), 2);
            }
        }
        let mut rows: Vec<((String, String), GroupedBlock)> = grouped.into_iter().collect();
        rows.sort_by(|a, b| {
            b.1.count
                .cmp(&a.1.count)
                .then_with(|| b.0.0.cmp(&a.0.0))
                .then_with(|| a.0.1.cmp(&b.0.1))
        });

        let _ = writeln!(out, "{}", st.section("Policy & Guard Blocks"));
        for ((action, reason), grp) in rows {
            let badge = match action.as_str() {
                "deny" => st.red_bold("[DENY]"),
                "ask" => st.yellow("[ASK ]"),
                other => st.dim(&format!("[{:<4}]", other.to_ascii_uppercase())),
            };
            let count_col = st.yellow(&format!("{:>4}", format!("{}x", grp.count)));
            let tools_vec: Vec<&str> = grp.tools.iter().map(String::as_str).collect();
            let tools_tag = if tools_vec.is_empty() {
                String::new()
            } else {
                format!("  {}", st.dim(&format!("({})", tools_vec.join(", "))))
            };
            let _ = writeln!(out, "  {badge} {count_col}  {}{tools_tag}", st.bold(&reason));
            for ex in &grp.examples {
                let _ = writeln!(out, "               {}", st.dim(&format!("e.g. {ex}")));
            }
        }
        out.push('\n');
    }

    let pending: Vec<&RememberableItem> =
        summary.rememberable.iter().filter(|r| !r.configured).collect();
    if !pending.is_empty() {
        let _ = writeln!(out, "{}", st.section("Allow Forever (clean sessions only)"));
        let _ = writeln!(
            out,
            "  {}",
            st.dim("Rememberable sandbox blocks. Run these yourself; agents can't add grants.")
        );
        for r in pending {
            let count_col = st.yellow(&format!("{:>4}", format!("{}x", r.count)));
            let _ = writeln!(out, "  {count_col}  {}", st.bold(&r.command));
        }
        out.push('\n');
    }

    if !summary.other_taints.is_empty() {
        let _ = writeln!(out, "{}", st.section("Other Taint Sources (Non-MCP)"));
        for item in &summary.other_taints {
            let count_col = st.cyan(&format!("{:>4}", format!("{}x", item.count)));
            let _ = writeln!(
                out,
                "  {count_col}  {} — {}",
                st.bold(&item.tool),
                item.reason
            );
            for ex in item.examples.iter().take(2) {
                let _ = writeln!(out, "        {}", st.dim(&format!("e.g. {ex}")));
            }
        }
        out.push('\n');
    }

    if !summary.skill_activity.is_empty() {
        let _ = writeln!(out, "{}", st.section("Skill Activity"));
        let name_w = summary
            .skill_activity
            .iter()
            .map(|s| s.skill.chars().count())
            .max()
            .unwrap_or(0)
            .min(28);
        for item in &summary.skill_activity {
            let count_col = st.yellow(&format!("{:>4}", format!("{}x", item.events)));
            let name_col = st.bold(&format!("{:<width$}", item.skill, width = name_w));
            let mut details = vec![format!("{} taint(s), {} block(s)", item.taints, item.blocks)];
            if !item.tools.is_empty() {
                details.push(format!("tools: {}", item.tools.join(", ")));
            }
            if !item.hosts.is_empty() {
                details.push(format!("hosts: {}", item.hosts.join(", ")));
            }
            let _ = writeln!(
                out,
                "  {count_col}  {name_col}  {}",
                st.dim(&details.join("; "))
            );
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
    if policy_path.exists() {
        let scrubbed = update_policy(policy_path, |p| {
            let n = sanitize_polluted_policy(p);
            Ok((n > 0, n))
        })
        .unwrap_or(0);
        if scrubbed > 0 {
            let st = crate::ui::Style::stdout();
            println!(
                "{} Cleaned {scrubbed} invalid/legacy review entry(ies) from {}\n",
                st.ok(),
                st.dim(&policy_path.display().to_string())
            );
        }
    }
    let (path, entries) = load_audit_entries(state_dir)?;
    if entries.is_empty() {
        println!("No audit events recorded yet ({}).", path.display());
        return Ok(());
    }
    let pol = load_policy(policy_path)?;
    let default_project = default_project.filter(|p| !is_invalid_repo_profile_root(p));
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
    let any_strict_shell = pol.effective_strict_shell()
        || pol
            .repo_profiles
            .values()
            .any(|rp| rp.strict_shell == Some(true));
    if any_strict_shell {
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
                    let key = expand_tilde_repo_key(repo);
                    let prof = pol.repo_profiles.entry(key).or_default();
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
                    let key = expand_tilde_repo_key(repo);
                    let prof = pol.repo_profiles.entry(key).or_default();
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
        for attempt in 0..2 {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let ans = line.trim().to_ascii_lowercase();
            if matches!(ans.as_str(), "y" | "yes") {
                fs::remove_file(&path)?;
                println!("{} Cleared {}", st.ok(), st.dim(&path.display().to_string()));
                break;
            } else if ans.is_empty() || matches!(ans.as_str(), "n" | "no") {
                break;
            } else if attempt == 0 {
                print!("  Please enter y or n [N]: ");
                io::stdout().flush()?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct SuggestedSkillManifest {
    pub target: String,
    pub scope: String,
    pub events: usize,
    pub permissions: crate::gate_grants::DeclaredPermissions,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    pub yaml: String,
}

fn is_high_impact_or_destructive_tool_prefix(cmd: &str) -> bool {
    let lower = cmd.trim().to_ascii_lowercase();
    let def = Policy::default();
    def.deny_commands
        .iter()
        .chain(def.ask_commands.iter())
        .any(|pat| {
            let pl = pat.to_ascii_lowercase();
            lower == pl || lower.starts_with(&format!("{pl} "))
        })
        || matches!(
            lower.split_whitespace().next().unwrap_or(""),
            "rm" | "mv" | "chmod" | "chown" | "dd" | "shred" | "truncate" | "kill" | "pkill"
        )
}

fn extract_manifest_tool_candidate(reason: &str, detail: Option<&str>) -> Option<String> {
    if !reason.contains("shell command not in allow_commands") {
        return None;
    }
    let cmdline = detail?.trim();
    let mut words: Vec<String> = Vec::new();
    for tok in cmdline.split_whitespace() {
        if matches!(tok, "&&" | "||" | ";" | "|") {
            break;
        }
        if words.is_empty() && tok.contains('=') && !tok.starts_with('-') {
            continue;
        }
        let clean = tok.trim_matches(|c| matches!(c, '\'' | '"' | '(' | ')'));
        if clean.is_empty() || clean.starts_with('$') {
            if words.is_empty() {
                return None;
            }
            break;
        }
        if clean.starts_with('-') {
            if words.is_empty() {
                return None;
            }
            continue;
        }
        if words.is_empty() {
            let base = clean.rsplit('/').next().unwrap_or(clean);
            if base.is_empty() {
                return None;
            }
            words.push(base.to_string());
            if !matches!(
                base.to_ascii_lowercase().as_str(),
                "kubectl" | "docker" | "podman" | "helm" | "git" | "cargo" | "gh"
            ) {
                break;
            }
        } else {
            words.push(clean.to_string());
            break;
        }
    }
    if words.is_empty() {
        None
    } else {
        Some(words.join(" "))
    }
}

pub fn format_declared_permissions_yaml(
    perms: &crate::gate_grants::DeclaredPermissions,
    in_frontmatter: bool,
) -> String {
    let mut out = String::new();
    if in_frontmatter {
        out.push_str("permissions:\n");
        let scope_str = match perms.scope {
            crate::gate_grants::GrantScope::Skill => "skill",
            crate::gate_grants::GrantScope::Repo => "repo",
        };
        let _ = writeln!(out, "  scope: {scope_str}");
        let write_list = |buf: &mut String, key: &str, items: &[String]| {
            if !items.is_empty() {
                let _ = writeln!(buf, "  {key}:");
                for it in items {
                    let _ = writeln!(buf, "    - {it}");
                }
            }
        };
        write_list(&mut out, "tools", &perms.tools);
        write_list(&mut out, "destinations", &perms.destinations);
        write_list(&mut out, "mcps", &perms.mcps);
        write_list(&mut out, "gh_api", &perms.gh_api);
    } else {
        out.push_str("```permissions\n");
        if perms.scope == crate::gate_grants::GrantScope::Skill {
            out.push_str("scope: skill\n");
        }
        let write_list = |buf: &mut String, key: &str, items: &[String]| {
            if !items.is_empty() {
                let _ = writeln!(buf, "{key}:");
                for it in items {
                    let _ = writeln!(buf, "  - {it}");
                }
            }
        };
        write_list(&mut out, "tools", &perms.tools);
        write_list(&mut out, "destinations", &perms.destinations);
        write_list(&mut out, "mcps", &perms.mcps);
        write_list(&mut out, "gh_api", &perms.gh_api);
        out.push_str("```\n");
    }
    out
}

pub fn suggest_skill_manifests(
    entries: &[AuditEntry],
    project_filter: Option<&str>,
    skill_filter: Option<&str>,
) -> Vec<SuggestedSkillManifest> {
    #[derive(Default)]
    struct Bucket {
        events: usize,
        tools: BTreeSet<String>,
        destinations: BTreeSet<String>,
        mcps: BTreeSet<String>,
        gh_api: BTreeSet<String>,
        skipped: BTreeSet<String>,
    }

    let proj_norm = project_filter
        .map(|p| p.trim_end_matches('/').to_string())
        .filter(|p| !p.is_empty());
    let skill_norm = skill_filter
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();

    for e in entries {
        if let Some(ref pf) = proj_norm {
            let matches_proj = e.cwd.as_deref().is_some_and(|c| {
                let ct = c.trim_end_matches('/');
                ct == pf || ct.starts_with(&format!("{pf}/"))
            });
            if !matches_proj {
                continue;
            }
        }

        let bucket_key = match (&skill_norm, e.skill.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
            (Some(target_skill), Some(ev_skill)) => {
                if !ev_skill.eq_ignore_ascii_case(target_skill) {
                    continue;
                }
                target_skill.clone()
            }
            (Some(target_skill), None) => {
                // When `--skill <name>` is explicitly requested, fold matching repo traffic into `<name>`
                // so operators can bootstrap a brand-new SKILL.md from unattributed repo sessions too.
                target_skill.clone()
            }
            (None, Some(ev_skill)) => ev_skill.to_string(),
            (None, None) => "repo".to_string(),
        };

        let b = buckets.entry(bucket_key).or_default();
        b.events += 1;

        if let Some(ref srv) = e.mcp_server {
            match crate::gate_grants::validate_mcp_entry(srv) {
                Ok(v) => {
                    b.mcps.insert(v);
                }
                Err(why) => {
                    b.skipped.insert(format!("mcp `{srv}`: {why}"));
                }
            }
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
            && !matches!(
                host.to_ascii_lowercase().as_str(),
                "localhost" | "127.0.0.1" | "::1" | "[::1]"
            )
        {
            match crate::gate_grants::validate_destination_entry(&host) {
                Ok(v) => {
                    b.destinations.insert(v);
                }
                Err(why) => {
                    b.skipped.insert(format!("destination `{host}`: {why}"));
                }
            }
        }

        if e.phase == "pre" {
            if let Some(prefix) = extract_suggested_gh_api_prefix(&e.reason) {
                match crate::gate_grants::validate_gh_api_entry(&prefix) {
                    Ok(v) => {
                        b.gh_api.insert(v);
                    }
                    Err(why) => {
                        b.skipped.insert(format!("gh_api `{prefix}`: {why}"));
                    }
                }
            }
            if let Some(cmd) = extract_manifest_tool_candidate(&e.reason, e.detail.as_deref()) {
                if is_high_impact_or_destructive_tool_prefix(&cmd) {
                    b.skipped.insert(format!(
                        "tool `{cmd}`: mutating/high-impact command excluded from auto-allow manifest"
                    ));
                } else {
                    match crate::gate_grants::validate_tool_command_entry(&cmd) {
                        Ok(v) => {
                            b.tools.insert(v);
                        }
                        Err(why) => {
                            b.skipped.insert(format!("tool `{cmd}`: {why}"));
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for (target, b) in buckets {
        let is_skill = target != "repo";
        let scope_enum = if is_skill {
            crate::gate_grants::GrantScope::Skill
        } else {
            crate::gate_grants::GrantScope::Repo
        };
        let perms = crate::gate_grants::DeclaredPermissions {
            scope: scope_enum,
            tools: b.tools.into_iter().collect(),
            destinations: b.destinations.into_iter().collect(),
            mcps: b.mcps.into_iter().collect(),
            gh_api: b.gh_api.into_iter().collect(),
        };
        if perms.is_empty() && b.skipped.is_empty() {
            continue;
        }
        let yaml = format_declared_permissions_yaml(&perms, is_skill);
        out.push(SuggestedSkillManifest {
            target,
            scope: if is_skill { "skill".into() } else { "repo".into() },
            events: b.events,
            permissions: perms,
            skipped: b.skipped.into_iter().collect(),
            yaml,
        });
    }
    out.sort_by(|a, b| {
        (a.target == "repo")
            .cmp(&(b.target == "repo"))
            .then_with(|| b.events.cmp(&a.events))
            .then_with(|| a.target.cmp(&b.target))
    });
    out
}

pub fn print_skill_manifest_suggestions(
    state_dir: &Path,
    project_filter: Option<&str>,
    skill_filter: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let (path, entries) = load_audit_entries(state_dir)?;
    let suggestions = suggest_skill_manifests(&entries, project_filter, skill_filter);

    if json_out {
        println!("{}", serde_json::to_string_pretty(&suggestions)?);
        return Ok(());
    }

    if suggestions.is_empty() {
        println!(
            "No grantable skill/repo permissions observed in {}{}.",
            path.display(),
            project_filter
                .map(|p| format!(" for project `{p}`"))
                .unwrap_or_default()
        );
        return Ok(());
    }

    let st = crate::ui::Style::stdout();
    println!(
        "{}",
        st.section("Suggested agent-gate Permission Manifests")
    );
    for s in &suggestions {
        let header = if s.scope == "skill" {
            format!(
                "# Skill `{}` ({} audit event(s)) — paste into SKILL.md YAML frontmatter:",
                s.target, s.events
            )
        } else {
            format!(
                "# Repository-wide ({} audit event(s)) — paste into CLAUDE.md / AGENTS.md:",
                s.events
            )
        };
        println!("{}", st.bold(&header));
        if !s.permissions.is_empty() {
            print!("{}", s.yaml);
        } else {
            println!("  (no safe auto-grantable items)");
        }
        for sk in &s.skipped {
            println!("  {}", st.dim(&format!("# skipped: {sk}")));
        }
        println!();
    }
    println!(
        "{} apply automatically to repo files with {} and sign with {}.",
        st.bold("Next:"),
        st.cyan("agent-gate suggest-permissions --apply"),
        st.cyan("agent-gate approve")
    );
    Ok(())
}

pub fn print_review(
    state_dir: &Path,
    policy: Option<&Policy>,
    default_project: Option<&str>,
    clear: bool,
    json_out: bool,
) -> Result<()> {
    let (path, entries) = load_audit_entries(state_dir)?;

    if json_out {
        let summary = summarize_review_with_policy(&path, &entries, policy, default_project);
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

    let st = crate::ui::Style::stdout();
    print!(
        "{}",
        format_review_with_style(&path, &entries, policy, default_project, st)
    );

    if clear {
        fs::remove_file(&path)?;
        println!("{} Cleared audit log {}", st.ok(), st.dim(&path.display().to_string()));
    } else {
        println!(
            "{} run {} to approve interactively, or {} after updating allowlists.",
            st.bold("Tip:"),
            st.cyan("agent-taint review -i"),
            st.cyan("agent-taint review --clear")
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
        assert!(summary.contains("Other Taint Sources (Non-MCP)"));
        assert!(summary.contains("1x  Bash — shell command retrieves external git/GitHub content"));
        assert!(summary.contains("e.g. [/tmp/repo-a] gh pr view 123"));
        assert!(summary.contains("198.51.100.10"));
        assert!(summary.contains("[/tmp/repo-b]"));
        assert!(summary.contains("->  agent-taint allow-host add 198.51.100.10"));
        assert!(!summary.contains("allow-host add ${levels"));
        assert!(summary.contains(
            "[DENY]   1x  outbound publish/API command blocked in tainted session  (Bash)"
        ));
        assert!(summary.contains("e.g. [/tmp/repo-a] cargo publish"));
        assert!(summary.contains("Skill Activity"));
        assert!(summary.contains("3x  pr-review"));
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
        assert!(formatted.contains("Asked commands (`ask_commands` prompts) (1):"));
        assert!(formatted.contains("1x  ansible-playbook"));
        assert!(formatted.contains("Strict-shell unallowed commands (1):"));
        assert!(formatted.contains("agent-taint allow-cmd add \"jq\""));
    }

    #[test]
    fn review_cleans_guard_mode_parens_persistence_blobs_semver_hosts_and_groups_tools() {
        let entries = vec![
            AuditEntry {
                timestamp_unix: 1,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("v0.3.18".into()),
                reason: "agent-taint: BLOCKED (network egress (`git`) to untrusted host `v0.3.18` blocked in tainted session) (guard mode — disallowed action blocked; session remains untainted)".into(),
                cwd: Some("/tmp/proj".into()),
                detail: Some("git push origin v0.3.18".into()),
                skill: None,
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
                reason: "agent-taint: BLOCKED (heredoc interpreter execution blocked by policy) (guard mode — stateless policy, applies even when untainted)".into(),
                cwd: Some("/tmp/proj".into()),
                detail: Some("git commit -F - <<'EOF'".into()),
                skill: None,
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
                target_host: None,
                reason: "agent-taint: BLOCKED (shell command references sensitive credential path) (guard mode — disallowed action blocked; session remains untainted)".into(),
                cwd: Some("/tmp/proj".into()),
                detail: Some("cat ~/.aws/credentials".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 4,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "run_command".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: BLOCKED (shell command references sensitive credential path) (guard mode — stateless policy, applies even when untainted)".into(),
                cwd: Some("/tmp/proj/sub/nested".into()),
                detail: Some("cat ~/.ssh/id_ed25519".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 5,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "run_command".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: BLOCKED (shell write to persistence path `ls -la ~/taintd-cloud ~/src 2>&1 || true; cat ~/.config/systemd/user/taintd-cloud.service`) (guard mode — stateless policy, applies even when untainted)".into(),
                cwd: Some("/tmp/proj".into()),
                detail: Some("ssh buildhost \"ls -la ~/taintd-cloud\"".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 6,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: command `ansible-playbook` requires confirmation".into(),
                cwd: Some("/tmp/swarm".into()),
                detail: Some("ansible-playbook a.yml".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 7,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: command `git push` requires confirmation".into(),
                cwd: Some("/tmp/swarm".into()),
                detail: Some("git push".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 8,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: command `git push` requires confirmation".into(),
                cwd: Some("/tmp/swarm/infra/sub".into()),
                detail: Some("git push origin main".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
        ];

        let out = format_review(Path::new("/tmp/audit.jsonl"), &entries);
        assert!(!out.contains("allow-host add v0.3.18"), "semver tag must not appear as blocked host:\n{out}");
        assert!(!out.contains("guard mode"), "guard mode suffix must be stripped:\n{out}");
        assert!(!out.contains("policy) ("), "mismatched parentheses must not appear:\n{out}");
        assert!(
            out.contains("[DENY]   2x  shell command references sensitive credential path  (Bash, run_command)"),
            "expected merged credential block row:\n{out}"
        );
        assert!(
            out.contains("[DENY]   1x  shell write to persistence path  (run_command)"),
            "expected collapsed persistence write row:\n{out}"
        );
        let push_pos = out.find("2x  git push").expect("git push row");
        let ans_pos = out.find("1x  ansible-playbook").expect("ansible row");
        assert!(push_pos < ans_pos, "higher count item must sort first:\n{out}");
        assert!(!out.contains("/tmp/swarm/infra/sub"), "child path under /tmp/swarm should collapse:\n{out}");
    }

    #[test]
    fn interactive_review_scopes_to_observed_projects_not_caller_cwd() {
        let mut pol = Policy::default();
        let missing = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Host,
            "api.gateway.example.org",
            &["/home/u/acmeorg/infra".to_string()],
            Some("/home/u/fieldapp"),
        );
        assert_eq!(missing, Some(vec!["/home/u/acmeorg/infra".to_string()]));

        pol.repo_profiles
            .entry("/home/u/acmeorg/infra".to_string())
            .or_default()
            .allowed_hosts
            .push("api.gateway.example.org".to_string());
        assert_eq!(
            unconfigured_projects_for_item(
                &pol,
                ReviewKind::Host,
                "api.gateway.example.org",
                &["/home/u/acmeorg/infra".to_string()],
                Some("/home/u/fieldapp"),
            ),
            None
        );

        let multi = unconfigured_projects_for_item(
            &pol,
            ReviewKind::Host,
            "api.gateway.example.org",
            &[
                "/home/u/acmeorg/infra".to_string(),
                "/home/u/other".to_string(),
            ],
            Some("/home/u/fieldapp"),
        );
        assert_eq!(multi, Some(vec!["/home/u/other".to_string()]));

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
    fn summarize_review_with_policy_annotates_configured_and_unconfigured_projects() {
        let entries = vec![
            AuditEntry {
                timestamp_unix: 1,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("api.fieldapp.example".into()),
                reason: "blocked host".into(),
                cwd: Some("/tmp/fieldapp".into()),
                detail: Some("curl https://api.fieldapp.example".into()),
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 2,
                session_id: "s2".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("shared.example".into()),
                reason: "blocked host".into(),
                cwd: Some("/tmp/fieldapp".into()),
                detail: None,
                skill: None,
                harness: None,
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 3,
                session_id: "s3".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("shared.example".into()),
                reason: "blocked host".into(),
                cwd: Some("/tmp/swarm".into()),
                detail: None,
                skill: None,
                harness: None,
                fleet_managed: None,
            },
        ];

        let mut pol = Policy::default();
        pol.repo_profiles
            .entry("/tmp/swarm".to_string())
            .or_default()
            .allowed_hosts
            .push("shared.example".to_string());

        let summary = summarize_review_with_policy(
            Path::new("/tmp/audit.jsonl"),
            &entries,
            Some(&pol),
            Some("/tmp/unrelated"),
        );

        let shared = summary
            .blocked_hosts
            .iter()
            .find(|h| h.value == "shared.example")
            .unwrap();
        assert!(!shared.configured);
        assert_eq!(shared.projects, vec!["/tmp/fieldapp", "/tmp/swarm"]);
        assert_eq!(shared.unconfigured_projects, vec!["/tmp/fieldapp"]);

        let fieldapp_only = summary
            .blocked_hosts
            .iter()
            .find(|h| h.value == "api.fieldapp.example")
            .unwrap();
        assert!(!fieldapp_only.configured);
        assert_eq!(fieldapp_only.unconfigured_projects, vec!["/tmp/fieldapp"]);

        pol.repo_profiles
            .entry("/tmp/fieldapp".to_string())
            .or_default()
            .allowed_hosts
            .push("api.fieldapp.example".to_string());
        let summary2 = summarize_review_with_policy(
            Path::new("/tmp/audit.jsonl"),
            &entries,
            Some(&pol),
            Some("/tmp/unrelated"),
        );
        let fieldapp_done = summary2
            .blocked_hosts
            .iter()
            .find(|h| h.value == "api.fieldapp.example")
            .unwrap();
        assert!(fieldapp_done.configured);
        assert!(fieldapp_done.unconfigured_projects.is_empty());

        let text = format_review_with_style(
            Path::new("/tmp/audit.jsonl"),
            &entries,
            Some(&pol),
            Some("/tmp/unrelated"),
            crate::ui::Style::plain(),
        );
        assert!(
            text.contains("agent-taint allow-host add shared.example --project /tmp/fieldapp"),
            "expected single remaining project in suggestion:\n{text}"
        );
        assert!(
            text.contains("api.fieldapp.example") && text.contains("[configured]"),
            "expected configured badge:\n{text}"
        );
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

    #[test]
    fn suggest_skill_manifests_emits_valid_scoped_yaml_and_skips_unsafe_or_multi_tenant() {
        let entries = vec![
            AuditEntry {
                timestamp_unix: 100,
                session_id: "s1".into(),
                phase: "post".into(),
                tool: "mcp__grafana__query_prometheus".into(),
                action: "taint".into(),
                audit_only: false,
                mcp_server: Some("grafana".into()),
                target_host: None,
                reason: "MCP call".into(),
                cwd: Some("/work/bee-ops".into()),
                detail: None,
                skill: Some("bee-monitoring".into()),
                harness: Some("claude".into()),
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 101,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("prometheus.bee1.internal".into()),
                reason: "agent-taint: BLOCKED (network egress (`curl`) to untrusted host `prometheus.bee1.internal` blocked in tainted session)".into(),
                cwd: Some("/work/bee-ops/sub".into()),
                detail: Some("curl -s https://prometheus.bee1.internal/api/v1/query".into()),
                skill: Some("bee-monitoring".into()),
                harness: Some("claude".into()),
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 102,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint (strict): shell command not in allow_commands requires confirmation".into(),
                cwd: Some("/work/bee-ops".into()),
                detail: Some("kubectl get pods -n monitoring".into()),
                skill: Some("bee-monitoring".into()),
                harness: Some("claude".into()),
                fleet_managed: None,
            },
            // Unsafe/multi-tenant items that must be skipped, never blindly emitted:
            AuditEntry {
                timestamp_unix: 103,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("github.com".into()),
                reason: "blocked host".into(),
                cwd: Some("/work/bee-ops".into()),
                detail: None,
                skill: Some("bee-monitoring".into()),
                harness: Some("claude".into()),
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 104,
                session_id: "s1".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint (strict): shell command not in allow_commands requires confirmation".into(),
                cwd: Some("/work/bee-ops".into()),
                detail: Some("python3 -c 'import os'".into()),
                skill: Some("bee-monitoring".into()),
                harness: Some("claude".into()),
                fleet_managed: None,
            },
            // Repo-level `gh api` event without active skill:
            AuditEntry {
                timestamp_unix: 105,
                session_id: "s2".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "ask".into(),
                audit_only: false,
                mcp_server: None,
                target_host: None,
                reason: "agent-taint: `gh api` endpoint `orgs/acme-org/members` is not allowlisted (run `agent-taint allow-gh-api add orgs/acme-org/`)".into(),
                cwd: Some("/work/bee-ops".into()),
                detail: Some("gh api orgs/acme-org/members".into()),
                skill: None,
                harness: Some("claude".into()),
                fleet_managed: None,
            },
        ];

        let manifests = suggest_skill_manifests(&entries, Some("/work/bee-ops"), None);
        assert_eq!(manifests.len(), 2);

        let skill_m = &manifests[0];
        assert_eq!(skill_m.target, "bee-monitoring");
        assert_eq!(skill_m.scope, "skill");
        assert_eq!(skill_m.permissions.mcps, vec!["grafana"]);
        assert_eq!(
            skill_m.permissions.destinations,
            vec!["prometheus.bee1.internal"]
        );
        assert_eq!(skill_m.permissions.tools, vec!["kubectl get"]);
        assert!(skill_m.skipped.iter().any(|s| s.contains("github.com")));
        assert!(skill_m.skipped.iter().any(|s| s.contains("python3")));

        // Round-trip verify emitted frontmatter YAML with `gate_grants::parse_declared_permissions`!
        let wrapped_md = format!("---\nname: bee-monitoring\n{}---\n# Body\n", skill_m.yaml);
        let parsed = crate::gate_grants::parse_declared_permissions(&wrapped_md);
        assert!(parsed.errors.is_empty(), "{:?}", parsed.errors);
        assert_eq!(parsed.permissions, skill_m.permissions);

        let repo_m = &manifests[1];
        assert_eq!(repo_m.target, "repo");
        assert_eq!(repo_m.scope, "repo");
        assert_eq!(repo_m.permissions.gh_api, vec!["orgs/acme-org"]);
    }

    #[test]
    fn summarize_review_and_sanitizer_reject_truncated_keywords_interpreters_and_home_root() {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/tester".to_string());
        let claude_dot = format!("{}/{}", home.trim_end_matches('/'), ".claude");
        let real_proj = format!("{}/{}", home.trim_end_matches('/'), "work/service-a");

        let mk_strict = |tool: &str, cwd: &str, detail: &str| AuditEntry {
            timestamp_unix: 200,
            session_id: "s-rev".into(),
            phase: "pre".into(),
            tool: tool.into(),
            action: "ask".into(),
            audit_only: false,
            mcp_server: None,
            target_host: None,
            reason: "agent-taint (taintd): shell command not in allow_commands requires confirmation"
                .into(),
            cwd: Some(cwd.into()),
            detail: Some(detail.into()),
            skill: None,
            harness: Some("claude".into()),
            fleet_managed: None,
        };

        let entries = vec![
            mk_strict("Bash", &home, "cd /tmp && ls"),
            mk_strict("Bash", &claude_dot, "for x in 1 2; do echo $x; done"),
            mk_strict("Bash", &real_proj, "python3 -c 'print(1)'"),
            mk_strict("Bash", &real_proj, "agent-taint clear s-rev"),
            mk_strict("Bash", &real_proj, "curl -s https://example.com"),
            mk_strict("Bash", &real_proj, "ssh host1 uptime"),
            mk_strict("Bash", &real_proj, "ca…"),
            mk_strict("Bash", &real_proj, "+%H:%M:%S);"),
            mk_strict("Bash", &real_proj, "30"),
            mk_strict("Bash", &real_proj, ". ./env.sh"),
            mk_strict("Bash", &real_proj, "node.rs"),
            mk_strict("Agent", &real_proj, "Interactive walkthrough"),
            mk_strict("Bash", &home, "ldd /usr/bin/true"),
            mk_strict("Bash", &real_proj, "timeout 10 pytest"),
            AuditEntry {
                timestamp_unix: 201,
                session_id: "s-rev".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("txt".into()),
                reason: "blocked host".into(),
                cwd: Some(home.clone()),
                detail: Some("cat notes.txt".into()),
                skill: None,
                harness: Some("claude".into()),
                fleet_managed: None,
            },
            AuditEntry {
                timestamp_unix: 202,
                session_id: "s-rev".into(),
                phase: "pre".into(),
                tool: "Bash".into(),
                action: "deny".into(),
                audit_only: false,
                mcp_server: None,
                target_host: Some("metrics.acme.internal".into()),
                reason: "blocked host".into(),
                cwd: Some(home.clone()),
                detail: Some("curl -s https://metrics.acme.internal".into()),
                skill: None,
                harness: Some("claude".into()),
                fleet_managed: None,
            },
        ];

        let summary = summarize_review(Path::new("/tmp/audit.jsonl"), &entries);
        let strict_vals: Vec<&str> = summary
            .strict_shell_commands
            .iter()
            .map(|c| c.value.as_str())
            .collect();
        assert_eq!(strict_vals, vec!["ldd", "timeout"]);

        // Events executed in `$HOME` or `~/.claude` must NOT attach `~` or `~/.claude` as a project scope!
        let ldd_item = summary
            .strict_shell_commands
            .iter()
            .find(|c| c.value == "ldd")
            .unwrap();
        assert!(
            ldd_item.projects.is_empty(),
            "$HOME must never become a project scope: {:?}",
            ldd_item.projects
        );

        let host_vals: Vec<&str> = summary
            .blocked_hosts
            .iter()
            .map(|h| h.value.as_str())
            .collect();
        assert_eq!(host_vals, vec!["metrics.acme.internal"]);

        // Test `sanitize_polluted_policy` on a polluted policy structure.
        let mut pol = Policy::default();
        pol.allow_commands.extend([
            "cd".into(),
            "for".into(),
            "python3".into(),
            "agent-taint".into(),
            "curl".into(),
            "ssh".into(),
            "ca…".into(),
            "+%H:%M:%S);".into(),
            "30".into(),
            "node.rs".into(),
            "Interactive".into(),
            "ldd".into(),
            "timeout".into(),
            "remote-run.sh".into(),
        ]);
        pol.allowed_hosts.extend([
            "txt".into(),
            "portal.example.org.example.org".into(),
            "metrics.acme.internal".into(),
        ]);
        pol.repo_profiles.insert(
            home.clone(),
            crate::policy::RepoProfile {
                allow_commands: vec!["cd".into(), "sed".into()],
                ..Default::default()
            },
        );
        pol.repo_profiles.insert(
            claude_dot,
            crate::policy::RepoProfile {
                allow_commands: vec!["python3".into()],
                ..Default::default()
            },
        );
        pol.repo_profiles.insert(
            real_proj.clone(),
            crate::policy::RepoProfile {
                allow_commands: vec!["python3".into(), "remote-run.sh".into()],
                allowed_hosts: vec!["txt".into(), "api.acme.internal".into()],
                ..Default::default()
            },
        );

        let removed = sanitize_polluted_policy(&mut pol);
        assert!(removed >= 14, "expected polluted entries to be scrubbed, got {removed}");
        assert!(!pol.repo_profiles.contains_key(&home));
        assert!(pol.repo_profiles.contains_key(&real_proj));
        assert_eq!(
            pol.repo_profiles[&real_proj].allow_commands,
            vec!["remote-run.sh"]
        );
        assert_eq!(
            pol.repo_profiles[&real_proj].allowed_hosts,
            vec!["api.acme.internal"]
        );
        for bad in [
            "cd",
            "for",
            "python3",
            "agent-taint",
            "curl",
            "ssh",
            "ca…",
            "+%H:%M:%S);",
            "30",
            "node.rs",
            "Interactive",
        ] {
            assert!(
                !pol.allow_commands.iter().any(|c| c == bad),
                "`{bad}` must be scrubbed from allow_commands"
            );
        }
        assert!(pol.allow_commands.iter().any(|c| c == "ldd"));
        assert!(pol.allow_commands.iter().any(|c| c == "timeout"));
        assert!(pol.allow_commands.iter().any(|c| c == "cargo test"));
        assert!(!pol.allowed_hosts.iter().any(|h| h == "txt"));
        assert!(
            !pol.allowed_hosts
                .iter()
                .any(|h| h == "portal.example.org.example.org")
        );
        assert!(
            pol.allowed_hosts
                .iter()
                .any(|h| h == "metrics.acme.internal")
        );
    }
}
