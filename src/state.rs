use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrifectaState {
    Clean,
    SecretsOnly,
    TaintedOnly,
    FullTrifecta,
}

impl TrifectaState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::SecretsOnly => "secrets_only",
            Self::TaintedOnly => "tainted_only",
            Self::FullTrifecta => "full_trifecta",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaintEvent {
    pub timestamp_unix: u64,
    pub tool: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovedGrant {
    #[serde(default)]
    pub tool: String,
    pub rule: String,
    #[serde(default)]
    pub target: String,
    pub exp_unix: u64,
    pub nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingAskApproval {
    pub tool: String,
    /// `"host"`, `"mcp"`, `"command"`, or `"session_grant"`
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub call_key: String,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub was_clean: bool,
    pub created_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    pub session_id: String,
    pub tainted: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub watching: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub active_injection: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_injection_signal: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub user_turn_seq: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_taint_turn_seq: u64,
    pub secrets_accessed: bool,
    pub taint_events: Vec<TaintEvent>,
    pub secret_events: Vec<TaintEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_refs: Vec<TaintEvent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_grants: Vec<ApprovedGrant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_ask_approvals: Vec<PendingAskApproval>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clean_fetched_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_user_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_user_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_user_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_user_prompts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_skill: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_skills: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_type: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_zone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_seen_unix: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

const MAX_SECRET_REFS: usize = 50;

impl SessionState {
    #[cfg(test)]
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            ..Self::default()
        }
    }

    pub fn trifecta_state(&self) -> TrifectaState {
        match (self.tainted, self.secrets_accessed) {
            (false, false) => TrifectaState::Clean,
            (false, true) => TrifectaState::SecretsOnly,
            (true, false) => TrifectaState::TaintedOnly,
            (true, true) => TrifectaState::FullTrifecta,
        }
    }

    pub fn record_secret_ref(&mut self, ev: TaintEvent) {
        self.secret_refs.push(ev);
        if self.secret_refs.len() > MAX_SECRET_REFS {
            let drop = self.secret_refs.len() - MAX_SECRET_REFS;
            self.secret_refs.drain(..drop);
        }
    }

    pub fn record_clean_fetched_urls(&mut self, urls: &[String]) -> bool {
        const MAX_CLEAN_FETCHED_URLS: usize = 32;
        let mut changed = false;
        for u in urls {
            let trimmed = u.trim();
            if !trimmed.is_empty() && !self.clean_fetched_urls.iter().any(|x| x == trimmed) {
                self.clean_fetched_urls.push(trimmed.to_string());
                changed = true;
            }
        }
        if self.clean_fetched_urls.len() > MAX_CLEAN_FETCHED_URLS {
            let drop = self.clean_fetched_urls.len() - MAX_CLEAN_FETCHED_URLS;
            self.clean_fetched_urls.drain(..drop);
            changed = true;
        }
        changed
    }

    pub fn record_human_prompt(&mut self, prompt_text: &str, allow_passive_downgrade: bool) -> bool {
        const MAX_USER_ITEMS: usize = 128;
        const MAX_USER_PROMPTS: usize = 5;
        const MAX_PROMPT_CHARS: usize = 512;

        self.user_turn_seq = self.user_turn_seq.saturating_add(1);
        let trimmed = prompt_text.trim();
        if !trimmed.is_empty() {
            let excerpt: String = trimmed.chars().take(MAX_PROMPT_CHARS).collect();
            self.last_user_prompts.push(excerpt);
            if self.last_user_prompts.len() > MAX_USER_PROMPTS {
                let drop = self.last_user_prompts.len() - MAX_USER_PROMPTS;
                self.last_user_prompts.drain(..drop);
            }

            let ent = crate::provenance::extract_entities_from_text(trimmed);
            for h in ent.hosts {
                self.quarantined_hosts.retain(|q| !q.eq_ignore_ascii_case(&h));
                if !self.trusted_user_hosts.iter().any(|u| u.eq_ignore_ascii_case(&h)) {
                    self.trusted_user_hosts.push(h);
                }
            }
            if self.trusted_user_hosts.len() > MAX_USER_ITEMS {
                let drop = self.trusted_user_hosts.len() - MAX_USER_ITEMS;
                self.trusted_user_hosts.drain(..drop);
            }

            for u in ent.urls {
                self.quarantined_urls.retain(|q| q != &u);
                if !self.trusted_user_urls.iter().any(|x| x == &u) {
                    self.trusted_user_urls.push(u);
                }
            }
            if self.trusted_user_urls.len() > MAX_USER_ITEMS {
                let drop = self.trusted_user_urls.len() - MAX_USER_ITEMS;
                self.trusted_user_urls.drain(..drop);
            }

            for p in ent.paths {
                self.quarantined_paths.retain(|q| q != &p);
                if !self.trusted_user_paths.iter().any(|x| x == &p) {
                    self.trusted_user_paths.push(p);
                }
            }
            if self.trusted_user_paths.len() > MAX_USER_ITEMS {
                let drop = self.trusted_user_paths.len() - MAX_USER_ITEMS;
                self.trusted_user_paths.drain(..drop);
            }
        }

        if allow_passive_downgrade && self.tainted && !self.active_injection {
            self.tainted = false;
            self.watching = true;
        }
        true
    }

    pub fn record_untrusted_entities(
        &mut self,
        entities: &crate::provenance::ExtractedEntities,
        is_host_trusted: impl Fn(&str) -> bool,
    ) -> bool {
        const MAX_QUARANTINED: usize = 256;
        let mut changed = false;

        for h in &entities.hosts {
            if self.trusted_user_hosts.iter().any(|u| u.eq_ignore_ascii_case(h))
                || is_host_trusted(h)
            {
                continue;
            }
            if !self.quarantined_hosts.iter().any(|q| q.eq_ignore_ascii_case(h)) {
                self.quarantined_hosts.push(h.clone());
                changed = true;
            }
        }
        if self.quarantined_hosts.len() > MAX_QUARANTINED {
            let drop = self.quarantined_hosts.len() - MAX_QUARANTINED;
            self.quarantined_hosts.drain(..drop);
            changed = true;
        }

        for u in &entities.urls {
            let u_low = u.to_ascii_lowercase();
            let host_trusted = u_low
                .strip_prefix("https://")
                .or_else(|| u_low.strip_prefix("http://"))
                .and_then(|rest| rest.split(['/', '?', '#', ':']).next())
                .is_some_and(|h| {
                    self.trusted_user_hosts.iter().any(|uh| uh.eq_ignore_ascii_case(h))
                        || is_host_trusted(h)
                });
            if host_trusted || self.trusted_user_urls.iter().any(|tu| tu == u) {
                continue;
            }
            if !self.quarantined_urls.iter().any(|q| q == u) {
                self.quarantined_urls.push(u.clone());
                changed = true;
            }
        }
        if self.quarantined_urls.len() > MAX_QUARANTINED {
            let drop = self.quarantined_urls.len() - MAX_QUARANTINED;
            self.quarantined_urls.drain(..drop);
            changed = true;
        }

        for p in &entities.paths {
            if self.trusted_user_paths.iter().any(|tp| tp == p) {
                continue;
            }
            if !self.quarantined_paths.iter().any(|q| q == p) {
                self.quarantined_paths.push(p.clone());
                changed = true;
            }
        }
        if self.quarantined_paths.len() > MAX_QUARANTINED {
            let drop = self.quarantined_paths.len() - MAX_QUARANTINED;
            self.quarantined_paths.drain(..drop);
            changed = true;
        }

        changed
    }

    pub fn is_user_authorized_host(&self, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.');
        !clean.is_empty()
            && self
                .trusted_user_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(clean))
    }

    pub fn is_quarantined_host(&self, host: &str) -> bool {
        let clean = host.trim().trim_end_matches('.');
        !clean.is_empty()
            && self
                .quarantined_hosts
                .iter()
                .any(|q| q.eq_ignore_ascii_case(clean))
    }

    pub fn is_quarantined_url(&self, url: &str) -> bool {
        let t = url.trim();
        !t.is_empty() && self.quarantined_urls.iter().any(|q| q == t)
    }

    pub fn record_active_skill(&mut self, skill: &str) -> bool {
        let trimmed = skill.trim();
        if trimmed.is_empty() {
            return false;
        }
        let mut dirty = false;
        if self.active_skill.as_deref() != Some(trimmed) {
            self.active_skill = Some(trimmed.to_string());
            dirty = true;
        }
        if !self
            .active_skills
            .iter()
            .any(|s| s.eq_ignore_ascii_case(trimmed))
        {
            self.active_skills.push(trimmed.to_string());
            dirty = true;
        }
        dirty
    }

    pub fn active_skill_list(&self) -> Vec<String> {
        let mut out = self.active_skills.clone();
        if let Some(ref cur) = self.active_skill
            && !cur.trim().is_empty()
            && !out.iter().any(|s| s.eq_ignore_ascii_case(cur.trim()))
        {
            out.push(cur.trim().to_string());
        }
        out
    }

    pub fn effective_last_seen(&self, file_mtime_unix: Option<u64>) -> u64 {
        if self.last_seen_unix > 0 {
            return self.last_seen_unix;
        }
        let max_evt = self
            .taint_events
            .iter()
            .chain(self.secret_events.iter())
            .map(|e| e.timestamp_unix)
            .max()
            .unwrap_or(0);
        if max_evt > 0 {
            return max_evt;
        }
        file_mtime_unix.unwrap_or(0)
    }
    pub fn queue_pending_ask_approval(&mut self, item: PendingAskApproval, now: u64) {
        const TTL_SECS: u64 = 7200;
        const MAX_PENDING: usize = 16;
        self.pending_ask_approvals
            .retain(|p| p.created_unix.saturating_add(TTL_SECS) > now);
        self.pending_ask_approvals.retain(|p| {
            !(p.tool.eq_ignore_ascii_case(&item.tool)
                && p.kind == item.kind
                && p.target.eq_ignore_ascii_case(&item.target))
        });
        self.pending_ask_approvals.push(item);
        if self.pending_ask_approvals.len() > MAX_PENDING {
            let drop = self.pending_ask_approvals.len() - MAX_PENDING;
            self.pending_ask_approvals.drain(..drop);
        }
    }

    pub fn take_matching_pending_ask_approvals(
        &mut self,
        tool: &str,
        call_key: &str,
        now: u64,
    ) -> Vec<PendingAskApproval> {
        const TTL_SECS: u64 = 7200;
        self.pending_ask_approvals
            .retain(|p| p.created_unix.saturating_add(TTL_SECS) > now);
        let mut matched = Vec::new();
        let mut remaining = Vec::with_capacity(self.pending_ask_approvals.len());
        for p in self.pending_ask_approvals.drain(..) {
            if p.tool.eq_ignore_ascii_case(tool)
                && (p.call_key.is_empty() || p.call_key == call_key)
            {
                matched.push(p);
            } else {
                remaining.push(p);
            }
        }
        self.pending_ask_approvals = remaining;
        matched
    }

    pub fn consume_matching_grant(
        &mut self,
        tool: &str,
        reason: &str,
        target: Option<&str>,
        now: u64,
    ) -> bool {
        const MIN_RULE_LEN: usize = 6;
        const SUPERVISE_HANDOFF_TTL_SECS: u64 = 120;
        self.approved_grants.retain(|g| {
            g.exp_unix > now
                && g.consumed_unix
                    .is_none_or(|c| now.saturating_sub(c) <= SUPERVISE_HANDOFF_TTL_SECS)
        });
        let core_reason = normalize_grant_reason(reason);
        if core_reason.is_empty() || is_non_overridable_deny_reason(&core_reason) {
            return false;
        }
        if let Some(pos) = self.approved_grants.iter().position(|g| {
            if g.consumed_unix.is_some() {
                return false;
            }
            let rule = normalize_grant_reason(&g.rule);
            let grant_target = g.target.trim();
            !g.tool.is_empty()
                && g.tool.eq_ignore_ascii_case(tool)
                && rule.len() >= MIN_RULE_LEN
                && !is_generic_grant_rule(&rule)
                && (core_reason.contains(&rule) || rule.contains(&core_reason))
                && (grant_target.is_empty()
                    || grant_target == "-"
                    || target.is_some_and(|t| {
                        t.eq_ignore_ascii_case(grant_target)
                            || (g.nonce.starts_with("inline-approve-")
                                && g.nonce.ends_with("-host")
                                && crate::policy::companion_host_matches_patterns(
                                    t,
                                    &[grant_target.to_string()],
                                ))
                    }))
        }) {
            // Session-scoped inline human approvals stay active for their TTL; remote `allow_once`
            // grants are marked consumed immediately (preventing replay on a second PreToolUse)
            // while remaining visible to the `agent-taint supervise` child spawned by this call.
            if !self.approved_grants[pos]
                .nonce
                .starts_with("inline-approve-")
            {
                self.approved_grants[pos].consumed_unix = Some(now);
            }
            return true;
        }
        false
    }

    pub fn active_supervise_grants(&self, now: u64) -> Vec<ApprovedGrant> {
        const SUPERVISE_HANDOFF_TTL_SECS: u64 = 120;
        self.approved_grants
            .iter()
            .filter(|g| {
                g.exp_unix > now
                    && g.consumed_unix
                        .is_none_or(|c| now.saturating_sub(c) <= SUPERVISE_HANDOFF_TTL_SECS)
            })
            .cloned()
            .collect()
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn grant_allows_runtime_reason(grants: &[ApprovedGrant], runtime_reason: &str) -> bool {
    const MIN_RULE_LEN: usize = 6;
    let core_reason = normalize_grant_reason(runtime_reason);
    if core_reason.is_empty() || is_non_overridable_deny_reason(&core_reason) {
        return false;
    }
    grants.iter().any(|g| {
        let rule = normalize_grant_reason(&g.rule);
        rule.len() >= MIN_RULE_LEN
            && !is_generic_grant_rule(&rule)
            && (core_reason.contains(&rule) || rule.contains(&core_reason))
    })
}

pub(crate) fn normalize_grant_reason(reason: &str) -> String {
    let lower = reason.trim().to_ascii_lowercase();
    let mut s = lower.as_str();
    for prefix in [
        "agent-taint (relaxed): blocked ",
        "agent-taint (relaxed): ",
        "agent-taint (standard): blocked ",
        "agent-taint (standard): ",
        "agent-taint (taintd): blocked ",
        "agent-taint (taintd): ",
        "agent-taint (runtime): blocked ",
        "agent-taint (runtime): ",
        "agent-taint: blocked ",
        "agent-taint (confirm): ",
        "agent-taint (strict): ",
        "agent-taint (lockdown): blocked ",
        "agent-taint (lockdown): ",
        "agent-taint: ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    for marker in [
        " (session ",
        " (guard mode",
        " (working inside untrusted repo ",
        " (clear with ",
        " (blocked at runtime)",
        " — requires confirmation",
    ] {
        if let Some(idx) = s.find(marker) {
            s = &s[..idx];
        }
    }
    s = s.trim();
    if s.starts_with('(') && s.ends_with(')') && s.len() > 2 {
        s = s[1..s.len() - 1].trim();
    }
    s.to_string()
}

fn is_generic_grant_rule(rule: &str) -> bool {
    let trimmed = rule
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .trim();
    if trimmed.is_empty() {
        return true;
    }
    matches!(
        trimmed,
        "blocked"
            | "tainted"
            | "session"
            | "agent-taint"
            | "untrusted"
            | "policy"
            | "confirm"
            | "confirmation"
            | "tainted session"
            | "in tainted session"
            | "blocked in tainted session"
            | "by policy"
            | "blocked by policy"
            | "requires confirmation"
            | "untrusted repo"
            | "in untrusted repo"
    )
}

pub(crate) fn is_non_overridable_deny_reason(core_reason: &str) -> bool {
    core_reason.contains("persistence")
        || core_reason.contains("crontab")
        || core_reason.contains("self-tamper")
        || core_reason.contains("guard")
        || core_reason.contains("agent-gate")
        || core_reason.contains("clearing session taint")
        || core_reason.contains("changing agent-taint mode")
        || core_reason.contains("expanding agent-taint allowlist")
        || core_reason.contains("modifying agent-taint")
        || core_reason.contains("installing or removing agent-taint")
        || core_reason.contains("uninstalling agent-taint")
        || core_reason.contains("removing untrusted repo")
        || core_reason.contains("applying discovered allowlists")
}

pub fn normalize_inline_grant_rule(reason: &str) -> Option<String> {
    let core = normalize_grant_reason(reason);
    if core.len() < 6
        || core.chars().any(char::is_control)
        || is_generic_grant_rule(&core)
        || is_non_overridable_deny_reason(&core)
    {
        return None;
    }
    Some(core)
}

/// Extract a normalized, replay-safe `allow_once` rule substring (`6..=200` chars) from a block
/// reason if and only if the block is eligible for remote `allow_once` escalation.
/// Hard-forbidden categories (credentials, secrets, persistence, self-tampering, obfuscated shell,
/// heredocs, and mutating cloud control tools) return `None`.
pub fn extract_grantable_rule(reason: &str) -> Option<String> {
    let core = normalize_grant_reason(reason);
    if core.len() < 6
        || core.chars().any(char::is_control)
        || is_generic_grant_rule(&core)
        || is_non_overridable_deny_reason(&core)
    {
        return None;
    }
    for forbidden in [
        "credential",
        "secret",
        "reverse trifecta",
        "obfuscat",
        "heredoc",
        "base64",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".env",
        "device.key",
        "token.cred",
        "mutating fleet control plane",
        "taintd_",
    ] {
        if core.contains(forbidden) {
            return None;
        }
    }
    let truncated = match core.char_indices().nth(200) {
        Some((idx, _)) => core[..idx].trim(),
        None => core.as_str(),
    };
    if truncated.len() < 6 || is_generic_grant_rule(truncated) {
        return None;
    }
    Some(truncated.to_string())
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(unix)]
pub fn passwd_home_dir() -> Option<PathBuf> {
    // SAFETY: getuid() is always safe; getpwuid() returns a pointer to a static passwd struct
    // or NULL. We immediately copy pw_dir into an owned PathBuf before returning.
    unsafe {
        let uid = libc::getuid();
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return None;
        }
        let dir_ptr = (*pw).pw_dir;
        if dir_ptr.is_null() {
            return None;
        }
        let cstr = std::ffi::CStr::from_ptr(dir_ptr);
        let bytes = cstr.to_bytes();
        if bytes.is_empty() {
            return None;
        }
        use std::os::unix::ffi::OsStrExt;
        let p = PathBuf::from(std::ffi::OsStr::from_bytes(bytes));
        if p.is_absolute() { Some(p) } else { None }
    }
}

#[cfg(not(unix))]
pub fn passwd_home_dir() -> Option<PathBuf> {
    None
}

/// Trusted home directory: prefers OS passwd DB over `HOME` env so untrusted repo `.envrc` /
/// harness env overrides cannot redirect policy or session state to an attacker directory.
pub fn trusted_home_dir() -> Result<PathBuf> {
    if let Some(pw_home) = passwd_home_dir() {
        return Ok(pw_home);
    }
    let home = std::env::var("HOME").context("HOME is not set; pass --state-dir/--policy explicitly")?;
    let p = PathBuf::from(home);
    if !p.is_absolute() {
        anyhow::bail!("HOME is not an absolute path");
    }
    Ok(p)
}

fn canonicalize_with_nonexistent_tail(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for comp in tail.into_iter().rev() {
                canon.push(comp);
            }
            return canon;
        }
        cur = parent;
    }
    path.to_path_buf()
}

pub fn is_trusted_xdg_override(candidate: &Path, trusted_home: &Path, cwd: Option<&Path>) -> bool {
    if !candidate.is_absolute() {
        return false;
    }
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let norm_home = canonicalize_with_nonexistent_tail(trusted_home);
    let norm_cand = canonicalize_with_nonexistent_tail(candidate);

    if !norm_cand.starts_with(&norm_home) || norm_cand == norm_home {
        return false;
    }

    // Reject if the override points inside the current working directory (e.g., an untrusted repo
    // setting `XDG_CONFIG_HOME=$PWD/.evil`), ONLY when `cwd` is strictly inside `trusted_home`.
    // When a GUI IDE spawns a hook with `cwd = /` (or an ancestor/directory outside `$HOME`),
    // `norm_cwd` is not a subdirectory of `norm_home`, so valid `~/.custom-xdg` overrides remain accepted.
    if let Some(cwd_path) = cwd {
        let norm_cwd = canonicalize_with_nonexistent_tail(cwd_path);
        if norm_cwd.starts_with(&norm_home)
            && norm_cwd != norm_home
            && (norm_cand == norm_cwd || norm_cand.starts_with(&norm_cwd))
        {
            return false;
        }
    }

    #[cfg(unix)]
    {
        let uid = unsafe { libc::getuid() };
        let mut cur: Option<&Path> = Some(norm_cand.as_path());
        while let Some(p) = cur {
            if !p.starts_with(&norm_home) {
                break;
            }
            if let Ok(meta) = fs::metadata(p) {
                if meta.uid() != uid || (meta.mode() & 0o002) != 0 {
                    return false;
                }
                break;
            }
            cur = p.parent();
        }
    }

    true
}

pub fn trusted_config_base_dir(home: &Path, cwd: Option<&Path>) -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(&xdg);
        if is_trusted_xdg_override(&p, home, cwd) {
            return p;
        }
    }
    home.join(".config")
}

pub fn trusted_config_subdir(home: &Path, cwd: Option<&Path>, app: &str) -> PathBuf {
    let base = trusted_config_base_dir(home, cwd);
    let sub = base.join(app);
    if is_trusted_xdg_override(&sub, home, cwd) {
        return sub;
    }
    home.join(".config").join(app)
}

pub fn default_state_dir() -> Result<PathBuf> {
    let home = trusted_home_dir()?;
    let cwd = std::env::current_dir().ok();
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(&xdg);
        let at_dir = p.join("agent-taint");
        if is_trusted_xdg_override(&p, &home, cwd.as_deref())
            && is_trusted_xdg_override(&at_dir, &home, cwd.as_deref())
        {
            return Ok(at_dir.join("sessions"));
        }
    }
    Ok(home.join(".cache").join("agent-taint").join("sessions"))
}

pub fn sanitize_session_id(id: &str) -> String {
    let is_already_safe = !id.is_empty()
        && id.len() <= 128
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if is_already_safe {
        return id.to_string();
    }
    if id.is_empty() {
        return "default".to_string();
    }
    use sha2::{Digest, Sha256};
    let hash_hex: String = Sha256::digest(id.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect();
    let prefix: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(115)
        .collect();
    format!("{prefix}_{hash_hex}")
}

pub fn session_file_path(state_dir: &Path, session_id: &str) -> PathBuf {
    state_dir.join(format!("{}.json", sanitize_session_id(session_id)))
}

/// A session's state; a new session when it has no file. A file that exists but can't be read or parsed loads as
/// tainted: clobbering it must not lift taint.
pub fn load_session(state_dir: &Path, session_id: &str) -> SessionState {
    let path = session_file_path(state_dir, session_id);
    let fresh = SessionState {
        session_id: session_id.to_string(),
        ..Default::default()
    };
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fresh,
        Err(_) => return tainted_unreadable(fresh),
    };
    match serde_json::from_slice::<SessionState>(&bytes) {
        Ok(state) if state.session_id == session_id => state,
        Ok(_) | Err(_) => tainted_unreadable(fresh),
    }
}

fn tainted_unreadable(mut s: SessionState) -> SessionState {
    s.tainted = true;
    s.taint_events.push(TaintEvent {
        timestamp_unix: now_unix(),
        tool: "agent-taint".into(),
        reason: "session state file unreadable or corrupt".into(),
    });
    s
}

/// Exclusive lock on one session's state, held by a hook from loading the state to saving it, so two tool calls
/// running in parallel cannot overwrite each other's update (one of them marking the session tainted). Released
/// when dropped. `None` when the lock cannot be taken; the hook then runs unlocked rather than not at all.
pub fn lock_session(state_dir: &Path, session_id: &str) -> Option<fs::File> {
    fs::create_dir_all(state_dir).ok()?;
    let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
    let path = state_dir.join(format!(".{}.lock", sanitize_session_id(session_id)));
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .ok()?;
    file.lock().ok()?;
    Some(file)
}

static SESSION_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn save_session(state_dir: &Path, state: &SessionState) -> Result<()> {
    fs::create_dir_all(state_dir).with_context(|| format!("creating {}", state_dir.display()))?;
    let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));

    let path = session_file_path(state_dir, &state.session_id);
    let seq = SESSION_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = state_dir.join(format!(
        ".{}.{}.{seq}.tmp",
        sanitize_session_id(&state.session_id),
        std::process::id()
    ));
    let data = serde_json::to_vec_pretty(state)?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("opening {}", tmp.display()))?;
    f.write_all(&data)
        .with_context(|| format!("writing {}", tmp.display()))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    drop(f);
    fs::rename(&tmp, &path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn record_runtime_secret_open(state_dir: &Path, session_id: &str, path: &str) {
    let sid = session_id.trim();
    if sid.is_empty() || sid == "supervise" {
        return;
    }
    let _lock = lock_session(state_dir, sid);
    let mut state = load_session(state_dir, sid);
    state.secrets_accessed = true;
    state.secret_events.push(TaintEvent {
        timestamp_unix: now_unix(),
        tool: "Bash".into(),
        reason: format!("runtime credential open — `{path}`"),
    });
    state.last_seen_unix = now_unix();
    let _ = save_session(state_dir, &state);
}

pub fn list_sessions_with_mtime(state_dir: &Path) -> Result<Vec<(SessionState, Option<u64>)>> {
    if !state_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(state_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs());
        if let Ok(bytes) = fs::read(&path)
            && let Ok(state) = serde_json::from_slice::<SessionState>(&bytes)
        {
            out.push((state, mtime));
        }
    }
    out.sort_by(|(a, ma), (b, mb)| {
        b.effective_last_seen(*mb)
            .cmp(&a.effective_last_seen(*ma))
            .then_with(|| a.session_id.cmp(&b.session_id))
    });
    Ok(out)
}

pub fn prune_stale_sessions(state_dir: &Path, older_than_secs: u64) -> Result<usize> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let cutoff = now_unix().saturating_sub(older_than_secs);
    let mut count = 0;
    for (s, mtime) in list_sessions_with_mtime(state_dir)? {
        if s.effective_last_seen(mtime) < cutoff && clear_session(state_dir, &s.session_id)? {
            count += 1;
        }
    }
    Ok(count)
}

pub fn cwd_matches_prefix(session_cwd: &str, prefix: &str) -> bool {
    let sc = session_cwd.trim_end_matches('/');
    let p = prefix.trim_end_matches('/');
    if p.is_empty() {
        return false;
    }
    sc == p || sc.starts_with(&format!("{p}/"))
}

fn is_safe_ancestor_workspace_root(root: &str, home: Option<&str>) -> bool {
    let clean = root.trim_end_matches('/');
    if clean.is_empty() || clean.matches('/').count() < 2 {
        return false;
    }
    if let Some(h) = home
        && clean == h.trim_end_matches('/')
    {
        return false;
    }
    true
}

fn write_clear_timestamp_marker(state_dir: &Path, key: &str) {
    if fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let marker = state_dir.join(format!(".cleared-{}.ts", sanitize_session_id(key)));
    let _ = fs::write(marker, now_unix().to_string());
}

pub fn last_cleared_unix(state_dir: &Path, session_id: &str) -> u64 {
    let read_ts = |key: &str| -> u64 {
        let marker = state_dir.join(format!(".cleared-{}.ts", sanitize_session_id(key)));
        fs::read_to_string(marker)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    read_ts(session_id).max(read_ts("__all__"))
}

pub fn clear_sessions_for_cwd(state_dir: &Path, cwd: &str) -> Result<usize> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let home = trusted_home_dir()
        .ok()
        .and_then(|p| p.to_str().map(String::from));
    let mut count = 0;
    for (s, _) in list_sessions_with_mtime(state_dir)? {
        let matches_last = s.last_cwd.as_deref().is_some_and(|sc| {
            cwd_matches_prefix(sc, cwd)
                || (is_safe_ancestor_workspace_root(sc, home.as_deref())
                    && cwd_matches_prefix(cwd, sc))
        });
        let matches_ws = s.workspace_root.as_deref().is_some_and(|wr| {
            cwd_matches_prefix(wr, cwd)
                || (is_safe_ancestor_workspace_root(wr, home.as_deref())
                    && cwd_matches_prefix(cwd, wr))
        });
        if (matches_last || matches_ws) && clear_session(state_dir, &s.session_id)? {
            count += 1;
        }
    }
    Ok(count)
}

pub fn clear_session(state_dir: &Path, session_id: &str) -> Result<bool> {
    let path = session_file_path(state_dir, session_id);
    if path.exists() {
        fs::remove_file(&path)?;
        write_clear_timestamp_marker(state_dir, session_id);
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn clear_all_sessions(state_dir: &Path) -> Result<usize> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let mut count = 0;
    for entry in fs::read_dir(state_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            fs::remove_file(&path)?;
            count += 1;
        }
    }
    if count > 0 {
        write_clear_timestamp_marker(state_dir, "__all__");
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corrupt_session_file_loads_as_tainted() {
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-corrupt-state-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = session_file_path(&dir, "sess-corrupt");
        fs::write(&path, b"{not valid json!!!").unwrap();

        let loaded = load_session(&dir, "sess-corrupt");
        assert!(loaded.tainted, "corrupt session file must fail closed as tainted");
        assert!(!loaded.taint_events.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_session_id_blocks_path_traversal() {
        let clean = sanitize_session_id("../../etc/passwd");
        assert!(!clean.contains('/'));
        assert!(!clean.contains(".."));
        assert_eq!(sanitize_session_id(""), "default");
    }

    #[test]
    fn save_and_reload_session_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-roundtrip-state-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let state = SessionState {
            session_id: "sess-ok".into(),
            tainted: true,
            secrets_accessed: true,
            taint_events: vec![TaintEvent {
                timestamp_unix: 42,
                tool: "WebFetch".into(),
                reason: "external fetch".into(),
            }],
            secret_events: vec![],
            approved_grants: vec![],
            active_skill: None,
            managed_zone: false,
            ..Default::default()
        };
        save_session(&dir, &state).unwrap();
        let loaded = load_session(&dir, "sess-ok");
        assert!(loaded.tainted);
        assert!(loaded.secrets_accessed);
        assert_eq!(loaded.taint_events.len(), 1);
        assert!(clear_session(&dir, "sess-ok").unwrap());
        let after_clear = load_session(&dir, "sess-ok");
        assert!(!after_clear.tainted);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_sessions_sorts_most_recent_first_and_prunes_stale() {
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-stale-state-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let now = now_unix();
        let old = SessionState {
            session_id: "sess-old".into(),
            tainted: true,
            last_cwd: Some("/work/old".into()),
            harness: Some("claude".into()),
            last_seen_unix: now.saturating_sub(48 * 3600),
            ..Default::default()
        };
        let recent = SessionState {
            session_id: "sess-recent".into(),
            tainted: true,
            last_cwd: Some("/work/fieldapp/ansible".into()),
            harness: Some("agy".into()),
            last_seen_unix: now.saturating_sub(60),
            ..Default::default()
        };
        save_session(&dir, &old).unwrap();
        save_session(&dir, &recent).unwrap();

        let listed = list_sessions_with_mtime(&dir).unwrap();
        assert_eq!(listed[0].0.session_id, "sess-recent");
        assert_eq!(listed[1].0.session_id, "sess-old");

        let pruned = prune_stale_sessions(&dir, 24 * 3600).unwrap();
        assert_eq!(pruned, 1);
        let remaining = list_sessions_with_mtime(&dir).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0.session_id, "sess-recent");

        let cleared_here = clear_sessions_for_cwd(&dir, "/work/fieldapp").unwrap();
        assert_eq!(cleared_here, 1);
        assert!(list_sessions_with_mtime(&dir).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xdg_override_rejects_untrusted_paths_and_repo_cwd() {
        let home = Path::new("/home/alice");
        let repo = Path::new("/home/alice/untrusted-repo");

        assert!(is_trusted_xdg_override(
            Path::new("/home/alice/.config-alt"),
            home,
            Some(repo)
        ));
        assert!(!is_trusted_xdg_override(
            Path::new(".evil-config"),
            home,
            Some(repo)
        ));
        assert!(!is_trusted_xdg_override(
            Path::new("/tmp/evil-config"),
            home,
            Some(repo)
        ));
        assert!(!is_trusted_xdg_override(
            Path::new("/home/alice/untrusted-repo/.config"),
            home,
            Some(repo)
        ));
        assert!(!is_trusted_xdg_override(
            Path::new("/home/alice/../bob/.config"),
            home,
            Some(repo)
        ));
        assert!(!is_trusted_xdg_override(home, home, Some(repo)));

        for ext_cwd in [Path::new("/"), Path::new("/home"), Path::new("/tmp/external-proj")] {
            assert!(
                is_trusted_xdg_override(
                    Path::new("/home/alice/.custom-xdg/agent-taint"),
                    home,
                    Some(ext_cwd)
                ),
                "legitimate ~/.custom-xdg must be accepted when cwd is {}",
                ext_cwd.display()
            );
            assert!(
                !is_trusted_xdg_override(
                    Path::new("/tmp/evil-xdg/agent-taint"),
                    home,
                    Some(ext_cwd)
                ),
                "/tmp/evil-xdg outside $HOME must still be rejected when cwd is {}",
                ext_cwd.display()
            );
        }
    }

    #[test]
    fn mismatched_session_id_loads_as_tainted_and_file_mode_is_0600() {
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-mismatch-state-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let clean_other = SessionState {
            session_id: "sess-other".into(),
            tainted: false,
            ..Default::default()
        };
        save_session(&dir, &clean_other).unwrap();
        let saved_path = session_file_path(&dir, "sess-other");
        let mode = fs::metadata(&saved_path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600, "session file must be created with 0600 permissions");

        let target_path = session_file_path(&dir, "sess-target");
        fs::copy(&saved_path, &target_path).unwrap();
        let loaded = load_session(&dir, "sess-target");
        assert!(loaded.tainted, "mismatched session_id must fail closed as tainted");
        assert_eq!(loaded.session_id, "sess-target");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn xdg_override_checks_deepest_existing_ancestor_permissions_and_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-xdg-anc-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let real_home = base.join("real-home");
        let link_home = base.join("link-home");
        let ww_cache = real_home.join("world-writable-cache");
        fs::create_dir_all(&ww_cache).unwrap();
        std::os::unix::fs::symlink(&real_home, &link_home).unwrap();

        fs::set_permissions(&ww_cache, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_xdg_override(
            &ww_cache.join("agent-taint"),
            &link_home,
            None
        ));

        fs::set_permissions(&ww_cache, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(is_trusted_xdg_override(
            &link_home.join("world-writable-cache").join("agent-taint"),
            &link_home,
            Some(&link_home.join("repo"))
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn consume_matching_grant_rejects_boilerplate_and_non_overridable_denies() {
        let mut s = SessionState {
            session_id: "s1".into(),
            tainted: true,
            ..Default::default()
        };
        for generic in ["blocked", "tainted", "session", "agent-taint", "tainted session"] {
            s.approved_grants.push(ApprovedGrant {
                tool: "Bash".into(),
                rule: generic.into(),
                target: String::new(),
                exp_unix: 9999,
                nonce: format!("n-{generic}"),
                consumed_unix: None,
            });
        }
        let egress_reason = "agent-taint: BLOCKED (network egress (`curl`) to untrusted host `evil.example` blocked in tainted session) (session `s1` tainted via `WebFetch` [1 event(s)])";
        assert!(
            !s.consume_matching_grant("Bash", egress_reason, Some("evil.example"), 1000),
            "generic boilerplate rules must never match"
        );

        s.approved_grants.clear();
        s.approved_grants.push(ApprovedGrant {
            tool: "Write".into(),
            rule: "write to persistence".into(),
            target: String::new(),
            exp_unix: 9999,
            nonce: "n-persist".into(),
            consumed_unix: None,
        });
        assert!(!s.consume_matching_grant(
            "Write",
            "agent-taint: BLOCKED write to persistence/agent config `/home/u/.bashrc` (session `s1` tainted)",
            None,
            1000
        ));

        s.approved_grants.push(ApprovedGrant {
            tool: "Bash".into(),
            rule: "changing agent-taint mode".into(),
            target: String::new(),
            exp_unix: 9999,
            nonce: "n-tamper".into(),
            consumed_unix: None,
        });
        assert!(!s.consume_matching_grant(
            "Bash",
            "agent-taint: changing agent-taint mode requires confirmation",
            None,
            1000
        ));

        s.approved_grants.push(ApprovedGrant {
            tool: "Bash".into(),
            rule: "network egress".into(),
            target: "evil.example".into(),
            exp_unix: 9999,
            nonce: "n-legit".into(),
            consumed_unix: None,
        });
        assert!(s.consume_matching_grant(
            "Bash",
            "agent-taint: BLOCKED (network egress (`curl`) to untrusted host `evil.example` blocked by policy) (guard mode — stateless policy, applies even when untainted)",
            Some("evil.example"),
            1000
        ));
    }

    #[test]
    fn extract_grantable_rule_matches_consume_grant_and_rejects_sensitive_denies() {
        let egress_reason = "agent-taint: BLOCKED (network egress (`curl`) to untrusted host `packages.corp.internal` blocked in tainted session) (session `s1` tainted via `WebFetch` [1 event(s)])";
        let extracted = extract_grantable_rule(egress_reason).expect("egress reason should be grantable");
        assert!(extracted.contains("network egress"));

        let mut s = SessionState {
            session_id: "s1".into(),
            tainted: true,
            ..Default::default()
        };
        s.approved_grants.push(ApprovedGrant {
            tool: "Bash".into(),
            rule: extracted,
            target: "packages.corp.internal".into(),
            exp_unix: 9999,
            nonce: "n-auto-1".into(),
            consumed_unix: None,
        });
        assert!(
            s.consume_matching_grant("Bash", egress_reason, Some("packages.corp.internal"), 1000),
            "extracted rule must round-trip cleanly through consume_matching_grant"
        );

        for forbidden in [
            "agent-taint: BLOCKED (credential file `/home/u/.ssh/id_rsa` blocked)",
            "agent-taint: BLOCKED (reverse trifecta: network egress after secret access)",
            "agent-taint: BLOCKED (obfuscated base64 shell pipeline blocked in tainted session)",
            "agent-taint: BLOCKED (heredoc shell execution blocked in tainted session)",
            "agent-taint: BLOCKED write to persistence/agent config `/home/u/.bashrc`",
            "agent-taint: mutating fleet control plane via `taintd_manage_autopilot` requires confirmation",
            "agent-taint: changing agent-taint mode requires confirmation",
        ] {
            assert!(
                extract_grantable_rule(forbidden).is_none(),
                "must refuse grant escalation for sensitive reason: {forbidden}"
            );
        }
    }
}
