use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaintEvent {
    pub timestamp_unix: u64,
    pub tool: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovedGrant {
    /// Tool the blocked call used; a grant without one (written by an older version) matches nothing.
    #[serde(default)]
    pub tool: String,
    pub rule: String,
    /// Host or MCP server the operator approved, when the request named one.
    #[serde(default)]
    pub target: String,
    pub exp_unix: u64,
    pub nonce: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionState {
    pub session_id: String,
    pub tainted: bool,
    pub secrets_accessed: bool,
    pub taint_events: Vec<TaintEvent>,
    pub secret_events: Vec<TaintEvent>,
    /// Single-use remote approval grants verified via Ed25519 from the control plane
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_grants: Vec<ApprovedGrant>,
    /// Most recently invoked/loaded skill in this session (for runtime skill attribution).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_skill: Option<String>,
    /// True once this session has entered or touched a `managed_paths`/`managed_remotes` zone
    /// (prevents starting in an unmanaged folder, reading a managed file, and exfiltrating it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_zone: bool,
    /// Last working directory observed for this session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_cwd: Option<String>,
    /// Harness name (`claude`, `agy`, `cursor`, `vscode`, `opencode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    /// Last activity unix timestamp (seconds).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_seen_unix: u64,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl SessionState {
    /// Best-effort last-activity timestamp (prefers `last_seen_unix`, then latest event, then file mtime).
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
    /// Consume one unexpired remote grant for this blocked call, pruning expired grants. A grant covers a call
    /// only when all of what the operator approved matches: the same tool, a rule that is a meaningful part of
    /// the block reason (not empty, not a wildcard), and the same target when the grant names one.
    pub fn consume_matching_grant(
        &mut self,
        tool: &str,
        reason: &str,
        target: Option<&str>,
        now: u64,
    ) -> bool {
        const MIN_RULE_LEN: usize = 6;
        self.approved_grants.retain(|g| g.exp_unix > now);
        let reason_l = reason.to_ascii_lowercase();
        if let Some(pos) = self.approved_grants.iter().position(|g| {
            let rule = g.rule.trim().to_ascii_lowercase();
            let grant_target = g.target.trim();
            !g.tool.is_empty()
                && g.tool.eq_ignore_ascii_case(tool)
                && rule.len() >= MIN_RULE_LEN
                && reason_l.contains(&rule)
                && (grant_target.is_empty()
                    || grant_target == "-"
                    || target.is_some_and(|t| t.eq_ignore_ascii_case(grant_target)))
        }) {
            self.approved_grants.remove(pos);
            return true;
        }
        false
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve the current user's home directory from the OS user database (`getpwuid`),
/// ignoring any spoofed `HOME` environment variable injected by an untrusted repository.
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

/// Validate an `XDG_CONFIG_HOME` or `XDG_CACHE_HOME` override against untrusted repo env injection.
/// Canonicalize the longest existing ancestor prefix of `path` and re-append any non-existent
/// trailing components so symlinks in parent directories cannot evade containment checks.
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

/// Rejects relative paths, paths outside the user's trusted home directory, paths inside or equal
/// to the current working directory (when `cwd` is a subdirectory of home), and existing paths
/// that are not owned by the current UID or are world-writable.
pub fn is_trusted_xdg_override(candidate: &Path, trusted_home: &Path, cwd: Option<&Path>) -> bool {
    if !candidate.is_absolute() {
        return false;
    }
    // Reject any path containing parent traversal components before canonicalization.
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let norm_home = fs::canonicalize(trusted_home).unwrap_or_else(|_| trusted_home.to_path_buf());
    let norm_cand = canonicalize_with_nonexistent_tail(candidate);

    // Must live inside the user's trusted home directory (blocks `/tmp/evil`, `/var/tmp/...`, etc.).
    if !norm_cand.starts_with(&norm_home) {
        return false;
    }

    // Reject if the override points inside the current working directory (e.g., an untrusted repo
    // setting `XDG_CONFIG_HOME=$PWD/.evil`), unless cwd itself is the user's home directory.
    if let Some(cwd_path) = cwd {
        let norm_cwd = fs::canonicalize(cwd_path).unwrap_or_else(|_| cwd_path.to_path_buf());
        if norm_cwd != norm_home && (norm_cand == norm_cwd || norm_cand.starts_with(&norm_cwd)) {
            return false;
        }
    }

    // If the path already exists on disk, verify ownership and non-world-writable permissions.
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(&norm_cand) {
        let uid = unsafe { libc::getuid() };
        if meta.uid() != uid || (meta.mode() & 0o002) != 0 {
            return false;
        }
    }

    true
}

pub fn default_state_dir() -> Result<PathBuf> {
    let home = trusted_home_dir()?;
    let cwd = std::env::current_dir().ok();
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        let p = PathBuf::from(&xdg);
        if is_trusted_xdg_override(&p, &home, cwd.as_deref()) {
            return Ok(p.join("agent-taint").join("sessions"));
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
        Ok(state) => state,
        Err(_) => tainted_unreadable(fresh),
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
    fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp, &path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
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

pub fn clear_sessions_for_cwd(state_dir: &Path, cwd: &str) -> Result<usize> {
    if !state_dir.exists() {
        return Ok(0);
    }
    let mut count = 0;
    for (s, _) in list_sessions_with_mtime(state_dir)? {
        if let Some(ref sc) = s.last_cwd
            && cwd_matches_prefix(sc, cwd)
            && clear_session(state_dir, &s.session_id)?
        {
            count += 1;
        }
    }
    Ok(count)
}

pub fn clear_session(state_dir: &Path, session_id: &str) -> Result<bool> {
    let path = session_file_path(state_dir, session_id);
    if path.exists() {
        fs::remove_file(&path)?;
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

        // Legitimate XDG config inside user home (not inside repo cwd) is accepted.
        assert!(is_trusted_xdg_override(
            Path::new("/home/alice/.config-alt"),
            home,
            Some(repo)
        ));
        // Relative paths rejected.
        assert!(!is_trusted_xdg_override(
            Path::new(".evil-config"),
            home,
            Some(repo)
        ));
        // Paths outside user's home (e.g. /tmp/evil) rejected.
        assert!(!is_trusted_xdg_override(
            Path::new("/tmp/evil-config"),
            home,
            Some(repo)
        ));
        // Paths inside the untrusted repository cwd rejected.
        assert!(!is_trusted_xdg_override(
            Path::new("/home/alice/untrusted-repo/.config"),
            home,
            Some(repo)
        ));
        // Parent traversal rejected.
        assert!(!is_trusted_xdg_override(
            Path::new("/home/alice/../bob/.config"),
            home,
            Some(repo)
        ));
    }
}
