//! `agent-taint statusline`: one-line live session status for harness status bars (Claude Code
//! `statusLine`). Read-only and fail-soft: it never blocks, never writes state, and prints a short
//! fallback instead of an error so a broken status line can't disturb the harness.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde_json::Value;

use crate::audit::{AuditEntry, audit_log_path};
use crate::policy::load_policy_for_context;
use crate::state::{load_session, now_unix};

/// Only the tail of `audit.jsonl` is read so the status line stays fast on large logs.
const AUDIT_TAIL_BYTES: u64 = 256 * 1024;
const MAX_REASON_CHARS: usize = 48;
/// Blocks older than this drop off the status line; `agent-taint status` / `review` keep the history.
const RECENT_DENY_SECS: u64 = 10 * 60;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub mode: String,
    pub tainted: bool,
    pub taint_tool: Option<String>,
    pub secrets: bool,
    /// Path (or short reason) of the most recent real secret read.
    pub secret_detail: Option<String>,
    /// Tool calls the hook blocked in the last `RECENT_DENY_SECS`.
    pub denies: usize,
    pub last_deny: Option<String>,
    /// Syscall-level denials by `agent-taint supervise` (one command can cause many).
    pub sandboxed: usize,
    /// Distinct grants (`agent-taint allow …`) that would remember the recent sandbox denials.
    pub rememberable: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct RecentDenies {
    hook: usize,
    last_hook: Option<String>,
    sandbox: usize,
    rememberable: std::collections::BTreeSet<(String, String, bool)>,
}

pub fn run(state_dir: &Path, policy_path: &Path, color: bool) -> String {
    let mut input = String::new();
    let _ = std::io::stdin().take(1024 * 1024).read_to_string(&mut input);
    let v: Value = serde_json::from_str(&input).unwrap_or(Value::Null);
    let session_id = v.get("session_id").and_then(Value::as_str).unwrap_or("");
    let cwd = v
        .pointer("/workspace/current_dir")
        .or_else(|| v.get("cwd"))
        .and_then(Value::as_str);
    if session_id.is_empty() {
        return "agent-taint: no session".to_string();
    }
    render(&snapshot(state_dir, policy_path, session_id, cwd), color)
}

pub fn snapshot(state_dir: &Path, policy_path: &Path, session_id: &str, cwd: Option<&str>) -> Snapshot {
    let state = load_session(state_dir, session_id);
    let cwd = cwd.or(state.last_cwd.as_deref());
    let mode = load_policy_for_context(policy_path, cwd, None, state.managed_zone)
        .map(|r| r.policy.effective_mode().as_str().to_string())
        .unwrap_or_else(|_| "policy-error".to_string());
    let since = now_unix().saturating_sub(RECENT_DENY_SECS);
    let recent = session_denies(&audit_log_path(state_dir), session_id, since);
    Snapshot {
        mode,
        tainted: state.tainted,
        taint_tool: state.taint_events.first().map(|e| e.tool.clone()),
        secrets: state.secrets_accessed,
        secret_detail: state.secret_events.last().and_then(|e| secret_label(&e.reason)),
        denies: recent.hook,
        last_deny: recent.last_hook,
        sandboxed: recent.sandbox,
        rememberable: recent.rememberable.len(),
    }
}

fn session_denies(path: &Path, session_id: &str, since_unix: u64) -> RecentDenies {
    let mut out = RecentDenies::default();
    let Ok(mut f) = fs::File::open(path) else {
        return out;
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(AUDIT_TAIL_BYTES);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return out;
    }
    let mut buf = Vec::new();
    let _ = f.take(AUDIT_TAIL_BYTES).read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if start > 0 {
        lines.next(); // first line may be cut mid-record
    }
    for line in lines {
        let Ok(e) = serde_json::from_str::<AuditEntry>(line) else {
            continue;
        };
        if e.session_id == session_id
            && e.action == "deny"
            && !e.audit_only
            && e.timestamp_unix >= since_unix
        {
            if e.harness.as_deref() == Some("supervise") {
                out.sandbox += 1;
                if let Some(sug) = crate::grants::suggestion_for_block(
                    e.harness.as_deref(),
                    e.target_host.as_deref(),
                    &e.reason,
                    e.detail.as_deref(),
                ) {
                    out.rememberable.insert(sug);
                }
            } else {
                out.hook += 1;
                out.last_hook = Some(short_reason(&e.reason));
            }
        }
    }
    out
}

/// The backtick-quoted path in a secret event reason, shortened for the status bar.
fn secret_label(reason: &str) -> Option<String> {
    let path = reason.split('`').nth(1).filter(|p| !p.is_empty())?;
    let home = std::env::var("HOME").unwrap_or_default();
    let p = if !home.is_empty() && path.starts_with(&home) {
        format!("~{}", &path[home.len()..])
    } else {
        path.to_string()
    };
    let clean: String = p.chars().filter(|c| !c.is_control()).collect();
    Some(if clean.chars().count() > 36 {
        let tail: String = clean.chars().rev().take(35).collect::<Vec<_>>().into_iter().rev().collect();
        format!("…{tail}")
    } else {
        clean
    })
}

fn short_reason(reason: &str) -> String {
    let mut r = reason;
    // `agent-taint: `, `agent-taint (runtime): `, `agent-taint (taintd): `, …
    if let Some(rest) = r.strip_prefix("agent-taint") {
        let rest = match rest.strip_prefix(" (") {
            Some(inner) => inner.split_once("): ").map_or(rest, |(_, after)| after),
            None => rest.strip_prefix(": ").unwrap_or(rest),
        };
        r = rest;
    }
    r = r.strip_prefix("BLOCKED ").unwrap_or(r);
    let clean: String = r.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().count() > MAX_REASON_CHARS {
        let cut: String = clean.chars().take(MAX_REASON_CHARS - 1).collect();
        format!("{cut}…")
    } else {
        clean
    }
}

pub fn render(s: &Snapshot, color: bool) -> String {
    let paint = |code: &str, text: &str| {
        if color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };
    let mut parts = vec![format!("🛡 {}", s.mode)];
    if s.mode == "guard" || s.mode == "audit" {
        // Stateless / log-only modes don't track taint; showing "clean" would mislead.
    } else if s.tainted {
        let via = s.taint_tool.as_deref().map(|t| format!(" via {t}")).unwrap_or_default();
        parts.push(paint("31", &format!("● tainted{via}")));
    } else {
        parts.push(paint("32", "● clean"));
    }
    if s.secrets {
        let what = s.secret_detail.as_deref().map(|d| format!(": {d}")).unwrap_or_default();
        parts.push(paint("33", &format!("secrets read{what}")));
    }
    if s.denies > 0 {
        let last = s.last_deny.as_deref().map(|r| format!(": {r}")).unwrap_or_default();
        let label = if s.denies == 1 { "block" } else { "blocks" };
        parts.push(paint("31", &format!("{} {label}{last}", s.denies)));
    }
    if s.sandboxed > 0 {
        let rem = if s.rememberable > 0 {
            format!(" ({} rememberable)", s.rememberable)
        } else {
            String::new()
        };
        parts.push(paint("2", &format!("{} sandboxed{rem}", s.sandboxed)));
    }
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_states() {
        let mut s = Snapshot {
            mode: "taintd".into(),
            ..Default::default()
        };
        assert_eq!(render(&s, false), "🛡 taintd · ● clean");
        s.tainted = true;
        s.taint_tool = Some("WebFetch".into());
        s.secrets = true;
        s.denies = 2;
        s.last_deny = Some("UDP DNS query for `x.local`".into());
        s.sandboxed = 40;
        assert_eq!(
            render(&s, false),
            "🛡 taintd · ● tainted via WebFetch · secrets read · 2 blocks: UDP DNS query for `x.local` · 40 sandboxed"
        );
        s.rememberable = 3;
        assert!(render(&s, false).ends_with("· 40 sandboxed (3 rememberable)"));
        assert!(render(&s, true).contains("\x1b[31m● tainted via WebFetch\x1b[0m"));
        assert_eq!(secret_label("shell command references sensitive credential path"), None);
        assert_eq!(
            secret_label("sensitive credential path — `/etc/app/token` in `cat /etc/app/token`").as_deref(),
            Some("/etc/app/token")
        );
        s.mode = "guard".into();
        assert!(!render(&s, false).contains("tainted"));
    }

    #[test]
    fn short_reason_strips_prefixes_controls_and_truncates() {
        assert_eq!(
            short_reason("agent-taint (runtime): BLOCKED UDP DNS for `h`"),
            "UDP DNS for `h`"
        );
        assert_eq!(short_reason("a\x1b[2Jb"), "a[2Jb");
        assert_eq!(
            short_reason("agent-taint (taintd): BLOCKED file write outside project workspace"),
            "file write outside project workspace"
        );
        let long = short_reason(&"x".repeat(200));
        assert_eq!(long.chars().count(), MAX_REASON_CHARS);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn counts_only_this_sessions_real_denies_from_audit_tail() {
        let dir = std::env::temp_dir().join(format!("at-statusline-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let log = dir.join("audit.jsonl");
        let entry = |sid: &str, action: &str, audit_only: bool, reason: &str| {
            let harness = if reason.starts_with("rt") { "supervise" } else { "claude" };
            serde_json::json!({
                "harness": harness,
                "timestamp_unix": 100, "session_id": sid, "phase": "pre", "tool": "Bash",
                "action": action, "audit_only": audit_only, "mcp_server": null,
                "target_host": null, "reason": reason
            })
            .to_string()
        };
        let mut old = serde_json::from_str::<Value>(&entry("s1", "deny", false, "too old")).unwrap();
        old["timestamp_unix"] = 50.into();
        let body = [
            old.to_string(),
            entry("s1", "deny", false, "agent-taint: BLOCKED first"),
            entry("s2", "deny", false, "other session"),
            entry("s1", "deny", true, "audit-only would-block"),
            entry("s1", "taint", false, "tainted"),
            "not json".to_string(),
            entry("s1", "deny", false, "agent-taint: BLOCKED second"),
            entry("s1", "deny", false, "rt credential open (x: `/tmp/at-key-1/id_rsa`)"),
            entry("s1", "deny", false, "rt credential open (x: `/tmp/at-key-2/id_rsa`)"),
            entry("s1", "deny", false, "rt dns"),
        ]
        .join("\n");
        fs::write(&log, body).unwrap();
        let recent = |sid: &str, since: u64| session_denies(&log, sid, since);
        assert_eq!(
            recent("s1", 60),
            RecentDenies {
                hook: 2,
                last_hook: Some("second".into()),
                sandbox: 3,
                rememberable: [("path".to_string(), "/tmp/at-key-".to_string(), false)].into(),
            }
        );
        assert_eq!(recent("s1", 0).hook, 3);
        assert_eq!(recent("nope", 0), RecentDenies::default());
        assert_eq!(session_denies(&dir.join("missing"), "s1", 0), RecentDenies::default());
        let _ = fs::remove_dir_all(&dir);
    }
}
