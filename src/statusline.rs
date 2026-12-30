//! `agent-taint statusline`: one-line live session status for harness status bars (Claude Code

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde_json::Value;

use crate::audit::{AuditEntry, audit_log_path};
use crate::policy::load_policy_for_context;
use crate::state::{load_session, now_unix};

const AUDIT_TAIL_BYTES: u64 = 256 * 1024;
const MAX_REASON_CHARS: usize = 48;
const RECENT_DENY_SECS: u64 = 10 * 60;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub mode: String,
    pub tainted: bool,
    pub watching: bool,
    pub active_injection: bool,
    pub quarantined_count: usize,
    pub taint_tool: Option<String>,
    pub secrets: bool,
    pub secret_detail: Option<String>,
    pub denies: usize,
    pub last_deny: Option<String>,
    pub sandboxed: usize,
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
    let since = now_unix()
        .saturating_sub(RECENT_DENY_SECS)
        .max(crate::state::last_cleared_unix(state_dir, session_id));
    let recent = session_denies(&audit_log_path(state_dir), session_id, since);
    Snapshot {
        mode,
        tainted: state.tainted,
        watching: state.watching,
        active_injection: state.active_injection,
        quarantined_count: state.quarantined_hosts.len(),
        taint_tool: state.taint_events.first().map(|e| e.tool.clone()),
        secrets: state.secrets_accessed,
        secret_detail: state
            .secret_events
            .iter()
            .rev()
            .find_map(|e| secret_label(&e.reason)),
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

fn rescue_env_var_from_excerpt(excerpt: &str) -> Option<String> {
    let bytes = excerpt.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'{' {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > start {
                let raw = &excerpt[start..j];
                let up = raw.to_ascii_uppercase();
                if matches!(
                    up.as_str(),
                    "BW_SESSION" | "DATABASE_URL" | "SSH_AUTH_SOCK" | "KUBECONFIG"
                ) || [
                    "TOKEN",
                    "SECRET",
                    "API_KEY",
                    "APIKEY",
                    "PASSWORD",
                    "PASSWD",
                    "PRIVATE_KEY",
                    "ACCESS_KEY",
                    "CREDENTIAL",
                ]
                .iter()
                .any(|k| up.contains(k))
                {
                    return Some(format!("${raw}"));
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

fn legacy_excerpt_category_label(prefix: &str, after_bt: &str) -> Option<String> {
    if prefix.contains("secret environment variable") {
        let excerpt = after_bt.split('`').next().unwrap_or("");
        return rescue_env_var_from_excerpt(excerpt).or_else(|| Some("secret env var".to_string()));
    }
    if prefix.contains("dumps environment variables") {
        return Some("env dump".to_string());
    }
    if prefix.contains("inspects process environment variables") {
        return Some("process env".to_string());
    }
    if prefix.contains("kubectl secret") {
        return Some("kubectl get secret".to_string());
    }
    if prefix.contains("gh auth status") {
        return Some("gh auth status --show-token".to_string());
    }
    if prefix.contains("docker inspect") {
        return Some("docker inspect".to_string());
    }
    if prefix.contains("CLI store") {
        return Some("secret CLI".to_string());
    }
    if prefix.contains("GPG secret") {
        return Some("gpg --decrypt".to_string());
    }
    if prefix.contains("decrypts secret") {
        return Some("sops -d".to_string());
    }
    None
}

fn secret_label(reason: &str) -> Option<String> {
    let (before_bt, after_bt) = reason.split_once('`')?;
    // Legacy/fallback detail format `<why> — in \`<raw command excerpt>\`` has no target token
    // before `in \``: never tail-slice the raw command snippet into status bar gibberish.
    if before_bt.ends_with(" — in ") || before_bt == "in " {
        return legacy_excerpt_category_label(before_bt, after_bt);
    }
    let target = after_bt.split('`').next().filter(|p| !p.is_empty())?;
    let home = std::env::var("HOME").unwrap_or_default();
    let p = if !home.is_empty()
        && let Some(rest) = target.strip_prefix(&home)
        && (rest.is_empty() || rest.starts_with('/'))
    {
        format!("~{rest}")
    } else {
        target.to_string()
    };
    let clean: String = p.chars().filter(|c| !c.is_control()).collect();
    Some(if clean.chars().count() > 36 {
        if clean.starts_with('/') || clean.starts_with("~/") {
            let tail: String = clean
                .chars()
                .rev()
                .take(35)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!("…{tail}")
        } else {
            let head: String = clean.chars().take(35).collect();
            format!("{head}…")
        }
    } else {
        clean
    })
}

fn short_reason(reason: &str) -> String {
    let mut r = reason;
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
    if matches!(s.mode.as_str(), "guard" | "lockdown" | "audit") {
    } else if s.tainted {
        let via = s.taint_tool.as_deref().map(|t| format!(" via {t}")).unwrap_or_default();
        let bang = if s.active_injection { "!" } else { "" };
        parts.push(paint("31", &format!("● tainted{bang}{via}")));
    } else if s.watching {
        let q = if s.quarantined_count > 0 {
            format!(" ({} quarantined)", s.quarantined_count)
        } else {
            String::new()
        };
        parts.push(paint("36", &format!("◐ watching{q}")));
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
        s.watching = true;
        s.quarantined_count = 2;
        assert_eq!(render(&s, false), "🛡 taintd · ◐ watching (2 quarantined)");
        s.watching = false;
        s.quarantined_count = 0;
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
        assert_eq!(
            secret_label(
                "shell command references sensitive credential path — in `python3 -I - <<'EOF' p='tests/ui/spells_suite.gd' s=open(p,encoding='utf-8').read() a=''' S.spells.e…`"
            ),
            None
        );
        assert_eq!(
            secret_label(
                "shell command references secret environment variable — `$GEMINI_API_KEY` in `test -n \"${GEMINI_API_KEY:-}\"`"
            )
            .as_deref(),
            Some("$GEMINI_API_KEY")
        );
        assert_eq!(
            secret_label(
                "shell command references secret environment variable — in `cd /work; bash -ic '[ -n \"${GEMINI_API_KEY:-}\" …`"
            )
            .as_deref(),
            Some("$GEMINI_API_KEY")
        );
        assert_eq!(
            secret_label("shell command dumps environment variables — in `env | grep FOO`").as_deref(),
            Some("env dump")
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
