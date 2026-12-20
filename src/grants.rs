//! Remembered operator grants ("allow forever") for runtime blocks that are safe to remember.
//!
//! Tiers are decided here, in code, never by `policy.json`:
//! - rememberable: exact egress hostnames, and file access under shared temp roots (test fixtures);
//! - everything else (home config, keys, guard binaries/config, setuid, process env) can't be granted.
//!
//! Grants are created only by the operator (`agent-taint allow`, which a supervised agent can't run)
//! and apply only to clean sessions: path grants need an untainted session, egress grants also need
//! one that hasn't touched credentials.

use std::path::Path;

use serde::{Deserialize, Serialize};

const TEMP_ROOTS: &[&str] = &["/tmp/", "/var/tmp/"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// `egress` (exact hostname) or `path` (path prefix under a shared temp root).
    pub kind: String,
    pub target: String,
    /// Path grants only: also allow write/create/truncate (default read-only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write: bool,
    /// Directory the grant is limited to (repo root); `None` = everywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default)]
    pub created_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathGrant {
    pub prefix: String,
    pub write: bool,
}

/// Parse `egress:<host>` / `path:<prefix>` and enforce the rememberable tier.
pub fn parse_spec(spec: &str) -> Result<(String, String), String> {
    let (kind, target) = spec
        .split_once(':')
        .ok_or_else(|| format!("expected `egress:<host>` or `path:<prefix>`, got `{spec}`"))?;
    let kind = kind.trim().to_ascii_lowercase();
    let target = validate(&kind, target.trim())?;
    Ok((kind, target))
}

/// Normalize a grant target, or explain why it can never be granted.
pub fn validate(kind: &str, target: &str) -> Result<String, String> {
    match kind {
        "egress" => validate_host(target),
        "path" => validate_path_prefix(target),
        other => Err(format!("unknown grant kind `{other}` (use `egress` or `path`)")),
    }
}

fn validate_host(raw: &str) -> Result<String, String> {
    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid_chars = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    let labels: Vec<&str> = host.split('.').collect();
    if host.is_empty()
        || !valid_chars
        || labels.len() < 2
        || labels.iter().any(|l| l.is_empty() || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(format!(
            "`{raw}` is not an exact hostname (no wildcards, IPs, ports or URLs)"
        ));
    }
    if labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return Err(format!("`{raw}` is an IP address; only hostnames can be granted"));
    }
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return Err(format!("`{raw}` is local; local services can't be granted"));
    }
    Ok(host)
}

fn validate_path_prefix(raw: &str) -> Result<String, String> {
    let p = raw.trim();
    let Some(root) = TEMP_ROOTS.iter().find(|r| p.starts_with(*r)) else {
        return Err(format!(
            "`{raw}` is outside /tmp and /var/tmp; only temp-dir prefixes (test fixtures) can be granted"
        ));
    };
    let rest = &p[root.len()..];
    let first = rest.split('/').next().unwrap_or("");
    let literal = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if first.len() < 3 || !literal(first) || first.starts_with('.') {
        return Err(format!(
            "`{raw}` needs a specific name of at least 3 characters right after {root} (e.g. `{root}myproj-test-`)"
        ));
    }
    if rest.split('/').any(|seg| seg == ".." || seg == ".") || !rest.split('/').all(literal) {
        return Err(format!("`{raw}` must be a plain literal path prefix (no `..`, globs or quotes)"));
    }
    Ok(p.to_string())
}

/// The grant an operator could add for a blocked runtime path, when that path is rememberable.
pub fn suggest_path_prefix(path: &str) -> Option<String> {
    let root = TEMP_ROOTS.iter().find(|r| path.starts_with(*r))?;
    let first = path[root.len()..].split('/').next()?;
    // Strip trailing pid/random parts so the grant survives the next test run:
    // `agent-taint-discover-3916534` -> `agent-taint-discover-`.
    let stem = match first.find(|c: char| c.is_ascii_digit()) {
        Some(i) => &first[..i],
        None => first,
    };
    let candidate = if stem.len() == first.len() {
        format!("{root}{first}/")
    } else {
        format!("{root}{stem}")
    };
    validate_path_prefix(&candidate).ok()
}

pub fn suggest_host(host: &str) -> Option<String> {
    validate_host(host).ok()
}

/// The grant (`kind`, `target`, `write`) that would remember a recorded runtime block, if the block
/// is rememberable. Only `supervise` file/egress denials qualify; setuid, process-env, AF_UNIX, exec
/// and hook-level policy blocks never do.
pub fn suggestion_for_block(
    harness: Option<&str>,
    target_host: Option<&str>,
    reason: &str,
    detail: Option<&str>,
) -> Option<(String, String, bool)> {
    if harness != Some("supervise") {
        return None;
    }
    if reason.contains("unallowlisted host") {
        return suggest_host(target_host?).map(|h| ("egress".to_string(), h, false));
    }
    let write = reason.contains("write open")
        || reason.contains("persistence/guard path")
        || reason.contains("`truncate`");
    if !(write || reason.contains("credential open")) || reason.contains("setuid") {
        return None;
    }
    // Prefer the resolved path quoted last in the reason; fall back to an absolute raw detail.
    let quoted = reason
        .rsplit('`')
        .nth(1)
        .filter(|p| p.starts_with('/'));
    let path = quoted.or(detail.filter(|d| d.starts_with('/')))?;
    suggest_path_prefix(path).map(|p| ("path".to_string(), p, write))
}

/// True when an existing (valid) grant already covers this suggestion.
pub fn is_granted(grants: &[Grant], kind: &str, target: &str, write: bool) -> bool {
    grants.iter().any(|g| {
        g.kind == kind
            && validate(&g.kind, &g.target).is_ok_and(|t| t == target)
            && (g.write || !write)
    })
}

/// One-line operator hint printed when a rememberable runtime block happens.
pub fn hint_line(kind: &str, target: &str, write: bool) -> String {
    let w = if write { " --write" } else { "" };
    format!(
        "agent-taint: to allow this permanently for clean sessions in this repo, run yourself: agent-taint allow {kind}:{target}{w}"
    )
}

fn scope_matches(scope: Option<&str>, cwd: &Path) -> bool {
    match scope {
        None => true,
        Some(s) => {
            let s = s.trim_end_matches('/');
            let c = cwd.to_string_lossy();
            c == s || c.starts_with(&format!("{s}/"))
        }
    }
}

/// Grants usable by a supervised command in `cwd`, given the session's taint state.
/// Invalid entries (e.g. hand-edited into `policy.json`) are ignored.
pub fn active(
    grants: &[Grant],
    cwd: &Path,
    tainted: bool,
    secrets_accessed: bool,
) -> (Vec<String>, Vec<PathGrant>) {
    let mut hosts = Vec::new();
    let mut paths = Vec::new();
    if tainted {
        return (hosts, paths);
    }
    for g in grants {
        if !scope_matches(g.scope.as_deref(), cwd) {
            continue;
        }
        let Ok(target) = validate(&g.kind, &g.target) else {
            continue;
        };
        match g.kind.as_str() {
            "egress" if !secrets_accessed => hosts.push(target),
            "path" => paths.push(PathGrant {
                prefix: target,
                write: g.write,
            }),
            _ => {}
        }
    }
    (hosts, paths)
}

/// True when every candidate form of a path (canonical and lexical) sits under one granted prefix
/// that covers the requested access. Symlinks out of the temp dir resolve elsewhere and fail.
pub fn path_granted(grants: &[PathGrant], candidates: &[&str], write: bool) -> bool {
    if grants.is_empty() || candidates.is_empty() {
        return false;
    }
    candidates.iter().all(|c| {
        c.starts_with('/')
            && !c.split('/').any(|seg| seg == "..")
            && grants
                .iter()
                .any(|g| c.starts_with(&g.prefix) && (g.write || !write))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rememberable_targets_validate() {
        assert_eq!(parse_spec("egress:Index.Crates.IO").unwrap().1, "index.crates.io");
        assert_eq!(parse_spec("path:/tmp/agent-taint-").unwrap().1, "/tmp/agent-taint-");
        assert_eq!(parse_spec("path:/var/tmp/at-cloud/").unwrap().1, "/var/tmp/at-cloud/");
        for bad in [
            "egress:*.crates.io",
            "egress:10.0.0.1",
            "egress:https://crates.io",
            "egress:crates.io:443",
            "egress:localhost",
            "egress:buildhost.local",
            "egress:crates",
            "path:/home/u/.ssh/",
            "path:/home/u/.gnupg",
            "path:/",
            "path:/tmp/",
            "path:/tmp/ab",
            "path:/tmp/*",
            "path:/tmp/.hidden",
            "path:/tmp/proj/../../home/u",
            "path:~/.config/agent-taint",
            "path:tmp/rel",
            "cmd:rm -rf",
            "nocolon",
        ] {
            assert!(parse_spec(bad).is_err(), "{bad} must not be grantable");
        }
    }

    #[test]
    fn suggestions_strip_pids_and_refuse_non_temp_paths() {
        assert_eq!(
            suggest_path_prefix("/tmp/agent-taint-discover-3916534/repo/.git/config").as_deref(),
            Some("/tmp/agent-taint-discover-")
        );
        assert_eq!(
            suggest_path_prefix("/tmp/fixtures/id_rsa").as_deref(),
            Some("/tmp/fixtures/")
        );
        assert_eq!(suggest_path_prefix("/tmp/12345/x"), None);
        assert_eq!(suggest_path_prefix("/home/u/.ssh/id_rsa"), None);
        assert_eq!(suggest_host("index.crates.io").as_deref(), Some("index.crates.io"));
        assert_eq!(suggest_host("127.0.0.1"), None);
    }

    fn g(kind: &str, target: &str, write: bool, scope: Option<&str>) -> Grant {
        Grant {
            kind: kind.into(),
            target: target.into(),
            write,
            scope: scope.map(Into::into),
            created_unix: 0,
        }
    }

    #[test]
    fn grants_apply_only_to_clean_sessions_in_scope() {
        let grants = vec![
            g("egress", "index.crates.io", false, Some("/home/u/repo")),
            g("path", "/tmp/at-", true, None),
            g("path", "/home/u/.ssh/", false, None), // hand-edited, never valid
            g("egress", "*.evil.com", false, None),  // hand-edited, never valid
        ];
        let repo = Path::new("/home/u/repo/sub");
        let (h, p) = active(&grants, repo, false, false);
        assert_eq!(h, vec!["index.crates.io"]);
        assert_eq!(p, vec![PathGrant { prefix: "/tmp/at-".into(), write: true }]);

        // Credentials touched: egress grants drop, path grants stay.
        let (h, p) = active(&grants, repo, false, true);
        assert!(h.is_empty());
        assert_eq!(p.len(), 1);

        // Tainted: nothing applies.
        assert_eq!(active(&grants, repo, true, false), (vec![], vec![]));

        // Out of scope: repo-scoped egress grant doesn't apply.
        let (h, _) = active(&grants, Path::new("/home/u/other"), false, false);
        assert!(h.is_empty());
        let (h, _) = active(&grants, Path::new("/home/u/repo-evil"), false, false);
        assert!(h.is_empty());
    }

    #[test]
    fn block_suggestions_only_for_rememberable_supervise_denials() {
        let sv = Some("supervise");
        assert_eq!(
            suggestion_for_block(
                sv,
                Some("index.crates.io"),
                "agent-taint (runtime): BLOCKED UDP DNS resolution/query for unallowlisted host `index.crates.io`",
                None
            ),
            Some(("egress".into(), "index.crates.io".into(), false))
        );
        assert_eq!(
            suggestion_for_block(
                sv,
                None,
                "agent-taint (runtime): BLOCKED credential open (sensitive credential path: `/tmp/at-cloud-key-1/ed25519.key`)",
                Some("/tmp/at-cloud-key-1/ed25519.key")
            ),
            Some(("path".into(), "/tmp/at-cloud-key-".into(), false))
        );
        assert_eq!(
            suggestion_for_block(
                sv,
                None,
                "agent-taint (runtime): BLOCKED write open to persistence/guard path `/tmp/agent-taint-multi-inst-9/.claude/settings.json`",
                None
            ),
            Some(("path".into(), "/tmp/agent-taint-multi-inst-".into(), true))
        );
        for (h, host, reason, detail) in [
            (sv, None, "agent-taint (runtime): BLOCKED credential open (sensitive credential path: `/home/u/.ssh/config`)", None),
            (sv, None, "agent-taint (runtime): BLOCKED `chmod` setting setuid/setgid mode `0o4755` on `/tmp/at-1/x`", None),
            (sv, None, "agent-taint (runtime): BLOCKED read of `/proc/self/environ` (process environment)", None),
            (sv, Some("10.0.0.1"), "agent-taint (runtime): BLOCKED network connection to unallowlisted destination `10.0.0.1:443`", None),
            (Some("claude"), None, "agent-taint: BLOCKED credential open `/tmp/at-1/id_rsa`", None),
        ] {
            assert_eq!(suggestion_for_block(h, host, reason, detail), None, "{reason}");
        }
    }

    #[test]
    fn is_granted_matches_kind_target_and_write() {
        let grants = vec![g("path", "/tmp/at-", false, None), g("egress", "*.bad", false, None)];
        assert!(is_granted(&grants, "path", "/tmp/at-", false));
        assert!(!is_granted(&grants, "path", "/tmp/at-", true));
        assert!(!is_granted(&grants, "egress", "*.bad", false));
    }

    #[test]
    fn path_granted_requires_every_candidate_under_a_covering_prefix() {
        let ro = vec![PathGrant { prefix: "/tmp/at-".into(), write: false }];
        let rw = vec![PathGrant { prefix: "/tmp/at-".into(), write: true }];
        assert!(path_granted(&ro, &["/tmp/at-1/id_rsa"], false));
        assert!(!path_granted(&ro, &["/tmp/at-1/id_rsa"], true));
        assert!(path_granted(&rw, &["/tmp/at-1/.claude/settings.json"], true));
        // Symlink resolving out of the temp dir: canonical candidate is elsewhere.
        assert!(!path_granted(&rw, &["/tmp/at-1/link", "/home/u/.ssh/id_rsa"], false));
        assert!(!path_granted(&rw, &["/tmp/at-1/../../home/u/.ssh/id_rsa"], false));
        assert!(!path_granted(&rw, &["/tmp/other/x"], false));
        assert!(!path_granted(&[], &["/tmp/at-1/x"], false));
    }
}
