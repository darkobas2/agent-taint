//! Remembered operator grants ("allow forever") for runtime blocks that are safe to remember.
//!
//! Tiers are decided here, in code, never by `policy.json`:
//! - rememberable: exact egress hostnames, temp-dir test prefixes (`/tmp/`, `/var/tmp/`), and
//!   read-only workspace/project file paths outside host credential & persistence directories;
//! - everything else (home SSH/GPG/cloud keys, guard binaries/config, setuid, process env) can't be granted.
//!
//! Grants are created only by the operator (`agent-taint allow`, which a supervised agent can't run)
//! and apply only to clean sessions: path grants need an untainted session, egress grants also need
//! one that hasn't touched credentials.

use std::path::Path;

use serde::{Deserialize, Serialize};

const TEMP_ROOTS: &[&str] = &["/tmp/", "/var/tmp/"];
const WORKSPACE_PARENT_ROOTS: &[&str] = &[
    "/home/",
    "/Users/",
    "/work/",
    "/workspace/",
    "/workspaces/",
    "/srv/",
    "/opt/",
    "/projects/",
    "/app/",
];
const NEVER_GRANTABLE_SUBSTRINGS: &[&str] = &[
    "/.ssh",
    "/.gnupg",
    "/.aws",
    "/.kube",
    "/.azure",
    "/.config/",
    "/.cache/",
    "/.local/",
    "/.claude",
    "/.gemini",
    "/.cursor",
    "/.codex",
    "/.copilot",
    ".git/hooks",
    ".git/config",
    ".mcp.json",
    ".vscode/tasks.json",
    ".cargo/config",
    ".github/workflows",
    ".gitlab-ci.yml",
    "authorized_keys",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/etc/shadow",
    "agent-taint",
    "agent-gate",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub kind: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub write: bool,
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

pub fn parse_spec(spec: &str) -> Result<(String, String), String> {
    let (kind, target) = spec
        .split_once(':')
        .ok_or_else(|| format!("expected `egress:<host>` or `path:<prefix>`, got `{spec}`"))?;
    let kind = kind.trim().to_ascii_lowercase();
    let target = validate(&kind, target.trim())?;
    Ok((kind, target))
}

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

fn is_plain_literal_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn validate_workspace_path_grant(p: &str) -> Result<String, String> {
    let Some(root) = WORKSPACE_PARENT_ROOTS.iter().find(|r| p.starts_with(*r)) else {
        return Err(format!(
            "`{p}` is outside /tmp, /var/tmp, and standard workspace roots"
        ));
    };
    let lower = p.to_ascii_lowercase();
    if NEVER_GRANTABLE_SUBSTRINGS
        .iter()
        .any(|bad| lower.contains(bad))
    {
        return Err(format!(
            "`{p}` touches a protected host credential or persistence/guard path and cannot be granted"
        ));
    }
    let min_rel_segments = if matches!(*root, "/home/" | "/Users/") {
        // Require `<user>/<project>/<target>` under `/home/` or `/Users/`.
        3usize
    } else {
        // Require `<project>/<target>` under `/work/`, `/srv/`, `/opt/`, etc.
        2usize
    };
    let rel = p[root.len()..].trim_end_matches('/');
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < min_rel_segments {
        return Err(format!(
            "`{p}` is too broad; specify a file or subdirectory inside a project workspace"
        ));
    }
    if !segs.iter().all(|s| is_plain_literal_segment(s)) {
        return Err(format!(
            "`{p}` must be a plain literal path (no `..`, globs, spaces, or quotes)"
        ));
    }
    // User/project directory segments may not be hidden dotfiles (e.g. `/home/u/.secret/x`),
    // while the leaf inside the project (e.g. `/home/u/myproj/.env.local`) may start with `.`.
    let project_prefix_len = min_rel_segments - 1;
    if segs[..project_prefix_len]
        .iter()
        .any(|s| s.starts_with('.'))
    {
        return Err(format!(
            "`{p}` is under a hidden home/system dot-directory and cannot be granted"
        ));
    }
    Ok(p.to_string())
}

fn validate_path_prefix(raw: &str) -> Result<String, String> {
    let p = raw.trim();
    if let Some(root) = TEMP_ROOTS.iter().find(|r| p.starts_with(*r)) {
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
            return Err(format!(
                "`{raw}` must be a plain literal path prefix (no `..`, globs or quotes)"
            ));
        }
        return Ok(p.to_string());
    }
    validate_workspace_path_grant(p)
}

pub fn is_temp_grant_target(path: &str) -> bool {
    TEMP_ROOTS.iter().any(|r| path.starts_with(*r))
}

pub fn suggest_path_prefix(path: &str) -> Option<String> {
    if let Some(root) = TEMP_ROOTS.iter().find(|r| path.starts_with(*r)) {
        let first = path[root.len()..].split('/').next()?;
        let stem = match first.find(|c: char| c.is_ascii_digit()) {
            Some(i) => &first[..i],
            None => first,
        };
        let candidate = if stem.len() == first.len() {
            format!("{root}{first}/")
        } else {
            format!("{root}{stem}")
        };
        return validate_path_prefix(&candidate).ok();
    }
    if path.ends_with('/') {
        return None;
    }
    validate_workspace_path_grant(path).ok()
}

pub fn suggest_host(host: &str) -> Option<String> {
    validate_host(host).ok()
}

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
    let quoted = reason
        .rsplit('`')
        .nth(1)
        .filter(|p| p.starts_with('/'));
    let path = quoted.or(detail.filter(|d| d.starts_with('/')))?;
    if write && !is_temp_grant_target(path) {
        return None;
    }
    suggest_path_prefix(path).map(|p| ("path".to_string(), p, write))
}

pub fn is_granted(grants: &[Grant], kind: &str, target: &str, write: bool) -> bool {
    grants.iter().any(|g| {
        g.kind == kind
            && validate(&g.kind, &g.target).is_ok_and(|t| t == target)
            && (g.write || !write)
    })
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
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
            "path" => {
                // Workspace (non-temp) path grants are strictly read-only even if hand-edited in JSON.
                let allow_write = g.write && is_temp_grant_target(&target);
                if g.write && !allow_write {
                    continue;
                }
                paths.push(PathGrant {
                    prefix: target,
                    write: allow_write,
                });
            }
            _ => {}
        }
    }
    (hosts, paths)
}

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
            g("path", "/home/u/.ssh/", false, None),
            g("egress", "*.evil.com", false, None),
        ];
        let repo = Path::new("/home/u/repo/sub");
        let (h, p) = active(&grants, repo, false, false);
        assert_eq!(h, vec!["index.crates.io"]);
        assert_eq!(p, vec![PathGrant { prefix: "/tmp/at-".into(), write: true }]);

        let (h, p) = active(&grants, repo, false, true);
        assert!(h.is_empty());
        assert_eq!(p.len(), 1);

        assert_eq!(active(&grants, repo, true, false), (vec![], vec![]));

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
        assert!(!path_granted(&rw, &["/tmp/at-1/link", "/home/u/.ssh/id_rsa"], false));
        assert!(!path_granted(&rw, &["/tmp/at-1/../../home/u/.ssh/id_rsa"], false));
        assert!(!path_granted(&rw, &["/tmp/other/x"], false));
        assert!(!path_granted(&[], &["/tmp/at-1/x"], false));
    }

    #[test]
    fn workspace_readonly_grants_validate_for_clean_sessions_and_refuse_protected_or_write() {
        assert_eq!(
            parse_spec("path:/home/u/myproj/.env.local").unwrap().1,
            "/home/u/myproj/.env.local"
        );
        assert_eq!(
            parse_spec("path:/work/app/config/dev-secret.yaml").unwrap().1,
            "/work/app/config/dev-secret.yaml"
        );
        assert_eq!(
            suggest_path_prefix("/home/u/myproj/.env.local").as_deref(),
            Some("/home/u/myproj/.env.local")
        );

        for forbidden in [
            "path:/home/u",
            "path:/home/u/",
            "path:/home/u/.env",
            "path:/home/u/.ssh/id_ed25519",
            "path:/home/u/.aws/credentials",
            "path:/home/u/.config/gcloud/credentials.db",
            "path:/home/u/myproj/.git/hooks/pre-commit",
            "path:/home/u/myproj/.git/config",
            "path:/home/u/myproj/.cargo/config.toml",
            "path:/home/u/myproj/.github/workflows/ci.yml",
            "path:/home/u/myproj/.claude/settings.json",
            "path:/home/u/myproj/id_ed25519",
        ] {
            assert!(
                parse_spec(forbidden).is_err(),
                "must refuse protected/broad workspace grant `{forbidden}`"
            );
        }

        // Non-temp workspace grants work read-only when clean, refuse write, and revoke on taint.
        let grants = vec![
            g("path", "/home/u/myproj/.env.local", false, Some("/home/u/myproj")),
            g("path", "/home/u/myproj/config/ro.env", true, Some("/home/u/myproj")),
        ];
        let (_, clean_paths) = active(&grants, Path::new("/home/u/myproj"), false, false);
        assert_eq!(
            clean_paths,
            vec![PathGrant {
                prefix: "/home/u/myproj/.env.local".into(),
                write: false
            }],
            "hand-edited `write: true` on non-temp workspace grant must be ignored"
        );
        let (_, tainted_paths) = active(&grants, Path::new("/home/u/myproj"), true, false);
        assert!(tainted_paths.is_empty(), "tainted session must drop all workspace grants");
    }
}
