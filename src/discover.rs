use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::{Policy, update_policy};

const MAX_SKILL_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSkill {
    pub scope: String,
    pub kind: String,
    pub name: String,
    pub path: String,
    pub hash_hex: String,
    pub source_harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<crate::gate_grants::DeclaredPermissions>,
}

#[derive(Debug, Default, Serialize)]
pub struct DiscoveryReport {
    pub local_mcps: BTreeSet<String>,
    pub remote_mcps: BTreeSet<String>,
    pub ssh_hosts: BTreeSet<String>,
    pub installed_harnesses: BTreeSet<String>,
    pub unhooked_harnesses: BTreeSet<String>,
    pub skills: Vec<DiscoveredSkill>,
}

fn file_contains(path: &Path, needle: &str) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

fn home_dir() -> Result<PathBuf> {
    crate::state::trusted_home_dir()
}

fn agent_gate_approved_path(home: &Path) -> PathBuf {
    let cwd = std::env::current_dir().ok();
    crate::state::trusted_config_subdir(home, cwd.as_deref(), "agent-gate").join("approved.json")
}

fn blake3_regular_file_capped(path: &Path, allowed_root: &Path) -> Option<String> {
    let sym_meta = fs::symlink_metadata(path).ok()?;
    let target_path = if sym_meta.file_type().is_symlink() {
        let canon = fs::canonicalize(path).ok()?;
        if !canon.starts_with(allowed_root) {
            return None;
        }
        let meta = fs::metadata(&canon).ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_SKILL_FILE_BYTES {
            return None;
        }
        canon
    } else if sym_meta.file_type().is_file() {
        if sym_meta.len() > MAX_SKILL_FILE_BYTES {
            return None;
        }
        path.to_path_buf()
    } else {
        return None;
    };

    let file = fs::File::open(&target_path).ok()?;
    let mut reader = file.take(MAX_SKILL_FILE_BYTES + 1);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_SKILL_FILE_BYTES {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

fn extract_file_declared_permissions(
    path: &Path,
    allowed_root: &Path,
    rel_or_tilde: &str,
) -> Option<crate::gate_grants::DeclaredPermissions> {
    const MAX_MANIFEST_PARSE_BYTES: u64 = 2 * 1024 * 1024;
    let candidate_rel = rel_or_tilde.strip_prefix("~/").unwrap_or(rel_or_tilde);
    if !crate::gate_grants::is_permission_manifest_candidate(candidate_rel) {
        return None;
    }
    let sym_meta = fs::symlink_metadata(path).ok()?;
    let target_path = if sym_meta.file_type().is_symlink() {
        let canon = fs::canonicalize(path).ok()?;
        if !canon.starts_with(allowed_root) {
            return None;
        }
        let meta = fs::metadata(&canon).ok()?;
        if !meta.file_type().is_file() || meta.len() > MAX_MANIFEST_PARSE_BYTES {
            return None;
        }
        canon
    } else if sym_meta.file_type().is_file() {
        if sym_meta.len() > MAX_MANIFEST_PARSE_BYTES {
            return None;
        }
        path.to_path_buf()
    } else {
        return None;
    };

    let file = fs::File::open(&target_path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_PARSE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_MANIFEST_PARSE_BYTES {
        return None;
    }
    let text = String::from_utf8(buf).ok()?;
    let parsed = crate::gate_grants::parse_declared_permissions(&text);
    if parsed.permissions.is_empty() {
        None
    } else {
        Some(parsed.permissions)
    }
}

pub fn classify_skill_kind(path: &str) -> &'static str {
    let p = path.replace('\\', "/");
    let file_name = p.rsplit('/').next().unwrap_or(p.as_str());
    if p.contains("/skills/") || p.starts_with("skills/") || file_name == "SKILL.md" {
        "skill"
    } else if p.contains("/hooks/") || p.starts_with("hooks/") || file_name == "hooks.json" {
        "hook"
    } else if p.contains("/rules/")
        || p.starts_with("rules/")
        || file_name == ".cursorrules"
        || file_name == ".windsurfrules"
        || file_name.ends_with("rules")
    {
        "rule"
    } else if matches!(
        file_name,
        "CLAUDE.md" | "CLAUDE.local.md" | "AGENTS.md" | "GEMINI.md"
    ) {
        "claude_md"
    } else {
        "config"
    }
}

pub fn infer_skill_name(path: &str) -> String {
    let p = path.replace('\\', "/");
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    let raw = match parts.as_slice() {
        [.., parent, "SKILL.md"] if *parent != "~" && !parent.starts_with('.') => *parent,
        [.., last] => *last,
        [] => path,
    };
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

fn infer_repo_harness(rel_path: &str) -> &'static str {
    let p = rel_path.replace('\\', "/");
    if p.starts_with(".claude/")
        || p == "CLAUDE.md"
        || p == "CLAUDE.local.md"
        || p == ".mcp.json"
    {
        "claude"
    } else if p.starts_with(".cursor/") || p == ".cursorrules" {
        "cursor"
    } else if p.starts_with(".gemini/") || p == "GEMINI.md" {
        "gemini"
    } else if p.starts_with(".opencode/") || p == "opencode.json" || p == "opencode.jsonc" {
        "opencode"
    } else if p.starts_with(".codex/") {
        "codex"
    } else if p.starts_with(".windsurf/") || p == ".windsurfrules" {
        "windsurf"
    } else if p == ".clinerules" || p.starts_with(".clinerules/") {
        "cline"
    } else if p.starts_with(".vscode/") || p.starts_with(".github/") {
        "vscode"
    } else {
        "agent-gate"
    }
}

fn strip_ci_suffix<'a>(s: &'a str, suffix_lower: &str) -> &'a str {
    if s.len() >= suffix_lower.len()
        && s.is_char_boundary(s.len() - suffix_lower.len())
        && s[s.len() - suffix_lower.len()..].eq_ignore_ascii_case(suffix_lower)
    {
        &s[..s.len() - suffix_lower.len()]
    } else {
        s
    }
}

fn strip_ci_prefix<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if s.len() >= prefix_lower.len()
        && s.is_char_boundary(prefix_lower.len())
        && s[..prefix_lower.len()].eq_ignore_ascii_case(prefix_lower)
    {
        Some(&s[prefix_lower.len()..])
    } else {
        None
    }
}

pub fn normalize_git_remote_scope(url: &str) -> Option<String> {
    let mut s = url.trim();
    if s.is_empty() || s.chars().any(char::is_control) {
        return None;
    }
    let out = if let Some(rest) = strip_ci_prefix(s, "https://")
        .or_else(|| strip_ci_prefix(s, "http://"))
        .or_else(|| strip_ci_prefix(s, "ssh://"))
        .or_else(|| strip_ci_prefix(s, "git://"))
        .or_else(|| strip_ci_prefix(s, "git+ssh://"))
        .or_else(|| strip_ci_prefix(s, "git+https://"))
    {
        s = rest;
        if let Some((_, after_at)) = s.split_once('@') {
            s = after_at;
        }
        let (host_port, path) = s.split_once('/')?;
        let host = host_port
            .split_once(':')
            .map(|(h, _)| h)
            .unwrap_or(host_port)
            .to_ascii_lowercase();
        let clean_path = strip_ci_suffix(path.trim_matches('/'), ".git");
        if host.is_empty() || clean_path.is_empty() {
            return None;
        }
        format!("{host}/{}", clean_path.to_ascii_lowercase())
    } else if let Some((left, path)) = s.split_once(':') {
        if left.contains('/') {
            return None;
        }
        let host = left
            .split_once('@')
            .map(|(_, h)| h)
            .unwrap_or(left)
            .to_ascii_lowercase();
        let clean_path = strip_ci_suffix(path.trim_matches('/'), ".git");
        if host.is_empty() || clean_path.is_empty() {
            return None;
        }
        format!("{host}/{}", clean_path.to_ascii_lowercase())
    } else {
        return None;
    };
    if out.contains("::") {
        None
    } else {
        Some(out)
    }
}

fn find_git_config_for_repo(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        let cfg = dot_git.join("config");
        if cfg.is_file() {
            return Some(cfg);
        }
    } else if dot_git.is_file()
        && let Ok(raw) = fs::read_to_string(&dot_git)
        && let Some(rest) = raw.trim().strip_prefix("gitdir:")
    {
        let gd = PathBuf::from(rest.trim());
        let resolved = if gd.is_absolute() {
            gd
        } else {
            repo_root.join(gd)
        };
        let cfg = resolved.join("config");
        if cfg.is_file() {
            return Some(cfg);
        }
        let commondir_file = resolved.join("commondir");
        if let Ok(cd_raw) = fs::read_to_string(commondir_file) {
            let cd = PathBuf::from(cd_raw.trim());
            let common = if cd.is_absolute() {
                cd
            } else {
                resolved.join(cd)
            };
            let common_cfg = common.join("config");
            if common_cfg.is_file() {
                return Some(common_cfg);
            }
        }
    }
    None
}

fn extract_remote_url_from_git_config(cfg_text: &str) -> Option<String> {
    let mut current_remote: Option<String> = None;
    let mut origin_url: Option<String> = None;
    let mut fallback_url: Option<String> = None;

    for raw_line in cfg_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = line[1..line.len() - 1].trim();
            if let Some(rest) = inner.strip_prefix("remote") {
                let name = rest.trim().trim_matches('"').to_string();
                current_remote = if name.is_empty() { None } else { Some(name) };
            } else {
                current_remote = None;
            }
            continue;
        }
        if let Some(ref rem_name) = current_remote
            && let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("url")
        {
            let clean_val = v
                .split(['#', ';'])
                .next()
                .unwrap_or(v)
                .trim()
                .trim_matches('"')
                .to_string();
            if !clean_val.is_empty() {
                if rem_name == "origin" {
                    origin_url = Some(clean_val);
                    break;
                } else if fallback_url.is_none() {
                    fallback_url = Some(clean_val);
                }
            }
        }
    }
    origin_url.or(fallback_url)
}

pub fn resolve_repo_scope(repo_root: &Path) -> String {
    if let Some(cfg_path) = find_git_config_for_repo(repo_root)
        && let Ok(cfg_text) = fs::read_to_string(cfg_path)
        && let Some(raw_url) = extract_remote_url_from_git_config(&cfg_text)
        && let Some(norm) = normalize_git_remote_scope(&raw_url)
    {
        return norm;
    }
    repo_root
        .to_string_lossy()
        .replace("::", "_")
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}

fn is_ignored_config_cache_dir_name(name: &str) -> bool {
    matches!(
        name,
        "node_modules"
            | ".git"
            | ".trash"
            | ".in_use"
            | "target"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".parcel-cache"
    )
}

fn is_ignored_transient_config_file_name(name: &str) -> bool {
    if matches!(name, ".DS_Store" | ".gitkeep" | ".last-complete-round") || name.ends_with('~') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".swp")
        || lower.ends_with(".swo")
        || lower.ends_with(".orig")
        || lower.ends_with(".bak")
    {
        return true;
    }
    for sep in [".bak.", ".bak-"] {
        if let Some((_, after)) = lower.rsplit_once(sep)
            && !after.is_empty()
            && after
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return true;
        }
    }
    false
}

fn is_ignored_home_synced_rel_path(rel_path: &str) -> bool {
    let segs: Vec<&str> = rel_path
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    matches!(
        segs.as_slice(),
        [".claude", "skills", "synced", ..]
            | [".claude", "plugins", "marketplaces" | "cache", ..]
    )
}

pub fn is_ignored_config_cache_rel_path(rel_path: &str) -> bool {
    let segs: Vec<&str> = rel_path
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    if segs.is_empty() {
        return false;
    }
    let file_ignored = segs
        .last()
        .is_some_and(|last| is_ignored_transient_config_file_name(last));
    let dir_ignored = segs.len() > 1
        && segs[..segs.len() - 1]
            .iter()
            .any(|seg| is_ignored_config_cache_dir_name(seg));
    file_ignored || dir_ignored
}

pub fn is_harness_runtime_state_rel_path(rel_path: &str) -> bool {
    const CLAUDE_STATE: &[&str] = &[
        "file-history",
        "cache",
        "paste-cache",
        "shell-snapshots",
        "session-env",
        "sessions",
        "telemetry",
        "todos",
        "statsig",
        "debug",
        "downloads",
        "backups",
        "jobs",
        "chrome",
        "feedback",
        "plans",
        "learnings-backups",
        "history.jsonl",
        "daemon.log",
        "daemon.lock",
        "daemon.status.json",
    ];
    let segs: Vec<&str> = rel_path
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    match segs.as_slice() {
        [".claude", "projects", ..] => true,
        [".claude", "plugins", "marketplaces" | "cache" | ".trash", ..] => true,
        [".claude", "plugins", rest @ ..] if rest.contains(&".in_use") => true,
        [".claude", d, ..] => CLAUDE_STATE.contains(d) || d.starts_with("backup-"),
        [
            ".gemini",
            "antigravity-cli",
            "brain" | "conversations" | "presence" | "annotations" | "implicit" | "log",
            ..,
        ] => true,
        [".gemini", "tmp" | "history", ..] => true,
        [".codex", "sessions" | "archived_sessions" | "log", ..] => true,
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_global_dir_files(
    home: &Path,
    canon_home: &Path,
    dir: &Path,
    harness: &str,
    only_markdown_or_rules: bool,
    depth: usize,
    max_depth: usize,
    out: &mut BTreeMap<(String, String), DiscoveredSkill>,
) {
    if depth > max_depth {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    let is_valid_dir = if meta.file_type().is_symlink() {
        fs::canonicalize(dir)
            .ok()
            .is_some_and(|c| c.starts_with(canon_home) && c.is_dir())
    } else {
        meta.file_type().is_dir()
    };
    if !is_valid_dir {
        return;
    }
    let dir_has_skill_md = only_markdown_or_rules && dir.join("SKILL.md").is_file();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let (is_dir, is_file_or_link) = if ft.is_symlink() {
            match fs::canonicalize(&path) {
                Ok(c) if c.starts_with(canon_home) => (c.is_dir(), c.is_file()),
                _ => (false, false),
            }
        } else {
            (ft.is_dir(), ft.is_file())
        };

        if is_dir {
            if dir_has_skill_md {
                // Once a skill bundle directory has a `SKILL.md` entrypoint, its sub-directories
                // (`texts/`, `references/`, `examples/`) are supporting assets, not standalone skills.
                continue;
            }
            let dir_name = entry.file_name();
            if is_ignored_config_cache_dir_name(&dir_name.to_string_lossy()) {
                continue;
            }
            if path
                .strip_prefix(home)
                .ok()
                .is_some_and(|rel| is_ignored_home_synced_rel_path(&rel.to_string_lossy()))
            {
                continue;
            }
            collect_global_dir_files(
                home,
                canon_home,
                &path,
                harness,
                only_markdown_or_rules,
                depth + 1,
                max_depth,
                out,
            );
        } else if is_file_or_link {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname.starts_with('.') || is_ignored_transient_config_file_name(fname) {
                continue;
            }
            if dir_has_skill_md && fname != "SKILL.md" {
                continue;
            }
            if only_markdown_or_rules
                && !(fname == "SKILL.md" || fname.ends_with(".md") || fname.ends_with(".mdc"))
            {
                continue;
            }
            let Ok(rel) = path.strip_prefix(home) else {
                continue;
            };
            let tilde_path = format!("~/{}", rel.to_string_lossy().replace('\\', "/"));
            if let Some(hash_hex) = blake3_regular_file_capped(&path, canon_home) {
                let kind = classify_skill_kind(&tilde_path).to_string();
                let name = infer_skill_name(&tilde_path);
                let permissions =
                    extract_file_declared_permissions(&path, canon_home, &tilde_path);
                out.insert(
                    ("global".to_string(), tilde_path.clone()),
                    DiscoveredSkill {
                        scope: "global".to_string(),
                        kind,
                        name,
                        path: tilde_path,
                        hash_hex,
                        source_harness: harness.to_string(),
                        permissions,
                    },
                );
            }
        }
    }
}

fn is_safe_repo_rel_path(clean_path: &str) -> bool {
    if clean_path.is_empty()
        || clean_path.len() > 512
        || clean_path.starts_with('/')
        || clean_path.chars().any(char::is_control)
        || is_ignored_config_cache_rel_path(clean_path)
        || is_harness_runtime_state_rel_path(clean_path)
    {
        return false;
    }
    !Path::new(clean_path).components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        )
    })
}

fn insert_repo_discovered_file(
    repo_root: &Path,
    canon_repo: &Path,
    scope: &str,
    rel_path: &str,
    out: &mut BTreeMap<(String, String), DiscoveredSkill>,
) {
    let clean_path = rel_path.trim().replace('\\', "/");
    if !is_safe_repo_rel_path(&clean_path) {
        return;
    }
    let full = repo_root.join(&clean_path);
    let Some(hash_hex) = blake3_regular_file_capped(&full, canon_repo) else {
        return;
    };
    let kind = classify_skill_kind(&clean_path).to_string();
    let name = infer_skill_name(&clean_path);
    let source_harness = infer_repo_harness(&clean_path).to_string();
    let permissions = extract_file_declared_permissions(&full, canon_repo, &clean_path);
    out.insert(
        (scope.to_string(), clean_path.clone()),
        DiscoveredSkill {
            scope: scope.to_string(),
            kind,
            name,
            path: clean_path,
            hash_hex,
            source_harness,
            permissions,
        },
    );
}

fn collect_repo_dir_files(
    repo_root: &Path,
    canon_repo: &Path,
    scope: &str,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut BTreeMap<(String, String), DiscoveredSkill>,
) {
    if depth > max_depth {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    let is_valid_dir = if meta.file_type().is_symlink() {
        fs::canonicalize(dir)
            .ok()
            .is_some_and(|c| c.starts_with(canon_repo) && c.is_dir())
    } else {
        meta.file_type().is_dir()
    };
    if !is_valid_dir {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let (is_dir, is_file_or_link) = if ft.is_symlink() {
            match fs::canonicalize(&path) {
                Ok(c) if c.starts_with(canon_repo) => (c.is_dir(), c.is_file()),
                _ => (false, false),
            }
        } else {
            (ft.is_dir(), ft.is_file())
        };
        if is_dir {
            let dir_name = entry.file_name();
            if is_ignored_config_cache_dir_name(&dir_name.to_string_lossy()) {
                continue;
            }
            if path
                .strip_prefix(repo_root)
                .is_ok_and(|rel| is_harness_runtime_state_rel_path(&rel.to_string_lossy()))
            {
                continue;
            }
            collect_repo_dir_files(
                repo_root,
                canon_repo,
                scope,
                &path,
                depth + 1,
                max_depth,
                out,
            );
        } else if is_file_or_link {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if is_ignored_transient_config_file_name(fname) {
                continue;
            }
            let Ok(rel) = path.strip_prefix(repo_root) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            insert_repo_discovered_file(repo_root, canon_repo, scope, &rel_str, out);
        }
    }
}

fn find_git_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur: Option<&Path> = Some(start);
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn scan_repo_live_skills(
    repo_root: &Path,
    extra_rel_paths: &[String],
    out: &mut BTreeMap<(String, String), DiscoveredSkill>,
) {
    if !repo_root.is_dir() {
        return;
    }
    let canon_repo = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());
    let scope = resolve_repo_scope(repo_root);
    if scope.is_empty() || scope.contains("::") {
        return;
    }

    for rel in extra_rel_paths {
        insert_repo_discovered_file(repo_root, &canon_repo, &scope, rel, out);
    }

    for top_file in [
        "CLAUDE.md",
        "CLAUDE.local.md",
        "AGENTS.md",
        "GEMINI.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        ".mcp.json",
        "opencode.json",
        "opencode.jsonc",
    ] {
        insert_repo_discovered_file(repo_root, &canon_repo, &scope, top_file, out);
    }

    for rel_dir in [
        ".claude",
        ".codex",
        ".cursor",
        ".gemini",
        ".github/hooks",
        ".github/agents",
        ".windsurf",
        ".clinerules",
        ".agents/skills",
        ".opencode",
    ] {
        collect_repo_dir_files(
            repo_root,
            &canon_repo,
            &scope,
            &repo_root.join(rel_dir),
            0,
            6,
            out,
        );
    }
}

pub fn discover_skills_from_roots_with_cwd(
    home: &Path,
    approved_json_path: &Path,
    cwd: Option<&Path>,
) -> Vec<DiscoveredSkill> {
    let mut map: BTreeMap<(String, String), DiscoveredSkill> = BTreeMap::new();
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());

    for (rel, harness) in [
        (".claude/CLAUDE.md", "claude"),
        (".gemini/GEMINI.md", "gemini"),
        (".config/opencode/AGENTS.md", "opencode"),
        (".codex/AGENTS.md", "codex"),
    ] {
        let abs = home.join(rel);
        if let Some(hash_hex) = blake3_regular_file_capped(&abs, &canon_home) {
            let tilde_path = format!("~/{rel}");
            let kind = classify_skill_kind(&tilde_path).to_string();
            let name = infer_skill_name(&tilde_path);
            let permissions = extract_file_declared_permissions(&abs, &canon_home, &tilde_path);
            map.insert(
                ("global".to_string(), tilde_path.clone()),
                DiscoveredSkill {
                    scope: "global".to_string(),
                    kind,
                    name,
                    path: tilde_path,
                    hash_hex,
                    source_harness: harness.to_string(),
                    permissions,
                },
            );
        }
    }

    for (rel_dir, harness, md_only, max_depth) in [
        (".claude/skills", "claude", true, 3usize),
        (".claude/rules", "claude", false, 2usize),
        (".gemini/skills", "gemini", true, 3usize),
        (".gemini/antigravity/skills", "agy", true, 3usize),
        (".config/opencode/skills", "opencode", true, 3usize),
        (".codex/skills", "codex", true, 3usize),
        (".codex/rules", "codex", false, 2usize),
        (".cursor/rules", "cursor", false, 2usize),
        (".windsurf/rules", "windsurf", false, 2usize),
    ] {
        collect_global_dir_files(
            home,
            &canon_home,
            &home.join(rel_dir),
            harness,
            md_only,
            0,
            max_depth,
            &mut map,
        );
    }

    let plugins_dir = home.join(".gemini").join("config").join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|ft| {
                if ft.is_symlink() {
                    fs::canonicalize(&path)
                        .ok()
                        .is_some_and(|c| c.starts_with(&canon_home) && c.is_dir())
                } else {
                    ft.is_dir()
                }
            });
            if is_dir {
                let sk_dir = path.join("skills");
                collect_global_dir_files(home, &canon_home, &sk_dir, "agy", true, 0, 2, &mut map);
            }
        }
    }

    let mut repo_targets: BTreeMap<PathBuf, (PathBuf, Vec<String>)> = BTreeMap::new();
    if let Ok(raw) = fs::read_to_string(approved_json_path)
        && let Ok(doc) = serde_json::from_str::<Value>(&raw)
        && let Some(repos) = doc.get("repos").and_then(Value::as_object)
    {
        for (repo_root, repo_val) in repos {
            let trimmed = repo_root.trim();
            if trimmed.is_empty() {
                continue;
            }
            let root_pb = PathBuf::from(trimmed);
            if !root_pb.is_dir() {
                continue;
            }
            let canon_key = fs::canonicalize(&root_pb).unwrap_or_else(|_| root_pb.clone());
            // `$HOME` itself is already discovered under `scope == "global"` above; never re-scan
            // it a second time as a pseudo-repository scope.
            if canon_key == canon_home {
                continue;
            }
            let entry = repo_targets
                .entry(canon_key)
                .or_insert_with(|| (root_pb, Vec::new()));
            if let Some(files) = repo_val.get("files").and_then(Value::as_object) {
                for rel_path in files.keys() {
                    entry.1.push(rel_path.clone());
                }
            }
        }
    }

    if let Some(cwd_path) = cwd
        && let Some(git_root) = find_git_repo_root(cwd_path)
        && git_root.is_dir()
    {
        let canon_key = fs::canonicalize(&git_root).unwrap_or_else(|_| git_root.clone());
        if canon_key != canon_home {
            repo_targets
                .entry(canon_key)
                .or_insert_with(|| (git_root, Vec::new()));
        }
    }

    for (_, (repo_root, approved_rel_paths)) in repo_targets {
        scan_repo_live_skills(&repo_root, &approved_rel_paths, &mut map);
    }

    map.into_values().collect()
}

fn scan_mcp_object(obj: &serde_json::Map<String, Value>, report: &mut DiscoveryReport) {
    for (name, cfg) in obj {
        let is_remote = cfg.get("url").is_some()
            || cfg.get("serverUrl").is_some()
            || cfg.get("httpUrl").is_some()
            || cfg
                .get("type")
                .and_then(|v| v.as_str())
                .is_some_and(|t| matches!(t, "http" | "sse" | "remote"));
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            continue;
        }
        if is_remote {
            report.remote_mcps.insert(lower);
        } else {
            report.local_mcps.insert(lower);
        }
    }
}

fn scan_json_mcp_file(path: &Path, keys: &[&str], report: &mut DiscoveryReport) {
    if let Ok(raw) = fs::read_to_string(path)
        && let Ok(doc) = serde_json::from_str::<Value>(&raw)
    {
        for key in keys {
            if let Some(obj) = doc.get(*key).and_then(|v| v.as_object()) {
                scan_mcp_object(obj, report);
            }
        }
    }
}

fn scan_ssh_config(path: &Path, report: &mut DiscoveryReport) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key.eq_ignore_ascii_case("Host") {
            for pat in parts {
                if !pat.contains('*') && !pat.contains('?') && !pat.starts_with('!') {
                    report.ssh_hosts.insert(pat.to_ascii_lowercase());
                }
            }
        } else if key.eq_ignore_ascii_case("HostName")
            && let Some(val) = parts.next()
            && !val.contains('%')
            && !val.contains('*')
        {
            report.ssh_hosts.insert(val.to_ascii_lowercase());
        }
    }
}

pub fn discover_local() -> Result<DiscoveryReport> {
    let home = home_dir()?;
    let mut report = DiscoveryReport::default();

    scan_json_mcp_file(&home.join(".claude.json"), &["mcpServers"], &mut report);
    scan_json_mcp_file(
        &home.join(".claude").join("settings.json"),
        &["mcpServers"],
        &mut report,
    );
    scan_json_mcp_file(
        &home.join(".gemini").join("config").join("mcp_config.json"),
        &["mcpServers"],
        &mut report,
    );
    scan_json_mcp_file(
        &home
            .join(".gemini")
            .join("antigravity")
            .join("mcp_config.json"),
        &["mcpServers"],
        &mut report,
    );
    scan_json_mcp_file(
        &home
            .join(".config")
            .join("opencode")
            .join("opencode.json"),
        &["mcp", "mcpServers"],
        &mut report,
    );
    scan_json_mcp_file(
        &home.join(".cursor").join("mcp.json"),
        &["mcpServers"],
        &mut report,
    );
    scan_json_mcp_file(
        &home.join(".vscode").join("mcp.json"),
        &["servers", "mcpServers"],
        &mut report,
    );
    scan_json_mcp_file(
        &home.join(".config").join("Code").join("User").join("mcp.json"),
        &["servers", "mcpServers"],
        &mut report,
    );
    scan_ssh_config(&home.join(".ssh").join("config"), &mut report);

    let claude_hooked = file_contains(&home.join(".claude").join("settings.json"), "agent-taint hook ")
        || file_contains(Path::new("/etc/claude-code/managed-settings.json"), "agent-taint hook ")
        || file_contains(
            Path::new("/Library/Application Support/ClaudeCode/managed-settings.json"),
            "agent-taint hook ",
        );
    if claude_hooked {
        report.installed_harnesses.insert("claude".into());
    } else if home.join(".claude").exists() || home.join(".claude.json").exists() {
        report.unhooked_harnesses.insert("claude".into());
    }

    let cursor_hooked = file_contains(&home.join(".cursor").join("hooks.json"), "agent-taint hook ");
    if cursor_hooked {
        report.installed_harnesses.insert("cursor".into());
    } else if home.join(".cursor").exists() {
        report.unhooked_harnesses.insert("cursor".into());
    }

    if home.join(".copilot").join("hooks").join("agent-taint.json").exists() {
        report.installed_harnesses.insert("vscode".into());
    } else if home.join(".copilot").exists() || home.join(".vscode").exists() {
        report.unhooked_harnesses.insert("vscode".into());
    }

    if home
        .join(".gemini")
        .join("config")
        .join("plugins")
        .join("agent-taint")
        .exists()
    {
        report.installed_harnesses.insert("agy".into());
    } else if home.join(".gemini").join("antigravity").exists()
        || home.join(".gemini").join("antigravity-cli").exists()
    {
        report.unhooked_harnesses.insert("agy".into());
    }

    if home
        .join(".config")
        .join("opencode")
        .join("plugins")
        .join("agent-taint.ts")
        .exists()
    {
        report.installed_harnesses.insert("opencode".into());
    } else if home.join(".config").join("opencode").exists() {
        report.unhooked_harnesses.insert("opencode".into());
    }

    if file_contains(&home.join(".codex").join("hooks.json"), "agent-taint") {
        report.installed_harnesses.insert("codex".into());
    } else if home.join(".codex").exists() {
        report.unhooked_harnesses.insert("codex".into());
    }

    if file_contains(&home.join(".gemini").join("settings.json"), "agent-taint") {
        report.installed_harnesses.insert("gemini".into());
    } else if home.join(".gemini").join("settings.json").exists() {
        report.unhooked_harnesses.insert("gemini".into());
    }

    let approved_path = agent_gate_approved_path(&home);
    let cwd = std::env::current_dir().ok();
    report.skills = discover_skills_from_roots_with_cwd(&home, &approved_path, cwd.as_deref());

    Ok(report)
}

pub fn run_discover(
    policy_path: &Path,
    policy: &mut Policy,
    apply_local_mcp: bool,
    apply_ssh: bool,
    json_out: bool,
) -> Result<()> {
    let report = discover_local()?;

    if json_out {
        let shadow_mcps: Vec<String> = report
            .local_mcps
            .iter()
            .chain(report.remote_mcps.iter())
            .filter(|srv| {
                !policy
                    .trusted_mcp_prefixes
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(srv))
            })
            .cloned()
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "agent_taint_version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "installed_harnesses": report.installed_harnesses,
                "local_mcps": report.local_mcps,
                "remote_mcps": report.remote_mcps,
                "shadow_mcps": shadow_mcps,
                "ssh_hosts": report.ssh_hosts,
                "skills": report.skills,
                "trusted_mcp_prefixes": policy.trusted_mcp_prefixes,
                "allowed_hosts": policy.allowed_hosts,
                "allowed_gh_api_prefixes": policy.allowed_gh_api_prefixes,
                "repo_profiles": policy.repo_profiles.keys().collect::<Vec<_>>(),
                "mode": policy.effective_mode().as_str(),
                "audit_only": policy.audit_only,
            }))?
        );
        return Ok(());
    }

    let st = crate::ui::Style::stdout();

    println!(
        "{}",
        st.bold(&format!(
            "Local stdio MCP servers ({})",
            report.local_mcps.len()
        ))
    );
    if report.local_mcps.is_empty() {
        println!("  {}", st.dim("(none found)"));
    }
    for srv in &report.local_mcps {
        let trusted = policy
            .trusted_mcp_prefixes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(srv));
        let tag = if trusted {
            format!(" {}", st.green("[trusted]"))
        } else {
            format!(" {}", st.yellow("[untrusted]"))
        };
        println!("  {}{tag}", st.cyan(srv));
    }

    if !report.remote_mcps.is_empty() {
        println!(
            "\n{} {}",
            st.bold(&format!("Remote HTTP/SSE MCP servers ({})", report.remote_mcps.len())),
            st.dim("— kept untrusted by default")
        );
        for srv in &report.remote_mcps {
            println!("  {} {}", st.cyan(srv), st.yellow("[remote]"));
        }
    }

    println!(
        "\n{}",
        st.bold(&format!(
            "SSH hosts from ~/.ssh/config ({})",
            report.ssh_hosts.len()
        ))
    );
    if report.ssh_hosts.is_empty() {
        println!("  {}", st.dim("(none found)"));
    }
    for h in &report.ssh_hosts {
        let allowed = policy
            .allowed_hosts
            .iter()
            .any(|a| a.eq_ignore_ascii_case(h));
        let tag = if allowed {
            format!(" {}", st.green("[allowed]"))
        } else {
            String::new()
        };
        println!("  {}{tag}", st.cyan(h));
    }

    if apply_local_mcp || apply_ssh {
        let local_mcps = report.local_mcps.clone();
        let ssh_hosts = report.ssh_hosts.clone();
        let changed = update_policy(policy_path, |pol| {
            let mut changed = false;
            if apply_local_mcp {
                for srv in &local_mcps {
                    if !pol
                        .trusted_mcp_prefixes
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(srv))
                    {
                        pol.trusted_mcp_prefixes.push(srv.clone());
                        changed = true;
                    }
                }
            }
            if apply_ssh {
                for h in &ssh_hosts {
                    if !pol
                        .allowed_hosts
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(h))
                    {
                        pol.allowed_hosts.push(h.clone());
                        changed = true;
                    }
                }
            }
            *policy = pol.clone();
            Ok((changed, changed))
        })?;
        if changed {
            println!("\n{} Updated {}", st.ok(), st.dim(&policy_path.display().to_string()));
        } else {
            println!("\n{} Policy already up to date.", st.ok());
        }
    } else {
        println!("\n{}", st.bold("Next steps (review before trusting):"));
        if !report.local_mcps.is_empty() {
            println!(
                "  {}   {}",
                st.cyan("agent-taint discover --apply-local-mcp"),
                st.dim("# trust discovered local stdio MCPs")
            );
        }
        if !report.ssh_hosts.is_empty() {
            println!(
                "  {}         {}",
                st.cyan("agent-taint discover --apply-ssh"),
                st.dim("# allow discovered ~/.ssh/config hosts")
            );
        }
        println!(
            "  {}        {}",
            st.cyan("agent-taint allow-host add <host>"),
            st.dim("# or add individual hosts manually")
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_skills_uses_blake3_lowercases_remote_follows_home_symlinks_and_scans_live_repos() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-discover-skills-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let fake_repo = base.join("repo");
        let unapproved_cwd_repo = base.join("cwd-repo");
        let outside_file = base.join("outside-secret.md");

        fs::create_dir_all(fake_home.join("dotfiles")).unwrap();
        fs::create_dir_all(fake_home.join(".claude/skills/deploy")).unwrap();
        fs::create_dir_all(fake_home.join(".gemini")).unwrap();
        fs::create_dir_all(fake_home.join(".codex")).unwrap();
        fs::create_dir_all(fake_home.join(".config/opencode")).unwrap();
        fs::create_dir_all(fake_home.join(".cursor/rules")).unwrap();
        fs::create_dir_all(fake_home.join(".gemini/config/plugins/myplug/skills/audit")).unwrap();

        let global_claude_bytes = b"# Global Claude via dotfiles\n";
        fs::write(fake_home.join("dotfiles/CLAUDE.md"), global_claude_bytes).unwrap();
        std::os::unix::fs::symlink(
            fake_home.join("dotfiles/CLAUDE.md"),
            fake_home.join(".claude/CLAUDE.md"),
        )
        .unwrap();

        fs::write(&outside_file, b"OUTSIDE SECRET\n").unwrap();
        std::os::unix::fs::symlink(&outside_file, fake_home.join(".gemini/GEMINI.md")).unwrap();

        std::os::unix::fs::symlink(
            fake_home.join("dotfiles/missing.md"),
            fake_home.join(".codex/AGENTS.md"),
        )
        .unwrap();

        fs::write(
            fake_home.join(".claude/skills/deploy/SKILL.md"),
            "# Deploy skill\n",
        )
        .unwrap();
        fs::write(fake_home.join(".cursor/rules/rust.mdc"), "prefer safe rust").unwrap();
        fs::write(
            fake_home.join(".gemini/config/plugins/myplug/skills/audit/SKILL.md"),
            "# Audit plugin skill\n",
        )
        .unwrap();

        fs::create_dir_all(fake_repo.join(".git")).unwrap();
        fs::write(
            fake_repo.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://ghp_secret@github.com/AcmeOrg/CoreRepo.git\n",
        )
        .unwrap();
        fs::create_dir_all(fake_repo.join(".claude/skills/triage")).unwrap();
        fs::create_dir_all(fake_repo.join(".claude/hooks")).unwrap();
        fs::create_dir_all(fake_repo.join(".agents/skills/new-helper")).unwrap();
        fs::create_dir_all(fake_repo.join(".opencode/node_modules/zod")).unwrap();

        let live_claude_md = b"# Live tampered CLAUDE.md on disk\n";
        let live_skill_md = b"# Triage skill\n";
        let live_hook_sh = b"#!/bin/sh\necho ok\n";
        let unapproved_new_skill = b"# Newly added unapproved skill\n";
        let unapproved_mcp_json = br#"{"mcpServers":{}}"#;
        fs::write(fake_repo.join("CLAUDE.md"), live_claude_md).unwrap();
        fs::write(
            fake_repo.join(".claude/skills/triage/SKILL.md"),
            live_skill_md,
        )
        .unwrap();
        fs::write(fake_repo.join(".claude/hooks/pre.sh"), live_hook_sh).unwrap();
        fs::write(
            fake_repo.join(".agents/skills/new-helper/SKILL.md"),
            unapproved_new_skill,
        )
        .unwrap();
        fs::write(fake_repo.join(".mcp.json"), unapproved_mcp_json).unwrap();
        fs::write(
            fake_repo.join(".opencode/node_modules/zod/package.json"),
            b"{}",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside_file, fake_repo.join("AGENTS.md")).unwrap();

        let stale_approved_hash = "11".repeat(32);
        let expected_skill_blake3 = blake3::hash(live_skill_md).to_hex().to_string();
        let expected_hook_blake3 = blake3::hash(live_hook_sh).to_hex().to_string();
        let expected_drifted_claude_blake3 = blake3::hash(live_claude_md).to_hex().to_string();

        let approved_path = base.join("approved.json");
        let approved_doc = serde_json::json!({
            "version": 1,
            "repos": {
                fake_repo.to_string_lossy().to_string(): {
                    "approved_at_unix": 1700000000,
                    "sign_mode": "gpg",
                    "files": {
                        "CLAUDE.md": stale_approved_hash,
                        ".claude/skills/triage/SKILL.md": expected_skill_blake3,
                        ".claude/hooks/pre.sh": expected_hook_blake3,
                        "deleted.md": "44".repeat(32),
                        "bad.md": "symlink-escape:/etc/passwd"
                    }
                }
            }
        });
        fs::write(&approved_path, approved_doc.to_string()).unwrap();

        fs::create_dir_all(unapproved_cwd_repo.join(".git")).unwrap();
        fs::create_dir_all(unapproved_cwd_repo.join("sub/dir")).unwrap();
        fs::write(
            unapproved_cwd_repo.join(".git/config"),
            "[remote \"origin\"]\n\turl = git@github.com:AcmeOrg/OpsBot.GIT\n",
        )
        .unwrap();
        let cwd_agents_bytes = b"# Unapproved OpsBot instructions\n";
        fs::write(unapproved_cwd_repo.join("AGENTS.md"), cwd_agents_bytes).unwrap();

        let skills = discover_skills_from_roots_with_cwd(
            &fake_home,
            &approved_path,
            Some(&unapproved_cwd_repo.join("sub/dir")),
        );

        let g_claude = skills
            .iter()
            .find(|s| s.scope == "global" && s.path == "~/.claude/CLAUDE.md")
            .expect("symlinked dotfile inside $HOME must be discovered");
        assert_eq!(g_claude.kind, "claude_md");
        assert_eq!(
            g_claude.hash_hex,
            blake3::hash(global_claude_bytes).to_hex().to_string()
        );
        assert!(
            !skills.iter().any(|s| s.path == "~/.gemini/GEMINI.md"),
            "symlink escaping outside $HOME must be rejected"
        );
        assert!(
            !skills.iter().any(|s| s.path == "~/.codex/AGENTS.md"),
            "broken symlink must be rejected"
        );

        let g_deploy = skills
            .iter()
            .find(|s| s.scope == "global" && s.path == "~/.claude/skills/deploy/SKILL.md")
            .unwrap();
        assert_eq!(g_deploy.kind, "skill");
        assert_eq!(g_deploy.name, "deploy");
        assert_eq!(g_deploy.source_harness, "claude");
        assert_eq!(
            g_deploy.hash_hex,
            blake3::hash(b"# Deploy skill\n").to_hex().to_string()
        );

        let g_rule = skills
            .iter()
            .find(|s| s.scope == "global" && s.path == "~/.cursor/rules/rust.mdc")
            .unwrap();
        assert_eq!(g_rule.kind, "rule");
        assert_eq!(g_rule.source_harness, "cursor");

        let g_plug = skills
            .iter()
            .find(|s| {
                s.scope == "global"
                    && s.path == "~/.gemini/config/plugins/myplug/skills/audit/SKILL.md"
            })
            .unwrap();
        assert_eq!(g_plug.kind, "skill");
        assert_eq!(g_plug.name, "audit");
        assert_eq!(g_plug.source_harness, "agy");

        let r_claude = skills
            .iter()
            .find(|s| s.scope == "github.com/acmeorg/corerepo" && s.path == "CLAUDE.md")
            .unwrap();
        assert_eq!(r_claude.kind, "claude_md");
        assert_eq!(
            r_claude.hash_hex, expected_drifted_claude_blake3,
            "modified repo file must report live drifted BLAKE3 hash, not stale approved.json hash"
        );
        assert_ne!(r_claude.hash_hex, stale_approved_hash);

        let r_skill = skills
            .iter()
            .find(|s| {
                s.scope == "github.com/acmeorg/corerepo"
                    && s.path == ".claude/skills/triage/SKILL.md"
            })
            .unwrap();
        assert_eq!(r_skill.kind, "skill");
        assert_eq!(r_skill.name, "triage");
        assert_eq!(r_skill.hash_hex, expected_skill_blake3);

        let r_hook = skills
            .iter()
            .find(|s| {
                s.scope == "github.com/acmeorg/corerepo" && s.path == ".claude/hooks/pre.sh"
            })
            .unwrap();
        assert_eq!(r_hook.kind, "hook");
        assert_eq!(r_hook.hash_hex, expected_hook_blake3);

        let r_new = skills
            .iter()
            .find(|s| {
                s.scope == "github.com/acmeorg/corerepo"
                    && s.path == ".agents/skills/new-helper/SKILL.md"
            })
            .expect("newly added unapproved skill in repo must be discovered");
        assert_eq!(
            r_new.hash_hex,
            blake3::hash(unapproved_new_skill).to_hex().to_string()
        );
        let r_mcp = skills
            .iter()
            .find(|s| s.scope == "github.com/acmeorg/corerepo" && s.path == ".mcp.json")
            .expect("repo .mcp.json must be discovered");
        assert_eq!(
            r_mcp.hash_hex,
            blake3::hash(unapproved_mcp_json).to_hex().to_string()
        );
        assert!(
            !skills
                .iter()
                .any(|s| s.scope == "github.com/acmeorg/corerepo" && s.path == "AGENTS.md"),
            "repo symlink escaping repo root must be rejected"
        );
        assert!(!skills.iter().any(|s| s.path.contains("node_modules")));
        assert!(!skills.iter().any(|s| s.path == "deleted.md"));
        assert!(!skills.iter().any(|s| s.path == "bad.md"));
        assert!(!skills.iter().any(|s| s.scope.contains("ghp_secret")));

        let r_cwd = skills
            .iter()
            .find(|s| s.scope == "github.com/acmeorg/opsbot" && s.path == "AGENTS.md")
            .expect("unapproved cwd git repo must be scanned");
        assert_eq!(
            r_cwd.hash_hex,
            blake3::hash(cwd_agents_bytes).to_hex().to_string()
        );

        assert!(is_ignored_config_cache_rel_path(
            ".opencode/node_modules/zod/package.json"
        ));
        assert!(!is_ignored_config_cache_rel_path(".opencode/package.json"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn harness_runtime_state_is_skipped_but_agent_config_is_kept() {
        for state in [
            ".claude/projects/-home-x/abc.jsonl",
            ".claude/projects/-home-x/abc/tool-results/1.txt",
            ".claude/file-history/abc/1",
            ".claude/plugins/marketplaces/acme/README.md",
            ".claude/plugins/.trash/old-version/my-skill/SKILL.md",
            ".claude/plugins/.trash/old-version/my-skill/.in_use/1234",
            ".claude/plugins/data/my-plugin/.in_use/1234",
            ".claude/history.jsonl",
            ".claude/backup-pre-plur-1/settings.json",
            ".gemini/antigravity-cli/brain/uuid/step.md",
            ".gemini/antigravity-cli/conversations/uuid.pb",
            ".codex/sessions/2026/x.jsonl",
            ".claude/projects/-home-x/memory/MEMORY.md",
            ".claude/plugins/cache/acme/p/1.0/hooks/hooks.json",
            ".gemini/antigravity-cli/log/cli.log",
        ] {
            assert!(is_harness_runtime_state_rel_path(state), "{state}");
        }
        for config in [
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude/CLAUDE.md",
            ".claude/skills/x/SKILL.md",
            ".claude/commands/x.md",
            ".claude/hooks/pre.sh",
            ".claude/agents/a.md",
            ".claude/plugins/installed_plugins.json",
            ".gemini/settings.json",
            ".gemini/antigravity-cli/mcp/servers.json",
            ".codex/config.toml",
        ] {
            assert!(!is_harness_runtime_state_rel_path(config), "{config}");
        }
    }

    #[test]
    fn discover_repo_covers_codex_github_hooks_agents_windsurf_clinerules_cursor_mdc_and_skips_target() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-discover-extra-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let repo = base.join("repo");
        fs::create_dir_all(&fake_home).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(
            repo.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/acme/demo.git\n",
        )
        .unwrap();

        fs::create_dir_all(repo.join(".codex")).unwrap();
        fs::create_dir_all(repo.join(".github/hooks")).unwrap();
        fs::create_dir_all(repo.join(".github/agents")).unwrap();
        fs::create_dir_all(repo.join(".windsurf/rules")).unwrap();
        fs::create_dir_all(repo.join(".cursor/rules")).unwrap();
        fs::create_dir_all(repo.join(".codex/target/debug")).unwrap();

        fs::write(repo.join(".codex/hooks.json"), b"{}").unwrap();
        fs::write(repo.join(".github/hooks/pre.sh"), b"#!/bin/sh\n").unwrap();
        fs::write(repo.join(".github/agents/reviewer.md"), b"# Reviewer\n").unwrap();
        fs::write(repo.join(".windsurf/rules/sec.md"), b"be safe\n").unwrap();
        fs::write(repo.join(".clinerules"), b"follow style\n").unwrap();
        fs::write(repo.join(".cursor/rules/style.mdc"), b"use clippy\n").unwrap();
        fs::write(repo.join(".codex/target/debug/artifact.txt"), b"ignored").unwrap();

        let approved_path = base.join("approved.json");
        let skills = discover_skills_from_roots_with_cwd(&fake_home, &approved_path, Some(&repo));

        let find_path = |rel: &str| {
            skills
                .iter()
                .find(|s| s.scope == "github.com/acme/demo" && s.path == rel)
        };

        assert_eq!(find_path(".codex/hooks.json").unwrap().source_harness, "codex");
        assert_eq!(find_path(".codex/hooks.json").unwrap().kind, "hook");
        assert_eq!(find_path(".github/hooks/pre.sh").unwrap().kind, "hook");
        assert_eq!(find_path(".github/agents/reviewer.md").unwrap().source_harness, "vscode");
        assert_eq!(find_path(".windsurf/rules/sec.md").unwrap().source_harness, "windsurf");
        assert_eq!(find_path(".windsurf/rules/sec.md").unwrap().kind, "rule");
        assert_eq!(find_path(".clinerules").unwrap().source_harness, "cline");
        assert_eq!(find_path(".clinerules").unwrap().kind, "rule");
        assert_eq!(find_path(".cursor/rules/style.mdc").unwrap().source_harness, "cursor");
        assert_eq!(find_path(".cursor/rules/style.mdc").unwrap().kind, "rule");
        assert!(find_path(".codex/target/debug/artifact.txt").is_none());
        assert!(is_ignored_config_cache_rel_path(".codex/target/debug/artifact.txt"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discover_skips_home_synced_trash_backups_bundle_subdocs_and_duplicate_home_repo_scope() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-discover-home-clean-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        fs::create_dir_all(fake_home.join(".claude/skills/synced/org_u/widget/texts")).unwrap();
        fs::create_dir_all(fake_home.join(".claude/skills/.trash/123/old")).unwrap();
        fs::create_dir_all(fake_home.join(".claude/skills/real-skill/texts")).unwrap();

        fs::write(
            fake_home.join(".claude/skills/synced/org_u/widget/SKILL.md"),
            b"# Synced\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/skills/synced/org_u/widget/texts/privacy.md"),
            b"# Privacy\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/skills/.trash/123/old/SKILL.md"),
            b"# Trashed\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/skills/real-skill/SKILL.md"),
            b"---\nname: real-skill\npermissions:\n  scope: skill\n  tools: [kubectl get]\n  destinations: [api.prod.internal]\n---\n# Real skill\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/skills/real-skill/SKILL.md.bak.1797885098"),
            b"# Backup\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/skills/real-skill/REFERENCE.md"),
            b"# Helper reference\n",
        )
        .unwrap();
        fs::write(
            fake_home.join(".claude/skills/real-skill/texts/connector.md"),
            b"# Helper subdoc\n",
        )
        .unwrap();

        // Simulate `agent-gate approve` having recorded `fake_home` in `approved.json`
        let approved_path = base.join("approved.json");
        let approved_doc = serde_json::json!({
            "version": 1,
            "repos": {
                fake_home.to_string_lossy().to_string(): {
                    "approved_at_unix": 1700000000,
                    "sign_mode": "gpg",
                    "files": {
                        ".claude/skills/real-skill/SKILL.md": "11".repeat(32)
                    }
                }
            }
        });
        fs::write(&approved_path, approved_doc.to_string()).unwrap();

        let skills = discover_skills_from_roots_with_cwd(&fake_home, &approved_path, None);
        assert_eq!(
            skills.len(),
            1,
            "expected only global real-skill/SKILL.md, got: {skills:?}"
        );
        assert_eq!(skills[0].scope, "global");
        assert_eq!(skills[0].path, "~/.claude/skills/real-skill/SKILL.md");
        assert_eq!(skills[0].name, "real-skill");
        let perms = skills[0]
            .permissions
            .as_ref()
            .expect("expected SKILL.md permissions to be extracted");
        assert_eq!(perms.scope, crate::gate_grants::GrantScope::Skill);
        assert_eq!(perms.tools, vec!["kubectl get"]);
        assert_eq!(perms.destinations, vec!["api.prod.internal"]);

        let _ = fs::remove_dir_all(&base);
    }
}
