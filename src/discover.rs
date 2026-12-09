use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::policy::{Policy, update_policy};

const MAX_SKILL_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredSkill {
    pub scope: String,
    pub kind: String,
    pub name: String,
    pub path: String,
    pub hash_hex: String,
    pub source_harness: String,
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
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        let cand = PathBuf::from(&xdg).join("agent-gate");
        if crate::state::is_trusted_xdg_override(&cand, home, cwd.as_deref()) {
            return cand.join("approved.json");
        }
    }
    home.join(".config").join("agent-gate").join("approved.json")
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_SKILL_FILE_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Some(out)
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
    if p.starts_with(".claude/") || p == "CLAUDE.md" || p == "CLAUDE.local.md" {
        "claude"
    } else if p.starts_with(".cursor/") || p == ".cursorrules" {
        "cursor"
    } else if p.starts_with(".gemini/") || p == "GEMINI.md" {
        "gemini"
    } else if p.starts_with(".opencode/") || p == "opencode.json" || p == "opencode.jsonc" {
        "opencode"
    } else if p.starts_with(".vscode/") || p.starts_with(".github/") {
        "vscode"
    } else {
        "agent-gate"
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
        let clean_path = path.trim_matches('/').trim_end_matches(".git");
        if host.is_empty() || clean_path.is_empty() {
            return None;
        }
        format!("{host}/{clean_path}")
    } else if let Some((left, path)) = s.split_once(':') {
        if left.contains('/') {
            return None;
        }
        let host = left
            .split_once('@')
            .map(|(_, h)| h)
            .unwrap_or(left)
            .to_ascii_lowercase();
        let clean_path = path
            .trim_matches('/')
            .trim_end_matches(".git");
        if host.is_empty() || clean_path.is_empty() {
            return None;
        }
        format!("{host}/{clean_path}")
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

fn collect_global_dir_files(
    home: &Path,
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
    if !meta.file_type().is_dir() {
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
        if ft.is_dir() {
            collect_global_dir_files(
                home,
                &path,
                harness,
                only_markdown_or_rules,
                depth + 1,
                max_depth,
                out,
            );
        } else if ft.is_file() {
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            if fname.starts_with('.') {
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
            if let Some(hash_hex) = sha256_file_hex(&path) {
                let kind = classify_skill_kind(&tilde_path).to_string();
                let name = infer_skill_name(&tilde_path);
                out.insert(
                    ("global".to_string(), tilde_path.clone()),
                    DiscoveredSkill {
                        scope: "global".to_string(),
                        kind,
                        name,
                        path: tilde_path,
                        hash_hex,
                        source_harness: harness.to_string(),
                    },
                );
            }
        }
    }
}

pub fn discover_skills_from_roots(home: &Path, approved_json_path: &Path) -> Vec<DiscoveredSkill> {
    let mut map: BTreeMap<(String, String), DiscoveredSkill> = BTreeMap::new();

    // 1. User-level global instructions, skills, and rules (SHA-256 64-hex)
    for (rel, harness) in [
        (".claude/CLAUDE.md", "claude"),
        (".gemini/GEMINI.md", "gemini"),
        (".config/opencode/AGENTS.md", "opencode"),
        (".codex/AGENTS.md", "codex"),
    ] {
        let abs = home.join(rel);
        if let Some(hash_hex) = sha256_file_hex(&abs) {
            let tilde_path = format!("~/{rel}");
            let kind = classify_skill_kind(&tilde_path).to_string();
            let name = infer_skill_name(&tilde_path);
            map.insert(
                ("global".to_string(), tilde_path.clone()),
                DiscoveredSkill {
                    scope: "global".to_string(),
                    kind,
                    name,
                    path: tilde_path,
                    hash_hex,
                    source_harness: harness.to_string(),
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
        (".cursor/rules", "cursor", false, 2usize),
    ] {
        collect_global_dir_files(
            home,
            &home.join(rel_dir),
            harness,
            md_only,
            0,
            max_depth,
            &mut map,
        );
    }

    // Plugin skills under ~/.gemini/config/plugins/<plugin>/skills/*/SKILL.md
    let plugins_dir = home.join(".gemini").join("config").join("plugins");
    if let Ok(entries) = fs::read_dir(&plugins_dir) {
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                let sk_dir = entry.path().join("skills");
                collect_global_dir_files(home, &sk_dir, "agy", true, 0, 2, &mut map);
            }
        }
    }

    // 2. Repo-level agent-gate entries from ~/.config/agent-gate/approved.json (exact BLAKE3 64-hex digests)
    if let Ok(raw) = fs::read_to_string(approved_json_path)
        && let Ok(doc) = serde_json::from_str::<Value>(&raw)
        && let Some(repos) = doc.get("repos").and_then(Value::as_object)
    {
        for (repo_root, repo_val) in repos {
            if repo_root.trim().is_empty() {
                continue;
            }
            let scope = resolve_repo_scope(Path::new(repo_root));
            if scope.is_empty() || scope.contains("::") {
                continue;
            }
            let Some(files) = repo_val.get("files").and_then(Value::as_object) else {
                continue;
            };
            for (rel_path, hash_val) in files {
                let clean_path = rel_path.trim().replace('\\', "/");
                if clean_path.is_empty()
                    || clean_path.len() > 512
                    || clean_path.chars().any(char::is_control)
                {
                    continue;
                }
                let Some(hash_str) = hash_val.as_str().map(str::trim) else {
                    continue;
                };
                if hash_str.len() != 64 || !hash_str.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let kind = classify_skill_kind(&clean_path).to_string();
                let name = infer_skill_name(&clean_path);
                let source_harness = infer_repo_harness(&clean_path).to_string();
                map.insert(
                    (scope.clone(), clean_path.clone()),
                    DiscoveredSkill {
                        scope: scope.clone(),
                        kind,
                        name,
                        path: clean_path,
                        hash_hex: hash_str.to_ascii_lowercase(),
                        source_harness,
                    },
                );
            }
        }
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
    } else if home.join(".gemini").join("antigravity").exists() {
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
    report.skills = discover_skills_from_roots(&home, &approved_path);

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
    fn discover_skills_collects_global_sha256_and_agent_gate_blake3_repo_entries() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-discover-skills-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let fake_home = base.join("home");
        let fake_repo = base.join("repo");

        fs::create_dir_all(fake_home.join(".claude/skills/deploy")).unwrap();
        fs::create_dir_all(fake_home.join(".cursor/rules")).unwrap();
        fs::create_dir_all(fake_home.join(".gemini/config/plugins/myplug/skills/audit")).unwrap();
        fs::write(fake_home.join(".claude/CLAUDE.md"), "# Global Claude\n").unwrap();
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

        // Repo with git remote URL + embedded credentials (must be stripped!)
        fs::create_dir_all(fake_repo.join(".git")).unwrap();
        fs::write(
            fake_repo.join(".git/config"),
            "[remote \"origin\"]\n\turl = https://ghp_secret@github.com/AcmeOrg/CoreRepo.git\n",
        )
        .unwrap();

        let blake3_claude_md = "11".repeat(32);
        let blake3_skill = "22".repeat(32);
        let blake3_hook = "33".repeat(32);
        let approved_path = base.join("approved.json");
        let approved_doc = serde_json::json!({
            "version": 1,
            "repos": {
                fake_repo.to_string_lossy().to_string(): {
                    "approved_at_unix": 1700000000,
                    "sign_mode": "gpg",
                    "files": {
                        "CLAUDE.md": blake3_claude_md,
                        ".claude/skills/triage/SKILL.md": blake3_skill,
                        ".claude/hooks/pre.sh": blake3_hook,
                        "bad.md": "symlink-escape:/etc/passwd"
                    }
                }
            }
        });
        fs::write(&approved_path, approved_doc.to_string()).unwrap();

        let skills = discover_skills_from_roots(&fake_home, &approved_path);

        // Global SHA-256 entries
        let g_claude = skills
            .iter()
            .find(|s| s.scope == "global" && s.path == "~/.claude/CLAUDE.md")
            .unwrap();
        assert_eq!(g_claude.kind, "claude_md");
        assert_eq!(g_claude.hash_hex.len(), 64);

        let g_deploy = skills
            .iter()
            .find(|s| s.scope == "global" && s.path == "~/.claude/skills/deploy/SKILL.md")
            .unwrap();
        assert_eq!(g_deploy.kind, "skill");
        assert_eq!(g_deploy.name, "deploy");
        assert_eq!(g_deploy.source_harness, "claude");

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

        // Repo BLAKE3 entries preserve exact digest and normalize git remote without credentials
        let r_claude = skills
            .iter()
            .find(|s| s.scope == "github.com/AcmeOrg/CoreRepo" && s.path == "CLAUDE.md")
            .unwrap();
        assert_eq!(r_claude.kind, "claude_md");
        assert_eq!(r_claude.hash_hex, blake3_claude_md);

        let r_skill = skills
            .iter()
            .find(|s| {
                s.scope == "github.com/AcmeOrg/CoreRepo"
                    && s.path == ".claude/skills/triage/SKILL.md"
            })
            .unwrap();
        assert_eq!(r_skill.kind, "skill");
        assert_eq!(r_skill.name, "triage");
        assert_eq!(r_skill.hash_hex, blake3_skill);

        let r_hook = skills
            .iter()
            .find(|s| {
                s.scope == "github.com/AcmeOrg/CoreRepo" && s.path == ".claude/hooks/pre.sh"
            })
            .unwrap();
        assert_eq!(r_hook.kind, "hook");
        assert_eq!(r_hook.hash_hex, blake3_hook);

        // Non-hex sentinel in approved.json is ignored, and embedded git token never leaks
        assert!(!skills.iter().any(|s| s.path == "bad.md"));
        assert!(!skills.iter().any(|s| s.scope.contains("ghp_secret")));

        let _ = fs::remove_dir_all(&base);
    }
}
