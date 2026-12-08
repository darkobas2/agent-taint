use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::policy::{Policy, update_policy};

#[derive(Debug, Default, Serialize)]
pub struct DiscoveryReport {
    pub local_mcps: BTreeSet<String>,
    pub remote_mcps: BTreeSet<String>,
    pub ssh_hosts: BTreeSet<String>,
    pub installed_harnesses: BTreeSet<String>,
    pub unhooked_harnesses: BTreeSet<String>,
}

fn file_contains(path: &Path, needle: &str) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

fn home_dir() -> Result<PathBuf> {
    let h = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(h))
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
