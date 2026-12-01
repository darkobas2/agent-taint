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
    scan_ssh_config(&home.join(".ssh").join("config"), &mut report);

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
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "local_mcps": report.local_mcps,
                "remote_mcps": report.remote_mcps,
                "ssh_hosts": report.ssh_hosts,
                "trusted_mcp_prefixes": policy.trusted_mcp_prefixes,
                "allowed_hosts": policy.allowed_hosts,
                "allowed_gh_api_prefixes": policy.allowed_gh_api_prefixes,
                "audit_only": policy.audit_only,
            }))?
        );
        return Ok(());
    }

    println!("Discovered local stdio MCP servers ({}):", report.local_mcps.len());
    for srv in &report.local_mcps {
        let trusted = policy
            .trusted_mcp_prefixes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(srv));
        let tag = if trusted { " [trusted]" } else { "" };
        println!("  {srv}{tag}");
    }

    if !report.remote_mcps.is_empty() {
        println!(
            "\nDiscovered remote HTTP/SSE MCP servers ({} — kept untrusted by default):",
            report.remote_mcps.len()
        );
        for srv in &report.remote_mcps {
            println!("  {srv}");
        }
    }

    println!("\nDiscovered explicit SSH hosts from ~/.ssh/config ({}):", report.ssh_hosts.len());
    for h in &report.ssh_hosts {
        let allowed = policy
            .allowed_hosts
            .iter()
            .any(|a| a.eq_ignore_ascii_case(h));
        let tag = if allowed { " [allowed]" } else { "" };
        println!("  {h}{tag}");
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
            println!("\nUpdated {}", policy_path.display());
        }
    } else {
        println!("\nNext steps (review before trusting):");
        if !report.local_mcps.is_empty() {
            println!("  agent-taint discover --apply-local-mcp   # trust discovered local stdio MCPs");
        }
        if !report.ssh_hosts.is_empty() {
            println!("  agent-taint discover --apply-ssh         # allow discovered ~/.ssh/config hosts");
        }
        println!("  agent-taint allow-host add <host>        # or add individual hosts manually");
    }

    Ok(())
}
