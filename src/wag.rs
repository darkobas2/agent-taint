//! Workload Authorization Grants (WAG) — `draft-carleton-workload-authz-grant` / RFC 7523.
//!
//! Pure-Rust Ed25519 (`EdDSA` / `OKP`) JWS/JWKS verification, RFC 7523 `jwt-bearer` token
//! exchange, and `oauth-wag+jwt` minting helpers for `agent-taint mcp-proxy` and `agent-taint wag`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
#[cfg(test)]
use sha2::{Digest, Sha256};

pub const WAG_JWT_TYP: &str = "oauth-wag+jwt";
pub const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const MAX_CLOCK_SKEW_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WagHeader {
    pub alg: String,
    pub typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AudClaim {
    Single(String),
    Multi(Vec<String>),
}

impl AudClaim {
    pub fn contains(&self, expected: &str) -> bool {
        match self {
            AudClaim::Single(s) => s == expected,
            AudClaim::Multi(list) => list.iter().any(|s| s == expected),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WagClaims {
    pub iss: String,
    pub sub: String,
    pub aud: AudClaim,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nickname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkKey {
    pub kty: String,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Default)]
pub struct JtiReplayCache {
    seen: HashMap<String, u64>,
}

impl JtiReplayCache {
    pub fn check_and_record(&mut self, jti: &str, exp: u64, now: u64) -> Result<()> {
        self.seen.retain(|_, v| *v > now);
        if self.seen.contains_key(jti) {
            bail!("WAG assertion replay detected (duplicate jti `{jti}`)");
        }
        self.seen.insert(jti.to_string(), exp);
        Ok(())
    }
}

/// Deterministic `kid` derived from an Ed25519 verifying key (first 16 hex chars of SHA-256).
#[cfg(test)]
pub fn ed25519_kid(vk: &VerifyingKey) -> String {
    let mut h = Sha256::new();
    h.update(vk.as_bytes());
    let digest = h.finalize();
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Build an RFC 7517 / RFC 8037 JWKS document containing a single Ed25519 public key.
#[cfg(test)]
pub fn jwks_from_verifying_key(vk: &VerifyingKey, kid: Option<String>) -> JwksDocument {
    let kid = kid.unwrap_or_else(|| ed25519_kid(vk));
    JwksDocument {
        keys: vec![JwkKey {
            kty: "OKP".into(),
            crv: Some("Ed25519".into()),
            x: Some(URL_SAFE_NO_PAD.encode(vk.as_bytes())),
            kid: Some(kid),
            alg: Some("EdDSA".into()),
            key_use: Some("sig".into()),
        }],
    }
}

/// Mint a signed `oauth-wag+jwt` (`EdDSA` / Ed25519).
#[cfg(test)]
pub fn mint_wag_jwt(sk: &SigningKey, kid: Option<String>, claims: &WagClaims) -> Result<String> {
    let vk = sk.verifying_key();
    let header = WagHeader {
        alg: "EdDSA".into(),
        typ: WAG_JWT_TYP.into(),
        kid: Some(kid.unwrap_or_else(|| ed25519_kid(&vk))),
    };
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sk.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{s_b64}"))
}

/// Verify an `oauth-wag+jwt` assertion against a JWKS document, issuer, audience, clock, and replay cache.
pub fn verify_wag_jwt(
    token: &str,
    expected_iss: &str,
    expected_aud: &str,
    jwks: &JwksDocument,
    now_unix: u64,
    replay_cache: Option<&mut JtiReplayCache>,
) -> Result<WagClaims> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        bail!("invalid WAG JWT structure (expected 3 dot-separated segments)");
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .context("decoding WAG JWT header")?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .context("decoding WAG JWT payload")?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .context("decoding WAG JWT signature")?;

    let header: WagHeader =
        serde_json::from_slice(&header_bytes).context("parsing WAG JWT header")?;
    if header.typ != WAG_JWT_TYP {
        bail!(
            "invalid WAG JWT typ `{}` (expected `{WAG_JWT_TYP}`)",
            header.typ
        );
    }
    if header.alg != "EdDSA" {
        bail!(
            "unsupported WAG JWT alg `{}` (only `EdDSA` / Ed25519 is supported)",
            header.alg
        );
    }

    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow!("invalid Ed25519 signature length"))?;
    let sig = Signature::from_bytes(&sig_arr);
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    // Match candidate Ed25519 keys from JWKS (strictly match `kid` if present in header)
    let mut verified = false;
    for key in &jwks.keys {
        if key.kty != "OKP" || key.crv.as_deref() != Some("Ed25519") {
            continue;
        }
        if let Some(ref want_kid) = header.kid
            && key.kid.as_deref() != Some(want_kid.as_str())
        {
            continue;
        }
        let Some(ref x_b64) = key.x else {
            continue;
        };
        let Ok(pk_vec) = URL_SAFE_NO_PAD.decode(x_b64) else {
            continue;
        };
        let Ok(pk_arr) = <[u8; 32]>::try_from(pk_vec) else {
            continue;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            continue;
        };
        if vk.verify(signing_input.as_bytes(), &sig).is_ok() {
            verified = true;
            break;
        }
    }
    if !verified {
        bail!("WAG JWT signature verification failed against trusted JWKS");
    }

    let claims: WagClaims =
        serde_json::from_slice(&payload_bytes).context("parsing WAG JWT claims")?;
    if claims.iss != expected_iss {
        bail!(
            "WAG JWT issuer mismatch (got `{}`, expected `{expected_iss}`)",
            claims.iss
        );
    }
    if !claims.aud.contains(expected_aud) {
        bail!("WAG JWT audience does not match `{expected_aud}`");
    }
    if claims.sub.trim().is_empty() {
        bail!("WAG JWT missing non-empty `sub` claim");
    }
    if claims.jti.trim().is_empty() {
        bail!("WAG JWT missing non-empty `jti` claim");
    }
    if claims.exp <= now_unix.saturating_sub(MAX_CLOCK_SKEW_SECS) {
        bail!("WAG JWT has expired (exp={})", claims.exp);
    }
    if claims.iat > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        bail!("WAG JWT `iat` is in the future (iat={})", claims.iat);
    }
    if let Some(cache) = replay_cache {
        cache.check_and_record(&claims.jti, claims.exp, now_unix)?;
    }
    Ok(claims)
}

/// Load a JWKS document from a local file path, `file://` URL, or remote `http(s)://` URL.
pub fn load_jwks(source: &str) -> Result<JwksDocument> {
    if let Some(path) = source.strip_prefix("file://") {
        let raw = fs::read_to_string(path).with_context(|| format!("reading JWKS file {path}"))?;
        return serde_json::from_str(&raw).context("parsing JWKS JSON");
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        let out = Command::new("curl")
            .args(["-fsSL", "--max-time", "10", source])
            .output()
            .context("running curl to fetch JWKS")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("fetching JWKS from {source} failed: {}", err.trim());
        }
        return serde_json::from_slice(&out.stdout).context("parsing fetched JWKS JSON");
    }
    let p = Path::new(source);
    let raw = fs::read_to_string(p).with_context(|| format!("reading JWKS file {source}"))?;
    serde_json::from_str(&raw).context("parsing JWKS JSON")
}

#[derive(Debug, Clone, Deserialize)]
pub struct WagTokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub expires_in: Option<u64>,
}

/// Exchange a WAG JWT assertion at an OAuth 2.0 token endpoint via RFC 7523 `jwt-bearer`.
pub fn exchange_wag_for_token(
    token_endpoint: &str,
    assertion: &str,
    scope: Option<&str>,
) -> Result<WagTokenResponse> {
    let mut args = vec![
        "-fsSL".to_string(),
        "--max-time".to_string(),
        "15".to_string(),
        "-X".to_string(),
        "POST".to_string(),
        "-H".to_string(),
        "Accept: application/json".to_string(),
        "--data-urlencode".to_string(),
        format!("grant_type={JWT_BEARER_GRANT_TYPE}"),
        "--data-urlencode".to_string(),
        format!("assertion={}", assertion.trim()),
    ];
    if let Some(sc) = scope.filter(|s| !s.trim().is_empty()) {
        args.push("--data-urlencode".to_string());
        args.push(format!("scope={}", sc.trim()));
    }
    args.push(token_endpoint.to_string());

    let out = Command::new("curl")
        .args(&args)
        .output()
        .context("running curl for RFC 7523 WAG token exchange")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!(
            "WAG token exchange at {token_endpoint} failed: {}",
            err.trim()
        );
    }
    serde_json::from_slice(&out.stdout).context("parsing OAuth token response JSON")
}

/// Obtain a WAG assertion either from an environment variable or by running a local command.
pub fn resolve_wag_assertion(env_var: Option<&str>, cmd: Option<&str>) -> Result<String> {
    if let Some(var) = env_var
        && let Ok(val) = std::env::var(var)
        && !val.trim().is_empty()
    {
        return Ok(val.trim().to_string());
    }
    if let Some(cmdline) = cmd {
        let out = Command::new("sh")
            .args(["-c", cmdline])
            .output()
            .with_context(|| format!("running WAG assertion command `{cmdline}`"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("WAG assertion command failed: {}", err.trim());
        }
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if tok.is_empty() {
            bail!("WAG assertion command returned empty output");
        }
        return Ok(tok);
    }
    bail!("no WAG assertion source configured (set --wag-assertion-env or --wag-assertion-cmd)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wag_jwt_mint_verify_and_replay_rejection() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let jwks = jwks_from_verifying_key(&sk.verifying_key(), None);
        let claims = WagClaims {
            iss: "https://taint.corp.example".into(),
            sub: "agent/ops-bot".into(),
            aud: AudClaim::Single("https://mcp.corp.example".into()),
            exp: 2000,
            iat: 1900,
            jti: "jti-001".into(),
            scope: Some("mcp:read".into()),
            nickname: Some("ops-bot".into()),
        };

        let token = mint_wag_jwt(&sk, None, &claims).unwrap();
        let mut cache = JtiReplayCache::default();
        let verified = verify_wag_jwt(
            &token,
            "https://taint.corp.example",
            "https://mcp.corp.example",
            &jwks,
            1950,
            Some(&mut cache),
        )
        .unwrap();
        assert_eq!(verified.sub, "agent/ops-bot");
        assert_eq!(verified.scope.as_deref(), Some("mcp:read"));

        // Replay of the same jti must be rejected
        assert!(
            verify_wag_jwt(
                &token,
                "https://taint.corp.example",
                "https://mcp.corp.example",
                &jwks,
                1955,
                Some(&mut cache),
            )
            .is_err()
        );

        // Wrong audience must fail
        assert!(
            verify_wag_jwt(
                &token,
                "https://taint.corp.example",
                "https://other.example",
                &jwks,
                1950,
                None,
            )
            .is_err()
        );

        // Expired token must fail
        assert!(
            verify_wag_jwt(
                &token,
                "https://taint.corp.example",
                "https://mcp.corp.example",
                &jwks,
                2100,
                None,
            )
            .is_err()
        );
    }
}
