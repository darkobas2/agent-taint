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
const MAX_WAG_LIFETIME_SECS: u64 = 86_400;
const MAX_JTI_LEN: usize = 128;
const MAX_REPLAY_CACHE_ENTRIES: usize = 65_536;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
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
        if jti.is_empty() || jti.len() > MAX_JTI_LEN {
            bail!("invalid WAG `jti` length (must be 1..={MAX_JTI_LEN} bytes)");
        }
        self.seen.retain(|_, v| *v > now);
        if self.seen.contains_key(jti) {
            bail!("WAG assertion replay detected (duplicate jti `{jti}`)");
        }
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            bail!("WAG JTI replay cache capacity ({MAX_REPLAY_CACHE_ENTRIES}) exceeded");
        }
        self.seen.insert(jti.to_string(), exp);
        Ok(())
    }
}

/// Validate a remote WAG HTTP(S) URL: requires `https://`, except explicit `http://127.0.0.1` or
/// `http://localhost` (or `http://[::1]`) for local loopback tests. Returns `Ok(true)` if `https://`.
pub(crate) fn validate_wag_http_url(raw_url: &str, label: &str) -> Result<bool> {
    let url = raw_url.trim();
    if url.is_empty() || url.starts_with('-') || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("invalid {label} URL `{raw_url}`");
    }
    if let Some(after) = url.strip_prefix("https://") {
        let authority = after.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            bail!("invalid {label} HTTPS URL `{url}`");
        }
        return Ok(true);
    }
    if let Some(after) = url.strip_prefix("http://") {
        let authority = after.split(['/', '?', '#']).next().unwrap_or("");
        if !authority.contains('@') {
            let is_loopback = authority == "127.0.0.1"
                || authority.starts_with("127.0.0.1:")
                || authority == "localhost"
                || authority.starts_with("localhost:")
                || authority == "[::1]"
                || authority.starts_with("[::1]:");
            if is_loopback {
                return Ok(false);
            }
        }
    }
    bail!(
        "{label} URL must use https:// (plain http:// is only permitted for local 127.0.0.1/localhost): {url}"
    )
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

    // Match candidate Ed25519 signing keys from JWKS (strictly match `kid`, `use == "sig"`, `alg == "EdDSA"`).
    let mut verified = false;
    for key in &jwks.keys {
        if key.kty != "OKP" || key.crv.as_deref() != Some("Ed25519") {
            continue;
        }
        if let Some(ref u) = key.key_use
            && u != "sig"
        {
            continue;
        }
        if let Some(ref alg) = key.alg
            && alg != "EdDSA"
        {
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
    if claims.jti.len() > MAX_JTI_LEN {
        bail!(
            "WAG JWT `jti` exceeds maximum length of {MAX_JTI_LEN} bytes (got {})",
            claims.jti.len()
        );
    }
    if claims.exp < claims.iat {
        bail!(
            "WAG JWT `exp` ({}) precedes `iat` ({})",
            claims.exp,
            claims.iat
        );
    }
    if claims.exp <= now_unix.saturating_sub(MAX_CLOCK_SKEW_SECS) {
        bail!("WAG JWT has expired (exp={})", claims.exp);
    }
    let max_exp = now_unix
        .saturating_add(MAX_WAG_LIFETIME_SECS)
        .saturating_add(MAX_CLOCK_SKEW_SECS);
    if claims.exp > max_exp {
        bail!(
            "WAG JWT `exp` ({}) exceeds maximum 24h lifetime",
            claims.exp
        );
    }
    if claims.iat > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        bail!("WAG JWT `iat` is in the future (iat={})", claims.iat);
    }
    if let Some(nbf) = claims.nbf
        && nbf > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS)
    {
        bail!("WAG JWT is not yet valid (nbf={nbf})");
    }
    if let Some(cache) = replay_cache {
        cache.check_and_record(&claims.jti, claims.exp, now_unix)?;
    }
    Ok(claims)
}

pub fn fetch_jwks_url(url: &str) -> Result<JwksDocument> {
    let is_https = validate_wag_http_url(url, "JWKS")?;
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "--fail-with-body", "--max-time", "10", "--max-redirs", "0"]);
    if is_https {
        cmd.args(["--proto", "=https"]);
    } else {
        cmd.args(["--proto", "=http"]);
    }
    cmd.arg("--").arg(url.trim());
    let out = cmd.output().context("running curl to fetch JWKS")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let body = String::from_utf8_lossy(&out.stdout);
        let detail = crate::sync::format_curl_failure_detail(err.trim(), body.trim());
        bail!("fetching JWKS from {url} failed: {detail}");
    }
    serde_json::from_slice(&out.stdout).context("parsing fetched JWKS JSON")
}

/// Load a JWKS document from a local file path, `file://` URL, or remote `https://` URL
/// (or explicit `http://127.0.0.1` / `http://localhost` loopback).
pub fn load_jwks(source: &str) -> Result<JwksDocument> {
    let trimmed = source.trim();
    if let Some(path) = trimmed.strip_prefix("file://") {
        let raw = fs::read_to_string(path).with_context(|| format!("reading JWKS file {path}"))?;
        return serde_json::from_str(&raw).context("parsing JWKS JSON");
    }
    if trimmed.contains("://") {
        return fetch_jwks_url(trimmed);
    }
    let p = Path::new(trimmed);
    let raw = fs::read_to_string(p).with_context(|| format!("reading JWKS file {trimmed}"))?;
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
    let is_https = validate_wag_http_url(token_endpoint, "WAG token endpoint")?;
    let mut args = vec![
        "-sS".to_string(),
        "--fail-with-body".to_string(),
        "--max-time".to_string(),
        "15".to_string(),
        "--max-redirs".to_string(),
        "0".to_string(),
        "--proto".to_string(),
        if is_https {
            "=https".to_string()
        } else {
            "=http".to_string()
        },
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
    args.push("--".to_string());
    args.push(token_endpoint.trim().to_string());

    let out = Command::new("curl")
        .args(&args)
        .output()
        .context("running curl for RFC 7523 WAG token exchange")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let body = String::from_utf8_lossy(&out.stdout);
        let detail = crate::sync::format_curl_failure_detail(err.trim(), body.trim());
        bail!("WAG token exchange at {token_endpoint} failed: {detail}");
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
            nbf: Some(1900),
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

    #[test]
    fn wag_jwt_enforces_nbf_max_exp_jti_len_and_jwk_use_alg() {
        let sk = SigningKey::from_bytes(&[8u8; 32]);
        let jwks = jwks_from_verifying_key(&sk.verifying_key(), None);
        let base_claims = WagClaims {
            iss: "https://iss.example".into(),
            sub: "agent/1".into(),
            aud: AudClaim::Single("https://aud.example".into()),
            exp: 2000,
            iat: 1900,
            nbf: None,
            jti: "jti-valid".into(),
            scope: None,
            nickname: None,
        };

        // 1. Future `nbf` beyond clock skew fails
        let mut future_nbf = base_claims.clone();
        future_nbf.nbf = Some(2100);
        let tok_nbf = mint_wag_jwt(&sk, None, &future_nbf).unwrap();
        assert!(
            verify_wag_jwt(
                &tok_nbf,
                "https://iss.example",
                "https://aud.example",
                &jwks,
                1950,
                None
            )
            .is_err()
        );

        // 2. `exp < iat` fails
        let mut bad_order = base_claims.clone();
        bad_order.iat = 1950;
        bad_order.exp = 1940;
        let tok_ord = mint_wag_jwt(&sk, None, &bad_order).unwrap();
        assert!(
            verify_wag_jwt(
                &tok_ord,
                "https://iss.example",
                "https://aud.example",
                &jwks,
                1900,
                None
            )
            .is_err()
        );

        // 3. `exp > now + 86_400 + skew` fails
        let mut long_exp = base_claims.clone();
        long_exp.exp = 1950 + 90_000;
        let tok_long = mint_wag_jwt(&sk, None, &long_exp).unwrap();
        assert!(
            verify_wag_jwt(
                &tok_long,
                "https://iss.example",
                "https://aud.example",
                &jwks,
                1950,
                None
            )
            .is_err()
        );

        // 4. `jti.len() > 128` fails
        let mut long_jti = base_claims.clone();
        long_jti.jti = "x".repeat(129);
        let tok_jti = mint_wag_jwt(&sk, None, &long_jti).unwrap();
        assert!(
            verify_wag_jwt(
                &tok_jti,
                "https://iss.example",
                "https://aud.example",
                &jwks,
                1950,
                None
            )
            .is_err()
        );

        // 5. JWK with `use: "enc"` or `alg: "ES256"` must be skipped
        let tok_ok = mint_wag_jwt(&sk, None, &base_claims).unwrap();
        let mut enc_jwks = jwks.clone();
        enc_jwks.keys[0].key_use = Some("enc".into());
        assert!(
            verify_wag_jwt(
                &tok_ok,
                "https://iss.example",
                "https://aud.example",
                &enc_jwks,
                1950,
                None
            )
            .is_err()
        );
        let mut bad_alg_jwks = jwks;
        bad_alg_jwks.keys[0].alg = Some("ES256".into());
        assert!(
            verify_wag_jwt(
                &tok_ok,
                "https://iss.example",
                "https://aud.example",
                &bad_alg_jwks,
                1950,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn wag_url_validator_enforces_https_except_explicit_loopback() {
        assert!(
            validate_wag_http_url("https://taint.corp.example/.well-known/jwks.json", "JWKS")
                .unwrap()
        );
        assert!(
            !validate_wag_http_url("http://127.0.0.1:8090/.well-known/jwks.json", "JWKS").unwrap()
        );
        assert!(!validate_wag_http_url("http://localhost:8090/oauth/token", "token").unwrap());
        // Non-loopback http:// or subdomain spoofing `http://localhost.evil.com` must fail!
        assert!(validate_wag_http_url("http://evil.example/jwks.json", "JWKS").is_err());
        assert!(validate_wag_http_url("http://localhost.evil.example/jwks.json", "JWKS").is_err());
        assert!(validate_wag_http_url("http://127.0.0.1.evil.example/jwks.json", "JWKS").is_err());
        assert!(validate_wag_http_url("-o/tmp/pwn", "JWKS").is_err());
    }
}
