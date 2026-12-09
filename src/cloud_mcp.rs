use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::policy::{
    Policy, READONLY_TAINTD_MCP_TOOLS, cwd_is_untrusted_repo, is_mutating_cloud_control_mcp_tool,
    load_policy_for_context,
};
use crate::state::load_session;
use crate::sync::{config_dir_for_policy, load_enrollment};

const DEFAULT_TOKEN_ENV_VARS: &[&str] = &[
    "TAINTD_ADMIN_TOKEN",
    "AGENT_TAINT_ADMIN_TOKEN",
    "TAINTD_API_TOKEN",
    "AGENT_TAINT_TOKEN",
];

pub struct CloudMcpOptions {
    pub server: Option<String>,
    pub token_env: Option<String>,
    pub token_file: Option<PathBuf>,
    pub read_only: bool,
    pub session: Option<String>,
    pub print_config: bool,
}

struct SecureHeaderFile(PathBuf);

impl SecureHeaderFile {
    fn create(header_line: &str) -> Result<Self> {
        let mut nonce = [0u8; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut nonce))
            .context("reading /dev/urandom for temporary header file nonce")?;
        let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|d| d.is_absolute() && d.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!(
            ".agent-taint-cloud-mcp-{}-{nonce_hex}.tmp",
            std::process::id()
        ));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts
            .open(&path)
            .with_context(|| format!("creating secure header file {}", path.display()))?;
        let guard = Self(path);
        writeln!(file, "{header_line}")?;
        file.flush()?;
        Ok(guard)
    }
}

impl Drop for SecureHeaderFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn is_loopback_http_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Normalize and validate the control-plane MCP endpoint URL.
/// Requires `https://` except for explicit loopback (`http://127.0.0.1`, `http://localhost`, `http://[::1]`).
pub fn resolve_mcp_endpoint_url(raw_server: &str) -> Result<String> {
    let trimmed = raw_server.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("control-plane server URL must not be empty");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("control-plane server URL contains invalid whitespace or control characters");
    }
    if !trimmed.starts_with("https://") && !is_loopback_http_url(trimmed) {
        bail!(
            "control-plane MCP URL `{trimmed}` must use https:// (cleartext http:// is only permitted for 127.0.0.1/localhost/[::1])"
        );
    }
    let endpoint = if trimmed.ends_with("/mcp") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/mcp")
    };
    Ok(endpoint)
}

fn resolve_server_base(explicit: Option<&str>, policy_path: &Path) -> Result<String> {
    if let Some(s) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(s.to_string());
    }
    for var in ["TAINTD_URL", "AGENT_TAINT_SERVER"] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            return Ok(val.trim().to_string());
        }
    }
    if let Ok(Some(enrolled)) = load_enrollment(policy_path)
        && !enrolled.server.trim().is_empty()
    {
        return Ok(enrolled.server);
    }
    bail!(
        "no control-plane URL configured; pass `--server https://...`, set `TAINTD_URL`, or enroll via `agent-taint enroll`"
    )
}

fn validate_bearer_token(raw: &str, source: &str) -> Result<String> {
    let tok = raw.trim();
    if tok.is_empty() {
        bail!("bearer token from {source} is empty");
    }
    if tok.chars().any(char::is_control) {
        bail!("bearer token from {source} contains control characters or newlines");
    }
    Ok(tok.to_string())
}

fn resolve_bearer_token(
    token_env: Option<&str>,
    token_file: Option<&Path>,
    policy_path: &Path,
) -> Result<String> {
    if let Some(path) = token_file {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("reading token file {}", path.display()))?;
        return validate_bearer_token(&raw, &path.display().to_string());
    }
    if let Some(var) = token_env.map(str::trim).filter(|s| !s.is_empty()) {
        let raw = std::env::var(var)
            .with_context(|| format!("environment variable `{var}` is not set"))?;
        return validate_bearer_token(&raw, &format!("${var}"));
    }
    for var in DEFAULT_TOKEN_ENV_VARS {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            return validate_bearer_token(&val, &format!("${var}"));
        }
    }
    let default_file = config_dir_for_policy(policy_path).join("admin.token");
    if default_file.is_file() {
        let raw = fs::read_to_string(&default_file)
            .with_context(|| format!("reading {}", default_file.display()))?;
        return validate_bearer_token(&raw, &default_file.display().to_string());
    }
    bail!(
        "no control-plane Bearer token found; set `TAINTD_ADMIN_TOKEN` (or `TAINTD_API_TOKEN` for read-only), pass `--token-env <VAR>`, or store a 0600 token at {}",
        default_file.display()
    )
}

fn jsonrpc_err(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn tool_blocked_result(id: Value, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [
                {
                    "type": "text",
                    "text": message.into(),
                }
            ],
            "isError": true,
        }
    })
}

/// Filter `tools/list` response in `--read-only` mode so only `READONLY_TAINTD_MCP_TOOLS` are advertised.
pub fn filter_readonly_tools_list(mut resp: Value) -> Value {
    if let Value::Array(arr) = resp {
        return Value::Array(arr.into_iter().map(filter_readonly_tools_list).collect());
    }
    if let Some(tools) = resp
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    {
        tools.retain(|t| {
            t.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| READONLY_TAINTD_MCP_TOOLS.contains(&n))
        });
    }
    resp
}

/// Evaluate local defense-in-depth restrictions before forwarding a JSON-RPC message to `agent-taint-cloud`.
/// Blocks mutating control-plane tools when `read_only` is enabled, when `cwd` is inside an `untrusted_repo`,
/// or when an explicit `session_id` is tainted or `secrets_accessed`.
pub fn check_local_cloud_mcp_guard(
    msg: &Value,
    read_only: bool,
    state_dir: &Path,
    session_id: Option<&str>,
    cwd: Option<&str>,
    policy: &Policy,
) -> Option<Value> {
    match msg {
        Value::Object(obj) => {
            if obj.get("method").and_then(Value::as_str) != Some("tools/call") {
                return None;
            }
            let id = obj.get("id").cloned().unwrap_or(Value::Null);
            let tool_name = obj
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !is_mutating_cloud_control_mcp_tool(tool_name) {
                return None;
            }
            if read_only {
                return Some(tool_blocked_result(
                    id,
                    format!(
                        "Blocked by agent-taint cloud-mcp (--read-only): mutating tool `{tool_name}` is disabled"
                    ),
                ));
            }
            let eff = policy.effective_for_cwd(cwd);
            if let Some(repo) = cwd_is_untrusted_repo(cwd, eff.as_ref()) {
                return Some(tool_blocked_result(
                    id,
                    format!(
                        "Blocked by agent-taint cloud-mcp: mutating control-plane tool `{tool_name}` is denied inside untrusted repository `{repo}`"
                    ),
                ));
            }
            if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
                let s = load_session(state_dir, sid);
                if s.tainted {
                    return Some(tool_blocked_result(
                        id,
                        format!(
                            "Blocked by agent-taint cloud-mcp: mutating control-plane tool `{tool_name}` is hard-denied because session `{sid}` is tainted"
                        ),
                    ));
                }
                if s.secrets_accessed {
                    return Some(tool_blocked_result(
                        id,
                        format!(
                            "Blocked by agent-taint cloud-mcp: mutating control-plane tool `{tool_name}` is hard-denied because session `{sid}` already accessed credentials"
                        ),
                    ));
                }
            }
            None
        }
        Value::Array(batch) => {
            let mut errs = Vec::new();
            let mut any_blocked = false;
            for item in batch {
                if let Some(e) =
                    check_local_cloud_mcp_guard(item, read_only, state_dir, session_id, cwd, policy)
                {
                    any_blocked = true;
                    errs.push(e);
                } else if let Some(id) = item.as_object().and_then(|o| o.get("id")).cloned() {
                    errs.push(tool_blocked_result(
                        id,
                        "Blocked by agent-taint cloud-mcp: JSON-RPC batch rejected because another item in the batch was blocked",
                    ));
                }
            }
            any_blocked.then_some(Value::Array(errs))
        }
        _ => None,
    }
}

fn post_cloud_mcp_jsonrpc(endpoint_url: &str, token: &str, body: &str) -> Result<(u16, String)> {
    let auth_hdr = SecureHeaderFile::create(&format!("Authorization: Bearer {token}"))?;
    let resp_hdr = SecureHeaderFile::create("")?;
    let mut cmd = Command::new("curl");
    cmd.args([
        "-sS",
        "-m",
        "30",
        "--max-redirs",
        "0",
        "-X",
        "POST",
        "-H",
        "Content-Type: application/json",
        "-H",
        "Accept: application/json",
    ]);
    if endpoint_url.starts_with("https://") {
        cmd.args(["--proto", "=https"]);
    }
    cmd.arg("-H")
        .arg(format!("@{}", auth_hdr.0.display()))
        .arg("-D")
        .arg(&resp_hdr.0)
        .arg("--data-binary")
        .arg("@-")
        .arg("--")
        .arg(endpoint_url);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("spawning curl for cloud-mcp request")?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body.as_bytes());
    }
    let out = child.wait_with_output().context("waiting for curl")?;
    let raw_headers = fs::read_to_string(&resp_hdr.0).unwrap_or_default();
    drop(auth_hdr);
    drop(resp_hdr);

    if !out.status.success() {
        bail!(
            "cloud-mcp HTTP request failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let mut status = 200u16;
    for line in raw_headers.lines() {
        let l = line.trim();
        if l.starts_with("HTTP/")
            && let Some(code) = l
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
        {
            status = code;
        }
    }
    Ok((status, String::from_utf8_lossy(&out.stdout).to_string()))
}

fn is_notification_or_all_notifications(msg: &Value) -> bool {
    match msg {
        Value::Object(obj) => !obj.contains_key("id"),
        Value::Array(arr) => {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|item| item.as_object().is_some_and(|o| !o.contains_key("id")))
        }
        _ => false,
    }
}

fn request_contains_tools_list(msg: &Value) -> bool {
    match msg {
        Value::Object(obj) => obj.get("method").and_then(Value::as_str) == Some("tools/list"),
        Value::Array(arr) => arr.iter().any(request_contains_tools_list),
        _ => false,
    }
}

fn print_harness_config_snippet(server_base: &str, read_only: bool) -> Result<()> {
    let endpoint = resolve_mcp_endpoint_url(server_base)?;
    let base = endpoint.trim_end_matches("/mcp");
    let mut args = vec![
        json!("cloud-mcp"),
        json!("--server"),
        json!(base),
    ];
    if read_only {
        args.push(json!("--read-only"));
    }
    let snippet = json!({
        "mcpServers": {
            "taintd": {
                "command": "agent-taint",
                "args": args,
                "env": {
                    "TAINTD_ADMIN_TOKEN": "<YOUR_TAINTD_ADMIN_OR_API_TOKEN>"
                }
            }
        }
    });
    println!("{}", serde_json::to_string_pretty(&snippet)?);
    eprintln!(
        "\n# Tip: trust `taintd` locally so read-only fleet queries do not taint your admin session:\n#   agent-taint trusted-mcp add -g taintd\n# (Mutating tools remain hard-blocked automatically whenever a session becomes tainted.)\n# Direct Streamable HTTP endpoint is also available at: {endpoint}"
    );
    Ok(())
}

/// Run the `agent-taint cloud-mcp` stdio-to-HTTPS JSON-RPC 2.0 MCP bridge.
pub fn run_cloud_mcp(
    opts: CloudMcpOptions,
    state_dir: &Path,
    policy_path: &Path,
) -> Result<ExitCode> {
    let server_base = resolve_server_base(opts.server.as_deref(), policy_path)?;
    if opts.print_config {
        print_harness_config_snippet(&server_base, opts.read_only)?;
        return Ok(ExitCode::SUCCESS);
    }

    let endpoint_url = resolve_mcp_endpoint_url(&server_base)?;
    let token = resolve_bearer_token(
        opts.token_env.as_deref(),
        opts.token_file.as_deref(),
        policy_path,
    )?;
    let session_id = opts.session.or_else(|| {
        std::env::var("AGENT_TAINT_SESSION_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });

    let stdin = BufReader::new(std::io::stdin());
    let mut stdout = std::io::stdout();

    for line in stdin.lines() {
        let Ok(line) = line else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = jsonrpc_err(Value::Null, -32700, format!("Parse error: {e}"));
                writeln!(stdout, "{}", serde_json::to_string(&err)?)?;
                stdout.flush()?;
                continue;
            }
        };

        let cwd = std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().to_string());
        let policy = load_policy_for_context(policy_path, cwd.as_deref(), None, false)
            .map(|r| r.policy)
            .unwrap_or_default();

        if let Some(blocked) = check_local_cloud_mcp_guard(
            &msg,
            opts.read_only,
            state_dir,
            session_id.as_deref(),
            cwd.as_deref(),
            &policy,
        ) {
            writeln!(stdout, "{}", serde_json::to_string(&blocked)?)?;
            stdout.flush()?;
            continue;
        }

        let is_notif = is_notification_or_all_notifications(&msg);
        let req_id = msg.as_object().and_then(|o| o.get("id")).cloned().unwrap_or(Value::Null);
        let is_tools_list = request_contains_tools_list(&msg);

        match post_cloud_mcp_jsonrpc(&endpoint_url, &token, trimmed) {
            Ok((status, resp_body)) => {
                if is_notif || status == 202 || resp_body.trim().is_empty() {
                    if !is_notif && status >= 400 {
                        let err = jsonrpc_err(
                            req_id,
                            -32000,
                            format!("agent-taint-cloud returned HTTP {status}"),
                        );
                        writeln!(stdout, "{}", serde_json::to_string(&err)?)?;
                        stdout.flush()?;
                    }
                    continue;
                }
                if status >= 400 {
                    let detail = serde_json::from_str::<Value>(&resp_body)
                        .ok()
                        .and_then(|v| {
                            v.get("error")
                                .and_then(Value::as_str)
                                .map(String::from)
                                .or_else(|| Some(v.to_string()))
                        })
                        .unwrap_or_else(|| resp_body.trim().to_string());
                    let err = jsonrpc_err(
                        req_id,
                        -32000,
                        format!("agent-taint-cloud HTTP {status}: {detail}"),
                    );
                    writeln!(stdout, "{}", serde_json::to_string(&err)?)?;
                    stdout.flush()?;
                    continue;
                }
                match serde_json::from_str::<Value>(resp_body.trim()) {
                    Ok(mut val) => {
                        if opts.read_only && is_tools_list {
                            val = filter_readonly_tools_list(val);
                        }
                        writeln!(stdout, "{}", serde_json::to_string(&val)?)?;
                        stdout.flush()?;
                    }
                    Err(e) => {
                        let err = jsonrpc_err(
                            req_id,
                            -32603,
                            format!("invalid JSON response from agent-taint-cloud: {e}"),
                        );
                        writeln!(stdout, "{}", serde_json::to_string(&err)?)?;
                        stdout.flush()?;
                    }
                }
            }
            Err(e) => {
                if !is_notif {
                    let err = jsonrpc_err(req_id, -32603, format!("{e}"));
                    writeln!(stdout, "{}", serde_json::to_string(&err)?)?;
                    stdout.flush()?;
                }
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{SessionState, save_session};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn endpoint_url_enforces_https_except_loopback_and_appends_mcp() {
        assert_eq!(
            resolve_mcp_endpoint_url("https://darkllm.illegal.audio/taintd/").unwrap(),
            "https://darkllm.illegal.audio/taintd/mcp"
        );
        assert_eq!(
            resolve_mcp_endpoint_url("https://darkllm.illegal.audio/taintd/mcp").unwrap(),
            "https://darkllm.illegal.audio/taintd/mcp"
        );
        assert_eq!(
            resolve_mcp_endpoint_url("http://127.0.0.1:8090").unwrap(),
            "http://127.0.0.1:8090/mcp"
        );
        assert_eq!(
            resolve_mcp_endpoint_url("http://localhost:8090/").unwrap(),
            "http://localhost:8090/mcp"
        );
        assert_eq!(
            resolve_mcp_endpoint_url("http://[::1]:8090").unwrap(),
            "http://[::1]:8090/mcp"
        );
        assert!(
            resolve_mcp_endpoint_url("http://darkllm.illegal.audio/taintd").is_err(),
            "cleartext http:// to non-loopback host must be rejected"
        );
        assert!(
            resolve_mcp_endpoint_url("https://evil.example/mcp\nX-Injected: 1").is_err(),
            "control characters in URL must be rejected"
        );
    }

    #[test]
    fn local_guard_blocks_mutations_in_readonly_tainted_or_untrusted_repo_and_allows_reads() {
        let tmp = std::env::temp_dir().join(format!("at-cloud-mcp-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let tainted = SessionState {
            session_id: "sess-tainted".into(),
            tainted: true,
            ..Default::default()
        };
        save_session(&tmp, &tainted).unwrap();

        let read_call = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "taintd_get_overview", "arguments": {} }
        });
        let write_call = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "taintd_decide_request", "arguments": { "request_id": 5, "approved": true } }
        });

        let pol = Policy {
            untrusted_repos: vec!["/work/untrusted-pr".into()],
            ..Policy::default()
        };

        // 1. Read-only tool allowed even when tainted, read_only=true, and inside untrusted repo
        assert!(
            check_local_cloud_mcp_guard(
                &read_call,
                true,
                &tmp,
                Some("sess-tainted"),
                Some("/work/untrusted-pr"),
                &pol,
            )
            .is_none()
        );

        // 2. Mutating tool blocked by --read-only
        let ro_err = check_local_cloud_mcp_guard(&write_call, true, &tmp, None, None, &pol).unwrap();
        assert_eq!(ro_err["result"]["isError"], true);

        // 3. Mutating tool blocked by tainted session
        let taint_err = check_local_cloud_mcp_guard(
            &write_call,
            false,
            &tmp,
            Some("sess-tainted"),
            Some("/work/trusted"),
            &pol,
        )
        .unwrap();
        assert_eq!(taint_err["result"]["isError"], true);

        // 4. Mutating tool blocked by untrusted repo cwd
        let repo_err = check_local_cloud_mcp_guard(
            &write_call,
            false,
            &tmp,
            None,
            Some("/work/untrusted-pr/sub"),
            &pol,
        )
        .unwrap();
        assert_eq!(repo_err["result"]["isError"], true);

        // 5. filter_readonly_tools_list strips mutating tools
        let full_list = json!({
            "jsonrpc": "2.0",
            "id": 9,
            "result": {
                "tools": [
                    { "name": "taintd_get_overview" },
                    { "name": "taintd_decide_request" },
                    { "name": "taintd_update_policy" },
                    { "name": "taintd_list_skills" }
                ]
            }
        });
        let filtered = filter_readonly_tools_list(full_list);
        let names: Vec<&str> = filtered["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["taintd_get_overview", "taintd_list_skills"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn post_cloud_mcp_jsonrpc_sends_bearer_header_via_secure_temp_file() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req_text
                    .to_ascii_lowercase()
                    .contains("authorization: bearer super-secret-admin-tok"),
                "expected Authorization header in HTTP request: {req_text}"
            );
            let resp_json = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_json.len(),
                resp_json
            );
            stream.write_all(http.as_bytes()).unwrap();
        });

        let endpoint = resolve_mcp_endpoint_url(&format!("http://127.0.0.1:{port}")).unwrap();
        let (status, body) = post_cloud_mcp_jsonrpc(
            &endpoint,
            "super-secret-admin-tok",
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .unwrap();
        assert_eq!(status, 200);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["result"]["ok"], true);
        handle.join().unwrap();
    }
}
