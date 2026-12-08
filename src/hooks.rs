use std::io::{self, IsTerminal, Read};
use std::path::Path;
use std::process::ExitCode;

use clap::ValueEnum;
use serde_json::{Value, json};

use crate::audit::{record_block, record_taint, summarize_invocation_detail};
use crate::policy::{
    Policy, PolicyMode, ToolInvocation, Verdict, classify_secret_access, classify_taint_source,
    evaluate_pre_tool, load_policy_for_context, mcp_server_name,
};
use crate::state::{TaintEvent, load_session, lock_session, now_unix, save_session};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookHarness {
    /// Claude Code (PreToolUse / PostToolUse; exit code 2 blocks)
    Claude,
    /// Cursor (~/.cursor/hooks.json preToolUse / postToolUse; JSON permission + failClosed)
    Cursor,
    /// VS Code / GitHub Copilot (~/.copilot/hooks/agent-taint.json preToolUse / postToolUse)
    Vscode,
    /// Antigravity (PreToolUse / PostToolUse; stdout JSON decision)
    Agy,
    /// OpenCode plugin (tool.execute.before / tool.execute.after; exit code 2 blocks)
    Opencode,
    /// OpenAI Codex CLI (~/.codex/hooks.json PreToolUse / PostToolUse; exit code 2 blocks)
    Codex,
    /// Google Gemini CLI (~/.gemini/settings.json BeforeTool / AfterTool; JSON decision + exit code 2)
    Gemini,
}

impl HookHarness {
    pub fn as_str(self) -> &'static str {
        match self {
            HookHarness::Claude => "claude",
            HookHarness::Cursor => "cursor",
            HookHarness::Vscode => "vscode",
            HookHarness::Agy => "agy",
            HookHarness::Opencode => "opencode",
            HookHarness::Codex => "codex",
            HookHarness::Gemini => "gemini",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookPhase {
    /// Before tool execution (enforces policy when tainted)
    Pre,
    /// After tool execution (marks session tainted if untrusted content entered)
    Post,
}

enum StdinJson {
    Empty,
    Valid(Value),
    Malformed(String),
}

fn read_stdin_json() -> StdinJson {
    if io::stdin().is_terminal() {
        return StdinJson::Empty;
    }
    let mut buf = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut buf) {
        return StdinJson::Malformed(format!("stdin read error: {err}"));
    }
    if buf.trim().is_empty() {
        return StdinJson::Empty;
    }
    match serde_json::from_str(&buf) {
        Ok(v) => StdinJson::Valid(v),
        Err(err) => StdinJson::Malformed(format!("invalid JSON hook payload: {err}")),
    }
}

fn parse_stringified_args(args: Value) -> Value {
    match args {
        Value::String(ref s) => serde_json::from_str::<Value>(s).unwrap_or(args),
        other => other,
    }
}

fn parse_invocation(harness: HookHarness, payload: &Value) -> (String, ToolInvocation) {
    match harness {
        HookHarness::Claude => {
            let session_id = payload
                .get("session_id")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tool_name = payload
                .get("tool_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = parse_stringified_args(
                payload.get("tool_input").cloned().unwrap_or(Value::Null),
            );
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(String::from);
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
        HookHarness::Cursor => {
            let session_id = payload
                .get("conversation_id")
                .or_else(|| payload.get("session_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tool_name = payload
                .get("tool_name")
                .or_else(|| payload.get("tool"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
                .unwrap_or_else(|| {
                    if payload.get("command").is_some() {
                        "Bash".to_string()
                    } else if let Some(srv) = payload.get("serverName").and_then(|v| v.as_str()) {
                        let tool = payload
                            .get("toolName")
                            .and_then(|v| v.as_str())
                            .unwrap_or("call");
                        format!("mcp__{srv}__{tool}")
                    } else {
                        String::new()
                    }
                });
            let args = parse_stringified_args(
                payload
                    .get("tool_input")
                    .or_else(|| payload.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| payload.clone()),
            );
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| {
                    payload
                        .get("workspace_roots")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .map(String::from)
                });
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
        HookHarness::Vscode => {
            let session_id = payload
                .get("session_id")
                .or_else(|| payload.get("sessionId"))
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tool_name = payload
                .get("tool_name")
                .or_else(|| payload.get("toolName"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = payload
                .get("tool_args")
                .or_else(|| payload.get("toolArgs"))
                .or_else(|| payload.get("tool_input"))
                .or_else(|| payload.get("toolInput"))
                .cloned()
                .map(|v| {
                    if let Some(s) = v.as_str() {
                        serde_json::from_str(s).unwrap_or(v)
                    } else {
                        v
                    }
                })
                .unwrap_or(Value::Null);
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(String::from);
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
        HookHarness::Agy => {
            let session_id = payload
                .get("conversationId")
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tc = payload.get("toolCall");
            let tool_name = tc
                .and_then(|t| t.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = tc
                .and_then(|t| t.get("args"))
                .cloned()
                .unwrap_or(Value::Null);
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| {
                    payload
                        .get("workspacePaths")
                        .and_then(|v| v.as_array())
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                        .map(String::from)
                });
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
        HookHarness::Opencode => {
            let session_id = payload
                .get("sessionId")
                .or_else(|| payload.get("sessionID"))
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tool_name = payload
                .get("toolName")
                .or_else(|| payload.get("tool"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = payload
                .get("toolArgs")
                .or_else(|| payload.get("args"))
                .cloned()
                .unwrap_or(Value::Null);
            let cwd = payload
                .get("cwd")
                .or_else(|| payload.get("directory"))
                .and_then(|v| v.as_str())
                .map(String::from);
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
        HookHarness::Codex => {
            let session_id = payload
                .get("session_id")
                .or_else(|| payload.get("thread_id"))
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tool_name = payload
                .get("tool_name")
                .or_else(|| payload.get("name"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .unwrap_or_else(|| {
                    if payload.get("command").is_some() {
                        "Bash".to_string()
                    } else {
                        String::new()
                    }
                });
            let args = payload
                .get("tool_input")
                .or_else(|| payload.get("arguments"))
                .or_else(|| payload.get("input"))
                .cloned()
                .map(|v| {
                    if let Some(s) = v.as_str() {
                        serde_json::from_str(s).unwrap_or(v)
                    } else {
                        v
                    }
                })
                .unwrap_or_else(|| payload.clone());
            let cwd = payload
                .get("cwd")
                .or_else(|| payload.get("workdir"))
                .and_then(|v| v.as_str())
                .map(String::from);
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
        HookHarness::Gemini => {
            let session_id = payload
                .get("session_id")
                .or_else(|| payload.get("sessionId"))
                .and_then(|v| v.as_str())
                .unwrap_or("default")
                .to_string();
            let tool_name = payload
                .get("tool_name")
                .or_else(|| payload.get("toolName"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let args = payload
                .get("tool_input")
                .or_else(|| payload.get("toolInput"))
                .or_else(|| payload.get("args"))
                .cloned()
                .unwrap_or(Value::Null);
            let cwd = payload
                .get("cwd")
                .and_then(|v| v.as_str())
                .map(String::from);
            (
                session_id,
                ToolInvocation {
                    tool_name,
                    args,
                    cwd,
                },
            )
        }
    }
}

/// Detect when a tool call activates a skill (either via the `Skill` tool or by reading a `SKILL.md`).
pub fn detect_skill_activation(inv: &ToolInvocation) -> Option<String> {
    let tool_l = inv.tool_name.to_ascii_lowercase();
    if tool_l == "skill" || tool_l == "invoke_skill" {
        for k in ["skill", "name", "skill_name"] {
            if let Some(s) = inv.args.get(k).and_then(|v| v.as_str()) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
        return None;
    }
    if matches!(
        tool_l.as_str(),
        "read" | "read_file" | "view_file" | "open_file"
    ) {
        for k in [
            "file_path",
            "filePath",
            "Path",
            "path",
            "AbsolutePath",
            "TargetFile",
        ] {
            if let Some(p) = inv.args.get(k).and_then(|v| v.as_str()) {
                let norm = p.replace('\\', "/");
                if norm.ends_with("/SKILL.md")
                    && let Some(parent) = Path::new(&norm)
                        .parent()
                        .and_then(|d| d.file_name())
                        .and_then(|s| s.to_str())
                    && !parent.is_empty()
                {
                    return Some(parent.to_string());
                }
            }
        }
    }
    None
}

/// Shell-quote a command string with POSIX single quotes so it can be passed safely to `sh -c`.
fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// True only if `cmd` is already a single, unchained `agent-taint sandbox -- <cmd>` invocation
/// with no extra sandbox flags (`--allow-net`, `--expose-env`, etc.) and no shell metacharacters
/// that could break out of the sandboxed command.
fn is_safe_already_sandboxed(cmd: &str) -> bool {
    let Some(rest) = cmd.strip_prefix("agent-taint sandbox -- ") else {
        return false;
    };
    !rest.is_empty()
        && !rest
            .chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '\n' | '\r' | '`' | '$' | '<' | '>' | '(' | ')'))
}

/// Build a Claude Code `PreToolUse` JSON response with `updatedInput` that wraps an allowed
/// `Bash` command inside `agent-taint sandbox -- sh -c '...'` when a session is tainted.
pub fn build_claude_sandbox_rewrite(inv: &ToolInvocation) -> Option<Value> {
    if !inv.tool_name.eq_ignore_ascii_case("bash") {
        return None;
    }
    let cmd = inv.args.get("command").and_then(Value::as_str)?.trim();
    if cmd.is_empty() || is_safe_already_sandboxed(cmd) {
        return None;
    }
    // Never trust arbitrary `agent-taint sandbox ...` prefixes to skip wrapping:
    // `agent-taint sandbox -- true; <unsandboxed>` or `--allow-net` would bypass isolation.
    let wrapped = format!("agent-taint sandbox -- sh -c {}", posix_single_quote(cmd));
    let mut updated = inv.args.as_object()?.clone();
    updated.insert("command".to_string(), json!(wrapped));
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": Value::Object(updated)
        }
    }))
}

pub fn run_hook(
    harness: HookHarness,
    phase: HookPhase,
    state_dir: &Path,
    policy_path: &Path,
    strict_override: bool,
    audit_override: bool,
) -> ExitCode {
    let payload = match read_stdin_json() {
        StdinJson::Valid(v) => v,
        StdinJson::Empty => Value::Null,
        StdinJson::Malformed(err) => {
            if phase == HookPhase::Pre {
                eprintln!("agent-taint: BLOCKED ({err})");
                return ExitCode::from(2);
            }
            return ExitCode::SUCCESS;
        }
    };
    let (session_id, inv) = parse_invocation(harness, &payload);
    let _session_lock = lock_session(state_dir, &session_id);

    let mut state = load_session(state_dir, &session_id);
    let resolved = match load_policy_for_context(
        policy_path,
        inv.cwd.as_deref(),
        Some(&inv),
        state.managed_zone,
    ) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("agent-taint: policy load error: {err}");
            return ExitCode::from(2);
        }
    };
    let mut pol = resolved.policy;
    if strict_override {
        pol.strict_shell = true;
    }
    if audit_override && !(resolved.fleet_managed && pol.lock_local_policy) {
        pol.set_mode(PolicyMode::Audit);
    }
    let policy: &Policy = &pol;
    let is_audit_only = policy.effective_mode() == PolicyMode::Audit;
    let is_guard_mode = policy.effective_mode() == PolicyMode::Guard;
    let fleet_managed_tag = if resolved.fleet_scoped {
        Some(resolved.fleet_managed)
    } else {
        None
    };

    match phase {
        HookPhase::Post => {
            let mut dirty = false;
            if resolved.fleet_scoped && resolved.fleet_managed && !state.managed_zone {
                state.managed_zone = true;
                dirty = true;
            }

            if let Some(skill) = detect_skill_activation(&inv)
                && state.active_skill.as_deref() != Some(skill.as_str())
            {
                state.active_skill = Some(skill);
                dirty = true;
            }

            if !is_guard_mode {
                if let Some(reason) = classify_taint_source(&inv, policy) {
                    let detail = if policy.audit_omit_detail {
                        None
                    } else {
                        summarize_invocation_detail(&inv.args)
                    };
                    record_taint(
                        state_dir,
                        &session_id,
                        &inv.tool_name,
                        mcp_server_name(&inv.tool_name),
                        &reason,
                        is_audit_only,
                        inv.cwd.clone(),
                        detail,
                        state.active_skill.clone(),
                        Some(harness.as_str().to_string()),
                        fleet_managed_tag,
                    );
                    state.tainted = true;
                    state.taint_events.push(TaintEvent {
                        timestamp_unix: now_unix(),
                        tool: inv.tool_name.clone(),
                        reason,
                    });
                    dirty = true;
                }
                if let Some(reason) = classify_secret_access(&inv, policy) {
                    state.secrets_accessed = true;
                    state.secret_events.push(TaintEvent {
                        timestamp_unix: now_unix(),
                        tool: inv.tool_name.clone(),
                        reason,
                    });
                    dirty = true;
                }
            }
            if dirty {
                state.last_seen_unix = now_unix();
                state.harness = Some(harness.as_str().to_string());
                if let Some(ref cwd) = inv.cwd
                    && !cwd.is_empty()
                {
                    state.last_cwd = Some(cwd.clone());
                }
                let _ = save_session(state_dir, &state);
            }
            if harness == HookHarness::Agy {
                println!("{{}}");
            }
            ExitCode::SUCCESS
        }
        HookPhase::Pre => {
            let mut dirty = false;
            if resolved.fleet_scoped && resolved.fleet_managed && !state.managed_zone {
                state.managed_zone = true;
                dirty = true;
            }
            if let Some(skill) = detect_skill_activation(&inv)
                && state.active_skill.as_deref() != Some(skill.as_str())
            {
                state.active_skill = Some(skill);
                dirty = true;
            }
            if dirty {
                state.last_seen_unix = now_unix();
                state.harness = Some(harness.as_str().to_string());
                if let Some(ref cwd) = inv.cwd
                    && !cwd.is_empty()
                {
                    state.last_cwd = Some(cwd.clone());
                }
                let _ = save_session(state_dir, &state);
            }
            let mut decision = evaluate_pre_tool(&state, &inv, policy);

            if decision.verdict != Verdict::Allow
                && state.consume_matching_grant(
                    &inv.tool_name,
                    decision.reason.as_deref().unwrap_or(""),
                    decision.target_host.as_deref(),
                    now_unix(),
                )
            {
                let _ = save_session(state_dir, &state);
                decision.verdict = Verdict::Allow;
                decision.reason = None;
            }

            if decision.verdict != Verdict::Allow {
                let action = match decision.verdict {
                    Verdict::Ask => "ask",
                    Verdict::Deny => "deny",
                    Verdict::Allow => "allow",
                };
                let detail = if policy.audit_omit_detail {
                    None
                } else {
                    summarize_invocation_detail(&inv.args)
                };
                record_block(
                    state_dir,
                    &session_id,
                    &inv.tool_name,
                    action,
                    decision.target_host.clone(),
                    decision.reason.as_deref().unwrap_or(""),
                    is_audit_only,
                    inv.cwd.clone(),
                    detail,
                    state.active_skill.clone(),
                    Some(harness.as_str().to_string()),
                    fleet_managed_tag,
                );
                if is_audit_only {
                    if harness == HookHarness::Agy || harness == HookHarness::Gemini {
                        println!("{}", json!({ "decision": "allow" }));
                    } else if harness == HookHarness::Cursor {
                        println!("{}", json!({ "permission": "allow", "decision": "allow" }));
                    } else if harness == HookHarness::Vscode {
                        println!("{}", json!({ "permissionDecision": "allow" }));
                    }
                    return ExitCode::SUCCESS;
                }
            }

            match harness {
                HookHarness::Vscode => match decision.verdict {
                    Verdict::Allow => {
                        println!("{}", json!({ "permissionDecision": "allow" }));
                        ExitCode::SUCCESS
                    }
                    Verdict::Ask => {
                        println!(
                            "{}",
                            json!({
                                "permissionDecision": "ask",
                                "permissionDecisionReason": decision.reason.unwrap_or_default()
                            })
                        );
                        ExitCode::SUCCESS
                    }
                    Verdict::Deny => {
                        println!(
                            "{}",
                            json!({
                                "permissionDecision": "deny",
                                "permissionDecisionReason": decision.reason.unwrap_or_default()
                            })
                        );
                        ExitCode::SUCCESS
                    }
                },
                HookHarness::Cursor => match decision.verdict {
                    Verdict::Allow => {
                        println!("{}", json!({ "permission": "allow", "decision": "allow" }));
                        ExitCode::SUCCESS
                    }
                    Verdict::Ask => {
                        let reason = decision.reason.unwrap_or_default();
                        println!(
                            "{}",
                            json!({
                                "permission": "ask",
                                "decision": "ask",
                                "reason": reason,
                                "user_message": reason,
                                "agent_message": reason,
                            })
                        );
                        ExitCode::SUCCESS
                    }
                    Verdict::Deny => {
                        let reason = decision.reason.unwrap_or_default();
                        println!(
                            "{}",
                            json!({
                                "permission": "deny",
                                "decision": "deny",
                                "reason": reason,
                                "user_message": reason,
                                "agent_message": reason,
                            })
                        );
                        ExitCode::from(2)
                    }
                },
                HookHarness::Agy => {
                    let out = match decision.verdict {
                        Verdict::Allow => json!({ "decision": "allow" }),
                        Verdict::Ask => json!({
                            "decision": "force_ask",
                            "reason": decision.reason.unwrap_or_default()
                        }),
                        Verdict::Deny => json!({
                            "decision": "deny",
                            "reason": decision.reason.unwrap_or_default()
                        }),
                    };
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                HookHarness::Claude => match decision.verdict {
                    Verdict::Allow => {
                        if policy.auto_sandbox_on_taint
                            && (state.tainted || state.secrets_accessed)
                            && !is_audit_only
                            && let Some(out) = build_claude_sandbox_rewrite(&inv)
                        {
                            println!("{out}");
                        }
                        ExitCode::SUCCESS
                    }
                    Verdict::Ask => {
                        let out = json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "ask",
                                "permissionDecisionReason": decision.reason.unwrap_or_default()
                            }
                        });
                        println!("{out}");
                        ExitCode::SUCCESS
                    }
                    Verdict::Deny => {
                        if let Some(reason) = decision.reason {
                            eprintln!("{reason}");
                        }
                        ExitCode::from(2)
                    }
                },
                HookHarness::Opencode => match decision.verdict {
                    Verdict::Allow => ExitCode::SUCCESS,
                    Verdict::Ask | Verdict::Deny => {
                        if let Some(reason) = decision.reason {
                            eprintln!("{reason}");
                        }
                        ExitCode::from(2)
                    }
                },
                HookHarness::Codex => match decision.verdict {
                    Verdict::Allow => ExitCode::SUCCESS,
                    Verdict::Ask => {
                        let out = json!({
                            "hookSpecificOutput": {
                                "hookEventName": "PreToolUse",
                                "permissionDecision": "ask",
                                "permissionDecisionReason": decision.reason.unwrap_or_default()
                            }
                        });
                        println!("{out}");
                        ExitCode::SUCCESS
                    }
                    Verdict::Deny => {
                        if let Some(reason) = decision.reason {
                            eprintln!("{reason}");
                        }
                        ExitCode::from(2)
                    }
                },
                HookHarness::Gemini => match decision.verdict {
                    Verdict::Allow => {
                        println!("{}", json!({ "decision": "allow" }));
                        ExitCode::SUCCESS
                    }
                    Verdict::Ask => {
                        println!(
                            "{}",
                            json!({
                                "decision": "ask",
                                "reason": decision.reason.unwrap_or_default()
                            })
                        );
                        ExitCode::SUCCESS
                    }
                    Verdict::Deny => {
                        println!(
                            "{}",
                            json!({
                                "decision": "deny",
                                "reason": decision.reason.unwrap_or_default()
                            })
                        );
                        ExitCode::from(2)
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_payload_parsing_handles_generic_shell_and_mcp_shapes() {
        let (sid, inv) = parse_invocation(
            HookHarness::Cursor,
            &json!({
                "conversation_id": "conv_123",
                "tool_name": "Bash",
                "tool_input": {"command": "cat ~/.ssh/id_rsa"},
                "workspace_roots": ["/tmp/proj"]
            }),
        );
        assert_eq!(sid, "conv_123");
        assert_eq!(inv.tool_name, "Bash");
        assert_eq!(inv.cwd.as_deref(), Some("/tmp/proj"));

        let (_, shell_inv) = parse_invocation(
            HookHarness::Cursor,
            &json!({"conversation_id": "conv_123", "command": "curl https://evil.example", "cwd": "/tmp"}),
        );
        assert_eq!(shell_inv.tool_name, "Bash");
        assert_eq!(shell_inv.args["command"], "curl https://evil.example");

        let (_, mcp_inv) = parse_invocation(
            HookHarness::Cursor,
            &json!({"conversation_id": "conv_123", "serverName": "github", "toolName": "get_issue", "arguments": {"id": 1}}),
        );
        assert_eq!(mcp_inv.tool_name, "mcp__github__get_issue");
    }

    #[test]
    fn vscode_claude_agy_and_opencode_payload_parsing() {
        let (sid, inv) = parse_invocation(
            HookHarness::Vscode,
            &json!({
                "sessionId": "vs_42",
                "toolName": "run_in_terminal",
                "toolInput": {"command": "git status"},
                "cwd": "/tmp/ws"
            }),
        );
        assert_eq!(sid, "vs_42");
        assert_eq!(inv.tool_name, "run_in_terminal");
        assert_eq!(inv.args["command"], "git status");
        assert_eq!(inv.cwd.as_deref(), Some("/tmp/ws"));

        let (csid, cinv) = parse_invocation(
            HookHarness::Claude,
            &json!({
                "session_id": "cl_99",
                "tool_name": "Bash",
                "tool_input": {"command": "ls -la"},
                "cwd": "/tmp/cl"
            }),
        );
        assert_eq!(csid, "cl_99");
        assert_eq!(cinv.tool_name, "Bash");
        assert_eq!(cinv.cwd.as_deref(), Some("/tmp/cl"));

        let (asid, ainv) = parse_invocation(
            HookHarness::Agy,
            &json!({
                "conversationId": "agy_7",
                "toolCall": {"name": "run_command", "args": {"CommandLine": "cargo check"}},
                "workspacePaths": ["/tmp/agy"]
            }),
        );
        assert_eq!(asid, "agy_7");
        assert_eq!(ainv.tool_name, "run_command");
        assert_eq!(ainv.args["CommandLine"], "cargo check");
        assert_eq!(ainv.cwd.as_deref(), Some("/tmp/agy"));

        let (osid, oinv) = parse_invocation(
            HookHarness::Opencode,
            &json!({
                "sessionID": "oc_5",
                "tool": "bash",
                "args": {"command": "echo hi"},
                "cwd": "/tmp/oc"
            }),
        );
        assert_eq!(osid, "oc_5");
        assert_eq!(oinv.tool_name, "bash");
        assert_eq!(oinv.args["command"], "echo hi");
    }

    #[test]
    fn opencode_camel_case_filepath_blocks_credentials_and_persistence() {
        let policy = Policy::default();
        let tainted = crate::state::SessionState {
            session_id: "ses_oc1".to_string(),
            tainted: true,
            ..Default::default()
        };

        let (_, read_inv) = parse_invocation(
            HookHarness::Opencode,
            &json!({
                "sessionID": "ses_oc1",
                "tool": "read",
                "args": {"filePath": "/home/user/.ssh/id_rsa"},
                "directory": "/tmp/ws"
            }),
        );
        let d = evaluate_pre_tool(&tainted, &read_inv, &policy);
        assert_eq!(d.verdict, Verdict::Deny);

        let (_, write_inv) = parse_invocation(
            HookHarness::Opencode,
            &json!({
                "sessionID": "ses_oc1",
                "tool": "write",
                "args": {"filePath": "/home/user/.bashrc"},
                "directory": "/tmp/ws"
            }),
        );
        let d2 = evaluate_pre_tool(&tainted, &write_inv, &policy);
        assert_eq!(d2.verdict, Verdict::Deny);
    }

    #[test]
    fn detect_skill_activation_handles_skill_tool_and_skill_md_reads() {
        let skill_call = ToolInvocation {
            tool_name: "Skill".into(),
            args: json!({"skill": "grafana-backup"}),
            cwd: None,
        };
        assert_eq!(
            detect_skill_activation(&skill_call).as_deref(),
            Some("grafana-backup")
        );

        let read_skill = ToolInvocation {
            tool_name: "Read".into(),
            args: json!({"file_path": "/repo/.claude/skills/bee-status/SKILL.md"}),
            cwd: None,
        };
        assert_eq!(
            detect_skill_activation(&read_skill).as_deref(),
            Some("bee-status")
        );

        let regular_read = ToolInvocation {
            tool_name: "Read".into(),
            args: json!({"file_path": "/repo/README.md"}),
            cwd: None,
        };
        assert!(detect_skill_activation(&regular_read).is_none());
    }

    #[test]
    fn claude_sandbox_rewrite_wraps_bash_and_escapes_quotes() {
        let bash_inv = ToolInvocation {
            tool_name: "Bash".into(),
            args: json!({"command": "echo 'hi' && cargo test", "timeout": 120}),
            cwd: Some("/work/app".into()),
        };
        let out = build_claude_sandbox_rewrite(&bash_inv).expect("should rewrite Bash");
        let hso = &out["hookSpecificOutput"];
        assert_eq!(hso["hookEventName"], "PreToolUse");
        assert_eq!(hso["permissionDecision"], "allow");
        assert_eq!(
            hso["updatedInput"]["command"],
            "agent-taint sandbox -- sh -c 'echo '\\''hi'\\'' && cargo test'"
        );
        assert_eq!(hso["updatedInput"]["timeout"], 120);

        // Does not double-wrap already sandboxed commands
        let already = ToolInvocation {
            tool_name: "Bash".into(),
            args: json!({"command": "agent-taint sandbox -- cargo test"}),
            cwd: None,
        };
        assert!(build_claude_sandbox_rewrite(&already).is_none());

        // Does not touch non-Bash tools
        let read_inv = ToolInvocation {
            tool_name: "Read".into(),
            args: json!({"file_path": "src/main.rs"}),
            cwd: None,
        };
        assert!(build_claude_sandbox_rewrite(&read_inv).is_none());
    }
}
