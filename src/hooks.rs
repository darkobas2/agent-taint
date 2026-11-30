use std::io::{self, IsTerminal, Read};
use std::path::Path;
use std::process::ExitCode;

use clap::ValueEnum;
use serde_json::{Value, json};

use crate::audit::{record_block, record_taint};
use crate::policy::{
    Policy, ToolInvocation, Verdict, classify_secret_access, classify_taint_source,
    evaluate_pre_tool, mcp_server_name,
};
use crate::state::{TaintEvent, load_session, now_unix, save_session};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookHarness {
    /// Claude Code (PreToolUse / PostToolUse; exit code 2 blocks)
    Claude,
    /// Antigravity (PreToolUse / PostToolUse; stdout JSON decision)
    Agy,
    /// OpenCode plugin (tool.execute.before / tool.execute.after; exit code 2 blocks)
    Opencode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookPhase {
    /// Before tool execution (enforces policy when tainted)
    Pre,
    /// After tool execution (marks session tainted if untrusted content entered)
    Post,
}

fn read_stdin_json() -> Value {
    if io::stdin().is_terminal() {
        return Value::Null;
    }
    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_err() || buf.trim().is_empty() {
        return Value::Null;
    }
    serde_json::from_str(&buf).unwrap_or(Value::Null)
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
            let args = payload.get("tool_input").cloned().unwrap_or(Value::Null);
            let cwd = payload.get("cwd").and_then(|v| v.as_str()).map(String::from);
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
    }
}

pub fn run_hook(
    harness: HookHarness,
    phase: HookPhase,
    state_dir: &Path,
    policy: &Policy,
) -> ExitCode {
    let payload = read_stdin_json();
    let (session_id, inv) = parse_invocation(harness, &payload);

    match phase {
        HookPhase::Post => {
            let mut state = load_session(state_dir, &session_id);
            let mut dirty = false;

            if let Some(reason) = classify_taint_source(&inv, policy) {
                record_taint(
                    state_dir,
                    &session_id,
                    &inv.tool_name,
                    mcp_server_name(&inv.tool_name),
                    &reason,
                    policy.audit_only,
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
            if dirty {
                let _ = save_session(state_dir, &state);
            }
            if harness == HookHarness::Agy {
                println!("{{}}");
            }
            ExitCode::SUCCESS
        }
        HookPhase::Pre => {
            let state = load_session(state_dir, &session_id);
            let decision = evaluate_pre_tool(&state, &inv, policy);

            if decision.verdict != Verdict::Allow {
                let action = match decision.verdict {
                    Verdict::Ask => "ask",
                    Verdict::Deny => "deny",
                    Verdict::Allow => "allow",
                };
                record_block(
                    state_dir,
                    &session_id,
                    &inv.tool_name,
                    action,
                    decision.target_host.clone(),
                    decision.reason.as_deref().unwrap_or(""),
                    policy.audit_only,
                );
                if policy.audit_only {
                    if harness == HookHarness::Agy {
                        println!("{}", json!({ "decision": "allow" }));
                    }
                    return ExitCode::SUCCESS;
                }
            }

            match harness {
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
                HookHarness::Opencode => match decision.verdict {
                    Verdict::Allow => ExitCode::SUCCESS,
                    Verdict::Ask | Verdict::Deny => {
                        if let Some(reason) = decision.reason {
                            eprintln!("{reason}");
                        }
                        ExitCode::from(2)
                    }
                },
            }
        }
    }
}
