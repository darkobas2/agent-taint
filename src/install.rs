use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Harness {
    /// Claude Code (~/.claude/settings.json PreToolUse + PostToolUse hooks)
    Claude,
    /// Antigravity (~/.gemini/config/plugins/agent-taint/ native plugin)
    Agy,
    /// OpenCode (~/.config/opencode/plugins/agent-taint.ts plugin)
    Opencode,
}

fn home_dir() -> Result<PathBuf> {
    let h = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(h))
}

fn ensure_claude_event(
    hooks: &mut serde_json::Map<String, Value>,
    event: &str,
    cmd: &str,
) -> Result<bool> {
    let entry = hooks.entry(event).or_insert_with(|| json!([]));
    let arr = entry
        .as_array_mut()
        .with_context(|| format!("hooks.{event} must be a JSON array"))?;

    if arr.iter().any(|v| v.to_string().contains("agent-taint ")) {
        return Ok(false);
    }

    arr.push(json!({
        "matcher": "",
        "hooks": [
            {
                "type": "command",
                "command": cmd
            }
        ]
    }));
    Ok(true)
}

pub fn install_harness(harness: Harness, strict: bool) -> Result<()> {
    let home = home_dir()?;
    let strict_flag = if strict { " --strict" } else { "" };

    match harness {
        Harness::Claude => {
            let settings_path = home.join(".claude").join("settings.json");
            if let Some(parent) = settings_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc: Value = if settings_path.exists() {
                let raw = fs::read_to_string(&settings_path)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
            } else {
                json!({})
            };

            let pre_cmd = format!("agent-taint hook claude pre{strict_flag}");
            let post_cmd = "agent-taint hook claude post";

            let hooks = doc
                .as_object_mut()
                .context("~/.claude/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let added_pre = ensure_claude_event(hooks, "PreToolUse", &pre_cmd)?;
            let added_post = ensure_claude_event(hooks, "PostToolUse", post_cmd)?;

            if added_pre || added_post {
                fs::write(&settings_path, serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Claude Code PreToolUse + PostToolUse hooks in {}",
                    settings_path.display()
                );
            } else {
                println!(
                    "Claude Code agent-taint hooks already present in {}",
                    settings_path.display()
                );
            }
        }
        Harness::Agy => {
            let dir = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agent-taint");
            fs::create_dir_all(&dir)?;

            let pre_cmd = format!("agent-taint hook agy pre{strict_flag}");
            let post_cmd = "agent-taint hook agy post";

            let plugin_json = json!({
                "name": "agent-taint",
                "description": "Session taint-tracking guard that blocks credential reads and network egress after untrusted content enters context"
            });
            let hooks_json = json!({
                "agent-taint": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": pre_cmd,
                                    "timeout": 10
                                }
                            ]
                        }
                    ],
                    "PostToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": post_cmd,
                                    "timeout": 10
                                }
                            ]
                        }
                    ]
                }
            });

            fs::write(
                dir.join("plugin.json"),
                serde_json::to_vec_pretty(&plugin_json)?,
            )?;
            fs::write(
                dir.join("hooks.json"),
                serde_json::to_vec_pretty(&hooks_json)?,
            )?;
            println!(
                "Installed Antigravity native plugin (PreToolUse + PostToolUse) in {}",
                dir.display()
            );
        }
        Harness::Opencode => {
            let dir = home.join(".config").join("opencode").join("plugins");
            fs::create_dir_all(&dir)?;
            let plugin_path = dir.join("agent-taint.ts");
            let ts = format!(
                r#"import {{ execFileSync }} from "node:child_process";

export const AgentTaintPlugin = async ({{ directory }}: {{ directory: string }}) => {{
  const runHook = (phase: "pre" | "post", payload: Record<string, unknown>) => {{
    const args = ["hook", "opencode", phase];
    if (phase === "pre" && {strict}) {{
      args.push("--strict");
    }}
    execFileSync("agent-taint", args, {{
      cwd: directory,
      input: JSON.stringify({{ ...payload, directory }}),
      stdio: ["pipe", "inherit", "inherit"],
    }});
  }};

  return {{
    "tool.execute.before": async (input: {{ sessionID?: string; tool?: string }}, output: {{ args?: unknown }}) => {{
      runHook("pre", {{ sessionID: input.sessionID, tool: input.tool, args: output?.args }});
    }},
    "tool.execute.after": async (input: {{ sessionID?: string; tool?: string; args?: unknown }}) => {{
      runHook("post", {{ sessionID: input.sessionID, tool: input.tool, args: input.args }});
    }},
  }};
}};
"#
            );
            fs::write(&plugin_path, ts)?;
            println!(
                "Installed OpenCode plugin (tool.execute.before + tool.execute.after) in {}",
                plugin_path.display()
            );
        }
    }

    Ok(())
}
