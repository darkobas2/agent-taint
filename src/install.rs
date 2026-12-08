use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::{Value, json};

use crate::discover::discover_local;
use crate::policy::{RepoProfile, is_cloud_managed_agent, load_policy, save_policy};

const CLAUDE_CMD_REVIEW: &str = include_str!("../plugins/claude-code/commands/taint-review.md");
const CLAUDE_CMD_SETUP: &str = include_str!("../plugins/claude-code/commands/taint-setup.md");
const AGY_SKILL_REVIEW: &str = include_str!("../plugins/antigravity/skills/taint-review/SKILL.md");
const AGY_SKILL_SETUP: &str = include_str!("../plugins/antigravity/skills/taint-setup/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Harness {
    /// Claude Code (~/.claude/settings.json PreToolUse + PostToolUse hooks)
    Claude,
    /// Cursor (~/.cursor/hooks.json preToolUse + postToolUse hooks, failClosed)
    Cursor,
    /// VS Code / GitHub Copilot (~/.copilot/hooks/agent-taint.json preToolUse + postToolUse)
    Vscode,
    /// Antigravity (~/.gemini/config/plugins/agent-taint/ native plugin)
    Agy,
    /// OpenCode (~/.config/opencode/plugins/agent-taint.ts plugin)
    Opencode,
    /// OpenAI Codex CLI (~/.codex/hooks.json PreToolUse + PostToolUse hooks)
    Codex,
    /// Google Gemini CLI (~/.gemini/settings.json BeforeTool + AfterTool hooks)
    Gemini,
}

fn home_dir() -> Result<PathBuf> {
    crate::state::trusted_home_dir()
}

/// Shell-quote an executable path only when it contains whitespace or shell metacharacters.
fn shell_quote_bin(path: &str) -> String {
    if path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ':'))
    {
        path.to_string()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// Resolve the `agent-taint` binary path to embed in installed hooks so an untrusted repo
/// overriding `PATH` cannot intercept hook execution.
/// - For user installs (`system_install == false`): pins the canonical absolute path of the
///   running `agent-taint` binary (falling back to `"agent-taint"` when invoked from a cargo
///   test binary whose filename is not `agent-taint`).
/// - For system/MDM installs (`system_install == true`): pins only when the running binary
///   already lives in a standard system bin directory (`/usr/local/bin`, `/usr/bin`,
///   `/opt/homebrew/bin`); otherwise emits `"agent-taint"` for cross-host MDM portability.
fn resolve_hook_binary_raw(system_install: bool) -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "agent-taint".to_string();
    };
    let canonical = fs::canonicalize(&exe).unwrap_or(exe);
    let is_named_agent_taint = canonical
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "agent-taint");
    if !is_named_agent_taint {
        return "agent-taint".to_string();
    }
    let path_str = canonical.to_string_lossy().to_string();
    if system_install {
        const SYSTEM_PREFIXES: &[&str] = &["/usr/local/bin/", "/usr/bin/", "/opt/homebrew/bin/"];
        if SYSTEM_PREFIXES.iter().any(|p| path_str.starts_with(p)) {
            path_str
        } else {
            "agent-taint".to_string()
        }
    } else {
        path_str
    }
}

fn resolve_hook_binary_shell(system_install: bool) -> String {
    shell_quote_bin(&resolve_hook_binary_raw(system_install))
}

/// Claude Code's pre hook, failing closed: Claude Code runs a tool when a hook exits with anything but 2 (a missing
/// binary is 127, an internal error 1), so any failure becomes a block.
fn claude_pre_command(bin: &str, strict_flag: &str) -> String {
    format!(
        "{bin} hook claude pre{strict_flag}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || echo \"agent-taint: guard failed (exit $s), blocking; is agent-taint on PATH?\" >&2; exit 2; }}"
    )
}

fn is_agent_taint_hook_cmd(cmd: &str) -> bool {
    cmd.contains("agent-taint") && (cmd.contains(" hook ") || cmd.contains(" review "))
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

    // An existing agent-taint hook is brought up to `cmd` (e.g. a plain pre hook from before fail-closed).
    let mut found = false;
    let mut changed = false;
    for entry in arr.iter_mut() {
        let Some(inner) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
            continue;
        };
        for h in inner {
            let Some(c) = h.get("command").and_then(Value::as_str) else {
                continue;
            };
            if is_agent_taint_hook_cmd(c) {
                found = true;
                if c != cmd {
                    h["command"] = json!(cmd);
                    changed = true;
                }
            }
        }
    }
    if found {
        return Ok(changed);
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

pub fn default_system_managed_path(harness: Harness) -> PathBuf {
    match harness {
        Harness::Claude => {
            #[cfg(target_os = "macos")]
            {
                PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json")
            }
            #[cfg(not(target_os = "macos"))]
            {
                PathBuf::from("/etc/claude-code/managed-settings.json")
            }
        }
        Harness::Cursor => {
            #[cfg(target_os = "macos")]
            {
                PathBuf::from("/Library/Application Support/Cursor/hooks.json")
            }
            #[cfg(not(target_os = "macos"))]
            {
                PathBuf::from("/etc/cursor/hooks.json")
            }
        }
        Harness::Vscode => {
            #[cfg(target_os = "macos")]
            {
                PathBuf::from("/Library/Application Support/GitHubCopilot/hooks/agent-taint.json")
            }
            #[cfg(not(target_os = "macos"))]
            {
                PathBuf::from("/etc/copilot/hooks/agent-taint.json")
            }
        }
        Harness::Agy => PathBuf::from("/etc/antigravity/plugins/agent-taint/plugin.json"),
        Harness::Opencode => PathBuf::from("/etc/opencode/plugins/agent-taint.ts"),
        Harness::Codex => PathBuf::from("/etc/codex/hooks.json"),
        Harness::Gemini => PathBuf::from("/etc/gemini-cli/settings.json"),
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn build_claude_managed_settings(strict: bool) -> Value {
    let bin = resolve_hook_binary_shell(true);
    let strict_flag = if strict { " --strict" } else { "" };
    let pre_cmd = claude_pre_command(&bin, strict_flag);
    let post_cmd = format!("{bin} hook claude post");
    let start_cmd = format!("{bin} review --nudge");
    json!({
        "allowManagedHooksOnly": true,
        "hooks": {
            "SessionStart": [
                {
                    "matcher": "",
                    "hooks": [
                        { "type": "command", "command": start_cmd }
                    ]
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "",
                    "hooks": [
                        { "type": "command", "command": pre_cmd }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "",
                    "hooks": [
                        { "type": "command", "command": post_cmd }
                    ]
                }
            ]
        }
    })
}

pub fn install_system_managed(
    harness: Harness,
    strict: bool,
    output_override: Option<&Path>,
) -> Result<()> {
    let target = output_override
        .map(PathBuf::from)
        .unwrap_or_else(|| default_system_managed_path(harness));

    let content: Vec<u8> = match harness {
        Harness::Claude => {
            let mut doc: Value = if target.exists() {
                let raw = fs::read_to_string(&target)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
            } else {
                json!({})
            };
            let bin = resolve_hook_binary_shell(true);
            let strict_flag = if strict { " --strict" } else { "" };
            let pre_cmd = claude_pre_command(&bin, strict_flag);
            let post_cmd = format!("{bin} hook claude post");
            let start_cmd = format!("{bin} review --nudge");
            let obj = doc
                .as_object_mut()
                .context("managed-settings.json must be a JSON object")?;
            obj.insert("allowManagedHooksOnly".to_string(), json!(true));
            let hooks = obj
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;
            ensure_claude_event(hooks, "SessionStart", &start_cmd)?;
            ensure_claude_event(hooks, "PreToolUse", &pre_cmd)?;
            ensure_claude_event(hooks, "PostToolUse", &post_cmd)?;
            serde_json::to_vec_pretty(&doc)?
        }
        Harness::Cursor => {
            let bin = resolve_hook_binary_shell(true);
            let strict_flag = if strict { " --strict" } else { "" };
            let pre_cmd = format!("{bin} hook cursor pre{strict_flag}");
            let post_cmd = format!("{bin} hook cursor post");
            let doc = json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [{ "command": pre_cmd, "failClosed": true }],
                    "postToolUse": [{ "command": post_cmd }]
                }
            });
            serde_json::to_vec_pretty(&doc)?
        }
        Harness::Vscode => {
            let bin = resolve_hook_binary_shell(true);
            let strict_flag = if strict { " --strict" } else { "" };
            let pre_cmd = format!("{bin} hook vscode pre{strict_flag}");
            let post_cmd = format!("{bin} hook vscode post");
            let doc = json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [{ "type": "command", "bash": pre_cmd, "timeoutSec": 10 }],
                    "postToolUse": [{ "type": "command", "bash": post_cmd, "timeoutSec": 10 }]
                }
            });
            serde_json::to_vec_pretty(&doc)?
        }
        Harness::Agy | Harness::Opencode | Harness::Codex | Harness::Gemini => {
            anyhow::bail!(
                "--system managed-settings install is supported for `claude`, `cursor`, and `vscode` (pass --output <path> to generate an MDM template)"
            );
        }
    };

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "creating {} (run with sudo for system paths, or pass --output <path>)",
                parent.display()
            )
        })?;
    }
    fs::write(&target, content).with_context(|| {
        format!(
            "writing {} (run with sudo for system paths, or pass --output <path>)",
            target.display()
        )
    })?;
    println!(
        "Installed system-wide managed {} hooks in {}",
        match harness {
            Harness::Claude => "Claude Code (allowManagedHooksOnly: true)",
            Harness::Cursor => "Cursor",
            Harness::Vscode => "VS Code / Copilot",
            _ => "harness",
        },
        target.display()
    );
    Ok(())
}

pub fn install_harness(
    harness: Harness,
    strict: bool,
    auto_sandbox: bool,
    policy_path: &Path,
    no_setup: bool,
) -> Result<()> {
    if auto_sandbox {
        let mut pol = load_policy(policy_path)?;
        if !pol.auto_sandbox_on_taint {
            pol.auto_sandbox_on_taint = true;
            save_policy(policy_path, &pol)?;
            println!(
                "Enabled taint-triggered auto-sandboxing (`auto_sandbox_on_taint: true`) in {}",
                policy_path.display()
            );
        }
    }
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

            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = claude_pre_command(&bin, strict_flag);
            let post_cmd = format!("{bin} hook claude post");
            let start_cmd = format!("{bin} review --nudge");

            let hooks = doc
                .as_object_mut()
                .context("~/.claude/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let added_start = ensure_claude_event(hooks, "SessionStart", &start_cmd)?;
            let added_pre = ensure_claude_event(hooks, "PreToolUse", &pre_cmd)?;
            let added_post = ensure_claude_event(hooks, "PostToolUse", &post_cmd)?;

            if added_start || added_pre || added_post {
                fs::write(&settings_path, serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Claude Code SessionStart + PreToolUse + PostToolUse hooks in {}",
                    settings_path.display()
                );
            } else {
                println!(
                    "Claude Code agent-taint hooks already present in {}",
                    settings_path.display()
                );
            }

            let cmds_dir = home.join(".claude").join("commands");
            fs::create_dir_all(&cmds_dir)?;
            fs::write(cmds_dir.join("taint-review.md"), CLAUDE_CMD_REVIEW)?;
            fs::write(cmds_dir.join("taint-setup.md"), CLAUDE_CMD_SETUP)?;
            println!(
                "Installed /taint-review and /taint-setup slash commands in {}",
                cmds_dir.display()
            );
        }
        Harness::Agy => {
            let dir = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agent-taint");
            fs::create_dir_all(&dir)?;

            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = format!("{bin} hook agy pre{strict_flag}");
            let post_cmd = format!("{bin} hook agy post");
            let start_cmd = format!("{bin} review --nudge");

            let plugin_json = json!({
                "name": "agent-taint",
                "description": "Session taint-tracking guard that blocks credential reads and network egress after untrusted content enters context"
            });
            let hooks_json = json!({
                "agent-taint": {
                    "SessionStart": [
                        {
                            "type": "command",
                            "command": start_cmd,
                            "timeout": 5
                        }
                    ],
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
            let review_skill_dir = dir.join("skills").join("taint-review");
            let setup_skill_dir = dir.join("skills").join("taint-setup");
            fs::create_dir_all(&review_skill_dir)?;
            fs::create_dir_all(&setup_skill_dir)?;
            fs::write(review_skill_dir.join("SKILL.md"), AGY_SKILL_REVIEW)?;
            fs::write(setup_skill_dir.join("SKILL.md"), AGY_SKILL_SETUP)?;
            println!(
                "Installed Antigravity native plugin (hooks + taint-review/taint-setup skills) in {}",
                dir.display()
            );
        }
        Harness::Opencode => {
            let dir = home.join(".config").join("opencode").join("plugins");
            fs::create_dir_all(&dir)?;
            let plugin_path = dir.join("agent-taint.ts");
            let pinned_bin_json = serde_json::to_string(&resolve_hook_binary_raw(false))?;
            let ts = format!(
                r#"import {{ spawnSync }} from "node:child_process";
import {{ existsSync }} from "node:fs";
import {{ join }} from "node:path";

const PINNED_BIN = {pinned_bin_json};

function execAgentTaint(args: string[], cwd: string, input: string) {{
  if (PINNED_BIN.startsWith("/") && existsSync(PINNED_BIN)) {{
    return spawnSync(PINNED_BIN, args, {{ cwd, input, encoding: "utf8" }});
  }}
  let res = spawnSync("agent-taint", args, {{ cwd, input, encoding: "utf8" }});
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT" && process.env.HOME) {{
    const fallback = join(process.env.HOME, ".cargo", "bin", "agent-taint");
    if (existsSync(fallback)) {{
      res = spawnSync(fallback, args, {{ cwd, input, encoding: "utf8" }});
    }}
  }}
  return res;
}}

function resolveCwd(ctx: any): string {{
  const loc = ctx?.location;
  if (typeof loc === "string" && loc.length > 0) return loc;
  if (loc && typeof loc === "object") {{
    for (const key of ["directory", "path", "root", "cwd", "worktree"]) {{
      if (typeof loc[key] === "string" && loc[key].length > 0) return loc[key];
    }}
  }}
  if (typeof ctx?.directory === "string" && ctx.directory.length > 0) return ctx.directory;
  return process.cwd();
}}

export default {{
  id: "agent-taint",
  setup(ctx: any) {{
    const directory = resolveCwd(ctx);

    const runHook = (phase: "pre" | "post", payload: Record<string, unknown>) => {{
      const args = ["hook", "opencode", phase];
      if (phase === "pre" && {strict}) {{
        args.push("--strict");
      }}
      const res = execAgentTaint(args, directory, JSON.stringify({{ ...payload, directory }}));
      if (res.error) {{
        if (phase === "pre") {{
          throw new Error(`agent-taint failed to run: ${{res.error.message}}`);
        }}
        return;
      }}
      if (res.status !== 0 && phase === "pre") {{
        const msg = (res.stderr || res.stdout || "").trim();
        throw new Error(msg || `Blocked by agent-taint (exit ${{res.status}})`);
      }}
    }};

    ctx.tool.hook("execute.before", (event: any) => {{
      runHook("pre", {{
        sessionID: event?.sessionID,
        tool: event?.tool,
        args: event?.input,
      }});
    }});

    ctx.tool.hook("execute.after", (event: any) => {{
      runHook("post", {{
        sessionID: event?.sessionID,
        tool: event?.tool,
        args: event?.input,
      }});
    }});
  }},
}};
"#
            );
            fs::write(&plugin_path, ts)?;
            println!(
                "Installed OpenCode plugin (tool.execute.before + tool.execute.after) in {}",
                plugin_path.display()
            );
        }
        Harness::Cursor => {
            let hooks_path = home.join(".cursor").join("hooks.json");
            if let Some(parent) = hooks_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc: Value = if hooks_path.exists() {
                let raw = fs::read_to_string(&hooks_path)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "version": 1 }))
            } else {
                json!({ "version": 1 })
            };
            let root = doc
                .as_object_mut()
                .context("~/.cursor/hooks.json must be a JSON object")?;
            root.entry("version").or_insert_with(|| json!(1));
            let hooks = root
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;

            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = format!("{bin} hook cursor pre{strict_flag}");
            let post_cmd = format!("{bin} hook cursor post");

            let upsert = |hooks: &mut serde_json::Map<String, Value>,
                          event: &str,
                          cmd: &str,
                          fail_closed: bool|
             -> Result<bool> {
                let arr = hooks
                    .entry(event)
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .with_context(|| format!("hooks.{event} must be a JSON array"))?;
                for item in arr.iter_mut() {
                    if item
                        .get("command")
                        .and_then(Value::as_str)
                        .is_some_and(is_agent_taint_hook_cmd)
                    {
                        let mut changed = false;
                        if item.get("command").and_then(Value::as_str) != Some(cmd) {
                            item["command"] = json!(cmd);
                            changed = true;
                        }
                        if fail_closed && item.get("failClosed").and_then(Value::as_bool) != Some(true)
                        {
                            item["failClosed"] = json!(true);
                            changed = true;
                        }
                        return Ok(changed);
                    }
                }
                let mut obj = json!({ "command": cmd });
                if fail_closed {
                    obj["failClosed"] = json!(true);
                }
                arr.push(obj);
                Ok(true)
            };

            let added_pre = upsert(hooks, "preToolUse", &pre_cmd, true)?;
            let added_post = upsert(hooks, "postToolUse", &post_cmd, false)?;
            if added_pre || added_post {
                fs::write(&hooks_path, serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Cursor preToolUse (failClosed) + postToolUse hooks in {}",
                    hooks_path.display()
                );
            } else {
                println!(
                    "Cursor agent-taint hooks already present in {}",
                    hooks_path.display()
                );
            }
        }
        Harness::Vscode => {
            let dir = home.join(".copilot").join("hooks");
            fs::create_dir_all(&dir)?;
            let hooks_path = dir.join("agent-taint.json");
            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = format!("{bin} hook vscode pre{strict_flag}");
            let post_cmd = format!("{bin} hook vscode post");
            let doc = json!({
                "version": 1,
                "hooks": {
                    "preToolUse": [
                        {
                            "type": "command",
                            "bash": pre_cmd,
                            "timeoutSec": 15
                        }
                    ],
                    "postToolUse": [
                        {
                            "type": "command",
                            "bash": post_cmd,
                            "timeoutSec": 15
                        }
                    ]
                }
            });
            fs::write(&hooks_path, serde_json::to_vec_pretty(&doc)?)?;
            println!(
                "Installed VS Code / Copilot preToolUse + postToolUse hooks in {}",
                hooks_path.display()
            );
        }
        Harness::Codex => {
            let hooks_path = home.join(".codex").join("hooks.json");
            if let Some(parent) = hooks_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc: Value = if hooks_path.exists() {
                let raw = fs::read_to_string(&hooks_path)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
            } else {
                json!({})
            };
            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = format!(
                "{bin} hook codex pre{strict_flag}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || echo \"agent-taint: guard failed (exit $s), blocking\" >&2; exit 2; }}"
            );
            let post_cmd = format!("{bin} hook codex post");
            let hooks = doc
                .as_object_mut()
                .context("~/.codex/hooks.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;
            let added_pre = ensure_claude_event(hooks, "PreToolUse", &pre_cmd)?;
            let added_post = ensure_claude_event(hooks, "PostToolUse", &post_cmd)?;
            if added_pre || added_post {
                fs::write(&hooks_path, serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Codex CLI PreToolUse (fail-closed) + PostToolUse hooks in {}",
                    hooks_path.display()
                );
            } else {
                println!(
                    "Codex CLI agent-taint hooks already present in {}",
                    hooks_path.display()
                );
            }
        }
        Harness::Gemini => {
            let settings_path = home.join(".gemini").join("settings.json");
            if let Some(parent) = settings_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc: Value = if settings_path.exists() {
                let raw = fs::read_to_string(&settings_path)?;
                serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
            } else {
                json!({})
            };
            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = format!("{bin} hook gemini pre{strict_flag}");
            let post_cmd = format!("{bin} hook gemini post");
            let hooks = doc
                .as_object_mut()
                .context("~/.gemini/settings.json must be a JSON object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;
            let added_pre = ensure_claude_event(hooks, "BeforeTool", &pre_cmd)?;
            let added_post = ensure_claude_event(hooks, "AfterTool", &post_cmd)?;
            if added_pre || added_post {
                fs::write(&settings_path, serde_json::to_vec_pretty(&doc)?)?;
                println!(
                    "Installed Gemini CLI BeforeTool + AfterTool hooks in {}",
                    settings_path.display()
                );
            } else {
                println!(
                    "Gemini CLI agent-taint hooks already present in {}",
                    settings_path.display()
                );
            }
        }
    }

    if !no_setup && io::stdin().is_terminal() {
        run_interactive_setup(policy_path)?;
    } else if !no_setup {
        println!(
            "\nTip: run `/taint-setup` inside your harness (or `agent-taint discover`) to configure allowlists."
        );
    }

    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn prompt_yes_no(prompt: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    let ans = prompt_line(&format!("{prompt} {hint}: "))?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(ans.to_ascii_lowercase().as_str(), "y" | "yes"))
}

pub fn run_interactive_setup(policy_path: &Path) -> Result<()> {
    if is_cloud_managed_agent(policy_path) {
        anyhow::bail!(
            "cannot run local setup on a cloud-managed standalone agent (kind=agent); update policies in taintd cloud instead"
        );
    }

    let st = crate::ui::Style::stdout();
    println!("\n{}", st.bold("agent-taint guided setup"));
    let report = discover_local()?;
    let is_first_run = !policy_path.exists();
    let mut pol = load_policy(policy_path)?;
    let mut changed = is_first_run;

    // 1. Mode & enforcement decisions
    println!("\n{} {}", st.cyan("[1/4]"), st.bold("Enforcement mode & decisions"));
    let default_audit = if is_first_run {
        true
    } else {
        pol.effective_mode() == crate::policy::PolicyMode::Audit
    };
    let audit_mode = prompt_yes_no(
        "  Start in audit (learn) mode first (logs without blocking until you run `agent-taint review -i`)?",
        default_audit,
    )?;
    if audit_mode && pol.effective_mode() != crate::policy::PolicyMode::Audit {
        pol.set_mode(crate::policy::PolicyMode::Audit);
        changed = true;
    } else if !audit_mode && pol.effective_mode() == crate::policy::PolicyMode::Audit {
        pol.set_mode(crate::policy::PolicyMode::Enforce);
        changed = true;
    }

    let strict_shell = prompt_yes_no(
        "  Enable strict_shell globally (default-deny shell commands when tainted; only allow_commands run)?",
        pol.strict_shell,
    )?;
    if pol.strict_shell != strict_shell {
        pol.strict_shell = strict_shell;
        changed = true;
    }

    let ask_push = prompt_yes_no(
        "  Ask for confirmation on `git push` / `gh pr|issue` when tainted (No = hard deny)?",
        pol.ask_on_git_push,
    )?;
    if pol.ask_on_git_push != ask_push {
        pol.ask_on_git_push = ask_push;
        changed = true;
    }

    // 2. Folders & per-project profiles
    println!("\n{} {}", st.cyan("[2/4]"), st.bold("Folders & project boundaries (supports ~/ and * / ** globs)"));
    let untrusted_input = prompt_line(
        "  Untrusted folders that always start tainted (e.g. /tmp/*,~/Downloads/**, or Enter to skip): ",
    )?;
    if !untrusted_input.is_empty() {
        for raw in untrusted_input.split(',') {
            let p = raw.trim().to_string();
            if !p.is_empty() && !pol.untrusted_repos.contains(&p) {
                pol.untrusted_repos.push(p);
                changed = true;
            }
        }
    }

    let strict_folders = prompt_line(
        "  High-security / work folders to lock down with a repo_profile (e.g. ~/work/prod/**, or Enter to skip): ",
    )?;
    if !strict_folders.is_empty() {
        let deny_net = prompt_yes_no(
            "  Deny all network egress when tainted inside those folder(s)?",
            false,
        )?;
        for raw in strict_folders.split(',') {
            let p = raw.trim().to_string();
            if !p.is_empty() {
                let entry = pol
                    .repo_profiles
                    .entry(p)
                    .or_insert_with(RepoProfile::default);
                entry.strict_shell = Some(true);
                if deny_net {
                    entry.deny_network = true;
                }
                changed = true;
            }
        }
    }

    // 3. Discovered MCP servers
    println!("\n{} {}", st.cyan("[3/4]"), st.bold("MCP servers & network allowlists"));
    let new_mcps: Vec<&String> = report
        .local_mcps
        .iter()
        .filter(|m| {
            !pol.trusted_mcp_prefixes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(m))
        })
        .collect();
    if !new_mcps.is_empty() {
        println!(
            "  Local stdio MCP servers found: {}",
            new_mcps
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if prompt_yes_no(
            "  Trust these local stdio MCP servers so they don't taint sessions?",
            false,
        )? {
            for m in new_mcps {
                pol.trusted_mcp_prefixes.push(m.clone());
            }
            changed = true;
        }
    } else {
        println!("  No new local stdio MCP servers discovered.");
    }

    let new_hosts: Vec<&String> = report
        .ssh_hosts
        .iter()
        .filter(|h| !pol.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(h)))
        .collect();
    if !new_hosts.is_empty() {
        println!(
            "  SSH hosts found in ~/.ssh/config ({}): {}",
            new_hosts.len(),
            new_hosts
                .iter()
                .take(8)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if prompt_yes_no("  Allow these SSH hosts globally even in tainted sessions?", false)? {
            for h in new_hosts {
                pol.allowed_hosts.push(h.clone());
            }
            changed = true;
        }
    }

    // 4. Optional gh api prefixes
    println!("\n{} {}", st.cyan("[4/4]"), st.bold("GitHub API allowlist"));
    let gh_input = prompt_line(
        "  Optional read-only `gh api` prefixes to allow (e.g. repos/myorg/,orgs/myorg/, or Enter to skip): ",
    )?;
    if !gh_input.is_empty() {
        for raw in gh_input.split(',') {
            let clean = raw.trim().trim_start_matches('/').to_ascii_lowercase();
            if !clean.is_empty()
                && !pol
                    .allowed_gh_api_prefixes
                    .iter()
                    .any(|p| p.trim_start_matches('/').eq_ignore_ascii_case(&clean))
            {
                pol.allowed_gh_api_prefixes.push(clean);
                changed = true;
            }
        }
    }

    if changed {
        save_policy(policy_path, &pol)?;
        println!("\n{} Saved policy to {}", st.ok(), st.dim(&policy_path.display().to_string()));
    }
    println!(
        "{} Setup complete. Re-run anytime with {}, or approve observed hosts/MCPs with {} (or {}).",
        st.ok(),
        st.cyan("agent-taint setup"),
        st.cyan("agent-taint review -i"),
        st.cyan("/taint-review")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_managed_settings_sets_allow_managed_hooks_only_and_fail_closed_pre() {
        let doc = build_claude_managed_settings(true);
        assert_eq!(doc["allowManagedHooksOnly"], json!(true));
        let pre = doc["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(pre.contains("agent-taint hook claude pre --strict"));
        assert!(pre.contains("exit 2"));
        let post = doc["hooks"]["PostToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert_eq!(post, "agent-taint hook claude post");
    }

    #[test]
    fn install_system_managed_writes_and_merges_to_custom_output_path() {
        let dir = std::env::temp_dir().join(format!("agent-taint-sys-inst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let out = dir.join("managed-settings.json");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&out, r#"{"companyPolicy": "keep-me"}"#).unwrap();

        install_system_managed(Harness::Claude, false, Some(&out)).unwrap();
        let written: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(written["companyPolicy"], json!("keep-me"));
        assert_eq!(written["allowManagedHooksOnly"], json!(true));
        assert!(written["hooks"]["PreToolUse"].is_array());

        let _ = fs::remove_dir_all(&dir);
    }
}
