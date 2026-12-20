use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use clap::ValueEnum;
use serde_json::{Value, json};

use crate::discover::discover_local;
use crate::policy::{PolicyMode, RepoProfile, is_cloud_managed_agent, load_policy, update_policy};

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
    /// All detected AI coding harnesses on this machine
    All,
}

impl Harness {
    pub const CONCRETE: [Harness; 7] = [
        Harness::Claude,
        Harness::Cursor,
        Harness::Vscode,
        Harness::Agy,
        Harness::Opencode,
        Harness::Codex,
        Harness::Gemini,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Cursor => "cursor",
            Harness::Vscode => "vscode",
            Harness::Agy => "agy",
            Harness::Opencode => "opencode",
            Harness::Codex => "codex",
            Harness::Gemini => "gemini",
            Harness::All => "all",
        }
    }
}

fn file_contains_str(path: &Path, needle: &str) -> bool {
    fs::read_to_string(path)
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

fn bin_on_path(bin_name: &str) -> bool {
    let Some(path_os) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_os).any(|dir| {
        let cand = dir.join(bin_name);
        cand.is_file()
    })
}

pub fn is_taint_installed_in_home(harness: Harness, home: &Path) -> bool {
    match harness {
        Harness::Claude => file_contains_str(&home.join(".claude").join("settings.json"), "agent-taint hook "),
        Harness::Cursor => file_contains_str(&home.join(".cursor").join("hooks.json"), "agent-taint hook "),
        Harness::Vscode => home.join(".copilot").join("hooks").join("agent-taint.json").exists(),
        Harness::Agy => home
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("agent-taint")
            .exists(),
        Harness::Opencode => home
            .join(".config")
            .join("opencode")
            .join("plugins")
            .join("agent-taint.ts")
            .exists(),
        Harness::Codex => file_contains_str(&home.join(".codex").join("hooks.json"), "agent-taint"),
        Harness::Gemini => file_contains_str(&home.join(".gemini").join("settings.json"), "agent-taint"),
        Harness::All => false,
    }
}

pub fn is_harness_detected_in_home(harness: Harness, home: &Path, check_path_bins: bool) -> bool {
    if is_taint_installed_in_home(harness, home) {
        return true;
    }
    match harness {
        Harness::Claude => {
            home.join(".claude").exists()
                || home.join(".claude.json").exists()
                || (check_path_bins && bin_on_path("claude"))
        }
        Harness::Cursor => {
            home.join(".cursor").exists() || (check_path_bins && bin_on_path("cursor"))
        }
        Harness::Vscode => {
            home.join(".copilot").exists()
                || home.join(".vscode").exists()
                || (check_path_bins && bin_on_path("code"))
        }
        Harness::Agy => {
            home.join(".gemini").join("antigravity").exists()
                || home.join(".gemini").join("antigravity-cli").exists()
                || home.join(".gemini").join("config").join("plugins").exists()
                || (check_path_bins && bin_on_path("agy"))
        }
        Harness::Opencode => {
            home.join(".config").join("opencode").exists()
                || (check_path_bins && bin_on_path("opencode"))
        }
        Harness::Codex => {
            home.join(".codex").exists() || (check_path_bins && bin_on_path("codex"))
        }
        Harness::Gemini => {
            home.join(".gemini").join("settings.json").exists()
                || (check_path_bins && bin_on_path("gemini"))
        }
        Harness::All => false,
    }
}

/// Resolve target concrete harnesses and whether this operation is a refresh of an existing install.
pub fn resolve_install_harnesses_in_home(
    requested: Option<Harness>,
    all_flag: bool,
    home: &Path,
    check_path_bins: bool,
) -> Result<(Vec<Harness>, bool)> {
    if !all_flag
        && let Some(h) = requested
        && h != Harness::All
    {
        let already = is_taint_installed_in_home(h, home);
        return Ok((vec![h], already));
    }

    let installed: Vec<Harness> = Harness::CONCRETE
        .into_iter()
        .filter(|&h| is_taint_installed_in_home(h, home))
        .collect();

    // Bare `agent-taint install` refreshes already-installed harnesses when at least one exists.
    if requested.is_none() && !all_flag && !installed.is_empty() {
        return Ok((installed, true));
    }

    let detected: Vec<Harness> = Harness::CONCRETE
        .into_iter()
        .filter(|&h| is_harness_detected_in_home(h, home, check_path_bins))
        .collect();

    if detected.is_empty() {
        anyhow::bail!(
            "no AI coding harnesses detected on this machine; specify one explicitly (e.g. `agent-taint install claude`)"
        );
    }

    Ok((detected, !installed.is_empty()))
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

fn codex_pre_command(bin: &str, strict_flag: &str) -> String {
    format!(
        "{bin} hook codex pre{strict_flag}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || echo \"agent-taint: guard failed (exit $s), blocking\" >&2; exit 2; }}"
    )
}

fn gemini_pre_command(bin: &str, strict_flag: &str) -> String {
    format!(
        "{bin} hook gemini pre{strict_flag}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || {{ printf '%s\\n' '{{\"decision\":\"deny\",\"reason\":\"agent-taint guard failed\"}}'; echo \"agent-taint: guard failed (exit $s), blocking\" >&2; }}; exit 2; }}"
    )
}

fn vscode_pre_command(bin: &str, strict_flag: &str) -> String {
    format!(
        "{bin} hook vscode pre{strict_flag}; s=$?; [ $s -eq 0 ] || {{ [ $s -eq 2 ] || echo \"agent-taint: guard failed (exit $s), blocking\" >&2; exit 2; }}"
    )
}

fn agy_pre_command(bin: &str, strict_flag: &str) -> String {
    format!(
        "{bin} hook agy pre{strict_flag}; s=$?; [ $s -eq 0 ] || printf '%s\\n' '{{\"decision\":\"deny\",\"reason\":\"agent-taint guard failed\"}}'"
    )
}

static INSTALL_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Parse an existing JSON config file, returning `default_fn()` when the file is absent or empty,
/// and failing with context instead of silently clobbering malformed JSON / JSONC files.
fn read_existing_json_or_default(
    path: &Path,
    default_fn: impl FnOnce() -> Value,
) -> Result<Value> {
    if !path.exists() {
        return Ok(default_fn());
    }
    let raw =
        fs::read_to_string(path).with_context(|| format!("reading existing {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(default_fn());
    }
    serde_json::from_str(&raw).with_context(|| {
        format!(
            "parsing existing {} (refusing to overwrite malformed JSON or JSONC comments)",
            path.display()
        )
    })
}

/// Atomically write `content` to `path` via a unique sibling temp file + `fs::rename`, preserving
/// existing permissions when updating a file in place.
fn write_config_atomic(
    path: &Path,
    content: impl AsRef<[u8]>,
    world_readable_default: bool,
) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let existing_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let seq = INSTALL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp = path.with_file_name(format!(".{file_name}.{pid}.{seq}.tmp"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let default_mode = if world_readable_default { 0o644 } else { 0o600 };
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(default_mode)
            .open(&tmp)
            .with_context(|| format!("opening {}", tmp.display()))?;
        f.write_all(content.as_ref())
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.sync_all().ok();
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, content.as_ref())
            .with_context(|| format!("writing {}", tmp.display()))?;
    }

    if let Some(perms) = existing_perms {
        let _ = fs::set_permissions(&tmp, perms);
    }
    fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} -> {}", tmp.display(), path.display()))?;
    Ok(())
}

fn ensure_cursor_event(
    hooks: &mut serde_json::Map<String, Value>,
    event: &str,
    cmd: &str,
    fail_closed: bool,
) -> Result<bool> {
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
            if fail_closed && item.get("failClosed").and_then(Value::as_bool) != Some(true) {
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

fn is_agent_taint_statusline_cmd(cmd: &str) -> bool {
    cmd.contains("agent-taint") && cmd.contains("statusline")
}

/// Point Claude Code's `statusLine` at `agent-taint statusline`. Returns `Some(true)` when changed,
/// `Some(false)` when already set, and `None` when the user has their own status line (left alone).
fn ensure_claude_statusline(doc: &mut Value, cmd: &str) -> Option<bool> {
    let obj = doc.as_object_mut()?;
    let want = json!({ "type": "command", "command": cmd, "padding": 0 });
    match obj.get("statusLine") {
        None => {
            obj.insert("statusLine".into(), want);
            Some(true)
        }
        Some(cur) => {
            let cur_cmd = cur.get("command").and_then(Value::as_str).unwrap_or("");
            if !is_agent_taint_statusline_cmd(cur_cmd) {
                None
            } else if cur_cmd == cmd {
                Some(false)
            } else {
                obj.insert("statusLine".into(), want);
                Some(true)
            }
        }
    }
}

fn remove_claude_statusline(doc: &mut Value) -> bool {
    let Some(obj) = doc.as_object_mut() else {
        return false;
    };
    let ours = obj
        .get("statusLine")
        .and_then(|v| v.get("command"))
        .and_then(Value::as_str)
        .is_some_and(is_agent_taint_statusline_cmd);
    ours && obj.remove("statusLine").is_some()
}

fn remove_cursor_agent_taint_hooks(hooks: &mut serde_json::Map<String, Value>) -> bool {
    let mut changed = false;
    let keys: Vec<String> = hooks.keys().cloned().collect();
    for key in keys {
        let mut drop_key = false;
        if let Some(arr) = hooks.get_mut(&key).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|item| {
                !item
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_agent_taint_hook_cmd)
            });
            if arr.len() != before {
                changed = true;
            }
            drop_key = arr.is_empty();
        }
        if drop_key && changed {
            hooks.remove(&key);
        }
    }
    changed
}

fn remove_claude_style_agent_taint_hooks(hooks: &mut serde_json::Map<String, Value>) -> bool {
    let mut changed = false;
    let keys: Vec<String> = hooks.keys().cloned().collect();
    for key in keys {
        let mut drop_key = false;
        if let Some(arr) = hooks.get_mut(&key).and_then(Value::as_array_mut) {
            let mut event_changed = false;
            for group in arr.iter_mut() {
                if let Some(inner) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                    let before = inner.len();
                    inner.retain(|h| {
                        !h.get("command")
                            .and_then(Value::as_str)
                            .is_some_and(is_agent_taint_hook_cmd)
                    });
                    if inner.len() != before {
                        event_changed = true;
                    }
                }
            }
            if event_changed {
                arr.retain(|group| {
                    group
                        .get("hooks")
                        .and_then(Value::as_array)
                        .is_none_or(|inner| !inner.is_empty())
                });
                changed = true;
            }
            drop_key = arr.is_empty();
        }
        if drop_key && changed {
            hooks.remove(&key);
        }
    }
    changed
}

pub fn resolve_uninstall_harnesses_in_home(
    requested: Option<Harness>,
    all_flag: bool,
    home: &Path,
) -> Vec<Harness> {
    if !all_flag
        && let Some(h) = requested
        && h != Harness::All
    {
        return vec![h];
    }
    Harness::CONCRETE
        .into_iter()
        .filter(|&h| {
            is_taint_installed_in_home(h, home)
                || (h == Harness::Claude
                    && (home.join(".claude/commands/taint-review.md").exists()
                        || home.join(".claude/commands/taint-setup.md").exists()))
        })
        .collect()
}

pub fn uninstall_system_managed(harness: Harness, output_override: Option<&Path>) -> Result<()> {
    let target = output_override
        .map(PathBuf::from)
        .unwrap_or_else(|| default_system_managed_path(harness));
    if !target.exists() {
        println!(
            "No system-wide managed {} hooks found at {}",
            harness.as_str(),
            target.display()
        );
        return Ok(());
    }
    match harness {
        Harness::Claude => {
            let mut doc = read_existing_json_or_default(&target, || json!({}))?;
            let changed = doc
                .as_object_mut()
                .and_then(|o| o.get_mut("hooks"))
                .and_then(Value::as_object_mut)
                .is_some_and(remove_claude_style_agent_taint_hooks);
            if changed {
                if doc
                    .get("hooks")
                    .and_then(Value::as_object)
                    .is_some_and(|h| h.is_empty())
                    && let Some(obj) = doc.as_object_mut()
                {
                    obj.remove("hooks");
                }
                write_config_atomic(&target, serde_json::to_vec_pretty(&doc)?, true)?;
                println!("Removed system-wide Claude Code agent-taint hooks from {}", target.display());
            } else {
                println!("No agent-taint hooks present in {}", target.display());
            }
        }
        Harness::Cursor => {
            let mut doc = read_existing_json_or_default(&target, || json!({}))?;
            let changed = doc
                .as_object_mut()
                .and_then(|o| o.get_mut("hooks"))
                .and_then(Value::as_object_mut)
                .is_some_and(remove_cursor_agent_taint_hooks);
            if changed {
                write_config_atomic(&target, serde_json::to_vec_pretty(&doc)?, true)?;
                println!("Removed system-wide Cursor agent-taint hooks from {}", target.display());
            } else {
                println!("No agent-taint hooks present in {}", target.display());
            }
        }
        Harness::Vscode => {
            fs::remove_file(&target)
                .with_context(|| format!("removing {}", target.display()))?;
            println!("Removed system-wide VS Code / Copilot hooks at {}", target.display());
        }
        Harness::Agy | Harness::Opencode | Harness::Codex | Harness::Gemini | Harness::All => {
            anyhow::bail!(
                "--system uninstall is supported for `claude`, `cursor`, and `vscode`"
            );
        }
    }
    Ok(())
}

pub fn uninstall_targets(requested: Option<Harness>, all_flag: bool) -> Result<()> {
    let home = home_dir()?;
    let targets = resolve_uninstall_harnesses_in_home(requested, all_flag, &home);
    if targets.is_empty() {
        println!("No agent-taint harness hooks are currently installed.");
        return Ok(());
    }
    let is_multi_or_auto = all_flag || requested.is_none() || requested == Some(Harness::All);
    if is_multi_or_auto {
        let names: Vec<&str> = targets.iter().map(|h| h.as_str()).collect();
        println!(
            "Uninstalling agent-taint from {} harness(es): {}",
            targets.len(),
            names.join(", ")
        );
    }
    for h in targets {
        uninstall_single_harness_in_home(h, &home)?;
    }
    Ok(())
}

pub fn uninstall_single_harness_in_home(harness: Harness, home: &Path) -> Result<()> {
    match harness {
        Harness::Claude => {
            let settings_path = home.join(".claude").join("settings.json");
            let mut removed_any = false;
            if settings_path.exists() {
                let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;
                let mut changed = doc
                    .as_object_mut()
                    .context("~/.claude/settings.json must be a JSON object")?
                    .get_mut("hooks")
                    .and_then(Value::as_object_mut)
                    .is_some_and(remove_claude_style_agent_taint_hooks);
                changed |= remove_claude_statusline(&mut doc);
                if changed {
                    if doc
                        .get("hooks")
                        .and_then(Value::as_object)
                        .is_some_and(|h| h.is_empty())
                        && let Some(obj) = doc.as_object_mut()
                    {
                        obj.remove("hooks");
                    }
                    write_config_atomic(&settings_path, serde_json::to_vec_pretty(&doc)?, false)?;
                    removed_any = true;
                }
            }
            let cmds_dir = home.join(".claude").join("commands");
            for cmd_file in ["taint-review.md", "taint-setup.md"] {
                let p = cmds_dir.join(cmd_file);
                if p.exists() {
                    fs::remove_file(&p)
                        .with_context(|| format!("removing {}", p.display()))?;
                    removed_any = true;
                }
            }
            if removed_any {
                println!(
                    "Uninstalled Claude Code agent-taint hooks and slash commands from {}",
                    home.join(".claude").display()
                );
            } else {
                println!("Claude Code agent-taint hooks were not installed.");
            }
        }
        Harness::Cursor => {
            let hooks_path = home.join(".cursor").join("hooks.json");
            if hooks_path.exists() {
                let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
                let changed = doc
                    .as_object_mut()
                    .context("~/.cursor/hooks.json must be a JSON object")?
                    .get_mut("hooks")
                    .and_then(Value::as_object_mut)
                    .is_some_and(remove_cursor_agent_taint_hooks);
                if changed {
                    write_config_atomic(&hooks_path, serde_json::to_vec_pretty(&doc)?, false)?;
                    println!("Uninstalled Cursor agent-taint hooks from {}", hooks_path.display());
                } else {
                    println!("Cursor agent-taint hooks were not installed.");
                }
            } else {
                println!("Cursor agent-taint hooks were not installed.");
            }
        }
        Harness::Vscode => {
            let hooks_path = home.join(".copilot").join("hooks").join("agent-taint.json");
            if hooks_path.exists() {
                let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
                let mut has_other_hooks = false;
                if let Some(hooks_obj) = doc.get_mut("hooks").and_then(Value::as_object_mut) {
                    for arr_val in hooks_obj.values_mut() {
                        if let Some(arr) = arr_val.as_array_mut() {
                            arr.retain(|item| {
                                let cmd = item
                                    .get("bash")
                                    .or_else(|| item.get("command"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                !is_agent_taint_hook_cmd(cmd)
                            });
                            if !arr.is_empty() {
                                has_other_hooks = true;
                            }
                        }
                    }
                }
                if has_other_hooks {
                    write_config_atomic(&hooks_path, serde_json::to_vec_pretty(&doc)?, false)?;
                } else {
                    fs::remove_file(&hooks_path)
                        .with_context(|| format!("removing {}", hooks_path.display()))?;
                }
                println!(
                    "Uninstalled VS Code / Copilot agent-taint hooks at {}",
                    hooks_path.display()
                );
            } else {
                println!("VS Code / Copilot agent-taint hooks were not installed.");
            }
        }
        Harness::Agy => {
            let dir = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agent-taint");
            if dir.exists() {
                fs::remove_dir_all(&dir)
                    .with_context(|| format!("removing {}", dir.display()))?;
                println!("Uninstalled Antigravity agent-taint plugin at {}", dir.display());
            } else {
                println!("Antigravity agent-taint plugin was not installed.");
            }
        }
        Harness::Opencode => {
            let plugin_path = home
                .join(".config")
                .join("opencode")
                .join("plugins")
                .join("agent-taint.ts");
            if plugin_path.exists() {
                fs::remove_file(&plugin_path)
                    .with_context(|| format!("removing {}", plugin_path.display()))?;
                println!("Uninstalled OpenCode agent-taint plugin at {}", plugin_path.display());
            } else {
                println!("OpenCode agent-taint plugin was not installed.");
            }
        }
        Harness::Codex => {
            let hooks_path = home.join(".codex").join("hooks.json");
            if hooks_path.exists() {
                let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
                let changed = doc
                    .as_object_mut()
                    .context("~/.codex/hooks.json must be a JSON object")?
                    .get_mut("hooks")
                    .and_then(Value::as_object_mut)
                    .is_some_and(remove_claude_style_agent_taint_hooks);
                if changed {
                    if doc
                        .get("hooks")
                        .and_then(Value::as_object)
                        .is_some_and(|h| h.is_empty())
                        && let Some(obj) = doc.as_object_mut()
                    {
                        obj.remove("hooks");
                    }
                    write_config_atomic(&hooks_path, serde_json::to_vec_pretty(&doc)?, false)?;
                    println!("Uninstalled Codex CLI agent-taint hooks from {}", hooks_path.display());
                } else {
                    println!("Codex CLI agent-taint hooks were not installed.");
                }
            } else {
                println!("Codex CLI agent-taint hooks were not installed.");
            }
        }
        Harness::Gemini => {
            let settings_path = home.join(".gemini").join("settings.json");
            if settings_path.exists() {
                let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;
                let changed = doc
                    .as_object_mut()
                    .context("~/.gemini/settings.json must be a JSON object")?
                    .get_mut("hooks")
                    .and_then(Value::as_object_mut)
                    .is_some_and(remove_claude_style_agent_taint_hooks);
                if changed {
                    if doc
                        .get("hooks")
                        .and_then(Value::as_object)
                        .is_some_and(|h| h.is_empty())
                        && let Some(obj) = doc.as_object_mut()
                    {
                        obj.remove("hooks");
                    }
                    write_config_atomic(&settings_path, serde_json::to_vec_pretty(&doc)?, false)?;
                    println!(
                        "Uninstalled Gemini CLI agent-taint hooks from {}",
                        settings_path.display()
                    );
                } else {
                    println!("Gemini CLI agent-taint hooks were not installed.");
                }
            } else {
                println!("Gemini CLI agent-taint hooks were not installed.");
            }
        }
        Harness::All => anyhow::bail!("internal error: uninstall_single_harness_in_home called with Harness::All"),
    }
    Ok(())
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
        Harness::All => PathBuf::from("/etc/claude-code/managed-settings.json"),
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
            let mut doc = read_existing_json_or_default(&target, || json!({}))?;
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
            let mut doc = read_existing_json_or_default(&target, || json!({ "version": 1 }))?;
            let root = doc
                .as_object_mut()
                .context("Cursor managed hooks.json must be a JSON object")?;
            root.entry("version").or_insert_with(|| json!(1));
            let hooks = root
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .context("hooks must be a JSON object")?;
            let bin = resolve_hook_binary_shell(true);
            let strict_flag = if strict { " --strict" } else { "" };
            let pre_cmd = format!("{bin} hook cursor pre{strict_flag}");
            let post_cmd = format!("{bin} hook cursor post");
            ensure_cursor_event(hooks, "preToolUse", &pre_cmd, true)?;
            ensure_cursor_event(hooks, "postToolUse", &post_cmd, false)?;
            serde_json::to_vec_pretty(&doc)?
        }
        Harness::Vscode => {
            let _ = read_existing_json_or_default(&target, || json!({ "version": 1 }))?;
            let bin = resolve_hook_binary_shell(true);
            let strict_flag = if strict { " --strict" } else { "" };
            let pre_cmd = vscode_pre_command(&bin, strict_flag);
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
        Harness::Agy | Harness::Opencode | Harness::Codex | Harness::Gemini | Harness::All => {
            anyhow::bail!(
                "--system managed-settings install is supported for `claude`, `cursor`, and `vscode` (pass --output <path> to generate an MDM template)"
            );
        }
    };

    write_config_atomic(&target, content, true).with_context(|| {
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

pub fn install_targets(
    requested: Option<Harness>,
    all_flag: bool,
    strict: bool,
    auto_sandbox: bool,
    policy_path: &Path,
    no_setup: bool,
) -> Result<()> {
    let home = home_dir()?;
    let (targets, had_existing) =
        resolve_install_harnesses_in_home(requested, all_flag, &home, true)?;
    let is_multi_or_auto = all_flag || requested.is_none() || requested == Some(Harness::All);
    if is_multi_or_auto {
        let names: Vec<&str> = targets.iter().map(|h| h.as_str()).collect();
        if requested.is_none() && !all_flag && had_existing {
            println!(
                "Refreshing {} installed agent-taint harness(es): {}",
                targets.len(),
                names.join(", ")
            );
        } else {
            println!(
                "Installing agent-taint across {} detected harness(es): {}",
                targets.len(),
                names.join(", ")
            );
        }
    }

    for (idx, h) in targets.iter().copied().enumerate() {
        install_single_harness_in_home(
            h,
            strict,
            auto_sandbox && idx == 0,
            policy_path,
            &home,
        )?;
    }

    let skip_setup = no_setup || (is_multi_or_auto && (had_existing || policy_path.exists()));
    if !skip_setup && io::stdin().is_terminal() {
        run_interactive_setup(policy_path)?;
    } else if !skip_setup {
        println!(
            "\nTip: run `/taint-setup` inside your harness (or `agent-taint discover`) to configure allowlists."
        );
    }

    Ok(())
}

fn install_single_harness_in_home(
    harness: Harness,
    strict: bool,
    auto_sandbox: bool,
    policy_path: &Path,
    home: &Path,
) -> Result<()> {
    if harness == Harness::All {
        anyhow::bail!("internal error: install_single_harness_in_home called with Harness::All");
    }
    if auto_sandbox {
        let updated = update_policy(policy_path, |pol| {
            if !pol.auto_sandbox_on_taint {
                pol.auto_sandbox_on_taint = true;
                Ok((true, true))
            } else {
                Ok((false, false))
            }
        })?;
        if updated {
            println!(
                "Enabled taint-triggered auto-sandboxing (`auto_sandbox_on_taint: true`) in {}",
                policy_path.display()
            );
        }
    }
    let strict_flag = if strict { " --strict" } else { "" };

    match harness {
        Harness::Claude => {
            let settings_path = home.join(".claude").join("settings.json");
            if let Some(parent) = settings_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;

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
            let statusline_cmd = format!("{bin} statusline");
            let statusline = ensure_claude_statusline(&mut doc, &statusline_cmd);
            if statusline.is_none() {
                println!(
                    "Kept your existing Claude Code statusLine; add `{statusline_cmd}` to it to show taint status"
                );
            }

            if added_start || added_pre || added_post || statusline == Some(true) {
                write_config_atomic(&settings_path, serde_json::to_vec_pretty(&doc)?, false)?;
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
            write_config_atomic(&cmds_dir.join("taint-review.md"), CLAUDE_CMD_REVIEW, false)?;
            write_config_atomic(&cmds_dir.join("taint-setup.md"), CLAUDE_CMD_SETUP, false)?;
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
            let _ = read_existing_json_or_default(&dir.join("plugin.json"), || json!({}))?;
            let _ = read_existing_json_or_default(&dir.join("hooks.json"), || json!({}))?;

            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = agy_pre_command(&bin, strict_flag);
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

            write_config_atomic(
                &dir.join("plugin.json"),
                serde_json::to_vec_pretty(&plugin_json)?,
                false,
            )?;
            write_config_atomic(
                &dir.join("hooks.json"),
                serde_json::to_vec_pretty(&hooks_json)?,
                false,
            )?;
            let review_skill_dir = dir.join("skills").join("taint-review");
            let setup_skill_dir = dir.join("skills").join("taint-setup");
            fs::create_dir_all(&review_skill_dir)?;
            fs::create_dir_all(&setup_skill_dir)?;
            write_config_atomic(&review_skill_dir.join("SKILL.md"), AGY_SKILL_REVIEW, false)?;
            write_config_atomic(&setup_skill_dir.join("SKILL.md"), AGY_SKILL_SETUP, false)?;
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
import {{ userInfo }} from "node:os";
import {{ join }} from "node:path";

const PINNED_BIN = {pinned_bin_json};

function trustedHomeDir(): string | undefined {{
  try {{
    const h = userInfo().homedir;
    return typeof h === "string" && h.length > 0 ? h : undefined;
  }} catch {{
    return undefined;
  }}
}}

function execAgentTaint(args: string[], cwd: string | undefined, input: string) {{
  if (PINNED_BIN.startsWith("/") && existsSync(PINNED_BIN)) {{
    return spawnSync(PINNED_BIN, args, {{ cwd, input, encoding: "utf8" }});
  }}
  let res = spawnSync("agent-taint", args, {{ cwd, input, encoding: "utf8" }});
  const home = trustedHomeDir();
  if (res.error && (res.error as NodeJS.ErrnoException).code === "ENOENT" && home) {{
    const fallback = join(home, ".cargo", "bin", "agent-taint");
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
      const spawnCwd = existsSync(directory) ? directory : undefined;
      const res = execAgentTaint(args, spawnCwd, JSON.stringify({{ ...payload, directory }}));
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

    ctx.tool.hook("execute.before", (event: any, output?: any) => {{
      runHook("pre", {{
        sessionID: event?.sessionID ?? event?.sessionId,
        tool: event?.tool ?? event?.toolName,
        args: event?.input ?? output?.args ?? event?.args ?? null,
      }});
    }});

    ctx.tool.hook("execute.after", (event: any, output?: any) => {{
      runHook("post", {{
        sessionID: event?.sessionID ?? event?.sessionId,
        tool: event?.tool ?? event?.toolName,
        args: event?.input ?? output?.args ?? event?.args ?? null,
      }});
    }});
  }},
}};
"#
            );
            write_config_atomic(&plugin_path, ts, false)?;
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
            let mut doc = read_existing_json_or_default(&hooks_path, || json!({ "version": 1 }))?;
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

            let added_pre = ensure_cursor_event(hooks, "preToolUse", &pre_cmd, true)?;
            let added_post = ensure_cursor_event(hooks, "postToolUse", &post_cmd, false)?;
            if added_pre || added_post {
                write_config_atomic(&hooks_path, serde_json::to_vec_pretty(&doc)?, false)?;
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
            let _ = read_existing_json_or_default(&hooks_path, || json!({ "version": 1 }))?;
            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = vscode_pre_command(&bin, strict_flag);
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
            write_config_atomic(&hooks_path, serde_json::to_vec_pretty(&doc)?, false)?;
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
            let mut doc = read_existing_json_or_default(&hooks_path, || json!({}))?;
            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = codex_pre_command(&bin, strict_flag);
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
                write_config_atomic(&hooks_path, serde_json::to_vec_pretty(&doc)?, false)?;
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
            let mut doc = read_existing_json_or_default(&settings_path, || json!({}))?;
            let bin = resolve_hook_binary_shell(false);
            let pre_cmd = gemini_pre_command(&bin, strict_flag);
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
                write_config_atomic(&settings_path, serde_json::to_vec_pretty(&doc)?, false)?;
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
        Harness::All => unreachable!("handled by install_targets"),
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
    // Read effective policy only as a read-only view for prompt defaults and filtering;
    // all mutations below go through `update_policy` so `fleet-policy.json` is never baked into local `policy.json`.
    let view_pol = load_policy(policy_path)?;

    // 1. Mode & enforcement decisions
    println!("\n{} {}", st.cyan("[1/4]"), st.bold("Enforcement mode & decisions"));
    let default_audit = if is_first_run {
        true
    } else {
        view_pol.effective_mode() == PolicyMode::Audit
    };
    let audit_mode = prompt_yes_no(
        "  Start in audit (learn) mode first (logs without blocking until you run `agent-taint review -i`)?",
        default_audit,
    )?;

    let strict_shell = prompt_yes_no(
        "  Enable strict_shell globally (default-deny shell commands when tainted; only allow_commands run)?",
        view_pol.strict_shell,
    )?;

    let auto_sandbox = prompt_yes_no(
        "  Enable auto_sandbox_on_taint (auto-wrap tainted Claude Code Bash commands in OS sandbox)?",
        view_pol.auto_sandbox_on_taint,
    )?;

    let ask_push = prompt_yes_no(
        "  Ask for confirmation on `git push` / `gh pr|issue` when tainted (No = hard deny)?",
        view_pol.ask_on_git_push,
    )?;

    // 2. Folders & per-project profiles
    println!("\n{} {}", st.cyan("[2/4]"), st.bold("Folders & project boundaries (supports ~/ and * / ** globs)"));
    let untrusted_input = prompt_line(
        "  Untrusted folders that always start tainted (e.g. /tmp/*,~/Downloads/**, or Enter to skip): ",
    )?;
    let added_untrusted: Vec<String> = untrusted_input
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let strict_folders = prompt_line(
        "  High-security / work folders to lock down with a repo_profile (e.g. ~/work/prod/**, or Enter to skip): ",
    )?;
    let strict_folder_list: Vec<String> = strict_folders
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let deny_net = if !strict_folder_list.is_empty() {
        prompt_yes_no(
            "  Deny all network egress when tainted inside those folder(s)?",
            false,
        )?
    } else {
        false
    };

    // 3. Discovered MCP servers
    println!("\n{} {}", st.cyan("[3/4]"), st.bold("MCP servers & network allowlists"));
    let new_mcps: Vec<String> = report
        .local_mcps
        .iter()
        .filter(|m| {
            !view_pol
                .trusted_mcp_prefixes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(m))
        })
        .cloned()
        .collect();
    let trust_mcps = if !new_mcps.is_empty() {
        println!("  Local stdio MCP servers found: {}", new_mcps.join(", "));
        prompt_yes_no(
            "  Trust these local stdio MCP servers so they don't taint sessions?",
            false,
        )?
    } else {
        println!("  No new local stdio MCP servers discovered.");
        false
    };

    let new_hosts: Vec<String> = report
        .ssh_hosts
        .iter()
        .filter(|h| !view_pol.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(h)))
        .cloned()
        .collect();
    let allow_ssh_hosts = if !new_hosts.is_empty() {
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
        prompt_yes_no("  Allow these SSH hosts globally even in tainted sessions?", false)?
    } else {
        false
    };

    // 4. Optional gh api prefixes
    println!("\n{} {}", st.cyan("[4/4]"), st.bold("GitHub API allowlist"));
    let gh_input = prompt_line(
        "  Optional read-only `gh api` prefixes to allow (e.g. repos/myorg/,orgs/myorg/, or Enter to skip): ",
    )?;
    let added_gh: Vec<String> = gh_input
        .split(',')
        .map(|raw| raw.trim().trim_start_matches('/').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let saved = update_policy(policy_path, |pol| {
        let mut changed = is_first_run;

        if audit_mode && pol.effective_mode() != PolicyMode::Audit {
            pol.set_mode(PolicyMode::Audit);
            changed = true;
        } else if !audit_mode && pol.effective_mode() == PolicyMode::Audit {
            pol.set_mode(PolicyMode::Enforce);
            changed = true;
        }
        if pol.strict_shell != strict_shell {
            pol.strict_shell = strict_shell;
            changed = true;
        }
        if pol.auto_sandbox_on_taint != auto_sandbox {
            pol.auto_sandbox_on_taint = auto_sandbox;
            changed = true;
        }
        if pol.ask_on_git_push != ask_push {
            pol.ask_on_git_push = ask_push;
            changed = true;
        }
        for p in &added_untrusted {
            if !pol.untrusted_repos.contains(p) {
                pol.untrusted_repos.push(p.clone());
                changed = true;
            }
        }
        for p in &strict_folder_list {
            let entry = pol
                .repo_profiles
                .entry(p.clone())
                .or_insert_with(RepoProfile::default);
            entry.strict_shell = Some(true);
            if deny_net {
                entry.deny_network = true;
            }
            changed = true;
        }
        if trust_mcps {
            for m in &new_mcps {
                if !pol
                    .trusted_mcp_prefixes
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(m))
                {
                    pol.trusted_mcp_prefixes.push(m.clone());
                    changed = true;
                }
            }
        }
        if allow_ssh_hosts {
            for h in &new_hosts {
                if !pol.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(h)) {
                    pol.allowed_hosts.push(h.clone());
                    changed = true;
                }
            }
        }
        for clean in &added_gh {
            if !pol
                .allowed_gh_api_prefixes
                .iter()
                .any(|p| p.trim_start_matches('/').eq_ignore_ascii_case(clean))
            {
                pol.allowed_gh_api_prefixes.push(clean.clone());
                changed = true;
            }
        }
        Ok((changed, changed))
    })?;

    if saved {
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
    fn claude_statusline_is_added_kept_updated_and_removed_only_when_ours() {
        let mut doc = json!({});
        assert_eq!(ensure_claude_statusline(&mut doc, "agent-taint statusline"), Some(true));
        assert_eq!(doc["statusLine"]["command"], "agent-taint statusline");
        assert_eq!(ensure_claude_statusline(&mut doc, "agent-taint statusline"), Some(false));
        assert_eq!(
            ensure_claude_statusline(&mut doc, "/opt/bin/agent-taint statusline"),
            Some(true)
        );
        assert!(remove_claude_statusline(&mut doc));
        assert!(doc.get("statusLine").is_none());

        let mut theirs = json!({ "statusLine": { "type": "command", "command": "~/my-status.sh" } });
        assert_eq!(ensure_claude_statusline(&mut theirs, "agent-taint statusline"), None);
        assert!(!remove_claude_statusline(&mut theirs));
        assert_eq!(theirs["statusLine"]["command"], "~/my-status.sh");
    }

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

    #[test]
    fn malformed_or_jsonc_existing_settings_fail_closed_without_wiping_file() {
        let dir = std::env::temp_dir().join(format!("agent-taint-jsonc-inst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("managed-settings.json");
        let original = "// enterprise JSONC comment\n{\"companyPolicy\": true}\n";
        fs::write(&out, original).unwrap();

        let res = install_system_managed(Harness::Claude, false, Some(&out));
        assert!(res.is_err(), "JSONC / invalid JSON must not be silently overwritten");
        assert_eq!(
            fs::read_to_string(&out).unwrap(),
            original,
            "existing malformed/JSONC file must remain untouched"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cursor_system_managed_merges_existing_hooks_and_pre_wrappers_fail_closed() {
        let dir = std::env::temp_dir().join(format!("agent-taint-cur-sys-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cursor_out = dir.join("cursor-hooks.json");
        fs::write(
            &cursor_out,
            r#"{"version":1,"enterpriseKey":"preserve","hooks":{"preToolUse":[{"command":"corp-audit pre"}]}}"#,
        )
        .unwrap();

        install_system_managed(Harness::Cursor, true, Some(&cursor_out)).unwrap();
        let written: Value = serde_json::from_str(&fs::read_to_string(&cursor_out).unwrap()).unwrap();
        assert_eq!(written["enterpriseKey"], json!("preserve"));
        let pre_arr = written["hooks"]["preToolUse"].as_array().unwrap();
        assert_eq!(pre_arr.len(), 2, "must merge alongside existing preToolUse hook");
        assert_eq!(pre_arr[0]["command"], json!("corp-audit pre"));
        assert!(
            pre_arr[1]["command"]
                .as_str()
                .unwrap()
                .contains("hook cursor pre --strict")
        );
        assert_eq!(pre_arr[1]["failClosed"], json!(true));

        let vscode_out = dir.join("vscode-hooks.json");
        install_system_managed(Harness::Vscode, true, Some(&vscode_out)).unwrap();
        let vs_doc: Value = serde_json::from_str(&fs::read_to_string(&vscode_out).unwrap()).unwrap();
        let vs_pre = vs_doc["hooks"]["preToolUse"][0]["bash"].as_str().unwrap();
        assert!(vs_pre.contains("hook vscode pre --strict"));
        assert!(vs_pre.contains("exit 2"));

        let gem_pre = gemini_pre_command("agent-taint", " --strict");
        assert!(gem_pre.contains("hook gemini pre --strict"));
        assert!(gem_pre.contains("exit 2"));

        let agy_pre = agy_pre_command("agent-taint", "");
        assert!(agy_pre.contains(r#"{"decision":"deny","reason":"agent-taint guard failed"}"#));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_update_via_update_policy_does_not_bake_fleet_policy_or_bypass_cloud_agent_lock() {
        let dir = std::env::temp_dir().join(format!("agent-taint-inst-pol-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.json");
        let fleet_path = dir.join("fleet-policy.json");
        fs::write(
            &fleet_path,
            serde_json::to_vec(&json!({
                "mode": "enforce",
                "allowed_hosts": ["fleet-only.corp.internal"]
            }))
            .unwrap(),
        )
        .unwrap();

        update_policy(&policy_path, |pol| {
            pol.auto_sandbox_on_taint = true;
            Ok((true, ()))
        })
        .unwrap();

        let local_raw: Value =
            serde_json::from_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
        assert_eq!(local_raw["auto_sandbox_on_taint"], json!(true));
        let local_hosts = local_raw["allowed_hosts"].as_array().unwrap();
        assert!(
            !local_hosts.contains(&json!("fleet-only.corp.internal")),
            "fleet-policy hosts must never be baked into local policy.json"
        );

        // Cloud-managed standalone agent (`kind: "agent"`) must reject local setup/install policy mutations.
        fs::write(dir.join("cloud.json"), r#"{"kind":"agent"}"#).unwrap();
        assert!(run_interactive_setup(&policy_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_install_harnesses_refreshes_installed_by_default_and_expands_all() {
        let dir = std::env::temp_dir().join(format!("agent-taint-multi-inst-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".claude")).unwrap();
        fs::create_dir_all(dir.join(".gemini/antigravity-cli")).unwrap();
        fs::create_dir_all(dir.join(".config/opencode")).unwrap();

        // 1. Fresh machine (no agent-taint hooks installed yet): bare `install` detects all 3 present harnesses.
        let (fresh_targets, had_existing) =
            resolve_install_harnesses_in_home(None, false, &dir, false).unwrap();
        assert!(!had_existing);
        assert_eq!(
            fresh_targets,
            vec![Harness::Claude, Harness::Agy, Harness::Opencode]
        );

        // 2. Once `claude` and `agy` have agent-taint installed, bare `install` refreshes ONLY those 2,
        //    whereas `install all` / `install --all` includes unhooked `opencode` too.
        fs::write(
            dir.join(".claude/settings.json"),
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"agent-taint hook claude pre"}]}]}}"#,
        )
        .unwrap();
        fs::create_dir_all(dir.join(".gemini/config/plugins/agent-taint")).unwrap();

        let (refresh_targets, refresh_existing) =
            resolve_install_harnesses_in_home(None, false, &dir, false).unwrap();
        assert!(refresh_existing);
        assert_eq!(refresh_targets, vec![Harness::Claude, Harness::Agy]);

        let (all_flag_targets, all_existing) =
            resolve_install_harnesses_in_home(None, true, &dir, false).unwrap();
        assert!(all_existing);
        assert_eq!(
            all_flag_targets,
            vec![Harness::Claude, Harness::Agy, Harness::Opencode]
        );

        let (all_arg_targets, _) =
            resolve_install_harnesses_in_home(Some(Harness::All), false, &dir, false).unwrap();
        assert_eq!(
            all_arg_targets,
            vec![Harness::Claude, Harness::Agy, Harness::Opencode]
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
