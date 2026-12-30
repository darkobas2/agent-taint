use std::fmt::Write as _;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::Serialize;

use crate::ebpf;
use crate::policy::{
    Policy, PolicyMode, fleet_policy_path_for, is_cloud_managed_agent, load_policy_for_context,
    load_policy_raw, path_pattern_matches_cwd, update_policy,
};
use crate::ui::Style;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKey {
    Mode,
    AutoSandbox,
    StrictShell,
    TaintAllMcp,
    AskOnGitPush,
    AuditOmitDetail,
    RuntimeSupervise,
    RepoUntrusted,
    RepoStrictShell,
    RepoDenyNetwork,
}

impl ConfigKey {
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "1" | "mode" => Some(Self::Mode),
            "2" | "auto-sandbox" | "auto-sandbox-on-taint" | "autosandbox" | "sandbox" => {
                Some(Self::AutoSandbox)
            }
            "3" | "strict-shell" | "strict" => Some(Self::StrictShell),
            "4" | "taint-all-mcp" | "taint-mcp" => Some(Self::TaintAllMcp),
            "5" | "ask-on-git-push" | "ask-git-push" | "ask-push" => Some(Self::AskOnGitPush),
            "6" | "audit-omit-detail" | "omit-detail" | "audit-privacy" => {
                Some(Self::AuditOmitDetail)
            }
            "7" | "runtime-supervise" | "supervise" | "seccomp" | "seccomp-unotify" => {
                Some(Self::RuntimeSupervise)
            }
            "8" | "repo.untrusted" | "repo-untrusted" | "project.untrusted" => {
                Some(Self::RepoUntrusted)
            }
            "9" | "repo.strict-shell" | "repo-strict-shell" | "project.strict-shell" => {
                Some(Self::RepoStrictShell)
            }
            "10" | "repo.deny-network" | "repo-deny-network" | "project.deny-network" => {
                Some(Self::RepoDenyNetwork)
            }
            _ => None,
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Mode => "mode",
            Self::AutoSandbox => "auto-sandbox",
            Self::StrictShell => "strict-shell",
            Self::TaintAllMcp => "taint-all-mcp",
            Self::AskOnGitPush => "ask-on-git-push",
            Self::AuditOmitDetail => "audit-omit-detail",
            Self::RuntimeSupervise => "runtime-supervise",
            Self::RepoUntrusted => "repo.untrusted",
            Self::RepoStrictShell => "repo.strict-shell",
            Self::RepoDenyNetwork => "repo.deny-network",
        }
    }

    pub fn is_repo_scoped(self) -> bool {
        matches!(
            self,
            Self::RepoUntrusted | Self::RepoStrictShell | Self::RepoDenyNetwork
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CoreConfigView {
    pub policy_file: String,
    pub policy_exists: bool,
    pub fleet_policy_file: Option<String>,
    pub cloud_locked: bool,
    pub mode: String,
    pub local_mode: String,
    pub auto_sandbox_on_taint: bool,
    pub local_auto_sandbox_on_taint: bool,
    pub strict_shell: bool,
    pub local_strict_shell: bool,
    pub taint_all_mcp: bool,
    pub local_taint_all_mcp: bool,
    pub ask_on_git_push: bool,
    pub local_ask_on_git_push: bool,
    pub audit_omit_detail: bool,
    pub local_audit_omit_detail: bool,
    pub runtime_supervise: bool,
    pub local_runtime_supervise: bool,
    pub supervise_supported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceConfigView>,
    pub sandbox_backend: String,
    pub egress_backend: String,
    pub trusted_mcp_count: usize,
    pub allowed_hosts_count: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub trusted_hosts_count: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub trusted_github_orgs_count: usize,
    pub allowed_gh_api_count: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub allowed_credential_paths_count: usize,
    pub repo_profiles_count: usize,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceConfigView {
    pub project: String,
    pub untrusted: bool,
    pub strict_shell_override: Option<bool>,
    pub effective_strict_shell: bool,
    pub deny_network: bool,
    pub project_trusted_mcps: usize,
    pub project_allowed_hosts: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub project_trusted_hosts: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub project_trusted_github_orgs: usize,
    pub project_allowed_gh_api: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub project_allowed_credential_paths: usize,
}

fn shorten_home(path: &str) -> String {
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && let Some(rest) = path.strip_prefix(&home)
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return format!("~{rest}");
    }
    path.to_string()
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn describe_sandbox_backend() -> (bool, String) {
    #[cfg(target_os = "linux")]
    {
        let bwrap = find_on_path("bwrap");
        let landlock = crate::sandbox::landlock_lsm::abi_version();
        match (bwrap, landlock) {
            (Some(b), Some(abi)) => (
                true,
                format!("bwrap ({}) + Landlock ABI v{abi}", b.display()),
            ),
            (Some(b), None) => (true, format!("bwrap ({})", b.display())),
            (None, Some(abi)) => (
                true,
                format!("Landlock ABI v{abi} (install bubblewrap for `wrap`)"),
            ),
            (None, None) => (false, "not installed (install `bubblewrap`)".into()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            (true, "macOS Seatbelt (/usr/bin/sandbox-exec)".into())
        } else {
            (false, "/usr/bin/sandbox-exec missing".into())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        (false, "unsupported on this OS".into())
    }
}

fn describe_egress_backend() -> String {
    let diag = ebpf::check_support();
    if diag.ready {
        "Linux cgroup v2 eBPF ready + --proxy-egress ready".into()
    } else {
        "--proxy-egress ready (unprivileged HTTP/TLS SNI filter)".into()
    }
}

fn mode_description(mode: PolicyMode) -> &'static str {
    match mode {
        PolicyMode::Audit => "0. Observe & Learn: records what would be blocked, never blocks",
        PolicyMode::Relaxed => "1. Laptop Daily Driver: full permission authority, integrity-only clean supervise, trusts CVE/docs & workspace org",
        PolicyMode::Standard => "2. Team Default: full permission authority, prompts & saves unfamiliar hosts/MCPs once, trusts org members",
        PolicyMode::Strict => "3. Headless Bots / CI: strict shell + auto-sandbox when tainted, converts interactive Ask to DENY",
        PolicyMode::Lockdown => "4. Zero-Trust Code Audit: turn-0 strict containment even in clean sessions",
        PolicyMode::Taintd => "Full control (legacy alias for `standard`): agent-taint decides every tool call; strict after untrusted input",
        PolicyMode::Enforce => "Block after untrusted input (legacy alias for `strict`)",
        PolicyMode::Confirm => "Ask after untrusted input (legacy alias for `relaxed`)",
        PolicyMode::Guard => "Always strict (legacy alias for `lockdown`): risky actions blocked on every call",
    }
}

fn parse_bool_toggle(raw: &str, current: bool) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "y" | "1" | "enable" | "enabled" => Ok(true),
        "off" | "false" | "no" | "n" | "0" | "disable" | "disabled" => Ok(false),
        "toggle" | "flip" | "!" => Ok(!current),
        other => bail!(
            "expected `on`, `off`, `true`, `false`, or `toggle` (got `{other}`)"
        ),
    }
}

fn parse_mode_value(raw: &str, current: PolicyMode) -> Result<PolicyMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "audit" | "a" | "0" => Ok(PolicyMode::Audit),
        "relaxed" | "r" | "1" => Ok(PolicyMode::Relaxed),
        "standard" | "s" | "2" => Ok(PolicyMode::Standard),
        "strict" | "3" => Ok(PolicyMode::Strict),
        "lockdown" | "l" | "4" => Ok(PolicyMode::Lockdown),
        "taintd" | "t" => Ok(PolicyMode::Taintd),
        "enforce" | "e" => Ok(PolicyMode::Enforce),
        "confirm" | "c" => Ok(PolicyMode::Confirm),
        "guard" | "g" => Ok(PolicyMode::Guard),
        "toggle" | "cycle" | "next" => Ok(match current {
            PolicyMode::Audit => PolicyMode::Relaxed,
            PolicyMode::Relaxed | PolicyMode::Confirm => PolicyMode::Standard,
            PolicyMode::Standard | PolicyMode::Taintd => PolicyMode::Strict,
            PolicyMode::Strict | PolicyMode::Enforce => PolicyMode::Lockdown,
            PolicyMode::Lockdown | PolicyMode::Guard => PolicyMode::Audit,
        }),
        other => bail!(
            "expected `audit`, `relaxed`, `standard`, `strict`, `lockdown` (or legacy `taintd`/`enforce`/`confirm`/`guard`, or `cycle`; got `{other}`)"
        ),
    }
}

fn parse_optional_bool_cycle(raw: &str, current: Option<bool>) -> Result<Option<bool>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "inherit" | "default" | "unset" | "none" | "reset" => Ok(None),
        "on" | "true" | "yes" | "y" | "1" => Ok(Some(true)),
        "off" | "false" | "no" | "n" | "0" => Ok(Some(false)),
        "toggle" | "cycle" | "next" => Ok(match current {
            None => Some(true),
            Some(true) => Some(false),
            Some(false) => None,
        }),
        other => bail!(
            "expected `inherit`, `on`, `off`, or `cycle` (got `{other}`)"
        ),
    }
}

pub fn build_core_config_view(
    policy_path: &Path,
    project_scope: Option<&str>,
) -> Result<(CoreConfigView, Policy)> {
    let fallback_cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let context_cwd = project_scope.or(fallback_cwd.as_deref());
    let resolved = load_policy_for_context(policy_path, context_cwd, None, false)?;
    let eff_pol = resolved.policy;
    let local_pol = load_policy_raw(policy_path)?;
    let fleet_path = fleet_policy_path_for(policy_path);
    let has_fleet = policy_path
        .file_name()
        .and_then(|s| s.to_str())
        .is_none_or(|n| n != "fleet-policy.json")
        && fleet_path.exists()
        && resolved.fleet_managed;
    let cloud_locked = is_cloud_managed_agent(policy_path)
        || (resolved.fleet_managed && eff_pol.lock_local_policy);

    let (_, sandbox_backend) = describe_sandbox_backend();
    let egress_backend = describe_egress_backend();

    let workspace = project_scope.map(|proj| {
        let prof = eff_pol.repo_profiles.get(proj);
        let in_untrusted_list = eff_pol
            .untrusted_repos
            .iter()
            .any(|u| path_pattern_matches_cwd(u, proj));
        let untrusted = in_untrusted_list || prof.is_some_and(|p| p.untrusted);
        let strict_override = prof.and_then(|p| p.strict_shell);
        let eff_for_proj = eff_pol.effective_for_cwd(Some(proj));
        WorkspaceConfigView {
            project: proj.to_string(),
            untrusted,
            strict_shell_override: strict_override,
            effective_strict_shell: eff_for_proj.strict_shell,
            deny_network: prof.is_some_and(|p| p.deny_network),
            project_trusted_mcps: prof.map(|p| p.trusted_mcp_prefixes.len()).unwrap_or(0),
            project_allowed_hosts: prof.map(|p| p.allowed_hosts.len()).unwrap_or(0),
            project_trusted_hosts: prof.map(|p| p.trusted_hosts.len()).unwrap_or(0),
            project_trusted_github_orgs: prof.map(|p| p.trusted_github_orgs.len()).unwrap_or(0),
            project_allowed_gh_api: prof.map(|p| p.allowed_gh_api_prefixes.len()).unwrap_or(0),
            project_allowed_credential_paths: prof
                .map(|p| p.allowed_credential_paths.len())
                .unwrap_or(0),
        }
    });

    let view = CoreConfigView {
        policy_file: policy_path.display().to_string(),
        policy_exists: policy_path.exists(),
        fleet_policy_file: has_fleet.then(|| fleet_path.display().to_string()),
        cloud_locked,
        mode: eff_pol.effective_mode().as_str().to_string(),
        local_mode: local_pol.effective_mode().as_str().to_string(),
        auto_sandbox_on_taint: eff_pol.auto_sandbox_on_taint,
        local_auto_sandbox_on_taint: local_pol.auto_sandbox_on_taint,
        strict_shell: eff_pol.strict_shell,
        local_strict_shell: local_pol.strict_shell,
        taint_all_mcp: eff_pol.taint_all_mcp,
        local_taint_all_mcp: local_pol.taint_all_mcp,
        ask_on_git_push: eff_pol.ask_on_git_push,
        local_ask_on_git_push: local_pol.ask_on_git_push,
        audit_omit_detail: eff_pol.audit_omit_detail,
        local_audit_omit_detail: local_pol.audit_omit_detail,
        runtime_supervise: eff_pol.runtime_supervise,
        local_runtime_supervise: local_pol.runtime_supervise,
        supervise_supported: crate::supervise::is_supported(),
        workspace,
        sandbox_backend,
        egress_backend,
        trusted_mcp_count: eff_pol.trusted_mcp_prefixes.len(),
        allowed_hosts_count: eff_pol.allowed_hosts.len(),
        trusted_hosts_count: eff_pol.trusted_hosts.len(),
        trusted_github_orgs_count: eff_pol.trusted_github_orgs.len(),
        allowed_gh_api_count: eff_pol.allowed_gh_api_prefixes.len(),
        allowed_credential_paths_count: eff_pol.allowed_credential_paths.len(),
        repo_profiles_count: eff_pol.repo_profiles.len(),
    };

    Ok((view, eff_pol))
}

fn format_preview_list(items: &[String], max_items: usize) -> String {
    if items.is_empty() {
        return String::new();
    }
    let shown: Vec<&str> = items.iter().take(max_items).map(String::as_str).collect();
    if items.len() > max_items {
        format!("  ({} + {} more)", shown.join(", "), items.len() - max_items)
    } else {
        format!("  ({})", shown.join(", "))
    }
}

pub fn format_core_config(view: &CoreConfigView, eff_pol: &Policy, st: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", st.section("Core Configuration"));

    let pol_note = if view.policy_exists {
        ""
    } else {
        " (using built-in defaults)"
    };
    let _ = writeln!(
        out,
        "  {}   {}{}",
        st.dim("Policy file:"),
        st.bold(&shorten_home(&view.policy_file)),
        st.dim(pol_note)
    );
    if let Some(ref fleet) = view.fleet_policy_file {
        let lock_tag = if view.cloud_locked {
            st.yellow(" (cloud-locked)")
        } else {
            st.cyan(" (active floor)")
        };
        let _ = writeln!(
            out,
            "  {}   {}{lock_tag}",
            st.dim("Fleet floor:"),
            shorten_home(fleet)
        );
    }
    out.push('\n');

    let fmt_mode = |m: &str| -> String {
        let padded = format!("{m:<9}");
        match m {
            "relaxed" | "standard" | "taintd" | "enforce" => st.green(&padded),
            "strict" | "lockdown" | "guard" => st.cyan(&padded),
            "confirm" | "audit" => st.yellow(&padded),
            _ => padded,
        }
    };
    let fmt_bool = |val: bool, good_when_true: Option<bool>| -> String {
        let label = if val { "on       " } else { "off      " };
        match (val, good_when_true) {
            (true, Some(true)) => st.green(label),
            (true, Some(false)) => st.yellow(label),
            (true, None) => st.cyan(label),
            (false, _) => st.dim(label),
        }
    };
    let floor_note = |eff_b: bool, loc_b: bool| -> String {
        if view.fleet_policy_file.is_some() && eff_b != loc_b {
            format!(" {}", st.yellow("(enforced by fleet floor)"))
        } else {
            String::new()
        }
    };

    let eff_mode = eff_pol.effective_mode();
    let mode_floor = if view.fleet_policy_file.is_some() && view.mode != view.local_mode {
        format!(
            " {}",
            st.yellow(&format!("(fleet floor overrides local `{}`)", view.local_mode))
        )
    } else {
        String::new()
    };

    let key_col = |name: &str| st.bold(&format!("{name:<20}"));

    let _ = writeln!(
        out,
        "  {} {} {}  {}{mode_floor}",
        st.cyan("[1]"),
        key_col("mode"),
        fmt_mode(&view.mode),
        st.dim(mode_description(eff_mode))
    );
    let _ = writeln!(
        out,
        "  {} {} {}  {}{}",
        st.cyan("[2]"),
        key_col("auto-sandbox"),
        fmt_bool(view.auto_sandbox_on_taint, Some(true)),
        st.dim("Auto-wrap tainted Claude Bash calls in OS sandbox"),
        floor_note(view.auto_sandbox_on_taint, view.local_auto_sandbox_on_taint)
    );
    let _ = writeln!(
        out,
        "  {} {} {}  {}{}",
        st.cyan("[3]"),
        key_col("strict-shell"),
        fmt_bool(view.strict_shell, None),
        st.dim("Default-deny shell when tainted (allow_commands only)"),
        floor_note(view.strict_shell, view.local_strict_shell)
    );
    let _ = writeln!(
        out,
        "  {} {} {}  {}{}",
        st.cyan("[4]"),
        key_col("taint-all-mcp"),
        fmt_bool(view.taint_all_mcp, Some(true)),
        st.dim("Untrusted MCP tool calls mark session tainted"),
        floor_note(view.taint_all_mcp, view.local_taint_all_mcp)
    );
    let _ = writeln!(
        out,
        "  {} {} {}  {}{}",
        st.cyan("[5]"),
        key_col("ask-on-git-push"),
        fmt_bool(view.ask_on_git_push, None),
        st.dim("Prompt on git push / gh pr (off = allow without prompting on interactive machines)"),
        floor_note(view.ask_on_git_push, view.local_ask_on_git_push)
    );
    let _ = writeln!(
        out,
        "  {} {} {}  {}{}",
        st.cyan("[6]"),
        key_col("audit-omit-detail"),
        fmt_bool(view.audit_omit_detail, None),
        st.dim("Omit command/arg snippets from local audit.jsonl"),
        floor_note(view.audit_omit_detail, view.local_audit_omit_detail)
    );
    let _ = writeln!(
        out,
        "  {} {} {}  {}{}",
        st.cyan("[7]"),
        key_col("runtime-supervise"),
        fmt_bool(view.runtime_supervise, Some(true)),
        st.dim("Enforce shell file opens & egress at syscall time (seccomp_unotify)"),
        floor_note(view.runtime_supervise, view.local_runtime_supervise)
    );
    out.push('\n');

    if let Some(ref ws) = view.workspace {
        let title = format!("Workspace Overrides ({})", shorten_home(&ws.project));
        let _ = writeln!(out, "{}", st.section(&title));
        let strict_str = match ws.strict_shell_override {
            None => st.dim("inherit  "),
            Some(true) => st.cyan("on       "),
            Some(false) => st.yellow("off      "),
        };
        let eff_strict_tag = if ws.effective_strict_shell { "on" } else { "off" };
        let _ = writeln!(
            out,
            "  {} {} {}  {}",
            st.cyan("[8]"),
            key_col("repo.untrusted"),
            fmt_bool(ws.untrusted, Some(false)),
            st.dim("Start every session in this workspace tainted")
        );
        let _ = writeln!(
            out,
            "  {} {} {}  {}",
            st.cyan("[9]"),
            key_col("repo.strict-shell"),
            strict_str,
            st.dim(&format!(
                "Override strict-shell in this workspace (effective: {eff_strict_tag})"
            ))
        );
        let _ = writeln!(
            out,
            "  {} {} {}  {}\n",
            st.cyan("[10]"),
            key_col("repo.deny-network"),
            fmt_bool(ws.deny_network, None),
            st.dim("Block all network egress when tainted in this workspace")
        );
    }

    let _ = writeln!(out, "{}", st.section("Sandbox & Egress"));
    let (sb_ok, _) = describe_sandbox_backend();
    let sb_val = if sb_ok {
        st.green(&view.sandbox_backend)
    } else {
        st.yellow(&view.sandbox_backend)
    };
    let _ = writeln!(out, "  {}   {sb_val}", st.dim("OS sandbox:  "));
    let sup_val = if view.supervise_supported {
        st.green("Linux seccomp_unotify + LocalEgressProxy + UDP DNS QNAME ready")
    } else {
        st.dim("unavailable (requires Linux x86_64/aarch64 >= 5.5)")
    };
    let _ = writeln!(out, "  {}   {sup_val}", st.dim("Syscall sup: "));
    let _ = writeln!(
        out,
        "  {}   {}",
        st.dim("Egress guard:"),
        st.dim(&view.egress_backend)
    );
    let _ = writeln!(
        out,
        "  {}   {}  {}",
        st.dim("Jail harness:"),
        st.cyan("agent-taint wrap <claude|agy>"),
        st.dim("(--proxy-egress --allow-policy-hosts)")
    );
    let _ = writeln!(
        out,
        "  {}   {}  {}\n",
        st.dim("One-shot cmd:"),
        st.cyan("agent-taint sandbox -- <cmd>"),
        st.dim("(no network, credentials masked)")
    );

    let _ = writeln!(out, "{}", st.section("Allowlists Summary"));
    let (proj_mcp, proj_hosts, proj_gh, proj_sec) = view
        .workspace
        .as_ref()
        .map(|w| {
            (
                w.project_trusted_mcps,
                w.project_allowed_hosts,
                w.project_allowed_gh_api,
                w.project_allowed_credential_paths,
            )
        })
        .unwrap_or((0, 0, 0, 0));
    let _ = writeln!(
        out,
        "  {}   {} global · {} workspace{}",
        st.dim("Trusted MCPs: "),
        st.bold(&view.trusted_mcp_count.to_string()),
        proj_mcp,
        st.dim(&format_preview_list(&eff_pol.trusted_mcp_prefixes, 4))
    );
    let _ = writeln!(
        out,
        "  {}   {} global · {} workspace{}",
        st.dim("Allowed hosts:"),
        st.bold(&view.allowed_hosts_count.to_string()),
        proj_hosts,
        st.dim(&format_preview_list(&eff_pol.allowed_hosts, 4))
    );
    let _ = writeln!(
        out,
        "  {}   {} global · {} workspace{}",
        st.dim("gh api rules: "),
        st.bold(&view.allowed_gh_api_count.to_string()),
        proj_gh,
        st.dim(&format_preview_list(&eff_pol.allowed_gh_api_prefixes, 3))
    );
        if view.trusted_hosts_count > 0 {
            let proj_th = view
                .workspace
                .as_ref()
                .map(|w| w.project_trusted_hosts)
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "  {}   {} global · {} workspace{}",
                st.dim("Trusted hosts:"),
                st.bold(&view.trusted_hosts_count.to_string()),
                proj_th,
                st.dim(&format_preview_list(&eff_pol.trusted_hosts, 4))
            );
        }
        if view.trusted_github_orgs_count > 0 {
            let proj_to = view
                .workspace
                .as_ref()
                .map(|w| w.project_trusted_github_orgs)
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "  {}   {} global · {} workspace{}",
                st.dim("Trusted orgs: "),
                st.bold(&view.trusted_github_orgs_count.to_string()),
                proj_to,
                st.dim(&format_preview_list(&eff_pol.trusted_github_orgs, 4))
            );
        }
    if view.allowed_credential_paths_count > 0 || proj_sec > 0 {
        let _ = writeln!(
            out,
            "  {}   {} global · {} workspace{}",
            st.dim("Secret exempt:"),
            st.bold(&view.allowed_credential_paths_count.to_string()),
            proj_sec,
            st.dim(&format_preview_list(&eff_pol.allowed_credential_paths, 3))
        );
    }
    let _ = writeln!(
        out,
        "  {}   {} configured\n",
        st.dim("Repo profiles:"),
        st.bold(&view.repo_profiles_count.to_string())
    );

    out
}

pub fn apply_config_mutation(
    policy_path: &Path,
    project_scope: Option<&str>,
    key: ConfigKey,
    value_or_toggle: &str,
) -> Result<String> {
    if key.is_repo_scoped() && project_scope.is_none() {
        bail!(
            "`{}` requires a project directory (cd into a repo or pass `--project <dir>`)",
            key.canonical_name()
        );
    }

    let new_display = update_policy(policy_path, |pol| match key {
        ConfigKey::Mode => {
            let next = parse_mode_value(value_or_toggle, pol.effective_mode())?;
            let changed = pol.effective_mode() != next || pol.mode != Some(next);
            if next.is_v07_tier() {
                pol.set_mode_with_defaults(next);
            } else {
                pol.set_mode(next);
            }
            Ok((changed, next.as_str().to_string()))
        }
        ConfigKey::AutoSandbox => {
            let next = parse_bool_toggle(value_or_toggle, pol.auto_sandbox_on_taint)?;
            let changed = pol.auto_sandbox_on_taint != next;
            pol.auto_sandbox_on_taint = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::StrictShell => {
            let next = parse_bool_toggle(value_or_toggle, pol.strict_shell)?;
            let changed = pol.strict_shell != next;
            pol.strict_shell = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::TaintAllMcp => {
            let next = parse_bool_toggle(value_or_toggle, pol.taint_all_mcp)?;
            let changed = pol.taint_all_mcp != next;
            pol.taint_all_mcp = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::AskOnGitPush => {
            let next = parse_bool_toggle(value_or_toggle, pol.ask_on_git_push)?;
            let changed = pol.ask_on_git_push != next;
            pol.ask_on_git_push = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::AuditOmitDetail => {
            let next = parse_bool_toggle(value_or_toggle, pol.audit_omit_detail)?;
            let changed = pol.audit_omit_detail != next;
            pol.audit_omit_detail = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::RuntimeSupervise => {
            let next = parse_bool_toggle(value_or_toggle, pol.runtime_supervise)?;
            let changed = pol.runtime_supervise != next;
            pol.runtime_supervise = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::RepoUntrusted => {
            let repo = project_scope.expect("checked above");
            let in_list = pol.untrusted_repos.iter().any(|r| r == repo);
            let prof_flag = pol
                .repo_profiles
                .get(repo)
                .is_some_and(|p| p.untrusted);
            let cur = in_list || prof_flag;
            let next = parse_bool_toggle(value_or_toggle, cur)?;
            let mut changed = false;
            if !next && in_list {
                pol.untrusted_repos.retain(|r| r != repo);
                changed = true;
            }
            let entry = pol.repo_profiles.entry(repo.to_string()).or_default();
            if entry.untrusted != next {
                entry.untrusted = next;
                changed = true;
            }
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
        ConfigKey::RepoStrictShell => {
            let repo = project_scope.expect("checked above");
            let entry = pol.repo_profiles.entry(repo.to_string()).or_default();
            let next = parse_optional_bool_cycle(value_or_toggle, entry.strict_shell)?;
            let changed = entry.strict_shell != next;
            entry.strict_shell = next;
            let label = match next {
                None => "inherit",
                Some(true) => "on",
                Some(false) => "off",
            };
            Ok((changed, label.to_string()))
        }
        ConfigKey::RepoDenyNetwork => {
            let repo = project_scope.expect("checked above");
            let entry = pol.repo_profiles.entry(repo.to_string()).or_default();
            let next = parse_bool_toggle(value_or_toggle, entry.deny_network)?;
            let changed = entry.deny_network != next;
            entry.deny_network = next;
            Ok((changed, if next { "on" } else { "off" }.to_string()))
        }
    })?;

    Ok(new_display)
}

pub fn print_core_config(
    policy_path: &Path,
    project_scope: Option<&str>,
    json_out: bool,
) -> Result<()> {
    let (view, eff_pol) = build_core_config_view(policy_path, project_scope)?;
    if json_out {
        println!("{}", serde_json::to_string_pretty(&view)?);
        return Ok(());
    }
    let st = Style::stdout();
    print!("{}", format_core_config(&view, &eff_pol, st));
    println!(
        "{} run {} to toggle interactively, or {} (e.g. {}).",
        st.bold("Tip:"),
        st.cyan("agent-taint config -i"),
        st.cyan("agent-taint config set <key> <on|off>"),
        st.dim("agent-taint config toggle auto-sandbox")
    );
    Ok(())
}

pub fn run_interactive_config(policy_path: &Path, project_scope: Option<&str>) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    let st = Style::stdout();
    run_interactive_config_with_io(policy_path, project_scope, &mut reader, &mut stdout, st)
}

pub fn run_interactive_config_with_io<R: BufRead, W: Write>(
    policy_path: &Path,
    project_scope: Option<&str>,
    reader: &mut R,
    writer: &mut W,
    st: Style,
) -> Result<()> {
    if is_cloud_managed_agent(policy_path) {
        bail!(
            "cannot run local interactive config on a cloud-managed standalone agent (`kind: agent`); manage policy in taintd cloud"
        );
    }

    loop {
        let (view, eff_pol) = build_core_config_view(policy_path, project_scope)?;
        if view.cloud_locked {
            bail!("local policy changes are locked by fleet-policy.json (`lock_local_policy: true`)");
        }
        write!(writer, "\n{}", format_core_config(&view, &eff_pol, st))?;
        let max_num = if project_scope.is_some() { 10 } else { 7 };
        write!(
            writer,
            "{} [1-{max_num}] to toggle/cycle, {} (e.g. {}), or {} [Enter]: ",
            st.bold("Select"),
            st.cyan("<num|key> <value>"),
            st.dim("1 guard"),
            st.dim("[q]uit")
        )?;
        writer.flush()?;

        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            writeln!(writer)?;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || matches!(trimmed.to_ascii_lowercase().as_str(), "q" | "quit" | "exit")
        {
            break;
        }

        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or("");
        let rest = parts.next().map(str::trim).filter(|s| !s.is_empty());

        if rest.is_none()
            && matches!(
                first.to_ascii_lowercase().as_str(),
                "audit"
                    | "relaxed"
                    | "standard"
                    | "strict"
                    | "lockdown"
                    | "taintd"
                    | "enforce"
                    | "confirm"
                    | "guard"
            )
        {
            let val = apply_config_mutation(policy_path, project_scope, ConfigKey::Mode, first)?;
            writeln!(writer, "  {} mode -> {}", st.ok(), st.bold(&val))?;
            continue;
        }

        let Some(key) = ConfigKey::parse(first) else {
            writeln!(
                writer,
                "  {} unknown option `{first}` (enter 1-{max_num}, a key name, or `q`)",
                st.warn()
            )?;
            continue;
        };

        let val_arg = if let Some(explicit) = rest {
            explicit.to_string()
        } else if key == ConfigKey::Mode {
            write!(
                writer,
                "  Strictness — {} / {} / {} / {} / {} (Enter to cycle from `{}`): ",
                st.yellow("[a]udit"),
                st.green("[r]elaxed"),
                st.green("[s]tandard"),
                st.cyan("strict [3]"),
                st.cyan("[l]ockdown"),
                view.mode
            )?;
            writer.flush()?;
            let mut mline = String::new();
            if reader.read_line(&mut mline)? == 0 {
                break;
            }
            let mtrim = mline.trim();
            if mtrim.is_empty() {
                "cycle".to_string()
            } else {
                mtrim.to_string()
            }
        } else {
            "toggle".to_string()
        };

        match apply_config_mutation(policy_path, project_scope, key, &val_arg) {
            Ok(new_val) => {
                writeln!(
                    writer,
                    "  {} {} -> {}",
                    st.ok(),
                    st.bold(key.canonical_name()),
                    st.cyan(&new_val)
                )?;
            }
            Err(err) => {
                writeln!(writer, "  {} {err}", st.warn())?;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn config_set_toggle_and_interactive_loop_update_local_without_baking_fleet() {
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-config-cmd-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.json");
        let fleet_path = dir.join("fleet-policy.json");
        let repo_dir = dir.join("my-repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let repo_str = repo_dir.to_string_lossy().to_string();

        fs::write(
            &fleet_path,
            r#"{"mode": "audit", "taint_all_mcp": true, "allowed_hosts": ["fleet.internal"]}"#,
        )
        .unwrap();

        let v1 =
            apply_config_mutation(&policy_path, Some(&repo_str), ConfigKey::AutoSandbox, "toggle")
                .unwrap();
        assert_eq!(v1, "on");

        let v2 = apply_config_mutation(&policy_path, Some(&repo_str), ConfigKey::Mode, "guard")
            .unwrap();
        assert_eq!(v2, "guard");

        let mut input = io::Cursor::new(b"3\n7 off\n7 on\n1 confirm\n9\n9\n4 off\nq\n".to_vec());
        let mut output = Vec::new();
        run_interactive_config_with_io(
            &policy_path,
            Some(&repo_str),
            &mut input,
            &mut output,
            Style::plain(),
        )
        .unwrap();

        let (view, eff_pol) = build_core_config_view(&policy_path, Some(&repo_str)).unwrap();
        assert_eq!(view.mode, "confirm");
        assert!(view.auto_sandbox_on_taint);
        assert!(view.strict_shell);
        assert!(view.runtime_supervise);
        assert!(!view.local_taint_all_mcp);
        assert!(!view.taint_all_mcp);

        let ws = view.workspace.as_ref().unwrap();
        assert_eq!(ws.strict_shell_override, Some(false));
        assert!(!ws.effective_strict_shell);

        let raw_local = load_policy_raw(&policy_path).unwrap();
        assert!(
            !raw_local
                .allowed_hosts
                .iter()
                .any(|h| h == "fleet.internal")
        );

        let formatted = format_core_config(&view, &eff_pol, Style::plain());
        assert!(formatted.contains("Core Configuration"));
        assert!(formatted.contains("[2] auto-sandbox"));
        assert!(!formatted.contains("(enforced by fleet floor)"));
        assert!(formatted.contains("Workspace Overrides"));

        let _ = fs::remove_dir_all(&dir);
    }
}
