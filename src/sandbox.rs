use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};

use crate::ebpf::EgressAllowlist;
use crate::proxy::LocalEgressProxy;

const HIDDEN_HOME_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".config/gh",
    ".config/gcloud",
    ".config/Bitwarden CLI",
    ".config/agent-taint",
    ".config/opencode",
    ".claude",
    ".cursor",
    ".copilot",
    ".gemini",
];

const HIDDEN_HOME_FILES: &[&str] = &[
    ".vault-token",
    ".bws.config",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
];

const SCRUBBED_ENV_VARS: &[&str] = &[
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "CARGO_REGISTRY_TOKEN",
    "BW_SESSION",
    "BWS_ACCESS_TOKEN",
    "VAULT_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "DATABASE_URL",
    "SSH_AUTH_SOCK",
];

/// Non-secret user toolchain / runtime paths under `$HOME` that are safe to expose read-only
/// inside a sandboxed shell when `$HOME` itself is replaced by an isolated `tmpfs`.
const SAFE_HOME_TOOLCHAINS: &[&str] = &[
    ".cargo/bin",
    ".cargo/config.toml",
    ".rustup",
    ".local/bin",
    ".nvm",
    ".pyenv",
    ".rbenv",
    ".asdf",
    ".bun",
    ".deno",
    ".volta",
    ".nix-profile",
    ".gitconfig",
];

/// Return top-level `.env` / `.env.*` files inside `cwd` that should be masked in a tainted
/// sandbox, excluding inert templates like `.env.example`, `.env.sample`, `.env.template`, `.env.dist`.
pub fn find_cwd_secret_files(cwd: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(cwd) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();
        let is_env = lower == ".env"
            || (lower.starts_with(".env.")
                && !matches!(
                    lower.as_str(),
                    ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
                ));
        if is_env {
            let p = entry.path();
            if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_bwrap_args(
    home: &Path,
    cwd: &Path,
    allow_net: bool,
    cmd: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--unshare-pid".into(),
        "--new-session".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ];

    if !allow_net {
        args.push("--unshare-net".into());
    }

    // Read-only system mounts (only include paths that exist on this distro)
    for sys_dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/opt",
        "/var/lib/ca-certificates",
    ] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    // Isolate $HOME with an empty tmpfs so sibling repos, shell history, and dotfiles are not
    // visible, then selectively bind safe read-only toolchains that exist.
    let home_str = home.to_string_lossy().to_string();
    args.push("--tmpfs".into());
    args.push(home_str.clone());

    for rel in SAFE_HOME_TOOLCHAINS {
        let p = home.join(rel);
        if p.exists() {
            let p_str = p.to_string_lossy().to_string();
            args.push("--ro-bind".into());
            args.push(p_str.clone());
            args.push(p_str);
        }
    }

    // Read-write bind of current working directory (workspace). It comes before the masks below:
    // mounts apply in order, so a workspace that contains a credential directory (cwd = $HOME)
    // would otherwise put the real directory back on top of its mask.
    let cwd_str = cwd.to_string_lossy().to_string();
    args.push("--bind".into());
    args.push(cwd_str.clone());
    args.push(cwd_str.clone());

    // Mask repo-local .env* files inside cwd so tainted shell commands cannot read them.
    for secret_file in find_cwd_secret_files(cwd) {
        args.push("--ro-bind".into());
        args.push("/dev/null".into());
        args.push(secret_file.to_string_lossy().to_string());
    }

    for rel in HIDDEN_HOME_DIRS {
        let p = home.join(rel);
        if p.exists() {
            args.push("--tmpfs".into());
            args.push(p.to_string_lossy().to_string());
        }
    }
    for rel in HIDDEN_HOME_FILES {
        let p = home.join(rel);
        if p.exists() {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(p.to_string_lossy().to_string());
        }
    }

    args.push("--chdir".into());
    args.push(cwd_str);

    // Scrub secret environment variables
    for var in SCRUBBED_ENV_VARS {
        args.push("--unsetenv".into());
        args.push((*var).into());
    }

    args.push("--".into());
    args.extend(cmd.iter().cloned());
    args
}

/// Build a macOS Seatbelt (`sandbox-exec -p`) profile that blocks network egress (unless
/// `allow_net` is true), hides `$HOME` outside `cwd` + safe toolchains, denies read/write to
/// credential & agent hook directories/files (plus `.env*` inside `cwd`), and restricts writes
/// to `cwd` and temp directories.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_seatbelt_profile(home: &Path, cwd: &Path, allow_net: bool) -> String {
    fn escape_sb(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }

    let home_str = escape_sb(&home.to_string_lossy());
    let cwd_str = escape_sb(&cwd.to_string_lossy());
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
    ];

    if !allow_net {
        lines.push("(deny network*)".to_string());
    }

    // Isolate $HOME reads to workspace + safe toolchains so sibling repos and shell history stay hidden
    lines.push(format!("(deny file-read* (subpath \"{home_str}\"))"));
    lines.push(format!("(allow file-read* (literal \"{home_str}\"))"));
    lines.push(format!("(allow file-read* (subpath \"{cwd_str}\"))"));
    for rel in SAFE_HOME_TOOLCHAINS {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(allow file-read* (subpath \"{p}\"))"));
    }

    // Restrict file writes outside workspace + temp directories
    lines.push("(deny file-write*)".to_string());
    lines.push(format!("(allow file-write* (subpath \"{cwd_str}\"))"));
    lines.push("(allow file-write* (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"/var/folders\") (subpath \"/private/var/folders\"))".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_string());

    // Deny reads and writes to repo-local .env* files inside cwd
    for secret_file in find_cwd_secret_files(cwd) {
        let p = escape_sb(&secret_file.to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (literal \"{p}\"))"));
    }

    // Deny reads and writes to sensitive credential and agent-config directories/files. Last, because the
    // last matching rule wins: a workspace that contains them (cwd = $HOME) must not allow writes to them.
    for rel in HIDDEN_HOME_DIRS {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (subpath \"{p}\"))"));
    }
    for rel in HIDDEN_HOME_FILES {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (literal \"{p}\"))"));
    }

    lines.join("\n")
}

/// Native Linux Landlock LSM sandbox (zero external binaries, works even when unprivileged user
/// namespaces / `bwrap` are disabled by AppArmor). Restricts filesystem reads to system paths,
/// safe toolchains, and `cwd`; restricts writes to `cwd` and `/tmp`; and blocks TCP bind/connect
/// on Landlock ABI v4+ when `allow_net` is false.
#[cfg(target_os = "linux")]
pub(crate) mod landlock_lsm {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use anyhow::{Result, bail};

    use super::SAFE_HOME_TOOLCHAINS;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
    const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

    const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
    const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
    }

    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    pub fn abi_version() -> Option<i32> {
        let v = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<RulesetAttr>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if v >= 1 { Some(v as i32) } else { None }
    }

    fn add_path_rule(ruleset_fd: i32, path: &Path, access: u64) {
        if !path.exists() {
            return;
        }
        let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let attr = PathBeneathAttr {
            allowed_access: access,
            parent_fd: fd,
        };
        unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const PathBeneathAttr,
                0u32,
            );
            libc::close(fd);
        }
    }

    pub fn enforce(home: &Path, cwd: &Path, allow_net: bool) -> Result<()> {
        let Some(abi) = abi_version() else {
            bail!("Linux Landlock LSM is not supported by this kernel");
        };

        let mut handled_fs = LANDLOCK_ACCESS_FS_EXECUTE
            | LANDLOCK_ACCESS_FS_WRITE_FILE
            | LANDLOCK_ACCESS_FS_READ_FILE
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_CHAR
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_FIFO
            | LANDLOCK_ACCESS_FS_MAKE_BLOCK
            | LANDLOCK_ACCESS_FS_MAKE_SYM;
        if abi >= 2 {
            handled_fs |= LANDLOCK_ACCESS_FS_REFER;
        }
        if abi >= 3 {
            handled_fs |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }

        let handled_net = if !allow_net && abi >= 4 {
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        } else {
            0
        };

        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
        };
        let attr_size = if abi >= 4 {
            std::mem::size_of::<RulesetAttr>()
        } else {
            std::mem::size_of::<u64>()
        };

        let ruleset_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            bail!(
                "landlock_create_ruleset failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let ruleset_fd = ruleset_fd as i32;

        let ro_access =
            (LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
                & handled_fs;
        let rw_access = handled_fs;

        for sys_dir in [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/opt",
            "/proc",
            "/var/lib/ca-certificates",
        ] {
            add_path_rule(ruleset_fd, Path::new(sys_dir), ro_access);
        }
        add_path_rule(ruleset_fd, Path::new("/dev"), ro_access | LANDLOCK_ACCESS_FS_WRITE_FILE);
        for rel in SAFE_HOME_TOOLCHAINS {
            add_path_rule(ruleset_fd, &home.join(rel), ro_access);
        }
        add_path_rule(ruleset_fd, cwd, rw_access);
        add_path_rule(ruleset_fd, Path::new("/tmp"), rw_access);

        let pr = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if pr != 0 {
            unsafe { libc::close(ruleset_fd) };
            bail!("prctl(PR_SET_NO_NEW_PRIVS) failed");
        }

        let res = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
        unsafe { libc::close(ruleset_fd) };
        if res != 0 {
            bail!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }
}

/// Cloud/vault/git tokens scrubbed in `wrap` mode (keeps LLM provider API keys so the wrapped
/// coding harness can still talk to its model backend).
const WRAP_SCRUBBED_ENV_VARS: &[&str] = &[
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "BW_SESSION",
    "BWS_ACCESS_TOKEN",
    "VAULT_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "DATABASE_URL",
    "SSH_AUTH_SOCK",
];

/// Relative paths under `$HOME` that a wrapped coding harness needs read-write access to in order
/// to authenticate, store session history, and invoke `agent-taint` hooks.
/// Note: `.config/agent-taint` is intentionally mounted READ-ONLY so a prompt-injected agent
/// cannot weaken its own policy.json.
pub fn wrap_harness_home_paths(harness: &str) -> Vec<&'static str> {
    let mut paths = vec![".cache/agent-taint", ".local/state/agent-taint"];
    let bin = Path::new(harness)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(harness)
        .to_ascii_lowercase();
    match bin.as_str() {
        "claude" => {
            paths.extend([".claude", ".claude.json"]);
        }
        "codex" => {
            paths.push(".codex");
        }
        "opencode" => {
            paths.extend([".config/opencode", ".local/share/opencode"]);
        }
        "agy" | "antigravity" => {
            paths.push(".gemini");
        }
        "cursor" => {
            paths.extend([".cursor", ".config/Cursor"]);
        }
        "aider" => {
            paths.extend([".aider", ".aider.conf.yml"]);
        }
        _ => {}
    }
    paths
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn build_wrap_bwrap_args(
    home: &Path,
    cwd: &Path,
    harness: &str,
    allow_net: bool,
    expose_env: bool,
    cmd: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--die-with-parent".into(),
        "--unshare-pid".into(),
        "--new-session".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
    ];

    if !allow_net {
        args.push("--unshare-net".into());
    }

    for sys_dir in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/opt",
        "/var/lib/ca-certificates",
    ] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    let home_str = home.to_string_lossy().to_string();
    args.push("--tmpfs".into());
    args.push(home_str);

    for rel in SAFE_HOME_TOOLCHAINS {
        let p = home.join(rel);
        if p.exists() {
            let p_str = p.to_string_lossy().to_string();
            args.push("--ro-bind".into());
            args.push(p_str.clone());
            args.push(p_str);
        }
    }

    // Mount `.config/agent-taint` read-only so the wrapped harness can read policy/enrollment
    // without being able to tamper with `policy.json`.
    let at_cfg = home.join(".config/agent-taint");
    if at_cfg.exists() {
        let p_str = at_cfg.to_string_lossy().to_string();
        args.push("--ro-bind".into());
        args.push(p_str.clone());
        args.push(p_str);
    }

    for rel in wrap_harness_home_paths(harness) {
        let p = home.join(rel);
        if p.exists() {
            let p_str = p.to_string_lossy().to_string();
            args.push("--bind".into());
            args.push(p_str.clone());
            args.push(p_str);
        }
    }

    let cwd_str = cwd.to_string_lossy().to_string();
    args.push("--bind".into());
    args.push(cwd_str.clone());
    args.push(cwd_str.clone());

    if !expose_env {
        for secret_file in find_cwd_secret_files(cwd) {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(secret_file.to_string_lossy().to_string());
        }
    }

    // Never expose SSH/cloud/vault credential dirs even if cwd == $HOME
    let allowed_harness_paths = wrap_harness_home_paths(harness);
    for rel in HIDDEN_HOME_DIRS {
        if allowed_harness_paths.contains(rel) {
            continue;
        }
        let p = home.join(rel);
        if p.exists() {
            args.push("--tmpfs".into());
            args.push(p.to_string_lossy().to_string());
        }
    }
    for rel in HIDDEN_HOME_FILES {
        let p = home.join(rel);
        if p.exists() {
            args.push("--ro-bind".into());
            args.push("/dev/null".into());
            args.push(p.to_string_lossy().to_string());
        }
    }

    args.push("--chdir".into());
    args.push(cwd_str);

    for var in WRAP_SCRUBBED_ENV_VARS {
        args.push("--unsetenv".into());
        args.push((*var).into());
    }

    args.push("--".into());
    args.extend(cmd.iter().cloned());
    args
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_wrap_seatbelt_profile(
    home: &Path,
    cwd: &Path,
    harness: &str,
    allow_net: bool,
    expose_env: bool,
) -> String {
    fn escape_sb(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }

    let home_str = escape_sb(&home.to_string_lossy());
    let cwd_str = escape_sb(&cwd.to_string_lossy());
    let allowed_harness_paths = wrap_harness_home_paths(harness);
    let mut lines = vec!["(version 1)".to_string(), "(allow default)".to_string()];

    if !allow_net {
        lines.push("(deny network*)".to_string());
    }

    lines.push(format!("(deny file-read* (subpath \"{home_str}\"))"));
    lines.push(format!("(allow file-read* (literal \"{home_str}\"))"));
    lines.push(format!("(allow file-read* (subpath \"{cwd_str}\"))"));
    for rel in SAFE_HOME_TOOLCHAINS {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(allow file-read* (subpath \"{p}\"))"));
    }

    lines.push("(deny file-write*)".to_string());
    lines.push(format!("(allow file-write* (subpath \"{cwd_str}\"))"));
    lines.push("(allow file-write* (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"/var/folders\") (subpath \"/private/var/folders\"))".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_string());

    let at_cfg = escape_sb(&home.join(".config/agent-taint").to_string_lossy());
    lines.push(format!("(allow file-read* (subpath \"{at_cfg}\"))"));

    for rel in &allowed_harness_paths {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(allow file-read* file-write* (subpath \"{p}\"))"));
    }

    if !expose_env {
        for secret_file in find_cwd_secret_files(cwd) {
            let p = escape_sb(&secret_file.to_string_lossy());
            lines.push(format!("(deny file-read* file-write* (literal \"{p}\"))"));
        }
    }

    for rel in HIDDEN_HOME_DIRS {
        if allowed_harness_paths.contains(rel) {
            continue;
        }
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (subpath \"{p}\"))"));
    }
    for rel in HIDDEN_HOME_FILES {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (literal \"{p}\"))"));
    }

    lines.join("\n")
}

pub fn run_wrap(
    harness: &str,
    no_net: bool,
    expose_env: bool,
    allow_hosts: &[String],
    proxy_egress: bool,
    print_only: bool,
    extra_args: &[String],
) -> Result<ExitCode> {
    if no_net && (!allow_hosts.is_empty() || proxy_egress) {
        bail!("--no-net cannot be combined with --allow-host / --allow-policy-hosts / --proxy-egress");
    }
    if proxy_egress && allow_hosts.is_empty() {
        bail!("--proxy-egress requires at least one --allow-host or --allow-policy-hosts");
    }

    let raw_home = crate::state::trusted_home_dir().context("resolving trusted home directory")?;
    let home = std::fs::canonicalize(&raw_home).unwrap_or(raw_home);
    let raw_cwd = std::env::current_dir().context("reading current directory")?;
    let cwd = std::fs::canonicalize(&raw_cwd).unwrap_or(raw_cwd);
    if home.starts_with(&cwd) && cwd != home {
        bail!(
            "refusing to wrap from {}: it is an ancestor of $HOME ({})",
            cwd.display(),
            home.display()
        );
    }
    let allow_net = !no_net;

    let ebpf_allowlist = if allow_hosts.is_empty() || proxy_egress {
        None
    } else {
        let al = EgressAllowlist::resolve(allow_hosts)?;
        if !al.skipped_wildcards.is_empty() && !print_only {
            eprintln!(
                "agent-taint: eBPF per-host egress skipped wildcard host(s) (use --proxy-egress for wildcard domains): {}",
                al.skipped_wildcards.join(", ")
            );
        }
        Some(al)
    };

    let mut cmd = Vec::with_capacity(1 + extra_args.len());
    cmd.push(harness.to_string());
    cmd.extend(extra_args.iter().cloned());

    #[cfg(target_os = "macos")]
    {
        let profile = build_wrap_seatbelt_profile(&home, &cwd, harness, allow_net, expose_env);
        if print_only {
            if proxy_egress {
                println!("# Local SNI/HTTP CONNECT egress proxy (hosts: {})", allow_hosts.join(", "));
            } else if let Some(al) = &ebpf_allowlist {
                println!("{}", al.describe());
            }
            println!("sandbox-exec -p '{profile}' {}", cmd.join(" "));
            return Ok(ExitCode::SUCCESS);
        }
        if ebpf_allowlist.is_some() {
            bail!(
                "--allow-host kernel eBPF per-host egress enforcement requires Linux cgroup v2 (on macOS, pass `--proxy-egress` alongside `--allow-host`, or use `--no-net`)"
            );
        }
        let _proxy_guard = if proxy_egress {
            Some(LocalEgressProxy::start(allow_hosts.to_vec())?)
        } else {
            None
        };
        let mut command = Command::new("sandbox-exec");
        command.arg("-p").arg(&profile).args(&cmd);
        for var in WRAP_SCRUBBED_ENV_VARS {
            command.env_remove(var);
        }
        if let Some(p) = &_proxy_guard {
            let url = p.proxy_url();
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                command.env(k, &url);
            }
            command.env("NO_PROXY", "localhost,127.0.0.1,::1");
            command.env("no_proxy", "localhost,127.0.0.1,::1");
        }
        let status = command
            .status()
            .context("failed to execute macOS `sandbox-exec`")?;
        let code = status.code().unwrap_or(1) as u8;
        Ok(ExitCode::from(code))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let bwrap_args =
            build_wrap_bwrap_args(&home, &cwd, harness, allow_net, expose_env, &cmd);
        if print_only {
            if proxy_egress {
                println!("# Local SNI/HTTP CONNECT egress proxy (hosts: {})", allow_hosts.join(", "));
            } else if let Some(al) = &ebpf_allowlist {
                println!("{}", al.describe());
            }
            println!("bwrap {}", bwrap_args.join(" "));
            return Ok(ExitCode::SUCCESS);
        }

        let _proxy_guard = if proxy_egress {
            Some(LocalEgressProxy::start(allow_hosts.to_vec())?)
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        let _ebpf_guard = match &ebpf_allowlist {
            Some(al) => Some(crate::ebpf::linux::CgroupEgressGuard::install(al)?),
            None => None,
        };
        #[cfg(target_os = "linux")]
        let ebpf_procs_fd = _ebpf_guard.as_ref().map(|g| g.procs_raw_fd());

        #[cfg(not(target_os = "linux"))]
        if ebpf_allowlist.is_some() {
            bail!("--allow-host kernel eBPF per-host egress enforcement requires Linux cgroup v2 (use `--proxy-egress` on non-Linux)");
        }

        let mut bwrap_cmd = Command::new("bwrap");
        bwrap_cmd.args(&bwrap_args);
        if let Some(p) = &_proxy_guard {
            let url = p.proxy_url();
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                bwrap_cmd.env(k, &url);
            }
            bwrap_cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
            bwrap_cmd.env("no_proxy", "localhost,127.0.0.1,::1");
        }
        #[cfg(target_os = "linux")]
        if let Some(procs_fd) = ebpf_procs_fd {
            use std::os::unix::process::CommandExt;
            unsafe {
                bwrap_cmd.pre_exec(move || {
                    crate::ebpf::linux::CgroupEgressGuard::enroll_self_fd(procs_fd)
                });
            }
        }

        match bwrap_cmd.status() {
            Ok(status) => {
                let code = status.code().unwrap_or(1) as u8;
                Ok(ExitCode::from(code))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(target_os = "linux")]
                {
                    if cwd == home {
                        bail!(
                            "`bwrap` is not installed and refusing Landlock fallback with cwd == $HOME (install bubblewrap or run from a project subdirectory)"
                        );
                    }
                    use std::os::unix::process::CommandExt;
                    let home_clone = home.clone();
                    let cwd_clone = cwd.clone();
                    let mut command = Command::new(&cmd[0]);
                    command.args(&cmd[1..]);
                    for var in WRAP_SCRUBBED_ENV_VARS {
                        command.env_remove(var);
                    }
                    if let Some(p) = &_proxy_guard {
                        let url = p.proxy_url();
                        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                            command.env(k, &url);
                        }
                        command.env("NO_PROXY", "localhost,127.0.0.1,::1");
                        command.env("no_proxy", "localhost,127.0.0.1,::1");
                    }
                    unsafe {
                        command.pre_exec(move || {
                            if let Some(procs_fd) = ebpf_procs_fd {
                                crate::ebpf::linux::CgroupEgressGuard::enroll_self_fd(procs_fd)?;
                            }
                            landlock_lsm::enforce(&home_clone, &cwd_clone, allow_net)
                                .map_err(|e| std::io::Error::other(e.to_string()))
                        });
                    }
                    let status = command
                        .status()
                        .context("failed to execute wrapped harness under Linux Landlock fallback")?;
                    let code = status.code().unwrap_or(1) as u8;
                    Ok(ExitCode::from(code))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(err).context("failed to execute `bwrap`")
                }
            }
            Err(err) => Err(err).context(
                "failed to execute `bwrap` (install bubblewrap, e.g. `zypper in bubblewrap` / `apt install bubblewrap`)",
            ),
        }
    }
}

pub fn run_sandbox(
    allow_net: bool,
    allow_hosts: &[String],
    proxy_egress: bool,
    print_only: bool,
    cmd: &[String],
) -> Result<ExitCode> {
    if cmd.is_empty() {
        bail!("pass a command to run inside the sandbox, e.g. `agent-taint sandbox -- cargo test`");
    }
    if proxy_egress && allow_hosts.is_empty() {
        bail!("--proxy-egress requires at least one --allow-host or --allow-policy-hosts");
    }

    let raw_home = crate::state::trusted_home_dir().context("resolving trusted home directory")?;
    let home = std::fs::canonicalize(&raw_home).unwrap_or(raw_home);
    let raw_cwd = std::env::current_dir().context("reading current directory")?;
    let cwd = std::fs::canonicalize(&raw_cwd).unwrap_or(raw_cwd);
    if home.starts_with(&cwd) && cwd != home {
        bail!(
            "refusing to sandbox from {}: it is an ancestor of $HOME ({})",
            cwd.display(),
            home.display()
        );
    }
    if let Some(masked) = HIDDEN_HOME_DIRS
        .iter()
        .map(|rel| home.join(rel))
        .find(|dir| cwd.starts_with(dir))
    {
        bail!(
            "refusing to sandbox inside {}: it is a credential/agent-config directory the sandbox hides",
            masked.display()
        );
    }

    let ebpf_allowlist = if allow_hosts.is_empty() || proxy_egress {
        None
    } else {
        let al = EgressAllowlist::resolve(allow_hosts)?;
        if !al.skipped_wildcards.is_empty() && !print_only {
            eprintln!(
                "agent-taint: eBPF per-host egress skipped wildcard host(s) (use --proxy-egress for wildcard domains): {}",
                al.skipped_wildcards.join(", ")
            );
        }
        Some(al)
    };
    let effective_allow_net = allow_net || ebpf_allowlist.is_some() || proxy_egress;

    #[cfg(target_os = "macos")]
    {
        let profile = build_seatbelt_profile(&home, &cwd, effective_allow_net);
        if print_only {
            if proxy_egress {
                println!("# Local SNI/HTTP CONNECT egress proxy (hosts: {})", allow_hosts.join(", "));
            } else if let Some(al) = &ebpf_allowlist {
                println!("{}", al.describe());
            }
            println!("sandbox-exec -p '{profile}' {}", cmd.join(" "));
            return Ok(ExitCode::SUCCESS);
        }
        if ebpf_allowlist.is_some() {
            bail!(
                "--allow-host kernel eBPF per-host egress enforcement requires Linux cgroup v2 (on macOS, pass `--proxy-egress` alongside `--allow-host`)"
            );
        }
        let _proxy_guard = if proxy_egress {
            Some(LocalEgressProxy::start(allow_hosts.to_vec())?)
        } else {
            None
        };
        let mut command = Command::new("sandbox-exec");
        command.arg("-p").arg(&profile).args(cmd);
        for var in SCRUBBED_ENV_VARS {
            command.env_remove(var);
        }
        if let Some(p) = &_proxy_guard {
            let url = p.proxy_url();
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                command.env(k, &url);
            }
            command.env("NO_PROXY", "localhost,127.0.0.1,::1");
            command.env("no_proxy", "localhost,127.0.0.1,::1");
        }
        let status = command
            .status()
            .context("failed to execute macOS `sandbox-exec`")?;
        let code = status.code().unwrap_or(1) as u8;
        Ok(ExitCode::from(code))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let bwrap_args = build_bwrap_args(&home, &cwd, effective_allow_net, cmd);

        if print_only {
            if proxy_egress {
                println!("# Local SNI/HTTP CONNECT egress proxy (hosts: {})", allow_hosts.join(", "));
            } else if let Some(al) = &ebpf_allowlist {
                println!("{}", al.describe());
            }
            println!("bwrap {}", bwrap_args.join(" "));
            return Ok(ExitCode::SUCCESS);
        }

        let _proxy_guard = if proxy_egress {
            Some(LocalEgressProxy::start(allow_hosts.to_vec())?)
        } else {
            None
        };

        #[cfg(target_os = "linux")]
        let _ebpf_guard = match &ebpf_allowlist {
            Some(al) => Some(crate::ebpf::linux::CgroupEgressGuard::install(al)?),
            None => None,
        };
        #[cfg(target_os = "linux")]
        let ebpf_procs_fd = _ebpf_guard.as_ref().map(|g| g.procs_raw_fd());

        #[cfg(not(target_os = "linux"))]
        if ebpf_allowlist.is_some() {
            bail!("--allow-host kernel eBPF per-host egress enforcement requires Linux cgroup v2 (use `--proxy-egress` on non-Linux)");
        }

        let mut bwrap_cmd = Command::new("bwrap");
        bwrap_cmd.args(&bwrap_args);
        if let Some(p) = &_proxy_guard {
            let url = p.proxy_url();
            for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                bwrap_cmd.env(k, &url);
            }
            bwrap_cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
            bwrap_cmd.env("no_proxy", "localhost,127.0.0.1,::1");
        }
        #[cfg(target_os = "linux")]
        if let Some(procs_fd) = ebpf_procs_fd {
            use std::os::unix::process::CommandExt;
            unsafe {
                bwrap_cmd.pre_exec(move || {
                    crate::ebpf::linux::CgroupEgressGuard::enroll_self_fd(procs_fd)
                });
            }
        }

        match bwrap_cmd.status() {
            Ok(status) => {
                let code = status.code().unwrap_or(1) as u8;
                Ok(ExitCode::from(code))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(target_os = "linux")]
                {
                    if cwd == home {
                        bail!(
                            "`bwrap` is not installed and refusing Landlock fallback with cwd == $HOME (install bubblewrap or run from a project subdirectory)"
                        );
                    }
                    use std::os::unix::process::CommandExt;
                    let home_clone = home.clone();
                    let cwd_clone = cwd.clone();
                    let mut command = Command::new(&cmd[0]);
                    command.args(&cmd[1..]);
                    for var in SCRUBBED_ENV_VARS {
                        command.env_remove(var);
                    }
                    if let Some(p) = &_proxy_guard {
                        let url = p.proxy_url();
                        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                            command.env(k, &url);
                        }
                        command.env("NO_PROXY", "localhost,127.0.0.1,::1");
                        command.env("no_proxy", "localhost,127.0.0.1,::1");
                    }
                    unsafe {
                        command.pre_exec(move || {
                            if let Some(procs_fd) = ebpf_procs_fd {
                                crate::ebpf::linux::CgroupEgressGuard::enroll_self_fd(procs_fd)?;
                            }
                            landlock_lsm::enforce(&home_clone, &cwd_clone, effective_allow_net)
                                .map_err(|e| std::io::Error::other(e.to_string()))
                        });
                    }
                    let status = command
                        .status()
                        .context("failed to execute command under Linux Landlock fallback")?;
                    let code = status.code().unwrap_or(1) as u8;
                    Ok(ExitCode::from(code))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(err).context("failed to execute `bwrap`")
                }
            }
            Err(err) => Err(err).context(
                "failed to execute `bwrap` (install bubblewrap, e.g. `zypper in bubblewrap` / `apt install bubblewrap`)",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_args_unshare_net_and_scrub_secret_env_by_default() {
        let home = Path::new("/nonexistent-home-for-test");
        let cwd = Path::new("/work/project");
        let cmd = vec!["cargo".into(), "test".into()];

        let args = build_bwrap_args(home, cwd, false, &cmd);
        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"VAULT_TOKEN".to_string()));
        assert!(args.contains(&"BW_SESSION".to_string()));
        assert!(args.contains(&"BWS_ACCESS_TOKEN".to_string()));
        assert!(args.contains(&"GITHUB_TOKEN".to_string()));
        assert_eq!(&args[args.len() - 3..], &["--", "cargo", "test"]);

        let net_args = build_bwrap_args(home, cwd, true, &cmd);
        assert!(!net_args.contains(&"--unshare-net".to_string()));
    }

    #[test]
    fn workspace_bind_never_comes_after_the_credential_masks() {
        let dir = std::env::temp_dir().join(format!("agent-taint-sbx-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".ssh")).unwrap();
        std::fs::write(dir.join(".netrc"), "x").unwrap();

        // Workspace = home: the masks must still be the last mounts over those paths.
        let args = build_bwrap_args(&dir, &dir, false, &["true".to_string()]);
        let home_str = dir.to_string_lossy().to_string();
        let ssh = dir.join(".ssh").to_string_lossy().to_string();
        let netrc = dir.join(".netrc").to_string_lossy().to_string();
        let last_home_bind = args
            .windows(3)
            .rposition(|w| w[0] == "--bind" && w[1] == home_str && w[2] == home_str)
            .expect("workspace bind");
        let ssh_mask = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == ssh)
            .expect(".ssh mask");
        let netrc_mask = args
            .windows(3)
            .position(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == netrc)
            .expect(".netrc mask");
        assert!(last_home_bind < ssh_mask && last_home_bind < netrc_mask);

        let profile = build_seatbelt_profile(&dir, &dir, false);
        let allow = profile.find("(allow file-write* (subpath").unwrap();
        let deny = profile.rfind(&format!("(subpath \"{ssh}\")")).unwrap();
        assert!(allow < deny, "credential denies must follow the workspace write allow");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn seatbelt_profile_denies_network_and_credentials_by_default() {
        let home = Path::new("/Users/alice");
        let cwd = Path::new("/Users/alice/work/app");

        let profile = build_seatbelt_profile(home, cwd, false);
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny file-read* file-write* (subpath \"/Users/alice/.ssh\"))"));
        assert!(profile.contains("(deny file-read* file-write* (subpath \"/Users/alice/.cursor\"))"));
        assert!(profile.contains("(deny file-read* file-write* (literal \"/Users/alice/.vault-token\"))"));
        assert!(profile.contains("(allow file-write* (subpath \"/Users/alice/work/app\"))"));

        let net_profile = build_seatbelt_profile(home, cwd, true);
        assert!(!net_profile.contains("(deny network*)"));
    }

    #[test]
    fn sandbox_masks_repo_dotenv_files_and_isolates_home() {
        let dir = std::env::temp_dir().join(format!("agent-taint-sbx-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let project = dir.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join(".env"), "SECRET=1").unwrap();
        std::fs::write(project.join(".env.local"), "SECRET=2").unwrap();
        std::fs::write(project.join(".env.example"), "SECRET=placeholder").unwrap();

        let args = build_bwrap_args(&dir, &project, false, &["cargo".into(), "test".into()]);
        let home_str = dir.to_string_lossy().to_string();
        let env_file = project.join(".env").to_string_lossy().to_string();
        let env_local = project.join(".env.local").to_string_lossy().to_string();
        let env_example = project.join(".env.example").to_string_lossy().to_string();

        // $HOME is isolated as tmpfs rather than --ro-bind
        assert!(args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == home_str));
        assert!(args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == env_file));
        assert!(args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == env_local));
        assert!(!args.iter().any(|a| a == &env_example));

        let profile = build_seatbelt_profile(&dir, &project, false);
        assert!(profile.contains(&format!("(deny file-read* (subpath \"{home_str}\"))")));
        assert!(profile.contains(&format!("(deny file-read* file-write* (literal \"{env_file}\"))")));
        assert!(profile.contains(&format!("(deny file-read* file-write* (literal \"{env_local}\"))")));
        assert!(!profile.contains(&env_example));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrap_jail_exposes_only_target_harness_config_and_hides_credentials() {
        let dir = std::env::temp_dir().join(format!("agent-taint-wrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let project = dir.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(dir.join(".claude")).unwrap();
        std::fs::create_dir_all(dir.join(".ssh")).unwrap();
        std::fs::create_dir_all(dir.join(".aws")).unwrap();
        std::fs::write(project.join(".env"), "DB_PASS=123").unwrap();

        let args = build_wrap_bwrap_args(
            &dir,
            &project,
            "claude",
            true,
            false,
            &["claude".into(), "--continue".into()],
        );
        let claude_dir = dir.join(".claude").to_string_lossy().to_string();
        let ssh_dir = dir.join(".ssh").to_string_lossy().to_string();
        let env_file = project.join(".env").to_string_lossy().to_string();

        // Network allowed by default in wrap mode, claude dir bound RW, .ssh masked, .env masked
        assert!(!args.contains(&"--unshare-net".to_string()));
        assert!(args.windows(3).any(|w| w[0] == "--bind" && w[1] == claude_dir && w[2] == claude_dir));
        assert!(args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == ssh_dir));
        assert!(args.windows(3).any(|w| w[0] == "--ro-bind" && w[1] == "/dev/null" && w[2] == env_file));
        assert!(args.contains(&"AWS_SECRET_ACCESS_KEY".to_string()));
        assert!(!args.contains(&"ANTHROPIC_API_KEY".to_string()));

        // Seatbelt profile allows .claude while denying .ssh and .aws
        let sb = build_wrap_seatbelt_profile(&dir, &project, "claude", false, false);
        assert!(sb.contains("(deny network*)"));
        assert!(sb.contains(&format!("(allow file-read* file-write* (subpath \"{claude_dir}\"))")));
        assert!(sb.contains(&format!("(deny file-read* file-write* (subpath \"{ssh_dir}\"))")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
