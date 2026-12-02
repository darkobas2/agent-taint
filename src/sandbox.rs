use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Context, Result, bail};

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
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "CARGO_REGISTRY_TOKEN",
    "BW_SESSION",
    "BWS_ACCESS_TOKEN",
    "VAULT_TOKEN",
    "OP_SERVICE_ACCOUNT_TOKEN",
];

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
    for sys_dir in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt"] {
        if Path::new(sys_dir).exists() {
            args.push("--ro-bind".into());
            args.push(sys_dir.into());
            args.push(sys_dir.into());
        }
    }

    // Read-only home by default, then mask all credential directories & files
    let home_str = home.to_string_lossy().to_string();
    args.push("--ro-bind".into());
    args.push(home_str.clone());
    args.push(home_str);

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

    // Read-write bind of current working directory (workspace)
    let cwd_str = cwd.to_string_lossy().to_string();
    args.push("--bind".into());
    args.push(cwd_str.clone());
    args.push(cwd_str.clone());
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
/// `allow_net` is true), denies read/write to credential & agent hook directories/files, and
/// restricts writes to `cwd` and temp directories.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_seatbelt_profile(home: &Path, cwd: &Path, allow_net: bool) -> String {
    fn escape_sb(s: &str) -> String {
        s.replace('\\', "\\\\").replace('"', "\\\"")
    }

    let cwd_str = escape_sb(&cwd.to_string_lossy());
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
    ];

    if !allow_net {
        lines.push("(deny network*)".to_string());
    }

    // Deny reads and writes to sensitive credential and agent-config directories/files
    for rel in HIDDEN_HOME_DIRS {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (subpath \"{p}\"))"));
    }
    for rel in HIDDEN_HOME_FILES {
        let p = escape_sb(&home.join(rel).to_string_lossy());
        lines.push(format!("(deny file-read* file-write* (literal \"{p}\"))"));
    }

    // Restrict file writes outside workspace + temp directories
    lines.push("(deny file-write*)".to_string());
    lines.push(format!("(allow file-write* (subpath \"{cwd_str}\"))"));
    lines.push("(allow file-write* (subpath \"/tmp\") (subpath \"/private/tmp\") (subpath \"/var/folders\") (subpath \"/private/var/folders\"))".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_string());

    lines.join("\n")
}

pub fn run_sandbox(allow_net: bool, print_only: bool, cmd: &[String]) -> Result<ExitCode> {
    if cmd.is_empty() {
        bail!("pass a command to run inside the sandbox, e.g. `agent-taint sandbox -- cargo test`");
    }

    let home = PathBuf::from(std::env::var("HOME").context("HOME is not set")?);
    let cwd = std::env::current_dir().context("reading current directory")?;

    #[cfg(target_os = "macos")]
    {
        let profile = build_seatbelt_profile(&home, &cwd, allow_net);
        if print_only {
            println!("sandbox-exec -p '{profile}' {}", cmd.join(" "));
            return Ok(ExitCode::SUCCESS);
        }
        let mut command = Command::new("sandbox-exec");
        command.arg("-p").arg(&profile).args(cmd);
        for var in SCRUBBED_ENV_VARS {
            command.env_remove(var);
        }
        let status = command
            .status()
            .context("failed to execute macOS `sandbox-exec`")?;
        let code = status.code().unwrap_or(1) as u8;
        return Ok(ExitCode::from(code));
    }

    #[cfg(not(target_os = "macos"))]
    {
        let bwrap_args = build_bwrap_args(&home, &cwd, allow_net, cmd);

        if print_only {
            println!("bwrap {}", bwrap_args.join(" "));
            return Ok(ExitCode::SUCCESS);
        }

        let status = Command::new("bwrap")
            .args(&bwrap_args)
            .status()
            .context("failed to execute `bwrap` (install bubblewrap, e.g. `zypper in bubblewrap` / `apt install bubblewrap`)")?;

        let code = status.code().unwrap_or(1) as u8;
        Ok(ExitCode::from(code))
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
}
