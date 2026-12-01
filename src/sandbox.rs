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

pub fn run_sandbox(allow_net: bool, print_only: bool, cmd: &[String]) -> Result<ExitCode> {
    if cmd.is_empty() {
        bail!("pass a command to run inside the sandbox, e.g. `agent-taint sandbox -- cargo test`");
    }

    let home = PathBuf::from(std::env::var("HOME").context("HOME is not set")?);
    let cwd = std::env::current_dir().context("reading current directory")?;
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
}
