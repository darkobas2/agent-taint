//! Linux unprivileged runtime syscall & network supervisor (`seccomp_unotify` + `LocalEgressProxy`).

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};

use crate::policy::{Policy, PolicyMode};

pub struct SuperviseOptions<'a> {
    pub state_dir: &'a Path,
    pub policy: &'a Policy,
    pub cwd: &'a Path,
    pub session_id: Option<&'a str>,
    pub extra_allow_hosts: &'a [String],
    pub path_grants: &'a [crate::grants::PathGrant],
    pub session_grants: &'a [crate::state::ApprovedGrant],
    pub untainted_session: bool,
    pub allow_gpg_signing: bool,
    pub allow_all_net: bool,
    pub audit_only: bool,
    pub cmd: &'a [String],
}

pub fn is_supported() -> bool {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux::probe_seccomp_unotify()
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        false
    }
}

pub fn run_supervise(opts: SuperviseOptions<'_>) -> Result<ExitCode> {
    if opts.cmd.is_empty() {
        bail!("no command specified (usage: `agent-taint supervise -- <command> [args...]`)");
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux::run_supervise_linux(opts)
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = opts;
        bail!("`agent-taint supervise` requires Linux x86_64 or aarch64 with `seccomp_unotify` (Linux >= 5.5)")
    }
}

/// GnuPG client binaries that may use `~/.gnupg` and the agent socket for signing in an
/// untainted session. `gpg-connect-agent` is deliberately absent: it speaks raw agent commands.
const GPG_CLIENT_EXES: &[&str] = &["gpg", "gpg2", "gpgsm"];

fn is_gpg_client_exe(base: Option<&str>) -> bool {
    base.is_some_and(|b| GPG_CLIENT_EXES.contains(&b))
}

fn gpg_signing_argv_allowed(argv: &[String]) -> bool {
    const SAFE_LONG: &[&str] = &[
        "sign",
        "detach-sign",
        "clearsign",
        "clear-sign",
        "verify",
        "list-keys",
        "list-public-keys",
        "list-secret-keys",
        "list-signatures",
        "list-sigs",
        "check-signatures",
        "check-sigs",
        "fingerprint",
        "list-config",
        "version",
    ];
    const BAD_LONG_PREFIXES: &[&str] = &[
        "dec", "export", "edit", "gen", "full-gen", "quick-", "passwd", "change-passphrase",
        "delete", "card", "import", "recv", "fetch", "refresh", "send", "symmetric", "encrypt",
        "store", "options", "homedir", "exec", "agent-program", "command-file", "pinentry",
        "override-session-key", "show-session-key", "try-secret-key", "multifile",
    ];
    // Short options that take a value; letters after them in a bundle are that value.
    const SHORT_WITH_VALUE: &[char] = &['u', 'r', 'R', 'o', 'z', 'f'];
    let mut has_safe_cmd = false;
    for arg in argv.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or(long).to_ascii_lowercase();
            if BAD_LONG_PREFIXES.iter().any(|p| name.starts_with(p)) {
                return false;
            }
            if SAFE_LONG.contains(&name.as_str()) {
                has_safe_cmd = true;
            }
        } else if let Some(shorts) = arg.strip_prefix('-') {
            for c in shorts.chars() {
                match c {
                    's' | 'b' | 'k' | 'K' => has_safe_cmd = true,
                    'a' | 'v' | 'q' | 'n' => {}
                    c if SHORT_WITH_VALUE.contains(&c) => break,
                    _ => return false,
                }
            }
        }
    }
    has_safe_cmd
}

/// `~/.gnupg` paths a signing `gpg` client may open. Secret key material is held by the
/// (unsupervised) agent and is never opened directly; config files stay read-only because
/// `gpg.conf`/`gpg-agent.conf` can name programs to execute.
fn gpg_home_path_allowed(path: &str, write_intent: bool) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some(idx) = lower.find("/.gnupg") else {
        return false;
    };
    let rest = &lower[idx + "/.gnupg".len()..];
    if !(rest.is_empty() || rest.starts_with('/')) || rest.contains("/..") {
        return false;
    }
    if rest.contains("private-keys") || rest.contains("secring") || rest.contains("openpgp-revocs")
    {
        return false;
    }
    if write_intent
        && (rest.ends_with(".conf") || rest.ends_with("sshcontrol") || rest.ends_with("trustlist.txt"))
    {
        return false;
    }
    true
}

fn gpg_env_allowed(environ: &[u8]) -> bool {
    environ.split(|&b| b == 0).all(|kv| {
        let key = kv.split(|&b| b == b'=').next().unwrap_or(kv);
        let key = String::from_utf8_lossy(key).to_ascii_uppercase();
        // LD_LIBRARY_PATH is common in dev setups (conda, CUDA, nix); a library it pulls in
        // from a non-system dir still shows up in /proc/<pid>/maps and is refused there.
        !((key.starts_with("LD_") && key != "LD_LIBRARY_PATH")
            || matches!(key.as_str(), "GNUPGHOME" | "GPG_AGENT_INFO" | "GCONV_PATH" | "MALLOC_CONF"))
    })
}

const SYSTEM_LIB_DIRS: &[&str] = &[
    "/usr/",
    "/lib/",
    "/lib64/",
    "/bin/",
    "/sbin/",
    "/opt/",
    "/snap/",
    "/nix/store/",
    "/gnu/store/",
    "/run/current-system/",
    "/home/linuxbrew/.linuxbrew/",
];

fn gpg_maps_allowed(maps: &str) -> bool {
    maps.lines().all(|line| {
        let path = line.split_whitespace().nth(5).unwrap_or("");
        // glibc keeps the root-owned loader cache mapped for the life of the process.
        !path.starts_with('/')
            || path == "/etc/ld.so.cache"
            || (SYSTEM_LIB_DIRS.iter().any(|d| path.starts_with(d)) && !path.contains("/../"))
    })
}

fn is_gpg_signing_socket(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(name, "s.gpg-agent" | "s.keyboxd") && lower.contains("gnupg")
}

fn is_container_runtime_socket(why: &str) -> bool {
    why == "container runtime socket"
}

fn is_ssh_agent_socket_reason(why: &str) -> bool {
    matches!(
        why,
        "SSH agent socket ($SSH_AUTH_SOCK)" | "credential agent socket"
    )
}

fn is_user_dbus_session_socket(path: &str, euid: u32) -> bool {
    if path.starts_with('@') {
        return false;
    }
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains("..") {
        return false;
    }
    let expected_run = format!("/run/user/{euid}/bus");
    let expected_var_run = format!("/var/run/user/{euid}/bus");
    trimmed == expected_run || trimmed == expected_var_run
}

fn is_trusted_system_ca_env_path(val: &str) -> bool {
    if val.is_empty() || val.contains("..") {
        return false;
    }
    [
        "/etc/ssl/",
        "/etc/pki/",
        "/usr/share/ca-certificates/",
        "/usr/share/pki/",
        "/var/lib/ca-certificates/",
        "/nix/store/",
    ]
    .iter()
    .any(|pfx| val.starts_with(pfx))
}

fn gh_keyring_env_allowed(
    environ: &[u8],
    expected_proxy_url: Option<&str>,
    untainted: bool,
) -> bool {
    if !trusted_cli_env_allowed(environ) {
        return false;
    }
    for kv in environ.split(|&b| b == 0) {
        if kv.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match kv.iter().position(|&b| b == b'=') {
            Some(eq) => (&kv[..eq], &kv[eq + 1..]),
            None => (kv, &[][..]),
        };
        let key = String::from_utf8_lossy(raw_k).to_ascii_uppercase();
        let val = String::from_utf8_lossy(raw_v);
        match key.as_str() {
            "GH_CONFIG_DIR" | "GLAB_CONFIG_DIR" | "GH_BROWSER" | "GODEBUG" => return false,
            "GH_PAGER" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() && trimmed != "cat" && trimmed != "/bin/cat" && trimmed != "/usr/bin/cat" {
                    return false;
                }
            }
            "GH_FORCE_TTY" => {
                let trimmed = val.trim().to_ascii_lowercase();
                if !trimmed.is_empty() && !matches!(trimmed.as_str(), "0" | "false" | "no") {
                    return false;
                }
            }
            "SSL_CERT_FILE" | "SSL_CERT_DIR" => {
                if !val.is_empty() && !is_trusted_system_ca_env_path(&val) {
                    return false;
                }
            }
            "GH_HOST" | "GITLAB_HOST" | "GH_ENTERPRISE_TOKEN" | "GITHUB_ENTERPRISE_TOKEN"
                if !untainted =>
            {
                return false;
            }
            "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" if !untainted => {
                if !val.is_empty() && Some(val.as_ref()) != expected_proxy_url {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn is_github_default_host(h: &str) -> bool {
    let clean = h.trim().trim_end_matches('.').to_ascii_lowercase();
    matches!(clean.as_str(), "github.com" | "api.github.com")
}

fn gh_keyring_argv_allowed(
    trusted_cli: Option<&str>,
    argv: &[String],
    untainted: bool,
    policy: &Policy,
) -> bool {
    if !matches!(trusted_cli, Some("gh" | "glab")) || argv.len() < 2 {
        return false;
    }
    for a in &argv[1..] {
        let lower = a.to_ascii_lowercase();
        if lower == "--show-token"
            || lower.starts_with("--show-token=")
            || lower == "-w"
            || lower == "--web"
            || lower.starts_with("--web=")
        {
            return false;
        }
    }

    let check_host_arg = |h: &str| -> bool {
        untainted || is_github_default_host(h) || crate::policy::host_is_allowed(h.trim(), policy)
    };

    let mut i = 1usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            return false;
        }
        if matches!(a, "--version" | "-v" | "--help") && i + 1 == argv.len() {
            return true;
        }
        if matches!(a, "-R" | "--repo") {
            i += 2;
            continue;
        }
        if a.starts_with("-R") || a.starts_with("--repo=") {
            i += 1;
            continue;
        }
        if a == "--hostname" {
            let Some(h) = argv.get(i + 1) else {
                return false;
            };
            if !check_host_arg(h) {
                return false;
            }
            i += 2;
            continue;
        }
        if let Some(h) = a.strip_prefix("--hostname=") {
            if !check_host_arg(h) {
                return false;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return false;
        }
        break;
    }

    let Some(sub) = argv.get(i).map(|s| s.to_ascii_lowercase()) else {
        return false;
    };
    if sub == "version" || sub == "help" {
        return true;
    }
    if matches!(
        sub.as_str(),
        "extension"
            | "extensions"
            | "ext"
            | "alias"
            | "config"
            | "browse"
            | "codespace"
            | "cs"
            | "ssh-key"
            | "gpg-key"
            | "secret"
    ) {
        return false;
    }

    // Check any trailing `--hostname` flags after the subcommand as well.
    let mut k = i + 1;
    while k < argv.len() {
        let tok = argv[k].as_str();
        if tok == "--hostname" || (sub == "auth" && tok == "-h") {
            let Some(h) = argv.get(k + 1) else {
                return false;
            };
            if !check_host_arg(h) {
                return false;
            }
            k += 2;
            continue;
        }
        if let Some(h) = tok.strip_prefix("--hostname=") {
            if !check_host_arg(h) {
                return false;
            }
        }
        k += 1;
    }

    if sub == "auth" {
        let mut saw_status = false;
        let mut j = i + 1;
        while j < argv.len() {
            let tok = argv[j].as_str();
            let lower = tok.to_ascii_lowercase();
            if tok.starts_with('-') && !tok.starts_with("--") && tok[1..].contains('t') {
                return false;
            }
            if matches!(lower.as_str(), "-h" | "--hostname") {
                j += 2;
                continue;
            }
            if lower.starts_with("--hostname=") {
                j += 1;
                continue;
            }
            if tok.starts_with('-') {
                j += 1;
                continue;
            }
            if !saw_status {
                if lower != "status" {
                    return false;
                }
                saw_status = true;
            } else {
                return false;
            }
            j += 1;
        }
        return saw_status;
    }

    // PreToolUse (or user confirmation) already governs which `gh` mutations may execute;
    // once allowed to run, `gh` must be able to read its keyring token so approved PR reviews,
    // comments, GraphQL queries, and API calls never fail with HTTP 401.
    matches!(
        sub.as_str(),
        "pr" | "mr"
            | "issue"
            | "run"
            | "ci"
            | "workflow"
            | "release"
            | "repo"
            | "api"
            | "search"
            | "status"
            | "gist"
            | "label"
            | "project"
            | "ruleset"
            | "variable"
            | "cache"
            | "attestation"
            | "org"
    )
}

fn docker_readonly_argv_allowed(argv: &[String], untainted: bool) -> bool {
    if argv.len() < 2 {
        return false;
    }
    let mut i = 1usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            return false;
        }
        if matches!(a, "-D" | "--debug" | "-v" | "--version") {
            if matches!(a, "-v" | "--version") && i + 1 == argv.len() {
                return true;
            }
            i += 1;
            continue;
        }
        if matches!(a, "-l" | "--log-level" | "-c" | "--context" | "--config") {
            i += 2;
            continue;
        }
        if a.starts_with("--log-level=")
            || a.starts_with("--context=")
            || a.starts_with("--config=")
        {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return false;
        }
        break;
    }
    let Some(sub) = argv.get(i).map(|s| s.to_ascii_lowercase()) else {
        return false;
    };
    match sub.as_str() {
        "ps" | "images" | "logs" | "stats" | "top" | "port" | "version" | "info" | "history" => {
            true
        }
        "inspect" => untainted,
        "container" => argv.get(i + 1).is_some_and(|s| {
            let s2 = s.to_ascii_lowercase();
            matches!(
                s2.as_str(),
                "ls" | "list" | "ps" | "logs" | "stats" | "top" | "port"
            ) || (untainted && s2 == "inspect")
        }),
        "image" => argv.get(i + 1).is_some_and(|s| {
            let s2 = s.to_ascii_lowercase();
            matches!(s2.as_str(), "ls" | "list" | "history") || (untainted && s2 == "inspect")
        }),
        "network" | "volume" => argv.get(i + 1).is_some_and(|s| {
            let s2 = s.to_ascii_lowercase();
            matches!(s2.as_str(), "ls" | "list") || (untainted && s2 == "inspect")
        }),
        "compose" => argv.get(i + 1).is_some_and(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "ps" | "logs" | "ls" | "version"
            )
        }),
        _ => false,
    }
}

fn ssh_option_str_forbidden(lower: &str, untainted: bool) -> bool {
    if lower.contains("proxycommand")
        || lower.contains("localcommand")
        || lower.contains("knownhostscommand")
    {
        return true;
    }
    !untainted
        && (lower.contains("forwardagent")
            || lower.contains("pkcs11provider")
            || lower.contains("securitykeyprovider")
            || lower.contains("remoteforward")
            || lower.contains("dynamicforward"))
}

fn ssh_client_argv_safe(argv: &[String], untainted: bool) -> bool {
    const SSH_OPTS_WITH_ARG: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'P', 'p', 'Q',
        'R', 'S', 'W', 'w',
    ];
    let mut i = 1usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            break;
        }
        let lower = a.to_ascii_lowercase();
        if ssh_option_str_forbidden(&lower, untainted) {
            return false;
        }
        if let Some(shorts) = a.strip_prefix('-').filter(|s| !s.starts_with('-')) {
            let mut skip_next_for: Option<char> = None;
            for (ci, ch) in shorts.char_indices() {
                // Custom config file `-F` could hide `ProxyCommand` or `ForwardAgent`.
                if ch == 'F' {
                    return false;
                }
                if !untainted && matches!(ch, 'A' | 'I' | 'R' | 'D' | 'w') {
                    return false;
                }
                if SSH_OPTS_WITH_ARG.contains(&ch) {
                    if ci + ch.len_utf8() == shorts.len() {
                        skip_next_for = Some(ch);
                    }
                    break;
                }
            }
            if let Some(opt_ch) = skip_next_for {
                if opt_ch == 'o'
                    && let Some(opt_val) = argv.get(i + 1)
                    && ssh_option_str_forbidden(&opt_val.to_ascii_lowercase(), untainted)
                {
                    return false;
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    true
}

fn ps_argv_safe_no_environ_dump(argv: &[String]) -> bool {
    let mut i = 1usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        let lower = a.to_ascii_lowercase();
        if matches!(lower.as_str(), "-o" | "-f" | "--format" | "o")
            && let Some(fmt) = argv.get(i + 1)
        {
            let fl = fmt.to_ascii_lowercase();
            if fl
                .split([',', ' '])
                .any(|col| matches!(col.trim(), "env" | "environ" | "environment"))
            {
                return false;
            }
        }
        if let Some(fmt) = lower
            .strip_prefix("--format=")
            .or_else(|| lower.strip_prefix("-o"))
            && !fmt.is_empty()
            && fmt
                .split([',', ' '])
                .any(|col| matches!(col.trim(), "env" | "environ" | "environment"))
        {
            return false;
        }
        if lower == "-e" {
            // POSIX `-e` means "select all processes" (safe); BSD `e` (without `-`, e.g. `ps e` or `ps auxe`)
            // appends process environment variables to command output.
            i += 1;
            continue;
        }
        if !a.starts_with('-')
            && a.bytes().all(|b| b.is_ascii_alphabetic())
            && a.contains('e')
        {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn tsh_argv_safe_kube_or_readonly(argv: &[String]) -> bool {
    let mut pos = Vec::new();
    let mut skip_next = false;
    for a in argv.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            a.as_str(),
            "--proxy" | "-p" | "--user" | "--cluster" | "-c" | "--format" | "-f" | "--auth"
        ) {
            skip_next = true;
            continue;
        }
        if a.starts_with('-') {
            continue;
        }
        pos.push(a.to_ascii_lowercase());
        if pos.len() >= 2 {
            break;
        }
    }
    match pos.as_slice() {
        [c1, c2, ..] if c1 == "kube" && matches!(c2.as_str(), "credentials" | "ls" | "sessions") => {
            true
        }
        [c1, ..] if matches!(c1.as_str(), "status" | "clusters" | "ls" | "version") => true,
        _ => false,
    }
}

fn trusted_cli_env_allowed(environ: &[u8]) -> bool {
    environ.split(|&b| b == 0).all(|kv| {
        let key = kv.split(|&b| b == b'=').next().unwrap_or(kv);
        let key = String::from_utf8_lossy(key).to_ascii_uppercase();
        !((key.starts_with("LD_") && key != "LD_LIBRARY_PATH")
            || matches!(
                key.as_str(),
                "GCONV_PATH"
                    | "MALLOC_CONF"
                    | "SSH_ASKPASS"
                    | "SSH_ASKPASS_REQUIRE"
                    | "GIT_SSH_COMMAND"
                    | "GIT_SSH"
                    | "DOCKER_HOST"
            ))
    })
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux {
    use super::*;
    use std::collections::{BTreeSet, HashMap, HashSet};
    use std::ffi::CString;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{
        IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket,
    };
    use std::os::fd::RawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::Duration;

    use anyhow::Context;

    use crate::audit::record_block;
    use crate::ebpf::{EgressAllowlist, is_disallowed_resolved_hostname_ip, parse_resolv_conf};
    use crate::policy::{
        evaluate_runtime_exec_argv_for_session, host_is_allowed, matches_credential_path,
        matches_persistence_write_path_with_cwd,
    };
    use crate::proxy::{self, LocalEgressProxy};
    use crate::state::load_session;

    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;

    const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

    pub(super) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    pub(super) const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
    pub(super) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    pub(super) const SYS_FCHMODAT2: libc::c_long = 452;

    const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;
    const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;

    #[cfg(target_arch = "x86_64")]
    pub(super) const CURRENT_AUDIT_ARCH: u32 = 62 | 0x8000_0000 | 0x4000_0000;
    #[cfg(target_arch = "aarch64")]
    pub(super) const CURRENT_AUDIT_ARCH: u32 = 183 | 0x8000_0000 | 0x4000_0000;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    pub(super) struct SockFilter {
        pub(super) code: u16,
        pub(super) jt: u8,
        pub(super) jf: u8,
        pub(super) k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct SeccompData {
        nr: i32,
        arch: u32,
        instruction_pointer: u64,
        args: [u64; 6],
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct SeccompNotif {
        id: u64,
        pid: u32,
        flags: u32,
        data: SeccompData,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct SeccompNotifResp {
        id: u64,
        val: i64,
        error: i32,
        flags: u32,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct SeccompNotifAddfd {
        id: u64,
        flags: u32,
        srcfd: u32,
        newfd: u32,
        newfd_flags: u32,
    }

    const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> libc::c_ulong {
        (((dir) << 30)
            | ((ty as u32) << 8)
            | (nr as u32)
            | ((size as u32) << 16)) as libc::c_ulong
    }

    const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong =
        ioc(3, b'!', 0, std::mem::size_of::<SeccompNotif>());
    const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong =
        ioc(3, b'!', 1, std::mem::size_of::<SeccompNotifResp>());
    const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong =
        ioc(1, b'!', 2, std::mem::size_of::<u64>());
    const SECCOMP_IOCTL_NOTIF_ADDFD: libc::c_ulong =
        ioc(1, b'!', 3, std::mem::size_of::<SeccompNotifAddfd>());

    pub(super) const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JA: u16 = 0x05;
    pub(super) const BPF_JMP_JEQ_K: u16 = 0x15;
    pub(super) const BPF_RET_K: u16 = 0x06;

    pub fn probe_seccomp_unotify() -> bool {
        let mut action: u32 = SECCOMP_RET_USER_NOTIF;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_GET_ACTION_AVAIL as libc::c_ulong,
                0 as libc::c_ulong,
                &mut action as *mut u32 as libc::c_ulong,
            )
        };
        rc == 0
    }

    pub(super) fn build_seccomp_filter() -> Vec<SockFilter> {
        let mut insns: Vec<SockFilter> = Vec::with_capacity(48);

        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        });
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: CURRENT_AUDIT_ARCH,
        });
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        });

        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });

        // In-kernel ENOSYS deny list: block `io_uring` so supervised processes cannot submit
        // async file/exec/socket ops that bypass seccomp_unotify filtering.
        let enosys_syscalls: [u32; 3] = [
            libc::SYS_io_uring_setup as u32,
            libc::SYS_io_uring_enter as u32,
            libc::SYS_io_uring_register as u32,
        ];

        // In-kernel EPERM deny list: block cross-process memory inspection/injection.
        let eperm_syscalls: [u32; 3] = [
            libc::SYS_ptrace as u32,
            libc::SYS_process_vm_readv as u32,
            libc::SYS_process_vm_writev as u32,
        ];

        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut direct_notif_syscalls: Vec<u32> = vec![
            libc::SYS_openat as u32,
            libc::SYS_openat2 as u32,
            libc::SYS_unlinkat as u32,
            libc::SYS_renameat2 as u32,
            libc::SYS_symlinkat as u32,
            libc::SYS_linkat as u32,
            libc::SYS_truncate as u32,
            libc::SYS_fchmodat as u32,
            SYS_FCHMODAT2 as u32,
            libc::SYS_execve as u32,
            libc::SYS_execveat as u32,
            libc::SYS_connect as u32,
            libc::SYS_sendmsg as u32,
            libc::SYS_sendmmsg as u32,
        ];
        #[cfg(target_arch = "x86_64")]
        {
            direct_notif_syscalls.push(libc::SYS_open as u32);
            direct_notif_syscalls.push(libc::SYS_creat as u32);
            direct_notif_syscalls.push(libc::SYS_unlink as u32);
            direct_notif_syscalls.push(libc::SYS_rename as u32);
            direct_notif_syscalls.push(libc::SYS_renameat as u32);
            direct_notif_syscalls.push(libc::SYS_symlink as u32);
            direct_notif_syscalls.push(libc::SYS_link as u32);
            direct_notif_syscalls.push(libc::SYS_chmod as u32);
        }

        // Layout after the three JEQ groups (starting at `tail_base`):
        //   [+0] JEQ SYS_sendto -> jt=1 ([+2]), jf=0 ([+1])
        //   [+1] RET ALLOW
        //   [+2] LD args[4] lo (offset 48)
        //   [+3] JEQ 0 -> jt=0, jf=3 ([+7] RET USER_NOTIF)
        //   [+4] LD args[4] hi (offset 52)
        //   [+5] JEQ 0 -> jt=0, jf=1 ([+7] RET USER_NOTIF)
        //   [+6] RET ALLOW
        //   [+7] RET USER_NOTIF
        //   [+8] RET ERRNO | ENOSYS
        //   [+9] RET ERRNO | EPERM
        let tail_base =
            insns.len() + enosys_syscalls.len() + eperm_syscalls.len() + direct_notif_syscalls.len();
        let ret_notif_idx = tail_base + 7;
        let ret_enosys_idx = tail_base + 8;
        let ret_eperm_idx = tail_base + 9;

        for &sys_nr in &enosys_syscalls {
            let cur_idx = insns.len();
            let jt = (ret_enosys_idx - cur_idx - 1) as u8;
            insns.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: sys_nr,
            });
        }
        for &sys_nr in &eperm_syscalls {
            let cur_idx = insns.len();
            let jt = (ret_eperm_idx - cur_idx - 1) as u8;
            insns.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: sys_nr,
            });
        }
        for &sys_nr in &direct_notif_syscalls {
            let cur_idx = insns.len();
            let jt = (ret_notif_idx - cur_idx - 1) as u8;
            insns.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt,
                jf: 0,
                k: sys_nr,
            });
        }

        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: libc::SYS_sendto as u32,
        });
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 48,
        });
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: 0,
        });
        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 52,
        });
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: 0,
        });
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
        });
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | (libc::ENOSYS as u32),
        });
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        });

        let _ = BPF_JMP_JA;
        insns
    }

    #[derive(Debug, Clone, Copy)]
    struct Ipv4Cidr {
        net: u32,
        mask: u32,
    }

    impl Ipv4Cidr {
        fn parse(s: &str) -> Option<Self> {
            let (ip_s, pfx_s) = s.split_once('/')?;
            let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
            let pfx: u8 = pfx_s.trim().parse().ok()?;
            if pfx > 32 {
                return None;
            }
            let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
            Some(Self {
                net: u32::from(ip) & mask,
                mask,
            })
        }

        fn contains(&self, ip: Ipv4Addr) -> bool {
            (u32::from(ip) & self.mask) == self.net
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct Ipv6Cidr {
        net: u128,
        mask: u128,
    }

    impl Ipv6Cidr {
        fn parse(s: &str) -> Option<Self> {
            let (ip_s, pfx_s) = s.split_once('/')?;
            let ip: Ipv6Addr = ip_s.trim().trim_matches(['[', ']']).parse().ok()?;
            let pfx: u8 = pfx_s.trim().parse().ok()?;
            if pfx > 128 {
                return None;
            }
            let mask = if pfx == 0 { 0 } else { !0u128 << (128 - pfx) };
            Some(Self {
                net: u128::from(ip) & mask,
                mask,
            })
        }

        fn contains(&self, ip: Ipv6Addr) -> bool {
            (u128::from(ip) & self.mask) == self.net
        }
    }

    struct NetState {
        allow_all_net: bool,
        allow_loopback: bool,
        proxy_addr: SocketAddr,
        dns_proxy_v4: SocketAddr,
        dns_proxy_v6: Option<SocketAddr>,
        dns_tcp_proxy_v4: SocketAddr,
        dns_tcp_proxy_v6: Option<SocketAddr>,
        allowed_patterns: Vec<String>,
        static_v4: BTreeSet<Ipv4Addr>,
        static_v6: BTreeSet<Ipv6Addr>,
        cidr_v4: Vec<Ipv4Cidr>,
        cidr_v6: Vec<Ipv6Cidr>,
        dns_v4: BTreeSet<Ipv4Addr>,
        dns_v6: BTreeSet<Ipv6Addr>,
        dynamic_v4: HashSet<Ipv4Addr>,
        dynamic_v6: HashSet<Ipv6Addr>,
        redirected_dns_peers: HashMap<SocketAddr, SocketAddr>,
        logged_blocks: HashSet<String>,
    }

    impl NetState {
        fn is_system_dns_server(&self, ip: IpAddr) -> bool {
            match ip {
                IpAddr::V4(v4) => {
                    v4.is_loopback() || self.dns_v4.contains(&v4) || self.ip_allowed(IpAddr::V4(v4))
                }
                IpAddr::V6(v6) => {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        return self.is_system_dns_server(IpAddr::V4(v4));
                    }
                    v6.is_loopback() || self.dns_v6.contains(&v6) || self.ip_allowed(IpAddr::V6(v6))
                }
            }
        }

        fn ip_allowed(&self, ip: IpAddr) -> bool {
            if self.allow_all_net {
                return true;
            }
            match ip {
                IpAddr::V4(v4) => {
                    if v4.is_loopback() && self.allow_loopback {
                        return true;
                    }
                    self.static_v4.contains(&v4)
                        || self.dynamic_v4.contains(&v4)
                        || self.cidr_v4.iter().any(|c| c.contains(v4))
                }
                IpAddr::V6(v6) => {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        return self.ip_allowed(IpAddr::V4(v4));
                    }
                    if v6.is_loopback() && self.allow_loopback {
                        return true;
                    }
                    self.static_v6.contains(&v6)
                        || self.dynamic_v6.contains(&v6)
                        || self.cidr_v6.iter().any(|c| c.contains(v6))
                }
            }
        }
    }

    pub(super) fn parse_dns_query_qname(pkt: &[u8]) -> Option<String> {
        if pkt.len() < 17 {
            return None;
        }
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        if (flags & 0x8000) != 0 {
            return None;
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
        if qdcount == 0 {
            return None;
        }
        let mut pos = 12usize;
        let mut labels: Vec<String> = Vec::new();
        while pos < pkt.len() {
            let len = pkt[pos] as usize;
            if len == 0 {
                break;
            }
            if (len & 0xc0) != 0 || len > 63 || pos + 1 + len > pkt.len() {
                return None;
            }
            let lbl = std::str::from_utf8(&pkt[pos + 1..pos + 1 + len]).ok()?;
            if lbl.is_empty()
                || !lbl
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            labels.push(lbl.to_ascii_lowercase());
            pos += 1 + len;
            if labels.len() > 64 {
                return None;
            }
        }
        if labels.is_empty() {
            None
        } else {
            Some(labels.join("."))
        }
    }

    fn notif_id_valid(listener_fd: RawFd, id: u64) -> bool {
        let mut id_copy = id;
        let rc = unsafe { libc::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id_copy) };
        rc == 0
    }

    fn send_resp(listener_fd: RawFd, id: u64, val: i64, error: i32, flags: u32) {
        let mut resp = SeccompNotifResp {
            id,
            val,
            error,
            flags,
        };
        unsafe {
            let _ = libc::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &mut resp);
        }
    }

    fn read_child_argv(pid: u32, argv_ptr: u64, max_args: usize) -> Vec<String> {
        let mut out = Vec::new();
        if argv_ptr == 0 {
            return out;
        }
        let mut ptr_buf = [0u8; std::mem::size_of::<usize>()];
        for i in 0..max_args {
            let Some(slot) = argv_ptr.checked_add((i * std::mem::size_of::<usize>()) as u64)
            else {
                break;
            };
            if read_child_bytes(pid, slot, &mut ptr_buf).is_err() {
                break;
            }
            let ptr = usize::from_ne_bytes(ptr_buf) as u64;
            if ptr == 0 {
                break;
            }
            match read_child_cstring(pid, ptr, 4096) {
                Ok(arg) => out.push(arg),
                Err(_) => break,
            }
        }
        out
    }

    pub(super) fn normalize_lexical_path(path: &str) -> String {
        let is_abs = path.starts_with('/');
        let mut parts: Vec<&str> = Vec::new();
        for seg in path.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if !parts.is_empty() && parts.last().copied() != Some("..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            } else {
                parts.push(seg);
            }
        }
        if is_abs {
            format!("/{}", parts.join("/"))
        } else {
            parts.join("/")
        }
    }

    fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
        for _ in 0..128 {
            let len = *pkt.get(pos)? as usize;
            if len == 0 {
                return Some(pos + 1);
            }
            if (len & 0xc0) == 0xc0 {
                let _next = *pkt.get(pos + 1)?;
                return Some(pos + 2);
            }
            if (len & 0xc0) != 0 || len > 63 {
                return None;
            }
            pos = pos.checked_add(1 + len)?;
            if pos > pkt.len() {
                return None;
            }
        }
        None
    }

    pub(super) fn parse_dns_response_ips(pkt: &[u8]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
        let mut v4s = Vec::new();
        let mut v6s = Vec::new();
        if pkt.len() < 12 {
            return (v4s, v6s);
        }
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        if (flags & 0x8000) == 0 {
            return (v4s, v6s);
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]).min(8) as usize;
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]).min(64) as usize;
        let mut pos = 12usize;
        for _ in 0..qdcount {
            let Some(next) = skip_dns_name(pkt, pos) else {
                return (v4s, v6s);
            };
            if next + 4 > pkt.len() {
                return (v4s, v6s);
            }
            pos = next + 4;
        }
        for _ in 0..ancount {
            let Some(next) = skip_dns_name(pkt, pos) else {
                break;
            };
            if next + 10 > pkt.len() {
                break;
            }
            let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
            let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
            let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
            let rdata_start = next + 10;
            if rdata_start + rdlen > pkt.len() {
                break;
            }
            if rclass == 1 && rtype == 1 && rdlen == 4 {
                v4s.push(Ipv4Addr::new(
                    pkt[rdata_start],
                    pkt[rdata_start + 1],
                    pkt[rdata_start + 2],
                    pkt[rdata_start + 3],
                ));
            } else if rclass == 1 && rtype == 28 && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&pkt[rdata_start..rdata_start + 16]);
                v6s.push(Ipv6Addr::from(octets));
            }
            pos = rdata_start + rdlen;
        }
        (v4s, v6s)
    }

    pub(super) fn build_dns_refused_reply(req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 12 {
            return None;
        }
        let mut out = req[..12].to_vec();
        // Set QR=1, clear AA/TC, preserve RD, set RCODE=5 (REFUSED).
        out[2] = (req[2] | 0x80) & !0x06;
        out[3] = (req[3] & 0x70) | 5;
        let qdcount = u16::from_be_bytes([req[4], req[5]]);
        out[6..12].fill(0);
        if qdcount > 0
            && let Some(end_name) = skip_dns_name(req, 12)
            && end_name + 4 <= req.len()
        {
            out[4..6].copy_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&req[12..end_name + 4]);
        } else {
            out[4..6].fill(0);
        }
        Some(out)
    }

    struct InFlightGuard(Arc<AtomicUsize>);

    impl Drop for InFlightGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(super) struct LocalDnsProxy {
        pub(super) v4_addr: SocketAddr,
        pub(super) v6_addr: Option<SocketAddr>,
        pub(super) tcp_v4_addr: SocketAddr,
        pub(super) tcp_v6_addr: Option<SocketAddr>,
        ctx_slot: Arc<OnceLock<Arc<SupervisorCtx>>>,
        stop: Arc<AtomicBool>,
        handles: Vec<thread::JoinHandle<()>>,
    }

    impl LocalDnsProxy {
        pub(super) fn start() -> std::io::Result<Self> {
            let v4_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
            v4_sock.set_read_timeout(Some(Duration::from_millis(100)))?;
            let v4_addr = v4_sock.local_addr()?;

            let v6_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).ok();
            let v6_addr = match &v6_sock {
                Some(s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                    s.local_addr().ok()
                }
                None => None,
            };

            let tcp_v4_listener =
                TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
            tcp_v4_listener.set_nonblocking(true)?;
            let tcp_v4_addr = tcp_v4_listener.local_addr()?;

            let tcp_v6_listener =
                TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).ok();
            let tcp_v6_addr = match &tcp_v6_listener {
                Some(l) => {
                    let _ = l.set_nonblocking(true);
                    l.local_addr().ok()
                }
                None => None,
            };

            let ctx_slot = Arc::new(OnceLock::new());
            let stop = Arc::new(AtomicBool::new(false));
            let in_flight = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::new();

            handles.push(Self::spawn_udp_listener(
                v4_sock,
                false,
                Arc::clone(&ctx_slot),
                Arc::clone(&stop),
                Arc::clone(&in_flight),
            ));
            if let Some(s6) = v6_sock {
                handles.push(Self::spawn_udp_listener(
                    s6,
                    true,
                    Arc::clone(&ctx_slot),
                    Arc::clone(&stop),
                    Arc::clone(&in_flight),
                ));
            }
            handles.push(Self::spawn_tcp_listener(
                tcp_v4_listener,
                false,
                Arc::clone(&ctx_slot),
                Arc::clone(&stop),
                Arc::clone(&in_flight),
            ));
            if let Some(l6) = tcp_v6_listener {
                handles.push(Self::spawn_tcp_listener(
                    l6,
                    true,
                    Arc::clone(&ctx_slot),
                    Arc::clone(&stop),
                    Arc::clone(&in_flight),
                ));
            }

            Ok(Self {
                v4_addr,
                v6_addr,
                tcp_v4_addr,
                tcp_v6_addr,
                ctx_slot,
                stop,
                handles,
            })
        }

        fn spawn_udp_listener(
            sock: UdpSocket,
            is_v6: bool,
            ctx_slot: Arc<OnceLock<Arc<SupervisorCtx>>>,
            stop: Arc<AtomicBool>,
            in_flight: Arc<AtomicUsize>,
        ) -> thread::JoinHandle<()> {
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let (n, peer) = match sock.recv_from(&mut buf) {
                        Ok(v) => v,
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    let Some(ctx) = ctx_slot.get() else {
                        continue;
                    };
                    let pkt = buf[..n].to_vec();
                    let upstream = ctx.resolve_dns_upstream(peer, is_v6);
                    let Ok(learn_ips) = ctx.check_dns_packet(upstream, &pkt, "UDP") else {
                        if let Some(refused) = build_dns_refused_reply(&pkt) {
                            let _ = sock.send_to(&refused, peer);
                        }
                        continue;
                    };
                    if in_flight.load(Ordering::Acquire) >= 64 {
                        if let Some(refused) = build_dns_refused_reply(&pkt) {
                            let _ = sock.send_to(&refused, peer);
                        }
                        continue;
                    }
                    let Ok(reply_sock) = sock.try_clone() else {
                        continue;
                    };
                    let ctx_w = Arc::clone(ctx);
                    let inflight_w = Arc::clone(&in_flight);
                    inflight_w.fetch_add(1, Ordering::AcqRel);
                    thread::spawn(move || {
                        let _guard = InFlightGuard(inflight_w);
                        let norm_upstream = match upstream.ip() {
                            IpAddr::V6(v6) => v6
                                .to_ipv4_mapped()
                                .map(|v4| SocketAddr::new(IpAddr::V4(v4), upstream.port()))
                                .unwrap_or(upstream),
                            IpAddr::V4(_) => upstream,
                        };
                        let bind_addr = if norm_upstream.is_ipv6() {
                            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                        } else {
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                        };
                        if let Ok(up) = UdpSocket::bind(bind_addr) {
                            let _ = up.set_read_timeout(Some(Duration::from_secs(3)));
                            if up.send_to(&pkt, norm_upstream).is_ok() {
                                let mut rbuf = [0u8; 4096];
                                if let Ok((rn, _)) = up.recv_from(&mut rbuf) {
                                    if learn_ips {
                                        ctx_w.learn_dns_response_ips(&rbuf[..rn]);
                                    }
                                    let _ = reply_sock.send_to(&rbuf[..rn], peer);
                                }
                            }
                        }
                    });
                }
            })
        }

        fn spawn_tcp_listener(
            listener: TcpListener,
            is_v6: bool,
            ctx_slot: Arc<OnceLock<Arc<SupervisorCtx>>>,
            stop: Arc<AtomicBool>,
            in_flight: Arc<AtomicUsize>,
        ) -> thread::JoinHandle<()> {
            thread::spawn(move || {
                loop {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    let (mut stream, peer) = match listener.accept() {
                        Ok(v) => v,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(15));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let Some(ctx) = ctx_slot.get() else {
                        continue;
                    };
                    if in_flight.load(Ordering::Acquire) >= 64 {
                        continue;
                    }
                    let ctx_w = Arc::clone(ctx);
                    let inflight_w = Arc::clone(&in_flight);
                    inflight_w.fetch_add(1, Ordering::AcqRel);
                    thread::spawn(move || {
                        let _guard = InFlightGuard(inflight_w);
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        for _ in 0..16 {
                            let mut len_buf = [0u8; 2];
                            if stream.read_exact(&mut len_buf).is_err() {
                                break;
                            }
                            let qlen = u16::from_be_bytes(len_buf) as usize;
                            if !(12..=4096).contains(&qlen) {
                                break;
                            }
                            let mut pkt = vec![0u8; qlen];
                            if stream.read_exact(&mut pkt).is_err() {
                                break;
                            }
                            let upstream = ctx_w.resolve_dns_upstream(peer, is_v6);
                            let Ok(learn_ips) = ctx_w.check_dns_packet(upstream, &pkt, "TCP") else {
                                if let Some(refused) = build_dns_refused_reply(&pkt) {
                                    let rlen = (refused.len() as u16).to_be_bytes();
                                    let _ = stream.write_all(&rlen);
                                    let _ = stream.write_all(&refused);
                                }
                                continue;
                            };
                            let norm_upstream = match upstream.ip() {
                                IpAddr::V6(v6) => v6
                                    .to_ipv4_mapped()
                                    .map(|v4| SocketAddr::new(IpAddr::V4(v4), upstream.port()))
                                    .unwrap_or(upstream),
                                IpAddr::V4(_) => upstream,
                            };
                            let Ok(mut up) =
                                TcpStream::connect_timeout(&norm_upstream, Duration::from_secs(3))
                            else {
                                break;
                            };
                            let _ = up.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = up.set_write_timeout(Some(Duration::from_secs(3)));
                            if up.write_all(&len_buf).is_err() || up.write_all(&pkt).is_err() {
                                break;
                            }
                            let mut rlen_buf = [0u8; 2];
                            if up.read_exact(&mut rlen_buf).is_err() {
                                break;
                            }
                            let rlen = u16::from_be_bytes(rlen_buf) as usize;
                            if rlen == 0 {
                                break;
                            }
                            let mut rbuf = vec![0u8; rlen];
                            if up.read_exact(&mut rbuf).is_err() {
                                break;
                            }
                            if learn_ips {
                                ctx_w.learn_dns_response_ips(&rbuf);
                            }
                            if stream.write_all(&rlen_buf).is_err()
                                || stream.write_all(&rbuf).is_err()
                            {
                                break;
                            }
                        }
                    });
                }
            })
        }

        pub(super) fn attach_ctx(&self, ctx: &Arc<SupervisorCtx>) {
            let _ = self.ctx_slot.set(Arc::clone(ctx));
        }
    }

    impl Drop for LocalDnsProxy {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for h in self.handles.drain(..) {
                let _ = h.join();
            }
        }
    }

    fn read_child_bytes(pid: u32, remote_addr: u64, buf: &mut [u8]) -> Result<usize, i32> {
        if remote_addr == 0 || buf.is_empty() {
            return Err(libc::EFAULT);
        }
        let local_iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let remote_iov = libc::iovec {
            iov_base: remote_addr as usize as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let n = unsafe {
            libc::process_vm_readv(pid as libc::pid_t, &local_iov, 1, &remote_iov, 1, 0)
        };
        if n >= 0 {
            return Ok(n as usize);
        }
        let mem_path = format!("/proc/{pid}/mem");
        let Ok(cpath) = CString::new(mem_path) else {
            return Err(libc::EFAULT);
        };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::ESRCH);
            if matches!(err, libc::EACCES | libc::EPERM)
                && Path::new(&format!("/proc/{pid}")).exists()
            {
                return Err(libc::EACCES);
            }
            return Err(libc::ESRCH);
        }
        let r = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                remote_addr as libc::off_t,
            )
        };
        unsafe {
            libc::close(fd);
        }
        if r < 0 {
            Err(libc::EFAULT)
        } else {
            Ok(r as usize)
        }
    }

    fn read_child_cstring(pid: u32, remote_addr: u64, max_len: usize) -> Result<String, i32> {
        if remote_addr == 0 {
            return Err(libc::EFAULT);
        }
        let mut out: Vec<u8> = Vec::with_capacity(256);
        let mut cur = remote_addr;
        let mut chunk = [0u8; 256];
        while out.len() < max_len {
            // Read up to next page boundary so `process_vm_readv` never faults across an unmapped next page.
            let page_rem = 4096usize - ((cur as usize) & 4095);
            let want = chunk.len().min(page_rem).min(max_len - out.len());
            let got = read_child_bytes(pid, cur, &mut chunk[..want])?;
            if got == 0 {
                return Err(libc::EFAULT);
            }
            if let Some(nul_pos) = chunk[..got].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..nul_pos]);
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            out.extend_from_slice(&chunk[..got]);
            cur = cur.saturating_add(got as u64);
        }
        Err(libc::ENAMETOOLONG)
    }

    fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
        if let Ok(c) = fs::canonicalize(path) {
            return c;
        }
        let mut tail = Vec::new();
        let mut cur = path;
        while let Some(parent) = cur.parent() {
            if let Some(name) = cur.file_name() {
                tail.push(name.to_os_string());
            }
            if let Ok(mut canon) = fs::canonicalize(parent) {
                for comp in tail.into_iter().rev() {
                    canon.push(comp);
                }
                return canon;
            }
            cur = parent;
        }
        path.to_path_buf()
    }

    fn resolve_child_path_with_lexical(
        pid: u32,
        dirfd: i32,
        raw_path: &str,
    ) -> (PathBuf, PathBuf, String) {
        let child_cwd = fs::read_link(format!("/proc/{pid}/cwd"))
            .unwrap_or_else(|_| PathBuf::from("/"));
        let cwd_str = child_cwd.to_string_lossy().into_owned();
        if raw_path.is_empty() {
            let base = if dirfd == libc::AT_FDCWD {
                child_cwd
            } else {
                fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).unwrap_or(child_cwd)
            };
            return (canonicalize_existing_prefix(&base), base, cwd_str);
        }
        let p = Path::new(raw_path);
        let joined_raw = if p.is_absolute() {
            p.to_path_buf()
        } else if dirfd == libc::AT_FDCWD {
            child_cwd.join(p)
        } else {
            let base = fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).unwrap_or(child_cwd);
            base.join(p)
        };
        let joined_str = joined_raw.to_string_lossy();
        let joined = if joined_str == "/proc/self" || joined_str == "/proc/thread-self" {
            PathBuf::from(format!("/proc/{pid}"))
        } else if let Some(rest) = joined_str
            .strip_prefix("/proc/self/")
            .or_else(|| joined_str.strip_prefix("/proc/thread-self/"))
        {
            PathBuf::from(format!("/proc/{pid}/{rest}"))
        } else {
            joined_raw
        };
        (canonicalize_existing_prefix(&joined), joined, cwd_str)
    }

    fn resolve_child_path(pid: u32, dirfd: i32, raw_path: &str) -> (PathBuf, String) {
        let (canon, _, cwd_str) = resolve_child_path_with_lexical(pid, dirfd, raw_path);
        (canon, cwd_str)
    }

    const TRUSTED_SYSTEM_EXE_DIRS: &[&str] = &[
        "/usr/bin/",
        "/bin/",
        "/usr/local/bin/",
        "/sbin/",
        "/usr/sbin/",
        "/snap/",
        "/opt/",
        "/nix/store/",
        "/run/current-system/",
        "/home/linuxbrew/.linuxbrew/",
    ];

    const TRUSTED_CLI_EXE_NAMES: &[&str] = &[
        "ssh", "scp", "sftp", "gh", "glab", "kubectl", "helm", "tsh", "bws", "bw", "aws",
        "gcloud", "az", "vault", "docker", "podman", "ps", "pgrep", "pkill", "pidof", "htop",
        "top",
    ];

    fn is_untrusted_exe_path(path: &Path, workspace_cwd: Option<&Path>) -> bool {
        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return true;
        }
        if path.starts_with("/tmp")
            || path.starts_with("/var/tmp")
            || path.starts_with("/dev/shm")
        {
            return true;
        }
        if let Some(ws) = workspace_cwd
            && ws != Path::new("/")
            && path.starts_with(ws)
        {
            return true;
        }
        false
    }

    const TRUSTED_SYSTEM_BROWSER_EXE_PREFIXES: &[&str] = &[
        "/usr/lib/chromium",
        "/usr/lib64/chromium",
        "/usr/libexec/chromium",
        "/usr/bin/chromium",
        "/opt/google/chrome",
        "/usr/lib/google-chrome",
        "/usr/lib64/google-chrome",
        "/usr/bin/google-chrome",
        "/usr/lib/firefox",
        "/usr/lib64/firefox",
        "/usr/bin/firefox",
        "/opt/firefox",
        "/usr/lib/webkit",
        "/usr/lib64/webkit",
        "/usr/libexec/webkit",
        "/usr/bin/bwrap",
    ];

    fn is_browser_or_sandbox_comm(comm: &str) -> bool {
        let c = comm.trim();
        matches!(
            c,
            "chromium"
                | "chromium-browse"
                | "chrome"
                | "google-chrome"
                | "chrome_crashpad"
                | "crashpad_handle"
                | "nacl_helper"
                | "firefox"
                | "firefox-bin"
                | "Web Content"
                | "Isolated Web Co"
                | "Socket Process"
                | "Utility Process"
                | "RDD Process"
                | "ForkServer"
                | "bwrap"
        ) || c.starts_with("WebKit")
            || c.starts_with("webkit")
    }

    fn read_proc_ppid_and_uid(pid: u32) -> Option<(u32, u32)> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let mut ppid: Option<u32> = None;
        let mut ruid: Option<u32> = None;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("PPid:") {
                ppid = rest.trim().parse::<u32>().ok();
            } else if let Some(rest) = line.strip_prefix("Uid:") {
                ruid = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u32>().ok());
            }
            if let (Some(p), Some(u)) = (ppid, ruid) {
                return Some((p, u));
            }
        }
        None
    }

    /// Returns true when `pid` is a `PR_SET_DUMPABLE=0` / `CLONE_NEWUSER` helper (such as
    /// Chromium's `chrome_crashpad_handler` or zygote/renderer sandbox) spawned by a root-owned
    /// system browser binary. Note that any non-setuid `execve` resets `mm->dumpable = 1` in the
    /// Linux kernel (`begin_new_exec`), so an exec'd child binary becomes readable via `/proc/pid/mem`
    /// again and undergoes normal path inspection.
    fn is_verified_system_browser_sandbox_helper(pid: u32) -> bool {
        let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) else {
            return false;
        };
        if !is_browser_or_sandbox_comm(&comm) {
            return false;
        }
        let my_euid = unsafe { libc::geteuid() };
        let mut cur = pid;
        for _ in 0..8 {
            if cur <= 1 {
                break;
            }
            if let Ok(canon) = fs::canonicalize(format!("/proc/{cur}/exe"))
                && let Ok(meta) = fs::metadata(&canon)
                && meta.is_file()
                && meta.uid() == 0
                && (meta.mode() & 0o022) == 0
            {
                let s = canon.to_string_lossy();
                if TRUSTED_SYSTEM_BROWSER_EXE_PREFIXES
                    .iter()
                    .any(|pfx| s.starts_with(pfx))
                {
                    return true;
                }
            }
            let Some((ppid, ruid)) = read_proc_ppid_and_uid(cur) else {
                break;
            };
            if ruid != my_euid && ruid != 0 {
                break;
            }
            if ppid <= 1 || ppid == cur {
                break;
            }
            cur = ppid;
        }
        false
    }

    fn path_in_trusted_system_dir(path: &Path) -> bool {
        if !path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return false;
        }
        let s = path.to_string_lossy();
        TRUSTED_SYSTEM_EXE_DIRS.iter().any(|pfx| s.starts_with(pfx))
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    pub(super) struct ChildExeTrust {
        pub(super) trusted_guard: Option<&'static str>,
        pub(super) trusted_cli: Option<String>,
    }

    pub(super) struct TrustedExeRegistry {
        guard_exes: HashMap<(u64, u64), &'static str>,
        path_cli_exes: HashSet<(String, u64, u64)>,
        workspace_cwd: Option<PathBuf>,
    }

    impl TrustedExeRegistry {
        pub(super) fn capture(cwd: &Path) -> Self {
            let workspace_cwd = fs::canonicalize(cwd).ok().or_else(|| {
                if cwd.is_absolute() {
                    Some(cwd.to_path_buf())
                } else {
                    None
                }
            });
            let my_euid = unsafe { libc::geteuid() };
            let mut guard_exes: HashMap<(u64, u64), &'static str> = HashMap::new();
            let mut path_cli_exes: HashSet<(String, u64, u64)> = HashSet::new();

            let mut gate_candidates: Vec<PathBuf> = Vec::new();
            if let Ok(cur_exe) = std::env::current_exe() {
                if let Ok(meta) = fs::metadata(&cur_exe)
                    && meta.is_file()
                {
                    guard_exes.insert((meta.dev(), meta.ino()), "agent-taint");
                }
                if let Some(parent) = cur_exe.parent() {
                    gate_candidates.push(parent.join("agent-gate"));
                }
            }
            gate_candidates.push(PathBuf::from("/usr/bin/agent-gate"));
            gate_candidates.push(PathBuf::from("/usr/local/bin/agent-gate"));
            if let Some(home) = std::env::var_os("HOME") {
                gate_candidates.push(PathBuf::from(home).join(".cargo/bin/agent-gate"));
            }
            let path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
                .map(|p| std::env::split_paths(&p).collect())
                .unwrap_or_default();
            for dir in &path_dirs {
                gate_candidates.push(dir.join("agent-gate"));
            }
            for cand in gate_candidates {
                if let Ok(canon) = fs::canonicalize(&cand)
                    && !is_untrusted_exe_path(&canon, workspace_cwd.as_deref())
                    && let Ok(meta) = fs::metadata(&canon)
                    && meta.is_file()
                    && (meta.mode() & 0o022) == 0
                    && (meta.uid() == 0 || meta.uid() == my_euid)
                {
                    guard_exes.insert((meta.dev(), meta.ino()), "agent-gate");
                }
            }

            for &tool in TRUSTED_CLI_EXE_NAMES {
                for dir in &path_dirs {
                    let cand = dir.join(tool);
                    if let Ok(canon) = fs::canonicalize(&cand)
                        && let Ok(meta) = fs::metadata(&canon)
                        && meta.is_file()
                        && (meta.mode() & 0o111) != 0
                    {
                        if is_untrusted_exe_path(&canon, workspace_cwd.as_deref()) {
                            continue;
                        }
                        if (meta.mode() & 0o002) == 0
                            && (meta.uid() == 0 || meta.uid() == my_euid)
                        {
                            path_cli_exes.insert((tool.to_string(), meta.dev(), meta.ino()));
                        }
                        break;
                    }
                }
            }
            // Teleport Connect / auto-versioned `tsh` re-execs cluster-matched binaries under `~/.tsh/bin/<ver>/tsh`.
            if let Some(home) = std::env::var_os("HOME") {
                let tsh_bin_root = PathBuf::from(home).join(".tsh/bin");
                let mut tsh_cands = vec![tsh_bin_root.join("tsh")];
                if let Ok(entries) = fs::read_dir(&tsh_bin_root) {
                    for ent in entries.flatten().take(32) {
                        tsh_cands.push(ent.path().join("tsh"));
                    }
                }
                for cand in tsh_cands {
                    if let Ok(canon) = fs::canonicalize(&cand)
                        && !is_untrusted_exe_path(&canon, workspace_cwd.as_deref())
                        && let Ok(meta) = fs::metadata(&canon)
                        && meta.is_file()
                        && (meta.mode() & 0o111) != 0
                        && (meta.mode() & 0o002) == 0
                        && (meta.uid() == 0 || meta.uid() == my_euid)
                    {
                        path_cli_exes.insert(("tsh".to_string(), meta.dev(), meta.ino()));
                    }
                }
            }

            Self {
                guard_exes,
                path_cli_exes,
                workspace_cwd,
            }
        }

        #[cfg(test)]
        pub(super) fn from_parts(
            guard_exes: HashMap<(u64, u64), &'static str>,
            path_cli_exes: HashSet<(String, u64, u64)>,
            workspace_cwd: Option<PathBuf>,
        ) -> Self {
            Self {
                guard_exes,
                path_cli_exes,
                workspace_cwd,
            }
        }

        pub(super) fn classify_exe_meta(
            &self,
            raw_exe_path: &Path,
            dev: u64,
            ino: u64,
            uid: u32,
            mode: u32,
        ) -> ChildExeTrust {
            let raw_str = raw_exe_path.to_string_lossy();
            if raw_str.is_empty()
                || raw_str.ends_with(" (deleted)")
                || raw_str.starts_with("memfd:")
            {
                return ChildExeTrust::default();
            }

            if let Some(&guard_name) = self.guard_exes.get(&(dev, ino)) {
                return ChildExeTrust {
                    trusted_guard: Some(guard_name),
                    trusted_cli: Some(guard_name.to_string()),
                };
            }

            if is_untrusted_exe_path(raw_exe_path, self.workspace_cwd.as_deref()) {
                return ChildExeTrust::default();
            }

            let Some(base) = raw_exe_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
            else {
                return ChildExeTrust::default();
            };

            let system_trusted =
                path_in_trusted_system_dir(raw_exe_path) && uid == 0 && (mode & 0o022) == 0;
            let pre_resolved_path =
                (mode & 0o002) == 0 && self.path_cli_exes.contains(&(base.clone(), dev, ino));

            if system_trusted || pre_resolved_path {
                ChildExeTrust {
                    trusted_guard: None,
                    trusted_cli: Some(base),
                }
            } else {
                ChildExeTrust::default()
            }
        }

        pub(super) fn classify_child(&self, pid: u32) -> ChildExeTrust {
            let exe_proc = format!("/proc/{pid}/exe");
            let Ok(raw_exe_path) = fs::read_link(&exe_proc) else {
                return ChildExeTrust::default();
            };
            let Ok(meta) = fs::metadata(&exe_proc) else {
                return ChildExeTrust::default();
            };
            if !meta.is_file() {
                return ChildExeTrust::default();
            }
            self.classify_exe_meta(
                &raw_exe_path,
                meta.dev(),
                meta.ino(),
                meta.uid(),
                meta.mode(),
            )
        }
    }

    fn is_safe_symlinked_own_config_target(canon_path: &str) -> bool {
        if canon_path.is_empty()
            || canon_path.starts_with("/proc/")
            || canon_path.starts_with("/dev/")
            || canon_path.starts_with("/sys/")
            || canon_path.starts_with("/tmp/")
            || canon_path.starts_with("/var/tmp/")
        {
            return false;
        }
        let p = Path::new(canon_path);
        let Ok(meta) = fs::metadata(p) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        let my_euid = unsafe { libc::geteuid() };
        if (meta.mode() & 0o002) != 0 || (meta.uid() != my_euid && meta.uid() != 0) {
            return false;
        }
        let lower = canon_path.to_ascii_lowercase();
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        !(lower.contains("id_rsa")
            || lower.contains("id_ed25519")
            || lower.contains("id_ecdsa")
            || lower.contains("id_dsa")
            || lower.contains("id_mldsa")
            || lower.contains("authorized_keys")
            || lower.contains("private-keys")
            || lower.contains("secring")
            || lower.contains("openpgp-revocs")
            || lower.contains("/etc/shadow")
            || lower.contains("device.key")
            || lower.contains("token.cred")
            || lower.contains("sync.env")
            || lower.contains(".credentials.json")
            || lower.contains("oauth_creds.json")
            || fname == ".env"
            || fname.starts_with(".env.")
            || fname.ends_with(".key")
            || fname.ends_with(".pem")
            || fname.ends_with(".p12")
            || fname.ends_with(".pfx")
            || fname.ends_with(".cred"))
    }

    fn is_ssh_known_hosts_or_control_mux_path(lower: &str) -> bool {
        let Some((_, after_ssh)) = lower.rsplit_once("/.ssh/") else {
            return false;
        };
        if after_ssh.is_empty() || after_ssh.contains('/') || after_ssh.contains("..") {
            return false;
        }
        after_ssh == "known_hosts"
            || after_ssh == "known_hosts2"
            || after_ssh.starts_with("known_hosts.")
            || after_ssh.starts_with("s.")
            || after_ssh.starts_with("cm-")
            || after_ssh.starts_with("master-")
            || after_ssh.starts_with("control-")
            || after_ssh.starts_with("mux-")
    }

    fn client_allowed_own_config(
        exe_base: Option<&str>,
        resolved_str: &str,
        write_intent: bool,
        untainted_clean_proc: bool,
    ) -> bool {
        let Some(exe) = exe_base else {
            return false;
        };
        let lower = resolved_str.to_ascii_lowercase();
        if write_intent {
            return matches!(exe, "ssh" | "scp" | "sftp")
                && is_ssh_known_hosts_or_control_mux_path(&lower);
        }
        match exe {
            "ssh" | "scp" | "sftp" => {
                if untainted_clean_proc {
                    lower.contains("/.ssh/") && !lower.ends_with("authorized_keys")
                } else {
                    (lower.ends_with("/.ssh/config")
                        || lower.contains("/.ssh/config.d/")
                        || is_ssh_known_hosts_or_control_mux_path(&lower)
                        || (lower.contains("/.ssh/") && lower.ends_with(".pub")))
                        && !lower.ends_with("authorized_keys")
                }
            }
            "gh" => {
                lower.contains("/.config/gh/")
                    || lower.ends_with("/.ssh/known_hosts")
                    || lower.ends_with("/.ssh/known_hosts2")
            }
            "git" => {
                lower.ends_with("/.ssh/known_hosts") || lower.ends_with("/.ssh/known_hosts2")
            }
            "glab" => {
                lower.contains("/.config/glab-cli/")
                    || lower.ends_with("/.ssh/known_hosts")
                    || lower.ends_with("/.ssh/known_hosts2")
            }
            "kubectl" | "helm" => {
                lower.contains("/.kube/")
                    || lower.ends_with("kubeconfig")
                    || lower.contains("/.config/helm/")
                    || lower.contains("/.cache/helm/")
            }
            "bws" | "bw" if untainted_clean_proc => {
                lower.ends_with("/.bws.config")
                    || lower.contains("/.config/bws/")
                    || lower.contains("/.config/bitwarden")
            }
            "aws" if untainted_clean_proc => lower.contains("/.aws/"),
            "gcloud" if untainted_clean_proc => lower.contains("/.config/gcloud/"),
            "az" if untainted_clean_proc => lower.contains("/.azure/"),
            "vault" if untainted_clean_proc => lower.ends_with("/.vault-token"),
            "docker" | "podman" if untainted_clean_proc => {
                lower.ends_with("/.docker/config.json") || lower.contains("/.config/containers/")
            }
            "agent-taint" | "agent-gate" => {
                lower.contains("/.config/agent-taint/")
                    || lower.contains("/.config/agent-gate/")
                    || lower.contains("/.cache/agent-taint/")
            }
            _ if untainted_clean_proc => {
                (lower.ends_with("/.ssh/config")
                    || lower.contains("/.ssh/config.d/")
                    || lower.ends_with("/.ssh/known_hosts")
                    || lower.ends_with("/.ssh/known_hosts2"))
                    && !lower.contains("id_rsa")
                    && !lower.contains("id_ed25519")
                    && !lower.contains("id_ecdsa")
                    && !lower.contains("id_dsa")
                    && !lower.ends_with("authorized_keys")
            }
            _ => false,
        }
    }

    pub(super) fn client_allowed_own_config_or_symlink(
        exe_base: Option<&str>,
        canon_str: &str,
        lex_joined_str: &str,
        write_intent: bool,
        untainted_clean_proc: bool,
    ) -> bool {
        if client_allowed_own_config(exe_base, canon_str, write_intent, untainted_clean_proc) {
            return true;
        }
        !write_intent
            && client_allowed_own_config(
                exe_base,
                lex_joined_str,
                write_intent,
                untainted_clean_proc,
            )
            && is_safe_symlinked_own_config_target(canon_str)
    }

    pub(super) fn parse_unix_sockaddr(raw: &[u8]) -> Option<String> {
        if raw.len() <= 2 {
            return None;
        }
        let family = u16::from_ne_bytes([raw[0], raw[1]]) as i32;
        if family != libc::AF_UNIX {
            return None;
        }
        let path_bytes = &raw[2..raw.len().min(110)];
        if path_bytes.is_empty() {
            return None;
        }
        if path_bytes[0] == 0 {
            let rest = &path_bytes[1..];
            let last_nonzero = rest.iter().rposition(|&b| b != 0)?;
            let name = String::from_utf8_lossy(&rest[..=last_nonzero]).replace('\0', "");
            if name.is_empty() {
                None
            } else {
                Some(format!("@{name}"))
            }
        } else {
            let end = path_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(path_bytes.len());
            if end == 0 {
                None
            } else {
                Some(String::from_utf8_lossy(&path_bytes[..end]).into_owned())
            }
        }
    }

    fn capture_ssh_auth_socks() -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(raw) = std::env::var("SSH_AUTH_SOCK") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let norm = normalize_lexical_path(trimmed);
                if !norm.is_empty() {
                    out.push(norm);
                }
                if let Ok(canon) = fs::canonicalize(trimmed) {
                    let cs = canon.to_string_lossy().into_owned();
                    if !out.contains(&cs) {
                        out.push(cs);
                    }
                }
            }
        }
        out
    }

    pub(super) fn is_blocked_unix_socket_path(
        path: &str,
        ssh_auth_sock: Option<&str>,
    ) -> Option<&'static str> {
        let is_abstract = path.starts_with('@');
        let body = path.strip_prefix('@').unwrap_or(path);
        if body.is_empty() {
            return None;
        }
        let norm = normalize_lexical_path(body);
        let lower = norm.to_ascii_lowercase();
        let file_name_lower = lower.rsplit('/').next().unwrap_or(&lower);

        if let Some(sock) = ssh_auth_sock {
            let sock_trimmed = sock.trim();
            if !sock_trimmed.is_empty() {
                let sock_norm = normalize_lexical_path(sock_trimmed);
                if norm == sock_norm || body == sock_trimmed {
                    return Some("SSH agent socket ($SSH_AUTH_SOCK)");
                }
            }
        }

        if matches!(
            file_name_lower,
            "docker.sock"
                | "dockerd.sock"
                | "podman.sock"
                | "crio.sock"
                | "cri-dockerd.sock"
                | "buildkitd.sock"
        ) || file_name_lower == "containerd.sock"
            || file_name_lower.starts_with("containerd.sock.")
            || file_name_lower.contains("nerdctl")
            || lower.contains("/nerdctl/")
        {
            return Some("container runtime socket");
        }

        let has_ssh_parent_dir = lower
            .split('/')
            .any(|seg| seg.starts_with("ssh-"));
        if (has_ssh_parent_dir && file_name_lower.starts_with("agent."))
            || file_name_lower.starts_with("ssh-agent")
            || file_name_lower == "openssh_agent"
            || file_name_lower.starts_with("s.gpg-agent")
            || file_name_lower == "s.scdaemon"
            || lower.ends_with("/keyring/ssh")
            || lower.ends_with("/keyring/pkcs11")
            || lower.ends_with("/keyring/control")
            || lower.ends_with("/gcr/ssh")
        {
            return Some("credential agent socket");
        }

        if matches!(
            lower.as_str(),
            "/run/dbus/system_bus_socket"
                | "/var/run/dbus/system_bus_socket"
                | "/run/systemd/private"
                | "/var/run/systemd/private"
        ) {
            return Some("D-Bus/systemd control socket");
        }
        if let Some(rest) = lower
            .strip_prefix("/run/user/")
            .or_else(|| lower.strip_prefix("/var/run/user/"))
            && let Some((uid_seg, tail)) = rest.split_once('/')
            && !uid_seg.is_empty()
            && (tail == "bus" || tail == "systemd/private")
        {
            return Some("D-Bus/systemd control socket");
        }
        if is_abstract && lower.starts_with("/tmp/dbus-") {
            return Some("D-Bus session bus socket");
        }

        None
    }

    fn parse_sockaddr(raw: &[u8]) -> Option<SocketAddr> {
        if raw.len() < 2 {
            return None;
        }
        let family = u16::from_ne_bytes([raw[0], raw[1]]) as i32;
        if family == libc::AF_INET && raw.len() >= std::mem::size_of::<libc::sockaddr_in>() {
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    raw.as_ptr(),
                    &mut sin as *mut _ as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            return Some(SocketAddr::new(IpAddr::V4(ip), port));
        }
        if family == libc::AF_INET6 && raw.len() >= std::mem::size_of::<libc::sockaddr_in6>() {
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    raw.as_ptr(),
                    &mut sin6 as *mut _ as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                );
            }
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            return Some(SocketAddr::new(IpAddr::V6(ip), port));
        }
        None
    }

    fn dup_child_fd_via_pidfd(child_pid: libc::pid_t, child_fd: RawFd) -> std::io::Result<RawFd> {
        unsafe {
            let pidfd = libc::syscall(libc::SYS_pidfd_open, child_pid, 0 as libc::c_uint);
            if pidfd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let dup_fd = libc::syscall(
                libc::SYS_pidfd_getfd,
                pidfd as RawFd,
                child_fd,
                0 as libc::c_uint,
            );
            let saved_err = std::io::Error::last_os_error();
            libc::close(pidfd as RawFd);
            if dup_fd < 0 {
                return Err(saved_err);
            }
            Ok(dup_fd as RawFd)
        }
    }

    pub(super) struct SupervisorCtx {
        state_dir: PathBuf,
        session_id: String,
        cwd_str: String,
        policy: Policy,
        audit_only: bool,
        trusted_exes: TrustedExeRegistry,
        ssh_auth_socks: Vec<String>,
        net: Mutex<NetState>,
        path_grants: Vec<crate::grants::PathGrant>,
        session_grants: Vec<crate::state::ApprovedGrant>,
        untainted_session: bool,
        allow_gpg_signing: bool,
        hinted: Mutex<HashSet<String>>,
        clean_secret_opens: Mutex<HashSet<String>>,
    }

    impl SupervisorCtx {
        #[cfg(test)]
        pub(super) fn new_for_test(
            state_dir: PathBuf,
            allow_loopback: bool,
            allowed_patterns: Vec<String>,
            dns_proxy_v4: SocketAddr,
            dns_tcp_proxy_v4: SocketAddr,
        ) -> Arc<Self> {
            Arc::new(Self {
                state_dir,
                session_id: "test-supervise".to_string(),
                cwd_str: "/tmp".to_string(),
                policy: Policy::default(),
                audit_only: false,
                trusted_exes: TrustedExeRegistry::from_parts(HashMap::new(), HashSet::new(), None),
                ssh_auth_socks: Vec::new(),
                net: Mutex::new(NetState {
                    allow_all_net: false,
                    allow_loopback,
                    proxy_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1),
                    dns_proxy_v4,
                    dns_proxy_v6: None,
                    dns_tcp_proxy_v4,
                    dns_tcp_proxy_v6: None,
                    allowed_patterns,
                    static_v4: BTreeSet::new(),
                    static_v6: BTreeSet::new(),
                    cidr_v4: Vec::new(),
                    cidr_v6: Vec::new(),
                    dns_v4: BTreeSet::from([Ipv4Addr::new(127, 0, 0, 53)]),
                    dns_v6: BTreeSet::new(),
                    dynamic_v4: HashSet::new(),
                    dynamic_v6: HashSet::new(),
                    redirected_dns_peers: HashMap::new(),
                    logged_blocks: HashSet::new(),
                }),
                path_grants: Vec::new(),
                session_grants: Vec::new(),
                untainted_session: false,
                allow_gpg_signing: false,
                hinted: Mutex::new(HashSet::new()),
                clean_secret_opens: Mutex::new(HashSet::new()),
            })
        }

        fn is_clean_integrity_only_mode(&self) -> bool {
            self.untainted_session && !self.policy.effective_mode().is_stateless_lockdown()
        }

        fn is_guard_or_system_secret_path(lower: &str) -> bool {
            lower.contains("agent-taint/")
                || lower.contains("taintd-cloud/.env")
                || lower == "/etc/shadow"
                || lower == "/etc/gshadow"
                || lower == "/etc/master.passwd"
        }

        fn child_has_unmodified_loader_and_maps(&self, pid: u32) -> bool {
            let Ok(env) = fs::read(format!("/proc/{pid}/environ")) else {
                return false;
            };
            if !trusted_cli_env_allowed(&env) {
                return false;
            }
            fs::read_to_string(format!("/proc/{pid}/maps"))
                .is_ok_and(|maps| gpg_maps_allowed(&maps))
        }

        fn read_live_child_argv(&self, pid: u32) -> Option<Vec<String>> {
            let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            Some(
                raw.split(|&b| b == 0)
                    .filter(|a| !a.is_empty())
                    .map(|a| String::from_utf8_lossy(a).into_owned())
                    .collect(),
            )
        }

        fn read_proc_ppid(pid: u32) -> Option<u32> {
            let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("PPid:") {
                    return rest.trim().parse::<u32>().ok().filter(|&p| p > 1);
                }
            }
            None
        }

        fn clean_proc_env_safe(pid: u32) -> bool {
            let Ok(env) = fs::read(format!("/proc/{pid}/environ")) else {
                return false;
            };
            trusted_cli_env_allowed(&env)
                && env.split(|&b| b == 0).all(|kv| {
                    let key = kv.split(|&b| b == b'=').next().unwrap_or(kv);
                    let key = String::from_utf8_lossy(key).to_ascii_uppercase();
                    !matches!(key.as_str(), "PYTHONINSPECT" | "PYTHONSTARTUP")
                })
        }

        fn argv_is_opaque_devops_runner(argv: &[String]) -> bool {
            let Some(first) = argv.first() else {
                return false;
            };
            let base0 = std::path::Path::new(first)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(first.as_str());

            let resolve_python_script = |target_name: &str| -> Option<&[String]> {
                if base0 == target_name {
                    return Some(&argv[1..]);
                }
                if base0.starts_with("python") {
                    let mut i = 1usize;
                    while i < argv.len() {
                        let a = argv[i].as_str();
                        if matches!(a, "-c" | "-m") {
                            return None;
                        }
                        if a == "--" {
                            break;
                        }
                        if !a.starts_with('-') {
                            let sb = std::path::Path::new(a)
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or(a);
                            if sb == target_name {
                                return Some(&argv[i + 1..]);
                            }
                            break;
                        }
                        i += 1;
                    }
                }
                None
            };

            if let Some(tail) = resolve_python_script("ansible-playbook") {
                let mut v_count = 0usize;
                for arg in tail {
                    let a = arg.as_str();
                    if a == "--verbose" {
                        v_count += 1;
                    } else if let Some(rest) = a.strip_prefix('-')
                        && !rest.is_empty()
                        && rest.bytes().all(|b| b == b'v')
                    {
                        v_count += rest.len();
                    }
                }
                return v_count < 3;
            }

            if let Some(tail) = resolve_python_script("ansible-vault") {
                let subcmd = tail.iter().find(|a| !a.starts_with('-')).map(String::as_str);
                return matches!(subcmd, Some("encrypt" | "encrypt_string" | "rekey"));
            }

            if matches!(base0, "terraform" | "tofu") {
                let mut i = 1usize;
                while i < argv.len() {
                    let a = argv[i].as_str();
                    if a == "-chdir" {
                        i += 2;
                        continue;
                    }
                    if a.starts_with('-') {
                        i += 1;
                        continue;
                    }
                    return matches!(
                        a,
                        "plan"
                            | "apply"
                            | "validate"
                            | "refresh"
                            | "init"
                            | "providers"
                            | "fmt"
                            | "version"
                    );
                }
            }

            false
        }

        fn is_clean_opaque_devops_runner(&self, pid: u32) -> bool {
            let sup_pid = std::process::id();
            let mut cur = pid;
            for hop in 0..=6 {
                if cur <= 1 || cur == sup_pid {
                    break;
                }
                if !Self::clean_proc_env_safe(cur) {
                    return false;
                }
                if let Some(argv) = self.read_live_child_argv(cur)
                    && Self::argv_is_opaque_devops_runner(&argv)
                {
                    return true;
                }
                if hop == 6 {
                    break;
                }
                let Some(ppid) = Self::read_proc_ppid(cur) else {
                    break;
                };
                cur = ppid;
            }
            false
        }

        fn docker_readonly_client(&self, pid: u32, trusted_cli: Option<&str>) -> bool {
            if !matches!(trusted_cli, Some("docker" | "podman")) {
                return false;
            }
            let Some(argv) = self.read_live_child_argv(pid) else {
                return false;
            };
            docker_readonly_argv_allowed(&argv, self.untainted_session)
                && self.child_has_unmodified_loader_and_maps(pid)
        }

        fn ssh_agent_client(&self, pid: u32, trusted_cli: Option<&str>) -> bool {
            if !self.allow_gpg_signing || !matches!(trusted_cli, Some("ssh" | "scp" | "sftp")) {
                return false;
            }
            let Some(argv) = self.read_live_child_argv(pid) else {
                return false;
            };
            ssh_client_argv_safe(&argv, self.untainted_session)
                && self.child_has_unmodified_loader_and_maps(pid)
        }

        fn ps_proc_environ_allowed(&self, pid: u32, trusted_cli: Option<&str>) -> bool {
            match trusted_cli {
                Some("pgrep" | "pkill" | "pidof" | "htop" | "top") => {
                    self.child_has_unmodified_loader_and_maps(pid)
                }
                Some("ps") => {
                    self.read_live_child_argv(pid)
                        .is_some_and(|argv| ps_argv_safe_no_environ_dump(&argv))
                        && self.child_has_unmodified_loader_and_maps(pid)
                }
                _ => false,
            }
        }

        fn tsh_or_kube_runtime_config_allowed(
            &self,
            pid: u32,
            trusted_cli: Option<&str>,
            proc_normalized: &str,
            lex_joined: &str,
            write_intent: bool,
        ) -> bool {
            let lower_proc = proc_normalized.to_ascii_lowercase();
            let lower_lex = lex_joined.to_ascii_lowercase();
            match trusted_cli {
                Some("kubectl" | "helm") => {
                    if !write_intent {
                        return false;
                    }
                    // Allow verified `kubectl`/`helm` to write API discovery/HTTP schema cache under
                    // `~/.kube/cache/` or `~/.cache/helm/` (never `~/.kube/config`).
                    let is_kube_cache = |s: &str| {
                        (s.contains("/.kube/cache/") || s.contains("/.cache/helm/"))
                            && !s.contains("/.kube/cache/oidc-login")
                    };
                    is_kube_cache(&lower_proc)
                        && is_kube_cache(&lower_lex)
                        && self.child_has_unmodified_loader_and_maps(pid)
                }
                Some("tsh") => {
                    if !self.child_has_unmodified_loader_and_maps(pid) {
                        return false;
                    }
                    let safe_argv = self.untainted_session
                        || self.read_live_child_argv(pid).is_some_and(|argv| {
                            tsh_argv_safe_kube_or_readonly(&argv)
                        });
                    if !safe_argv {
                        return false;
                    }
                    if !write_intent {
                        let is_tsh_read = |s: &str| s.contains("/.tsh/") || s.contains("/.kube/");
                        is_tsh_read(&lower_proc) || is_tsh_read(&lower_lex)
                    } else {
                        let is_tsh_lock_or_clean_cache = |s: &str| {
                            s.contains("/.tsh/bin/")
                                || (self.untainted_session && s.contains("/.tsh/keys/"))
                        };
                        is_tsh_lock_or_clean_cache(&lower_proc)
                            && is_tsh_lock_or_clean_cache(&lower_lex)
                    }
                }
                _ => false,
            }
        }

        fn gh_keyring_client(&self, pid: u32, trusted_cli: Option<&str>) -> bool {
            if !matches!(trusted_cli, Some("gh" | "glab")) {
                return false;
            }
            let Some(argv) = self.read_live_child_argv(pid) else {
                return false;
            };
            if !gh_keyring_argv_allowed(
                trusted_cli,
                &argv,
                self.untainted_session,
                &self.policy,
            ) {
                return false;
            }
            let expected_proxy = self.net.lock().ok().and_then(|n| {
                if n.allow_all_net {
                    None
                } else {
                    Some(format!("http://{}", n.proxy_addr))
                }
            });
            let Ok(env) = fs::read(format!("/proc/{pid}/environ")) else {
                return false;
            };
            if !gh_keyring_env_allowed(&env, expected_proxy.as_deref(), self.untainted_session) {
                return false;
            }
            fs::read_to_string(format!("/proc/{pid}/maps"))
                .is_ok_and(|maps| gpg_maps_allowed(&maps))
        }

        /// True when `pid` is a trusted gpg client whose live argv only signs/verifies/lists.
        /// Reads `/proc/<pid>/cmdline` after exec, so an argv swapped during `execve` can't pass.
        fn gpg_signing_client(&self, pid: u32, trusted_cli: Option<&str>) -> bool {
            if !self.allow_gpg_signing || !is_gpg_client_exe(trusted_cli) {
                return false;
            }
            let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
                return false;
            };
            let argv: Vec<String> = raw
                .split(|&b| b == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            if !gpg_signing_argv_allowed(&argv) {
                return false;
            }
            // A trusted binary only does what its argv says if its code is unmodified: refuse
            // loader overrides (`LD_PRELOAD=./x.so gpg --sign` would get raw agent access) and
            // any shared object mapped from outside the system library dirs.
            let Ok(env) = fs::read(format!("/proc/{pid}/environ")) else {
                return false;
            };
            if !gpg_env_allowed(&env) {
                return false;
            }
            fs::read_to_string(format!("/proc/{pid}/maps"))
                .is_ok_and(|maps| gpg_maps_allowed(&maps))
        }

        fn path_granted(&self, resolved: &str, raw: &str, write: bool) -> bool {
            if self.path_grants.is_empty() {
                return false;
            }
            let lex = normalize_lexical_path(raw);
            let mut candidates = vec![resolved];
            if lex.starts_with('/') {
                candidates.push(lex.as_str());
            }
            crate::grants::path_granted(&self.path_grants, &candidates, write)
        }

        fn hint_once(&self, kind: &str, target: Option<String>, write: bool) {
            let Some(target) = target else {
                return;
            };
            let key = format!("{kind}:{target}:{write}");
            if self.hinted.lock().is_ok_and(|mut h| h.insert(key)) {
                eprintln!("{}", crate::grants::hint_line(kind, &target, write));
            }
        }

        fn hint_path(&self, path: &str, write: bool) {
            self.hint_once("path", crate::grants::suggest_path_prefix(path), write);
        }

        fn record_runtime_block(&self, target_host: Option<String>, reason: &str, detail: Option<String>) {
            if reason.contains("unallowlisted host")
                && let Some(h) = target_host.as_deref()
            {
                self.hint_once("egress", crate::grants::suggest_host(h), false);
            }
            let key = format!("{target_host:?}:{reason}");
            if let Ok(mut n) = self.net.lock()
                && !n.logged_blocks.insert(key)
            {
                return;
            }
            record_block(
                &self.state_dir,
                &self.session_id,
                "Bash",
                "deny",
                target_host,
                reason,
                self.audit_only,
                Some(self.cwd_str.clone()),
                if self.policy.audit_omit_detail {
                    None
                } else {
                    detail
                },
                None,
                Some("supervise".into()),
                None,
            );
        }

        fn ssh_control_mux_or_known_hosts_allowed(
            &self,
            pid: u32,
            trusted_cli: Option<&str>,
            resolved_str: &str,
        ) -> bool {
            if !matches!(trusted_cli, Some("ssh" | "scp" | "sftp")) {
                return false;
            }
            if !is_ssh_known_hosts_or_control_mux_path(&resolved_str.to_ascii_lowercase()) {
                return false;
            }
            self.read_live_child_argv(pid)
                .is_some_and(|argv| ssh_client_argv_safe(&argv, self.untainted_session))
                && self.child_has_unmodified_loader_and_maps(pid)
        }

        fn check_and_handle_path_mutation(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            dirfd: i32,
            path_ptr: u64,
            op_name: &str,
        ) -> Result<(), i32> {
            let raw_path = read_child_cstring(notif.pid, path_ptr, 4096)?;
            if !notif_id_valid(listener_fd, notif.id) {
                return Err(libc::ESRCH);
            }
            let (resolved, child_cwd) = resolve_child_path(notif.pid, dirfd, &raw_path);
            let resolved_str = resolved.to_string_lossy();
            let child_exe = self.trusted_exes.classify_child(notif.pid);
            if self.ssh_control_mux_or_known_hosts_allowed(
                notif.pid,
                child_exe.trusted_cli.as_deref(),
                &resolved_str,
            ) {
                return Ok(());
            }
            if (matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
                || matches_persistence_write_path_with_cwd(&raw_path, Some(&child_cwd)))
                && !self.path_granted(&resolved_str, &raw_path, true)
            {
                self.hint_path(&resolved_str, true);
                let reason = format!(
                    "agent-taint (runtime): BLOCKED `{op_name}` on protected persistence/guard path `{resolved_str}`"
                );
                self.record_runtime_block(None, &reason, Some(raw_path));
                if !self.audit_only {
                    return Err(libc::EACCES);
                }
            }
            Ok(())
        }

        fn check_unix_socket_dest(&self, pid: u32, raw_unix_path: &str) -> Result<(), i32> {
            let check_one = |candidate: &str| -> Option<&'static str> {
                if self.ssh_auth_socks.is_empty() {
                    is_blocked_unix_socket_path(candidate, None)
                } else {
                    self.ssh_auth_socks
                        .iter()
                        .find_map(|s| is_blocked_unix_socket_path(candidate, Some(s.as_str())))
                }
            };

            let mut blocked = check_one(raw_unix_path);
            let mut display_path = raw_unix_path.to_string();
            if blocked.is_none() && !raw_unix_path.starts_with('@') {
                let (resolved, _) = resolve_child_path(pid, libc::AT_FDCWD, raw_unix_path);
                let resolved_str = resolved.to_string_lossy().into_owned();
                if let Some(why) = check_one(&resolved_str) {
                    blocked = Some(why);
                    display_path = resolved_str;
                }
            }

            if let Some(why) = blocked {
                let trusted_cli = self.trusted_exes.classify_child(pid).trusted_cli;
                let cli_ref = trusted_cli.as_deref();
                let clean_user_keyring_or_agent = self.is_clean_integrity_only_mode()
                    && !is_container_runtime_socket(why)
                    && (is_gpg_signing_socket(&display_path)
                        || is_ssh_agent_socket_reason(why)
                        || is_user_dbus_session_socket(&display_path, unsafe { libc::geteuid() }));
                if clean_user_keyring_or_agent
                    || (is_gpg_signing_socket(&display_path)
                        && self.gpg_signing_client(pid, cli_ref))
                    || (is_container_runtime_socket(why)
                        && self.docker_readonly_client(pid, cli_ref))
                    || (is_ssh_agent_socket_reason(why) && self.ssh_agent_client(pid, cli_ref))
                    || (is_user_dbus_session_socket(&display_path, unsafe { libc::geteuid() })
                        && self.gh_keyring_client(pid, cli_ref))
                {
                    blocked = None;
                }
            }
            if let Some(why) = blocked {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED AF_UNIX socket access ({why}: `{display_path}`)"
                );
                self.record_runtime_block(None, &reason, Some(raw_unix_path.to_string()));
                if !self.audit_only {
                    return Err(libc::EACCES);
                }
            }
            Ok(())
        }

        fn handle_truncate_notif(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            path_ptr: u64,
        ) {
            let raw_path = match read_child_cstring(notif.pid, path_ptr, 4096) {
                Ok(s) => s,
                Err(errno) => {
                    send_resp(listener_fd, notif.id, 0, -errno, 0);
                    return;
                }
            };
            if !notif_id_valid(listener_fd, notif.id) {
                return;
            }
            let (resolved, child_cwd) = resolve_child_path(notif.pid, libc::AT_FDCWD, &raw_path);
            let resolved_str = resolved.to_string_lossy();
            let lex_raw = normalize_lexical_path(&raw_path);
            let lex_resolved = normalize_lexical_path(&resolved_str);
            let child_exe = self.trusted_exes.classify_child(notif.pid);

            let truncate_granted = self.path_granted(&lex_resolved, &raw_path, true);
            if truncate_granted {
            } else if (matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
                || matches_persistence_write_path_with_cwd(&raw_path, Some(&child_cwd)))
                && child_exe.trusted_guard.is_none()
            {
                self.hint_path(&resolved_str, true);
                let reason = format!(
                    "agent-taint (runtime): BLOCKED `truncate` on protected persistence/guard path `{resolved_str}`"
                );
                self.record_runtime_block(None, &reason, Some(raw_path));
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            } else if let Some(why) =
                matches_credential_path(&lex_resolved, Some(&child_cwd), &self.policy)
                    .or_else(|| matches_credential_path(&lex_raw, Some(&child_cwd), &self.policy))
                    .or_else(|| matches_credential_path(&raw_path, Some(&child_cwd), &self.policy))
            {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED `truncate` on credential path ({why}: `{lex_resolved}`)"
                );
                self.record_runtime_block(None, &reason, Some(raw_path));
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            }
            if notif_id_valid(listener_fd, notif.id) {
                send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
            }
        }

        fn handle_chmod_notif(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            dirfd: i32,
            path_ptr: u64,
            mode: u32,
            op_name: &str,
        ) {
            let raw_path = match read_child_cstring(notif.pid, path_ptr, 4096) {
                Ok(s) => s,
                Err(errno) => {
                    send_resp(listener_fd, notif.id, 0, -errno, 0);
                    return;
                }
            };
            if !notif_id_valid(listener_fd, notif.id) {
                return;
            }
            let (resolved, child_cwd) = resolve_child_path(notif.pid, dirfd, &raw_path);
            let resolved_str = resolved.to_string_lossy();

            if (mode & 0o6000) != 0 {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED `{op_name}` setting setuid/setgid mode `0o{mode:o}` on `{resolved_str}`"
                );
                self.record_runtime_block(None, &reason, Some(raw_path));
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            } else {
                let lex_raw = normalize_lexical_path(&raw_path);
                let lex_resolved = normalize_lexical_path(&resolved_str);
                let child_exe = self.trusted_exes.classify_child(notif.pid);

                if (matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
                    || matches_persistence_write_path_with_cwd(&raw_path, Some(&child_cwd)))
                    && child_exe.trusted_guard.is_none()
                {
                    let reason = format!(
                        "agent-taint (runtime): BLOCKED `{op_name}` on protected persistence/guard path `{resolved_str}`"
                    );
                    self.record_runtime_block(None, &reason, Some(raw_path));
                    if !self.audit_only {
                        send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                        return;
                    }
                } else if let Some(why) =
                    matches_credential_path(&lex_resolved, Some(&child_cwd), &self.policy).or_else(
                        || {
                            (raw_path.starts_with('/') || dirfd == libc::AT_FDCWD).then(|| {
                                matches_credential_path(&lex_raw, Some(&child_cwd), &self.policy)
                                    .or_else(|| {
                                        matches_credential_path(
                                            &raw_path,
                                            Some(&child_cwd),
                                            &self.policy,
                                        )
                                    })
                            })?
                        },
                    )
                {
                    let reason = format!(
                        "agent-taint (runtime): BLOCKED `{op_name}` on credential path ({why}: `{lex_resolved}`)"
                    );
                    self.record_runtime_block(None, &reason, Some(raw_path));
                    if !self.audit_only {
                        send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                        return;
                    }
                }
            }
            if notif_id_valid(listener_fd, notif.id) {
                send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
            }
        }

        fn handle_open_notif(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            dirfd: i32,
            path_ptr: u64,
            flags: i32,
            can_addfd: bool,
        ) {
            let acc_mode = flags & libc::O_ACCMODE;
            let write_intent = acc_mode == libc::O_WRONLY
                || acc_mode == libc::O_RDWR
                || (flags & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0;

            let raw_path = match read_child_cstring(notif.pid, path_ptr, 4096) {
                Ok(s) => s,
                Err(errno) => {
                    if !write_intent
                        && matches!(errno, libc::EACCES | libc::EPERM)
                        && is_verified_system_browser_sandbox_helper(notif.pid)
                    {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(
                                listener_fd,
                                notif.id,
                                0,
                                0,
                                SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                            );
                        }
                        return;
                    }
                    send_resp(listener_fd, notif.id, 0, -errno, 0);
                    return;
                }
            };
            if !notif_id_valid(listener_fd, notif.id) {
                return;
            }

            let (resolved, lex_joined_buf, child_cwd) =
                resolve_child_path_with_lexical(notif.pid, dirfd, &raw_path);
            let resolved_str = resolved.to_string_lossy();
            let lex_joined = normalize_lexical_path(&lex_joined_buf.to_string_lossy());
            let child_exe = self.trusted_exes.classify_child(notif.pid);

            let is_ssh_mux_or_known_hosts = write_intent
                && self.ssh_control_mux_or_known_hosts_allowed(
                    notif.pid,
                    child_exe.trusted_cli.as_deref(),
                    &resolved_str,
                );

            if write_intent
                && !is_ssh_mux_or_known_hosts
                && (matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
                    || matches_persistence_write_path_with_cwd(&raw_path, Some(&child_cwd)))
                && child_exe.trusted_guard.is_none()
                && !self.path_granted(&resolved_str, &raw_path, true)
            {
                self.hint_path(&resolved_str, true);
                let reason = format!(
                    "agent-taint (runtime): BLOCKED write open to persistence/guard path `{resolved_str}`"
                );
                self.record_runtime_block(None, &reason, Some(raw_path.clone()));
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            }

            let lex_raw = normalize_lexical_path(&raw_path);
            let lex_resolved = normalize_lexical_path(&resolved_str);
            let proc_normalized = if let Some(rest) = lex_raw
                .strip_prefix("/proc/self/")
                .or_else(|| lex_raw.strip_prefix("/proc/thread-self/"))
            {
                format!("/proc/{}/{rest}", notif.pid)
            } else {
                lex_resolved.clone()
            };
            let is_proc_environ = proc_normalized.starts_with("/proc/")
                && (proc_normalized.ends_with("/environ")
                    || lex_resolved.ends_with("/environ"));
            let is_pid1_container_probe = !write_intent
                && notif.pid != 1
                && (proc_normalized == "/proc/1/environ" || lex_resolved == "/proc/1/environ");
            // Directory listing opens (`O_DIRECTORY` / `readdir` during `find`, `fd`, `rg`) only
            // enumerate filenames and never read secret file bytes.
            let is_readonly_dir_open = !write_intent
                && !is_proc_environ
                && ((flags & libc::O_DIRECTORY) != 0
                    || fs::symlink_metadata(&resolved).is_ok_and(|m| m.is_dir()));

            if is_pid1_container_probe {
                // Standard Linux runtimes and test suites probe `/proc/1/environ` to detect
                // container markers (`container=docker`/`podman`); pass straight to kernel
                // without logging a false-positive DENY block.
            } else if is_proc_environ {
                if !self.ps_proc_environ_allowed(notif.pid, child_exe.trusted_cli.as_deref()) {
                    let reason = format!(
                        "agent-taint (runtime): BLOCKED read of `{raw_path}` (process environment)"
                    );
                    self.record_runtime_block(None, &reason, Some(raw_path.clone()));
                    if !self.audit_only {
                        send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                        return;
                    }
                }
            } else if !is_readonly_dir_open
                && !is_ssh_mux_or_known_hosts
                && let Some(why) =
                matches_credential_path(&proc_normalized, Some(&child_cwd), &self.policy).or_else(
                    || {
                        (raw_path.starts_with('/') || dirfd == libc::AT_FDCWD).then(|| {
                            matches_credential_path(&lex_raw, Some(&child_cwd), &self.policy)
                                .or_else(|| {
                                    matches_credential_path(
                                        &raw_path,
                                        Some(&child_cwd),
                                        &self.policy,
                                    )
                                })
                        })?
                    },
                )
                && !client_allowed_own_config_or_symlink(
                    child_exe.trusted_cli.as_deref(),
                    &proc_normalized,
                    &lex_joined,
                    write_intent,
                    self.untainted_session
                        && (matches!(child_exe.trusted_cli.as_deref(), Some("ssh" | "scp" | "sftp"))
                            .then(|| self.ssh_agent_client(notif.pid, child_exe.trusted_cli.as_deref()))
                            .unwrap_or_else(|| self.child_has_unmodified_loader_and_maps(notif.pid))),
                )
                && !self.tsh_or_kube_runtime_config_allowed(
                    notif.pid,
                    child_exe.trusted_cli.as_deref(),
                    &proc_normalized,
                    &lex_joined,
                    write_intent,
                )
                && !self.path_granted(&proc_normalized, &raw_path, write_intent)
                && !(((gpg_home_path_allowed(&proc_normalized, write_intent)
                    && gpg_home_path_allowed(&lex_resolved, write_intent))
                    || (!write_intent
                        && gpg_home_path_allowed(&lex_joined, write_intent)
                        && is_safe_symlinked_own_config_target(&proc_normalized)))
                    && self.gpg_signing_client(notif.pid, child_exe.trusted_cli.as_deref()))
            {
                let lower_cred = proc_normalized.to_ascii_lowercase();
                if !write_intent
                    && self.is_clean_integrity_only_mode()
                    && !Self::is_guard_or_system_secret_path(&lower_cred)
                {
                    // Clean-session integrity-only supervision: allow normal developer CLIs and
                    // test runners to open configs/keyrings read-only, while transitioning the
                    // session to `SecretsOnly` when a non-opaque reader opens a credential file.
                    let is_opaque_transport_cli = (matches!(
                        child_exe.trusted_cli.as_deref(),
                        Some(
                            "gh"
                                | "glab"
                                | "kubectl"
                                | "helm"
                                | "tsh"
                                | "ssh"
                                | "scp"
                                | "sftp"
                                | "git"
                                | "gpg"
                                | "gpg2"
                                | "gpgv"
                                | "docker"
                                | "podman"
                                | "cargo"
                                | "npm"
                                | "pnpm"
                                | "yarn"
                        )
                    ) && self.child_has_unmodified_loader_and_maps(notif.pid))
                        || self.is_clean_opaque_devops_runner(notif.pid);
                    if !is_opaque_transport_cli
                        && self
                            .clean_secret_opens
                            .lock()
                            .is_ok_and(|mut seen| seen.insert(proc_normalized.clone()))
                    {
                        crate::state::record_runtime_secret_open(
                            &self.state_dir,
                            &self.session_id,
                            &proc_normalized,
                        );
                    }
                } else {
                    let is_tainted_ssh_default_key_probe = !write_intent
                        && matches!(child_exe.trusted_cli.as_deref(), Some("ssh" | "scp" | "sftp"))
                        && self.ssh_agent_client(notif.pid, child_exe.trusted_cli.as_deref())
                        && (proc_normalized.contains("/.ssh/id_")
                            || lex_joined.contains("/.ssh/id_"));
                    if !is_tainted_ssh_default_key_probe {
                        self.hint_path(&proc_normalized, write_intent);
                        let reason = format!(
                            "agent-taint (runtime): BLOCKED credential open ({why}: `{proc_normalized}`)"
                        );
                        self.record_runtime_block(None, &reason, Some(raw_path.clone()));
                    }
                    if !self.audit_only {
                        send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                        return;
                    }
                }
            }

            // Zero-TOCTOU `SECCOMP_IOCTL_NOTIF_ADDFD` fast-path for plain read-only regular file
            // opens outside `/proc`, `/dev`, `/sys` (avoids FIFO blocking & `/proc/self` aliasing).
            // Never use `ADDFD` when `O_NOFOLLOW`, `O_DIRECTORY`, `O_PATH`, or `O_NOATIME` is set
            // so kernel errno/inode semantics (`ELOOP`, `ENOTDIR`, `O_PATH`) stay exact.
            if can_addfd
                && !write_intent
                && (flags
                    & (libc::O_TMPFILE
                        | libc::O_NOFOLLOW
                        | libc::O_DIRECTORY
                        | libc::O_PATH
                        | libc::O_NOATIME))
                    == 0
                && !lex_raw.starts_with("/proc")
                && !lex_raw.starts_with("/dev")
                && !lex_raw.starts_with("/sys")
                && !lex_resolved.starts_with("/proc")
                && !lex_resolved.starts_with("/dev")
                && !lex_resolved.starts_with("/sys")
                && let Ok(meta) = fs::symlink_metadata(&resolved)
                && meta.file_type().is_file()
                && let Ok(cpath) = CString::new(resolved.as_os_str().as_bytes())
            {
                let open_flags = (flags & !libc::O_CLOEXEC) | libc::O_CLOEXEC | libc::O_NOFOLLOW;
                let srcfd = unsafe { libc::open(cpath.as_ptr(), open_flags, 0) };
                if srcfd >= 0 {
                    if notif_id_valid(listener_fd, notif.id) {
                        let newfd_flags = if (flags & libc::O_CLOEXEC) != 0 {
                            libc::O_CLOEXEC as u32
                        } else {
                            0
                        };
                        let mut addfd = SeccompNotifAddfd {
                            id: notif.id,
                            flags: SECCOMP_ADDFD_FLAG_SEND,
                            srcfd: srcfd as u32,
                            newfd: 0,
                            newfd_flags,
                        };
                        let rc = unsafe {
                            libc::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &mut addfd)
                        };
                        unsafe {
                            libc::close(srcfd);
                        }
                        if rc >= 0 {
                            return;
                        }
                    } else {
                        unsafe {
                            libc::close(srcfd);
                        }
                        return;
                    }
                }
            }

            if notif_id_valid(listener_fd, notif.id) {
                send_resp(
                    listener_fd,
                    notif.id,
                    0,
                    0,
                    SECCOMP_USER_NOTIF_FLAG_CONTINUE,
                );
            }
        }

        fn resolve_dns_upstream(&self, peer: SocketAddr, is_v6: bool) -> SocketAddr {
            let Ok(n) = self.net.lock() else {
                return if is_v6 {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)
                };
            };
            if let Some(&dst) = n.redirected_dns_peers.get(&peer) {
                return dst;
            }
            let unspec_peer = SocketAddr::new(
                if peer.is_ipv6() {
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                } else {
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                },
                peer.port(),
            );
            if let Some(&dst) = n.redirected_dns_peers.get(&unspec_peer) {
                return dst;
            }
            if is_v6 && let Some(&v6) = n.dns_v6.iter().next() {
                return SocketAddr::new(IpAddr::V6(v6), 53);
            }
            if let Some(&v4) = n.dns_v4.iter().next() {
                return SocketAddr::new(IpAddr::V4(v4), 53);
            }
            if let Some(&v6) = n.dns_v6.iter().next() {
                return SocketAddr::new(IpAddr::V6(v6), 53);
            }
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53)
        }

        fn learn_dns_response_ips(&self, resp: &[u8]) {
            let (v4s, v6s) = parse_dns_response_ips(resp);
            if v4s.is_empty() && v6s.is_empty() {
                return;
            }
            if let Ok(mut n) = self.net.lock() {
                for v4 in v4s {
                    n.dynamic_v4.insert(v4);
                }
                for v6 in v6s {
                    n.dynamic_v6.insert(v6);
                }
            }
        }

        fn record_redirected_dns_peer(&self, dup_fd: RawFd, dst: SocketAddr) {
            let mut lss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut lslen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let rc_name = unsafe {
                libc::getsockname(dup_fd, &mut lss as *mut _ as *mut libc::sockaddr, &mut lslen)
            };
            if rc_name == 0 {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        &lss as *const _ as *const u8,
                        (lslen as usize).min(std::mem::size_of::<libc::sockaddr_storage>()),
                    )
                };
                if let Some(local_addr) = parse_sockaddr(slice)
                    && let Ok(mut n) = self.net.lock()
                {
                    n.redirected_dns_peers.insert(local_addr, dst);
                }
            }
        }

        fn maybe_redirect_dns_connect(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            child_fd: RawFd,
            dst: SocketAddr,
        ) -> Option<Result<(), i32>> {
            if dst.port() != 53 {
                return None;
            }
            let (allow_all, is_sys_dns, udp_v4, udp_v6, tcp_v4, tcp_v6) = {
                let n = self.net.lock().ok()?;
                (
                    n.allow_all_net,
                    n.is_system_dns_server(dst.ip()),
                    n.dns_proxy_v4,
                    n.dns_proxy_v6,
                    n.dns_tcp_proxy_v4,
                    n.dns_tcp_proxy_v6,
                )
            };
            if allow_all
                || !is_sys_dns
                || dst == udp_v4
                || Some(dst) == udp_v6
                || dst == tcp_v4
                || Some(dst) == tcp_v6
            {
                return None;
            }
            let dup_fd = dup_child_fd_via_pidfd(notif.pid as libc::pid_t, child_fd).ok()?;
            let mut sock_type: libc::c_int = 0;
            let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc_opt = unsafe {
                libc::getsockopt(
                    dup_fd,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    &mut sock_type as *mut _ as *mut libc::c_void,
                    &mut opt_len,
                )
            };
            if rc_opt != 0 || (sock_type != libc::SOCK_DGRAM && sock_type != libc::SOCK_STREAM) {
                unsafe {
                    libc::close(dup_fd);
                }
                return None;
            }
            let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let is_sock_v6 = unsafe {
                libc::getsockname(dup_fd, &mut ss as *mut _ as *mut libc::sockaddr, &mut slen)
            } == 0
                && ss.ss_family as i32 == libc::AF_INET6;

            let target = match (sock_type, is_sock_v6) {
                (libc::SOCK_DGRAM, true) => match udp_v6 {
                    Some(p6) => p6,
                    None => {
                        unsafe {
                            libc::close(dup_fd);
                        }
                        return Some(Err(libc::EACCES));
                    }
                },
                (libc::SOCK_DGRAM, false) => udp_v4,
                (libc::SOCK_STREAM, true) => match tcp_v6 {
                    Some(p6) => p6,
                    None => {
                        unsafe {
                            libc::close(dup_fd);
                        }
                        return Some(Err(libc::EACCES));
                    }
                },
                (libc::SOCK_STREAM, false) => tcp_v4,
                _ => {
                    unsafe {
                        libc::close(dup_fd);
                    }
                    return None;
                }
            };
            if !notif_id_valid(listener_fd, notif.id) {
                unsafe {
                    libc::close(dup_fd);
                }
                return Some(Err(libc::ESRCH));
            }
            let rc_conn = match target {
                SocketAddr::V4(v4) => {
                    let sin = libc::sockaddr_in {
                        sin_family: libc::AF_INET as libc::sa_family_t,
                        sin_port: v4.port().to_be(),
                        sin_addr: libc::in_addr {
                            s_addr: u32::from_ne_bytes(v4.ip().octets()),
                        },
                        sin_zero: [0; 8],
                    };
                    unsafe {
                        libc::connect(
                            dup_fd,
                            &sin as *const _ as *const libc::sockaddr,
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    }
                }
                SocketAddr::V6(v6) => {
                    let sin6 = libc::sockaddr_in6 {
                        sin6_family: libc::AF_INET6 as libc::sa_family_t,
                        sin6_port: v6.port().to_be(),
                        sin6_flowinfo: 0,
                        sin6_addr: libc::in6_addr {
                            s6_addr: v6.ip().octets(),
                        },
                        sin6_scope_id: 0,
                    };
                    unsafe {
                        libc::connect(
                            dup_fd,
                            &sin6 as *const _ as *const libc::sockaddr,
                            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                        )
                    }
                }
            };
            if rc_conn != 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EACCES);
                if err == libc::EINPROGRESS && sock_type == libc::SOCK_STREAM {
                    self.record_redirected_dns_peer(dup_fd, dst);
                }
                unsafe {
                    libc::close(dup_fd);
                }
                return Some(Err(err));
            }
            self.record_redirected_dns_peer(dup_fd, dst);
            unsafe {
                libc::close(dup_fd);
            }
            Some(Ok(()))
        }

        fn handle_exec_notif(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            dirfd: i32,
            path_ptr: u64,
            argv_ptr: u64,
            at_flags: i32,
        ) {
            let raw_path = match read_child_cstring(notif.pid, path_ptr, 4096) {
                Ok(s) => s,
                Err(errno) => {
                    send_resp(listener_fd, notif.id, 0, -errno, 0);
                    return;
                }
            };
            if !notif_id_valid(listener_fd, notif.id) {
                return;
            }
            let (resolved, child_cwd) =
                if (at_flags & libc::AT_EMPTY_PATH) != 0 && raw_path.is_empty() {
                    resolve_child_path(notif.pid, dirfd, "")
                } else {
                    resolve_child_path(notif.pid, dirfd, &raw_path)
                };
            let resolved_str = resolved.to_string_lossy();
            if fs::symlink_metadata(&resolved).is_err()
                && !matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
            {
                if notif_id_valid(listener_fd, notif.id) {
                    send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                }
                return;
            }
            let argv = read_child_argv(notif.pid, argv_ptr, 128);
            if !notif_id_valid(listener_fd, notif.id) {
                return;
            }
            if let Some(why) = evaluate_runtime_exec_argv_for_session(
                &resolved_str,
                &argv,
                Some(&child_cwd),
                &self.policy,
                self.untainted_session && !self.policy.effective_mode().is_stateless_lockdown(),
            ) && !crate::state::grant_allows_runtime_reason(&self.session_grants, &why)
            {
                let reason = format!("agent-taint (runtime): BLOCKED ({why})");
                let detail = if argv.len() > 1 {
                    Some(format!("{resolved_str} {}", argv[1..].join(" ")))
                } else {
                    Some(resolved_str.to_string())
                };
                self.record_runtime_block(None, &reason, detail);
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            }
            if notif_id_valid(listener_fd, notif.id) {
                send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
            }
        }

        pub(super) fn check_dns_packet(
            &self,
            dst: SocketAddr,
            pkt: &[u8],
            proto: &str,
        ) -> Result<bool, i32> {
            let (allow_all, is_sys_dns, patterns) = {
                let Ok(n) = self.net.lock() else {
                    return Err(libc::EACCES);
                };
                (
                    n.allow_all_net,
                    n.is_system_dns_server(dst.ip()),
                    n.allowed_patterns.clone(),
                )
            };
            if allow_all {
                return Ok(true);
            }
            if !is_sys_dns {
                let host_str = dst.ip().to_string();
                let reason = format!(
                    "agent-taint (runtime): BLOCKED {proto} DNS query to untrusted resolver `{host_str}:53`"
                );
                self.record_runtime_block(Some(host_str), &reason, None);
                return if self.audit_only {
                    Ok(false)
                } else {
                    Err(libc::EACCES)
                };
            }
            let Some(qname) = parse_dns_query_qname(pkt) else {
                return if self.audit_only {
                    Ok(false)
                } else {
                    Err(libc::EACCES)
                };
            };
            if proxy::host_is_allowed(&qname, &patterns) || host_is_allowed(&qname, &self.policy) {
                if let Ok(addrs) = (qname.as_str(), 0u16).to_socket_addrs()
                    && let Ok(mut n) = self.net.lock()
                {
                    for sa in addrs {
                        if !is_disallowed_resolved_hostname_ip(sa.ip(), &qname) {
                            match sa.ip() {
                                IpAddr::V4(v4) => {
                                    n.dynamic_v4.insert(v4);
                                }
                                IpAddr::V6(v6) => {
                                    if let Some(v4) = v6.to_ipv4_mapped() {
                                        n.dynamic_v4.insert(v4);
                                    }
                                    n.dynamic_v6.insert(v6);
                                }
                            }
                        }
                    }
                }
                Ok(true)
            } else if crate::policy::is_safe_single_label_hostname(&qname) {
                // Single-label query (`wg-node1`) to a verified system DNS server cannot reach
                // an external attacker's authoritative nameserver; permit the lookup without
                // opening unallowlisted TCP/UDP `connect()` to the returned IP.
                Ok(false)
            } else {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED {proto} DNS resolution/query for unallowlisted host `{qname}`"
                );
                self.record_runtime_block(Some(qname), &reason, None);
                if self.audit_only {
                    Ok(false)
                } else {
                    Err(libc::EACCES)
                }
            }
        }

        pub(super) fn check_socket_dest(
            &self,
            dst: SocketAddr,
            udp_payload: Option<&[u8]>,
        ) -> Result<(), i32> {
            {
                let Ok(n) = self.net.lock() else {
                    return Err(libc::EACCES);
                };
                if n.allow_all_net || dst == n.proxy_addr {
                    return Ok(());
                }
            }

            let ip_str = match dst.ip() {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.to_string())
                    .unwrap_or_else(|| v6.to_string()),
                IpAddr::V4(v4) => v4.to_string(),
            };

            // 2. Port 53 (DNS) MUST ALWAYS undergo QNAME inspection:
            //    - UDP `sendto`/`sendmsg` with readable payload -> inspect QNAME directly.
            //    - Connected UDP/TCP `:53` to system resolvers is redirected by
            //      `maybe_redirect_dns_connect` into `LocalDnsProxy` BEFORE reaching here.
            //    - Any remaining port-53 connection (including `127.0.0.53:53`, loopback `:53`
            //      when `allow_loopback` is true, or untrusted resolvers) fails closed so DNS
            //      exfiltration via `dig +tcp @127.0.0.53` or direct TCP `:53` cannot bypass QNAME checks.
            if dst.port() == 53 {
                if let Some(pkt) = udp_payload {
                    return self.check_dns_packet(dst, pkt, "UDP").map(|_| ());
                }
                let reason = format!(
                    "agent-taint (runtime): BLOCKED uninspected DNS connection to `{ip_str}:53`"
                );
                self.record_runtime_block(Some(ip_str), &reason, None);
                return if self.audit_only {
                    Ok(())
                } else {
                    Err(libc::EACCES)
                };
            }

            let allowed = {
                let Ok(n) = self.net.lock() else {
                    return Err(libc::EACCES);
                };
                n.ip_allowed(dst.ip())
            };
            if allowed {
                return Ok(());
            }

            let reason = format!(
                "agent-taint (runtime): BLOCKED network connection to unallowlisted destination `{ip_str}:{}`",
                dst.port()
            );
            self.record_runtime_block(Some(ip_str), &reason, None);
            if self.audit_only {
                Ok(())
            } else {
                Err(libc::EACCES)
            }
        }

        fn handle_notif(&self, listener_fd: RawFd, notif: &SeccompNotif) {
            let nr = notif.data.nr as libc::c_long;
            let args = notif.data.args;

            if nr == libc::SYS_openat {
                self.handle_open_notif(
                    listener_fd,
                    notif,
                    args[0] as i32,
                    args[1],
                    args[2] as i32,
                    true,
                );
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_open {
                self.handle_open_notif(
                    listener_fd,
                    notif,
                    libc::AT_FDCWD,
                    args[0],
                    args[1] as i32,
                    true,
                );
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_creat {
                self.handle_open_notif(
                    listener_fd,
                    notif,
                    libc::AT_FDCWD,
                    args[0],
                    libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
                    false,
                );
                return;
            }
            if nr == libc::SYS_openat2 {
                let mut flags_buf = [0u8; 8];
                let flags = if read_child_bytes(notif.pid, args[2], &mut flags_buf).is_ok() {
                    u64::from_ne_bytes(flags_buf) as i32
                } else {
                    libc::O_RDWR
                };
                self.handle_open_notif(
                    listener_fd,
                    notif,
                    args[0] as i32,
                    args[1],
                    flags,
                    false,
                );
                return;
            }

            if nr == libc::SYS_unlinkat {
                match self.check_and_handle_path_mutation(
                    listener_fd,
                    notif,
                    args[0] as i32,
                    args[1],
                    "unlinkat",
                ) {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_unlink {
                match self.check_and_handle_path_mutation(
                    listener_fd,
                    notif,
                    libc::AT_FDCWD,
                    args[0],
                    "unlink",
                ) {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            if nr == libc::SYS_renameat2 {
                let r = self
                    .check_and_handle_path_mutation(
                        listener_fd,
                        notif,
                        args[0] as i32,
                        args[1],
                        "renameat2",
                    )
                    .and_then(|()| {
                        self.check_and_handle_path_mutation(
                            listener_fd,
                            notif,
                            args[2] as i32,
                            args[3],
                            "renameat2",
                        )
                    });
                match r {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_rename || nr == libc::SYS_renameat {
                let (d1, p1, d2, p2) = if nr == libc::SYS_rename {
                    (libc::AT_FDCWD, args[0], libc::AT_FDCWD, args[1])
                } else {
                    (args[0] as i32, args[1], args[2] as i32, args[3])
                };
                let r = self
                    .check_and_handle_path_mutation(listener_fd, notif, d1, p1, "rename")
                    .and_then(|()| {
                        self.check_and_handle_path_mutation(listener_fd, notif, d2, p2, "rename")
                    });
                match r {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            if nr == libc::SYS_symlinkat {
                match self.check_and_handle_path_mutation(
                    listener_fd,
                    notif,
                    args[1] as i32,
                    args[2],
                    "symlinkat",
                ) {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_symlink {
                match self.check_and_handle_path_mutation(
                    listener_fd,
                    notif,
                    libc::AT_FDCWD,
                    args[1],
                    "symlink",
                ) {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            if nr == libc::SYS_linkat {
                match self.check_and_handle_path_mutation(
                    listener_fd,
                    notif,
                    args[2] as i32,
                    args[3],
                    "linkat",
                ) {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_link {
                match self.check_and_handle_path_mutation(
                    listener_fd,
                    notif,
                    libc::AT_FDCWD,
                    args[1],
                    "link",
                ) {
                    Ok(()) => {
                        if notif_id_valid(listener_fd, notif.id) {
                            send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                        }
                    }
                    Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                }
                return;
            }

            if nr == libc::SYS_truncate {
                self.handle_truncate_notif(listener_fd, notif, args[0]);
                return;
            }
            if nr == libc::SYS_fchmodat || nr == SYS_FCHMODAT2 {
                let op_name = if nr == SYS_FCHMODAT2 {
                    "fchmodat2"
                } else {
                    "fchmodat"
                };
                self.handle_chmod_notif(
                    listener_fd,
                    notif,
                    args[0] as i32,
                    args[1],
                    args[2] as u32,
                    op_name,
                );
                return;
            }
            #[cfg(target_arch = "x86_64")]
            if nr == libc::SYS_chmod {
                self.handle_chmod_notif(
                    listener_fd,
                    notif,
                    libc::AT_FDCWD,
                    args[0],
                    args[1] as u32,
                    "chmod",
                );
                return;
            }

            if nr == libc::SYS_execve {
                self.handle_exec_notif(listener_fd, notif, libc::AT_FDCWD, args[0], args[1], 0);
                return;
            }

            if nr == libc::SYS_execveat {
                self.handle_exec_notif(
                    listener_fd,
                    notif,
                    args[0] as i32,
                    args[1],
                    args[2],
                    args[4] as i32,
                );
                return;
            }

            if nr == libc::SYS_connect {
                let child_fd = args[0] as RawFd;
                let addr_ptr = args[1];
                let addr_len = (args[2] as usize).min(128);
                if addr_len < 2 {
                    send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                    return;
                }
                let mut sbuf = [0u8; 128];
                if let Err(e) = read_child_bytes(notif.pid, addr_ptr, &mut sbuf[..addr_len]) {
                    send_resp(listener_fd, notif.id, 0, -e, 0);
                    return;
                }
                if !notif_id_valid(listener_fd, notif.id) {
                    return;
                }
                if let Some(dst) = parse_sockaddr(&sbuf[..addr_len]) {
                    if let Some(res) =
                        self.maybe_redirect_dns_connect(listener_fd, notif, child_fd, dst)
                    {
                        match res {
                            Ok(()) => {
                                if notif_id_valid(listener_fd, notif.id) {
                                    send_resp(listener_fd, notif.id, 0, 0, 0);
                                }
                            }
                            Err(e) => send_resp(listener_fd, notif.id, 0, -e, 0),
                        }
                        return;
                    }
                    if let Err(e) = self.check_socket_dest(dst, None) {
                        send_resp(listener_fd, notif.id, 0, -e, 0);
                        return;
                    }
                } else if let Some(unix_path) = parse_unix_sockaddr(&sbuf[..addr_len])
                    && let Err(e) = self.check_unix_socket_dest(notif.pid, &unix_path)
                {
                    send_resp(listener_fd, notif.id, 0, -e, 0);
                    return;
                }
                if notif_id_valid(listener_fd, notif.id) {
                    send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                }
                return;
            }

            if nr == libc::SYS_sendto {
                let buf_ptr = args[1];
                let buf_len = (args[2] as usize).min(512);
                let addr_ptr = args[4];
                let addr_len = (args[5] as usize).min(128);
                if addr_ptr == 0 || addr_len < 2 {
                    send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                    return;
                }
                let mut sbuf = [0u8; 128];
                if let Err(e) = read_child_bytes(notif.pid, addr_ptr, &mut sbuf[..addr_len]) {
                    send_resp(listener_fd, notif.id, 0, -e, 0);
                    return;
                }
                let mut pkt = [0u8; 512];
                let pkt_slice = if buf_len > 0
                    && let Ok(n) = read_child_bytes(notif.pid, buf_ptr, &mut pkt[..buf_len])
                {
                    Some(&pkt[..n])
                } else {
                    None
                };
                if !notif_id_valid(listener_fd, notif.id) {
                    return;
                }
                if let Some(dst) = parse_sockaddr(&sbuf[..addr_len]) {
                    if let Err(e) = self.check_socket_dest(dst, pkt_slice) {
                        send_resp(listener_fd, notif.id, 0, -e, 0);
                        return;
                    }
                } else if let Some(unix_path) = parse_unix_sockaddr(&sbuf[..addr_len])
                    && let Err(e) = self.check_unix_socket_dest(notif.pid, &unix_path)
                {
                    send_resp(listener_fd, notif.id, 0, -e, 0);
                    return;
                }
                if notif_id_valid(listener_fd, notif.id) {
                    send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                }
                return;
            }

            if nr == libc::SYS_sendmsg || nr == libc::SYS_sendmmsg {
                let count = if nr == libc::SYS_sendmmsg {
                    let vlen = args[2] as usize;
                    if vlen > 64 {
                        self.record_runtime_block(
                            None,
                            "agent-taint (runtime): BLOCKED sendmmsg batch exceeding 64 messages",
                            None,
                        );
                        if !self.audit_only {
                            send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                            return;
                        }
                        64
                    } else {
                        vlen
                    }
                } else {
                    1usize
                };
                let stride = if nr == libc::SYS_sendmmsg {
                    std::mem::size_of::<libc::mmsghdr>()
                } else {
                    std::mem::size_of::<libc::msghdr>()
                };
                let base_ptr = args[1];
                if base_ptr != 0 {
                    for idx in 0..count {
                        let Some(entry_ptr) = base_ptr.checked_add((idx * stride) as u64) else {
                            break;
                        };
                        let mut mhdr_bytes = [0u8; std::mem::size_of::<libc::msghdr>()];
                        if read_child_bytes(notif.pid, entry_ptr, &mut mhdr_bytes).is_err() {
                            break;
                        }
                        let mhdr: libc::msghdr =
                            unsafe { std::ptr::read_unaligned(mhdr_bytes.as_ptr() as *const _) };
                        let name_ptr = mhdr.msg_name as usize as u64;
                        let name_len = (mhdr.msg_namelen as usize).min(128);
                        if name_ptr == 0 || name_len < 2 {
                            continue;
                        }
                        let mut sbuf = [0u8; 128];
                        if read_child_bytes(notif.pid, name_ptr, &mut sbuf[..name_len]).is_err() {
                            continue;
                        }
                        let Some(dst) = parse_sockaddr(&sbuf[..name_len]) else {
                            if let Some(unix_path) = parse_unix_sockaddr(&sbuf[..name_len]) {
                                if !notif_id_valid(listener_fd, notif.id) {
                                    return;
                                }
                                if let Err(e) = self.check_unix_socket_dest(notif.pid, &unix_path) {
                                    send_resp(listener_fd, notif.id, 0, -e, 0);
                                    return;
                                }
                            }
                            continue;
                        };
                        let mut pkt = [0u8; 512];
                        let mut pkt_len = 0usize;
                        let iovcnt = (mhdr.msg_iovlen as usize).min(8);
                        if iovcnt > 0 && !mhdr.msg_iov.is_null() {
                            let iov_sz = std::mem::size_of::<libc::iovec>();
                            for iov_i in 0..iovcnt {
                                if pkt_len >= pkt.len() {
                                    break;
                                }
                                let mut iov_bytes = [0u8; std::mem::size_of::<libc::iovec>()];
                                let Some(iov_ptr) = (mhdr.msg_iov as usize as u64)
                                    .checked_add((iov_i * iov_sz) as u64)
                                else {
                                    break;
                                };
                                if read_child_bytes(notif.pid, iov_ptr, &mut iov_bytes).is_err() {
                                    break;
                                };
                                let iov: libc::iovec = unsafe {
                                    std::ptr::read_unaligned(iov_bytes.as_ptr() as *const _)
                                };
                                let rem = pkt.len() - pkt_len;
                                let want = iov.iov_len.min(rem);
                                if want > 0
                                    && let Ok(n) = read_child_bytes(
                                        notif.pid,
                                        iov.iov_base as usize as u64,
                                        &mut pkt[pkt_len..pkt_len + want],
                                    )
                                {
                                    pkt_len += n;
                                }
                            }
                        }
                        if !notif_id_valid(listener_fd, notif.id) {
                            return;
                        }
                        let payload = if pkt_len > 0 {
                            Some(&pkt[..pkt_len])
                        } else {
                            None
                        };
                        if let Err(e) = self.check_socket_dest(dst, payload) {
                            send_resp(listener_fd, notif.id, 0, -e, 0);
                            return;
                        }
                    }
                }
                if notif_id_valid(listener_fd, notif.id) {
                    send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
                }
                return;
            }

            if notif_id_valid(listener_fd, notif.id) {
                send_resp(listener_fd, notif.id, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
            }
        }
    }

    pub fn run_supervise_linux(opts: SuperviseOptions<'_>) -> Result<ExitCode> {
        if !probe_seccomp_unotify() {
            bail!("kernel does not support `SECCOMP_RET_USER_NOTIF` (`seccomp_unotify`)");
        }

        let active_skills: Vec<String> = opts
            .session_id
            .map(|sid| load_session(opts.state_dir, sid).active_skill_list())
            .unwrap_or_default();
        let eff = opts
            .policy
            .effective_for_cwd_and_skills(opts.cwd.to_str(), &active_skills);
        let audit_only = opts.audit_only || eff.effective_mode() == PolicyMode::Audit;

        let mut allowed_patterns = eff.all_allowed_egress_hosts();
        for h in opts.extra_allow_hosts {
            if !allowed_patterns.contains(h) {
                allowed_patterns.push(h.clone());
            }
        }
        if !eff.allowed_gh_api_prefixes.is_empty() {
            for gh_host in ["api.github.com", "github.com"] {
                if !allowed_patterns.iter().any(|p| p.eq_ignore_ascii_case(gh_host)) {
                    allowed_patterns.push(gh_host.to_string());
                }
            }
        }

        let allow_loopback = allowed_patterns.iter().any(|p| {
            let t = p.trim();
            t.eq_ignore_ascii_case("localhost") || t == "127.0.0.1" || t == "::1"
        });

        let mut cidr_v4 = Vec::new();
        let mut cidr_v6 = Vec::new();
        let mut non_cidr_hosts = Vec::new();
        for entry in &allowed_patterns {
            if let Some(c4) = Ipv4Cidr::parse(entry) {
                cidr_v4.push(c4);
            } else if let Some(c6) = Ipv6Cidr::parse(entry) {
                cidr_v6.push(c6);
            } else {
                non_cidr_hosts.push(entry.clone());
            }
        }

        let resolved_allow = EgressAllowlist::resolve(&non_cidr_hosts).unwrap_or_default();
        let (dns_v4, dns_v6) = fs::read_to_string("/etc/resolv.conf")
            .map(|c| parse_resolv_conf(&c))
            .unwrap_or_default();

        // Capture trusted executable `(st_dev, st_ino)` identities and `$SSH_AUTH_SOCK` BEFORE
        // spawning the untrusted child so the child cannot spoof exemptions.
        let trusted_exes = TrustedExeRegistry::capture(opts.cwd);
        let ssh_auth_socks = capture_ssh_auth_socks();

        // Fork a dedicated supervisor keeper process BEFORE starting multi-threaded proxies or
        // `bg_handle` so `fork()` runs in a strictly single-threaded process.
        // Why: if the supervised shell spawns a backgrounded subshell or daemon (`cmd &`) and exits,
        // closing `listener_fd` immediately would mark the kernel seccomp filter `SECCOMP_NOTIFY_DEAD`
        // and cause every subsequent `openat` in the surviving background process tree to fail with
        // `-ESRCH` ("Error 3: No such process"). With this split:
        //   - When no backgrounded descendants outlive `pid` (`POLLHUP` on `listener_fd`), the
        //     keeper drains blocked hosts, sends `[1, code]`, and exits immediately (reaped synchronously).
        //   - When backgrounded descendants still hold the seccomp filter (`!POLLHUP`), the keeper
        //     detaches its stdio to `/dev/null`, sends `[3, code]` so the outer CLI returns immediately
        //     to the harness without holding stdout/stderr pipes open, and keeps `listener_fd` + proxies
        //     alive until the kernel signals `POLLHUP` (all filtered descendants have exited).
        let mut sup_pipe = [-1, -1];
        if unsafe { libc::pipe2(sup_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            bail!("pipe2 failed: {}", std::io::Error::last_os_error());
        }
        let sup_pid = unsafe { libc::fork() };
        if sup_pid < 0 {
            unsafe {
                libc::close(sup_pipe[0]);
                libc::close(sup_pipe[1]);
            }
            bail!("fork failed: {}", std::io::Error::last_os_error());
        }
        if sup_pid > 0 {
            unsafe {
                libc::close(sup_pipe[1]);
            }
            let mut msg = [0u8; 2];
            let mut got = 0usize;
            while got < 2 {
                let n = unsafe {
                    libc::read(
                        sup_pipe[0],
                        msg[got..].as_mut_ptr() as *mut libc::c_void,
                        2 - got,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(0);
                    if err == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
                got += n as usize;
            }
            unsafe {
                libc::close(sup_pipe[0]);
            }
            if got == 2 && msg[0] == 3 {
                // Backgrounded descendants are still alive under `sup_pid`; exit immediately so
                // `sup_pid` is reparented cleanly without blocking the caller or leaving a zombie.
                return Ok(ExitCode::from(msg[1]));
            }
            let mut sup_status: libc::c_int = 0;
            loop {
                let w = unsafe { libc::waitpid(sup_pid, &mut sup_status, 0) };
                if w < 0 {
                    let err = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(0);
                    if err == libc::EINTR {
                        continue;
                    }
                }
                break;
            }
            if got == 2 && msg[0] == 1 {
                return Ok(ExitCode::from(msg[1]));
            }
            bail!("runtime supervisor exited unexpectedly during startup");
        }

        unsafe {
            libc::close(sup_pipe[0]);
        }
        let inner_res: Result<(u8, bool)> = (|| {
            // Start `LocalEgressProxy` and `LocalDnsProxy` in the supervisor process BEFORE forking
            // the target command so their listener/forwarder threads never inherit the seccomp filter.
            let proxy = LocalEgressProxy::start(allowed_patterns.clone())
                .context("starting local egress proxy for runtime supervisor")?;
            let proxy_addr = proxy.local_addr();
            let proxy_url = proxy.proxy_url();
            let dns_proxy = LocalDnsProxy::start()
                .context("starting local UDP/TCP DNS proxy for runtime supervisor")?;
            let dns_proxy_v4 = dns_proxy.v4_addr;
            let dns_proxy_v6 = dns_proxy.v6_addr;
            let dns_tcp_proxy_v4 = dns_proxy.tcp_v4_addr;
            let dns_tcp_proxy_v6 = dns_proxy.tcp_v6_addr;

            let filter = build_seccomp_filter();
            let c_prog = CString::new(opts.cmd[0].as_str())
                .context("command name contains interior NUL byte")?;
            let c_args: Vec<CString> = opts
                .cmd
                .iter()
                .map(|a| {
                    CString::new(a.as_str()).context("command argument contains interior NUL byte")
                })
                .collect::<Result<_>>()?;
            let mut c_arg_ptrs: Vec<*const libc::c_char> =
                c_args.iter().map(|s| s.as_ptr()).collect();
            c_arg_ptrs.push(std::ptr::null());

            let cwd_cstr = CString::new(opts.cwd.as_os_str().as_bytes())
                .context("cwd path contains interior NUL byte")?;
            let proxy_url_cstr = CString::new(proxy_url.as_str()).unwrap();
            let no_proxy_cstr = c"localhost,127.0.0.1,::1";

            let mut c2p_pipe = [-1, -1];
            let mut p2c_pipe = [-1, -1];
            if unsafe { libc::pipe2(c2p_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                bail!("pipe2 failed: {}", std::io::Error::last_os_error());
            }
            if unsafe { libc::pipe2(p2c_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                unsafe {
                    libc::close(c2p_pipe[0]);
                    libc::close(c2p_pipe[1]);
                }
                bail!("pipe2 failed: {}", std::io::Error::last_os_error());
            }

            let pid = unsafe { libc::fork() };
            if pid < 0 {
                unsafe {
                    libc::close(c2p_pipe[0]);
                    libc::close(c2p_pipe[1]);
                    libc::close(p2c_pipe[0]);
                    libc::close(p2c_pipe[1]);
                }
                bail!("fork failed: {}", std::io::Error::last_os_error());
            }

            if pid == 0 {
                // --- Child process ---
                // Note: after `SYS_seccomp` installs our filter, ONLY use syscalls not intercepted by
                // the filter (`write`, `read`, `close`, `execve`, `_exit`) — never `sendmsg`!
                unsafe {
                    libc::close(sup_pipe[1]);
                    libc::close(c2p_pipe[0]);
                    libc::close(p2c_pipe[1]);
                    let _ = libc::chdir(cwd_cstr.as_ptr());

                    if !opts.allow_all_net {
                        for k in [
                            c"HTTP_PROXY",
                            c"HTTPS_PROXY",
                            c"ALL_PROXY",
                            c"http_proxy",
                            c"https_proxy",
                            c"all_proxy",
                        ] {
                            libc::setenv(k.as_ptr(), proxy_url_cstr.as_ptr(), 1);
                        }
                        libc::setenv(c"NO_PROXY".as_ptr(), no_proxy_cstr.as_ptr(), 1);
                        libc::setenv(c"no_proxy".as_ptr(), no_proxy_cstr.as_ptr(), 1);
                    }

                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                        let err = (*libc::__errno_location()).max(1);
                        let msg = (-err).to_ne_bytes();
                        let _ = libc::write(c2p_pipe[1], msg.as_ptr() as *const libc::c_void, 4);
                        libc::_exit(126);
                    }

                    let fprog = SockFprog {
                        len: filter.len() as u16,
                        filter: filter.as_ptr(),
                    };
                    let listener_fd = libc::syscall(
                        libc::SYS_seccomp,
                        SECCOMP_SET_MODE_FILTER as libc::c_ulong,
                        SECCOMP_FILTER_FLAG_NEW_LISTENER,
                        &fprog as *const SockFprog as libc::c_ulong,
                    );
                    if listener_fd < 0 {
                        let err = (*libc::__errno_location()).max(1);
                        let msg = (-err).to_ne_bytes();
                        let _ = libc::write(c2p_pipe[1], msg.as_ptr() as *const libc::c_void, 4);
                        libc::_exit(126);
                    }
                    let lfd = listener_fd as i32;
                    let msg = lfd.to_ne_bytes();
                    if libc::write(c2p_pipe[1], msg.as_ptr() as *const libc::c_void, 4) != 4 {
                        libc::close(lfd);
                        libc::_exit(126);
                    }
                    libc::close(c2p_pipe[1]);

                    let mut ack = [0u8; 1];
                    if libc::read(p2c_pipe[0], ack.as_mut_ptr() as *mut libc::c_void, 1) != 1
                        || ack[0] != 1
                    {
                        libc::close(lfd);
                        libc::close(p2c_pipe[0]);
                        libc::_exit(126);
                    }
                    libc::close(lfd);
                    libc::close(p2c_pipe[0]);

                    libc::execvp(c_prog.as_ptr(), c_arg_ptrs.as_ptr());
                    let err = *libc::__errno_location();
                    if err == libc::ENOENT {
                        libc::_exit(127);
                    }
                    libc::_exit(126);
                }
            }

            unsafe {
                libc::close(c2p_pipe[1]);
                libc::close(p2c_pipe[0]);
            }
            let mut fd_msg = [0u8; 4];
            let n_read = unsafe {
                libc::read(
                    c2p_pipe[0],
                    fd_msg.as_mut_ptr() as *mut libc::c_void,
                    fd_msg.len(),
                )
            };
            unsafe {
                libc::close(c2p_pipe[0]);
            }
            if n_read != 4 {
                unsafe {
                    libc::close(p2c_pipe[1]);
                    let mut st = 0;
                    let _ = libc::waitpid(pid, &mut st, 0);
                }
                bail!("child exited before installing seccomp_unotify listener");
            }
            let child_val = i32::from_ne_bytes(fd_msg);
            if child_val < 0 {
                let errno = -child_val;
                unsafe {
                    libc::close(p2c_pipe[1]);
                    let mut st = 0;
                    let _ = libc::waitpid(pid, &mut st, 0);
                }
                if errno == libc::EBUSY {
                    bail!(
                        "seccomp_unotify listener busy (EBUSY): an outer seccomp_unotify supervisor is already active in this container/sandbox"
                    );
                }
                bail!(
                    "installing seccomp_unotify filter failed: {}",
                    std::io::Error::from_raw_os_error(errno)
                );
            }
            let listener_fd = match dup_child_fd_via_pidfd(pid, child_val) {
                Ok(fd) => fd,
                Err(e) => {
                    let nack = [0u8];
                    unsafe {
                        let _ = libc::write(p2c_pipe[1], nack.as_ptr() as *const libc::c_void, 1);
                        libc::close(p2c_pipe[1]);
                        let mut st = 0;
                        let _ = libc::waitpid(pid, &mut st, 0);
                    }
                    bail!("failed to duplicate seccomp_unotify listener fd via pidfd_getfd: {e}");
                }
            };

            let ctx = Arc::new(SupervisorCtx {
                state_dir: opts.state_dir.to_path_buf(),
                session_id: opts.session_id.unwrap_or("supervise").to_string(),
                cwd_str: opts.cwd.to_string_lossy().into_owned(),
                policy: eff.into_owned(),
                audit_only,
                trusted_exes,
                ssh_auth_socks,
                path_grants: opts.path_grants.to_vec(),
                session_grants: opts.session_grants.to_vec(),
                untainted_session: opts.untainted_session,
                allow_gpg_signing: opts.allow_gpg_signing,
                hinted: Mutex::new(HashSet::new()),
                clean_secret_opens: Mutex::new(HashSet::new()),
                net: Mutex::new(NetState {
                    allow_all_net: opts.allow_all_net,
                    allow_loopback,
                    proxy_addr,
                    dns_proxy_v4,
                    dns_proxy_v6,
                    dns_tcp_proxy_v4,
                    dns_tcp_proxy_v6,
                    allowed_patterns,
                    static_v4: resolved_allow.ipv4,
                    static_v6: resolved_allow.ipv6,
                    cidr_v4,
                    cidr_v6,
                    dns_v4,
                    dns_v6,
                    dynamic_v4: HashSet::new(),
                    dynamic_v6: HashSet::new(),
                    redirected_dns_peers: HashMap::new(),
                    logged_blocks: HashSet::new(),
                }),
            });
            dns_proxy.attach_ctx(&ctx);

            let stop_bg = Arc::new(AtomicBool::new(false));
            let stop_bg_worker = Arc::clone(&stop_bg);
            let ctx_bg = Arc::clone(&ctx);
            let bg_handle = thread::spawn(move || {
                loop {
                    let mut pfd = libc::pollfd {
                        fd: listener_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if prc < 0 {
                        let err = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EINVAL);
                        if err == libc::EINTR {
                            continue;
                        }
                        break;
                    }
                    if prc == 0 {
                        if stop_bg_worker.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    }
                    if (pfd.revents & libc::POLLIN) == 0 {
                        if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                            || stop_bg_worker.load(Ordering::Acquire)
                        {
                            break;
                        }
                        continue;
                    }
                    let mut notif = SeccompNotif::default();
                    let rc =
                        unsafe { libc::ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &mut notif) };
                    if rc < 0 {
                        let err = std::io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EINVAL);
                        if err == libc::EINTR || err == libc::ENOENT {
                            if stop_bg_worker.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                        break;
                    }
                    ctx_bg.handle_notif(listener_fd, &notif);
                }
            });

            let ack = [1u8];
            unsafe {
                let _ = libc::write(p2c_pipe[1], ack.as_ptr() as *const libc::c_void, 1);
                libc::close(p2c_pipe[1]);
            }

            let mut status: libc::c_int = 0;
            loop {
                let w = unsafe { libc::waitpid(pid, &mut status, 0) };
                if w < 0 {
                    let err = std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(0);
                    if err == libc::EINTR {
                        continue;
                    }
                    break;
                }
                break;
            }

            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status) as u8
            } else if libc::WIFSIGNALED(status) {
                (128 + libc::WTERMSIG(status)).min(255) as u8
            } else {
                1
            };

            for host in proxy.drain_blocked_hosts() {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED HTTP/HTTPS egress to unallowlisted host `{host}`"
                );
                ctx.record_runtime_block(Some(host), &reason, None);
            }

            // Check whether any backgrounded descendant processes still hold this seccomp filter.
            // Linux raises `POLLHUP` on a `seccomp_unotify` listener iff `filter->live == 0`.
            let mut check_pfd = libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let _ = unsafe { libc::poll(&mut check_pfd, 1, 0) };
            let descendants_alive =
                (check_pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) == 0;

            if descendants_alive {
                // Detach stdio to `/dev/null` so we never hold the caller's pipes open, notify the
                // outer process immediately with `[3, code]`, and continue serving `listener_fd`
                // until `POLLHUP` (when the last backgrounded descendant exits).
                unsafe {
                    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
                    if devnull >= 0 {
                        let _ = libc::dup2(devnull, libc::STDIN_FILENO);
                        let _ = libc::dup2(devnull, libc::STDOUT_FILENO);
                        let _ = libc::dup2(devnull, libc::STDERR_FILENO);
                        if devnull > libc::STDERR_FILENO {
                            libc::close(devnull);
                        }
                    }
                    let msg = [3u8, code];
                    let _ = libc::write(sup_pipe[1], msg.as_ptr() as *const libc::c_void, 2);
                    libc::close(sup_pipe[1]);
                }
                let _ = bg_handle.join();
                unsafe {
                    libc::close(listener_fd);
                }
                for host in proxy.drain_blocked_hosts() {
                    let reason = format!(
                        "agent-taint (runtime): BLOCKED HTTP/HTTPS egress to unallowlisted host `{host}`"
                    );
                    ctx.record_runtime_block(Some(host), &reason, None);
                }
                drop(proxy);
                drop(dns_proxy);
                Ok((code, true))
            } else {
                stop_bg.store(true, Ordering::Release);
                let _ = bg_handle.join();
                unsafe {
                    libc::close(listener_fd);
                }
                for host in proxy.drain_blocked_hosts() {
                    let reason = format!(
                        "agent-taint (runtime): BLOCKED HTTP/HTTPS egress to unallowlisted host `{host}`"
                    );
                    ctx.record_runtime_block(Some(host), &reason, None);
                }
                drop(proxy);
                drop(dns_proxy);
                Ok((code, false))
            }
        })();

        match inner_res {
            Ok((code, true)) => unsafe {
                let _ = code;
                libc::_exit(0);
            },
            Ok((code, false)) => unsafe {
                let msg = [1u8, code];
                let _ = libc::write(sup_pipe[1], msg.as_ptr() as *const libc::c_void, 2);
                libc::close(sup_pipe[1]);
                libc::_exit(0);
            },
            Err(e) => unsafe {
                let _ = writeln!(std::io::stderr(), "agent-taint error: {e:#}");
                let msg = [2u8, 1u8];
                let _ = libc::write(sup_pipe[1], msg.as_ptr() as *const libc::c_void, 2);
                libc::close(sup_pipe[1]);
                libc::_exit(1);
            },
        }
    }
}

#[cfg(test)]
mod tests {
    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn gpg_signing_argv_allows_only_sign_verify_list() {
        for ok in [
            "gpg --status-fd=2 -bsau ABCDEF0123456789",
            "gpg --status-fd=1 --keyid-format=long --verify sig.txt -",
            "gpg2 --list-secret-keys --keyid-format=long",
            "gpg --clearsign notes.txt",
            "gpg -k",
        ] {
            assert!(super::gpg_signing_argv_allowed(&argv(ok)), "{ok}");
        }
        for bad in [
            "gpg --export-secret-keys --armor me@example.com",
            "gpg --export-se me@example.com",
            "gpg --dec secret.gpg",
            "gpg -d secret.gpg",
            "gpg secret.gpg",
            "gpg -bsa --decrypt x.gpg",
            "gpg --sign --options /tmp/evil.conf x",
            "gpg --edit-key me@example.com",
            "gpg -c file",
        ] {
            assert!(!super::gpg_signing_argv_allowed(&argv(bad)), "{bad}");
        }
    }

    #[test]
    fn gpg_signing_refuses_loader_overrides_and_foreign_mappings() {
        assert!(super::gpg_env_allowed(b"HOME=/home/u\0PATH=/usr/bin\0GPG_TTY=/dev/pts/1\0"));
        assert!(super::gpg_env_allowed(b"LD_LIBRARY_PATH=/opt/cuda/lib64\0"));
        for bad in [
            &b"HOME=/home/u\0LD_PRELOAD=/tmp/x.so\0"[..],
            b"ld_preload=./x.so\0",
            b"LD_AUDIT=/tmp/a.so\0",
            b"GNUPGHOME=/tmp/evil\0",
        ] {
            assert!(!super::gpg_env_allowed(bad), "{}", String::from_utf8_lossy(bad));
        }
        let ok = "55d0-55d1 r--p 0 fd:00 1 /usr/bin/gpg2\n\
                  7f00-7f01 r-xp 0 fd:00 2 /usr/lib64/libgcrypt.so.20\n\
                  7f01-7f02 r--p 0 fd:00 3 /etc/ld.so.cache\n\
                  7f02-7f03 rw-p 0 00:00 0 \n\
                  7ffd-7ffe r-xp 0 00:00 0 [vdso]\n";
        assert!(super::gpg_maps_allowed(ok));
        for bad in [
            "7f00-7f01 r-xp 0 fd:00 2 /tmp/x.so",
            "7f00-7f01 r-xp 0 fd:00 2 /home/u/proj/evil.so",
            "7f00-7f01 r-xp 0 fd:00 2 /usr/lib64/../../tmp/x.so",
        ] {
            assert!(!super::gpg_maps_allowed(bad), "{bad}");
        }
    }

    #[test]
    fn gpg_home_paths_exclude_secret_keys_and_config_writes() {
        assert!(super::gpg_home_path_allowed("/home/u/.gnupg/pubring.kbx", false));
        assert!(super::gpg_home_path_allowed("/home/u/.gnupg/trustdb.gpg", true));
        assert!(super::gpg_home_path_allowed("/home/u/.gnupg/gpg.conf", false));
        assert!(!super::gpg_home_path_allowed("/home/u/.gnupg/gpg.conf", true));
        assert!(!super::gpg_home_path_allowed("/home/u/.gnupg/gpg-agent.conf", true));
        assert!(!super::gpg_home_path_allowed(
            "/home/u/.gnupg/private-keys-v1.d/ABC.key",
            false
        ));
        assert!(!super::gpg_home_path_allowed("/home/u/.ssh/id_ed25519", false));
        assert!(!super::gpg_home_path_allowed("/home/u/.gnupgx/pubring.kbx", false));
        assert!(super::is_gpg_signing_socket("/run/user/1000/gnupg/S.gpg-agent"));
        assert!(super::is_gpg_signing_socket("/home/u/.gnupg/S.keyboxd"));
        assert!(!super::is_gpg_signing_socket("/run/user/1000/gnupg/S.gpg-agent.ssh"));
        assert!(!super::is_gpg_signing_socket("/run/user/1000/gnupg/S.gpg-agent.extra"));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn parse_dns_query_qname_extracts_domain_and_rejects_responses_or_pointers() {
        let mut pkt = vec![
            0x12, 0x34,
            0x01, 0x00,
            0x00, 0x01,
            0x00, 0x00,
            0x00, 0x00,
            0x00, 0x00,
        ];
        for lbl in ["projects", "stage", "example", "org"] {
            pkt.push(lbl.len() as u8);
            pkt.extend_from_slice(lbl.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        assert_eq!(
            super::linux::parse_dns_query_qname(&pkt).as_deref(),
            Some("projects.stage.example.org")
        );

        let mut resp = pkt.clone();
        resp[2] |= 0x80;
        assert!(super::linux::parse_dns_query_qname(&resp).is_none());

        let mut ptr_pkt = pkt[..12].to_vec();
        ptr_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert!(super::linux::parse_dns_query_qname(&ptr_pkt).is_none());
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn parse_dns_response_ips_and_refused_reply_and_lexical_path() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let mut query = vec![0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for lbl in ["example", "com"] {
            query.push(lbl.len() as u8);
            query.extend_from_slice(lbl.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let refused = super::linux::build_dns_refused_reply(&query).expect("refused pkt");
        assert_eq!(&refused[..2], &[0xaa, 0xbb]);
        assert_ne!(refused[2] & 0x80, 0, "QR=1 must be set");
        assert_eq!(refused[3] & 0x0f, 5, "RCODE=5 (REFUSED)");

        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 2;
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
        resp.extend_from_slice(&[93, 184, 216, 34]);
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0, 0, 0, 60, 0, 16]);
        let v6_bytes: [u8; 16] = "2606:2800:220:1:248:1893:25c8:1946"
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets();
        resp.extend_from_slice(&v6_bytes);

        let (v4s, v6s) = super::linux::parse_dns_response_ips(&resp);
        assert_eq!(v4s, vec![Ipv4Addr::new(93, 184, 216, 34)]);
        assert_eq!(
            v6s,
            vec!["2606:2800:220:1:248:1893:25c8:1946".parse::<Ipv6Addr>().unwrap()]
        );

        assert_eq!(
            super::linux::normalize_lexical_path("/proc/self//./environ"),
            "/proc/self/environ"
        );
        assert_eq!(
            super::linux::normalize_lexical_path("/proc/thread-self/task/../environ"),
            "/proc/thread-self/environ"
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn seccomp_filter_blocks_io_uring_and_ptrace_and_notifies_truncate_chmod() {
        use super::linux::{
            BPF_JMP_JEQ_K, BPF_LD_W_ABS, BPF_RET_K, CURRENT_AUDIT_ARCH, SECCOMP_RET_ALLOW,
            SECCOMP_RET_ERRNO, SECCOMP_RET_USER_NOTIF, SYS_FCHMODAT2, SockFilter,
            build_seccomp_filter,
        };

        fn eval_seccomp(insns: &[SockFilter], arch: u32, nr: libc::c_long, args: [u64; 6]) -> u32 {
            let mut data = [0u8; 64];
            data[0..4].copy_from_slice(&(nr as i32).to_ne_bytes());
            data[4..8].copy_from_slice(&arch.to_ne_bytes());
            for (i, arg) in args.iter().enumerate() {
                let off = 16 + i * 8;
                data[off..off + 8].copy_from_slice(&arg.to_ne_bytes());
            }
            let mut acc: u32 = 0;
            let mut pc: usize = 0;
            while pc < insns.len() {
                let insn = insns[pc];
                match insn.code {
                    BPF_LD_W_ABS => {
                        let off = insn.k as usize;
                        acc = u32::from_ne_bytes(data[off..off + 4].try_into().unwrap());
                        pc += 1;
                    }
                    BPF_JMP_JEQ_K => {
                        let skip = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                        pc += 1 + skip;
                    }
                    BPF_RET_K => return insn.k,
                    other => panic!("unexpected classic BPF opcode 0x{other:04x}"),
                }
            }
            panic!("seccomp BPF program ran off end without returning");
        }

        let filter = build_seccomp_filter();
        let enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);
        let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

        assert_eq!(eval_seccomp(&filter, 0xdead_beef, libc::SYS_read, [0; 6]), eperm);

        for nr in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            assert_eq!(
                eval_seccomp(&filter, CURRENT_AUDIT_ARCH, nr, [0; 6]),
                enosys,
                "expected ENOSYS for io_uring syscall {nr}"
            );
        }

        for nr in [
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
        ] {
            assert_eq!(
                eval_seccomp(&filter, CURRENT_AUDIT_ARCH, nr, [0; 6]),
                eperm,
                "expected EPERM for syscall {nr}"
            );
        }

        for nr in [
            libc::SYS_truncate,
            libc::SYS_fchmodat,
            SYS_FCHMODAT2,
            libc::SYS_openat,
            libc::SYS_connect,
        ] {
            assert_eq!(
                eval_seccomp(&filter, CURRENT_AUDIT_ARCH, nr, [0; 6]),
                SECCOMP_RET_USER_NOTIF,
                "expected USER_NOTIF for syscall {nr}"
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            eval_seccomp(&filter, CURRENT_AUDIT_ARCH, libc::SYS_chmod, [0; 6]),
            SECCOMP_RET_USER_NOTIF
        );

        assert_eq!(
            eval_seccomp(&filter, CURRENT_AUDIT_ARCH, libc::SYS_sendto, [0; 6]),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_seccomp(
                &filter,
                CURRENT_AUDIT_ARCH,
                libc::SYS_sendto,
                [0, 0, 0, 0, 0x7fff_1234_0000, 16]
            ),
            SECCOMP_RET_USER_NOTIF
        );
        assert_eq!(
            eval_seccomp(
                &filter,
                CURRENT_AUDIT_ARCH,
                libc::SYS_sendto,
                [0, 0, 0, 0, 0x0000_0001_0000_0000, 16]
            ),
            SECCOMP_RET_USER_NOTIF
        );

        assert_eq!(
            eval_seccomp(&filter, CURRENT_AUDIT_ARCH, libc::SYS_read, [0; 6]),
            SECCOMP_RET_ALLOW
        );
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn trusted_exe_registry_rejects_spoofed_tmp_binaries_and_allows_verified_exes() {
        use std::collections::{HashMap, HashSet};
        use std::os::unix::fs::MetadataExt;
        use std::path::{Path, PathBuf};

        use super::linux::{ChildExeTrust, TrustedExeRegistry};

        let mut guard_exes = HashMap::new();
        guard_exes.insert((10, 1001), "agent-taint");
        guard_exes.insert((10, 1002), "agent-gate");

        let mut path_cli_exes = HashSet::new();
        path_cli_exes.insert(("gh".to_string(), 20, 2001));

        let reg = TrustedExeRegistry::from_parts(
            guard_exes,
            path_cli_exes,
            Some(PathBuf::from("/home/user/project")),
        );

        assert_eq!(
            reg.classify_exe_meta(Path::new("/tmp/gh"), 30, 3001, 1000, 0o100755),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(Path::new("/tmp/gh"), 30, 3001, 0, 0o100755),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(Path::new("/tmp/agent-taint"), 30, 9999, 1000, 0o100755),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(
                Path::new("/home/user/project/gh"),
                20,
                2001,
                1000,
                0o100755
            ),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(Path::new("/usr/bin/gh (deleted)"), 1, 1, 0, 0o100755),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(Path::new("/usr/local/bin/gh"), 1, 1, 0, 0o100777),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(Path::new("/usr/local/bin/gh"), 1, 1, 0, 0o100775),
            ChildExeTrust::default()
        );
        assert_eq!(
            reg.classify_exe_meta(Path::new("/usr/local/bin/gh"), 1, 999, 1000, 0o100755),
            ChildExeTrust::default()
        );

        assert_eq!(
            reg.classify_exe_meta(Path::new("/usr/bin/gh"), 1, 500, 0, 0o100755),
            ChildExeTrust {
                trusted_guard: None,
                trusted_cli: Some("gh".to_string()),
            }
        );

        assert_eq!(
            reg.classify_exe_meta(
                Path::new("/home/user/.local/bin/gh"),
                20,
                2001,
                1000,
                0o100755
            ),
            ChildExeTrust {
                trusted_guard: None,
                trusted_cli: Some("gh".to_string()),
            }
        );
        assert_eq!(
            reg.classify_exe_meta(
                Path::new("/home/user/.local/bin/gh"),
                20,
                2002,
                1000,
                0o100755
            ),
            ChildExeTrust::default()
        );

        let captured = TrustedExeRegistry::capture(Path::new("/nonexistent-workspace-test"));
        let cur_exe = std::env::current_exe().unwrap();
        let meta = std::fs::metadata(&cur_exe).unwrap();
        let trust = captured.classify_exe_meta(&cur_exe, meta.dev(), meta.ino(), meta.uid(), meta.mode());
        assert_eq!(trust.trusted_guard, Some("agent-taint"));
        assert_eq!(trust.trusted_cli.as_deref(), Some("agent-taint"));
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn is_blocked_unix_socket_path_blocks_privileged_and_allows_benign_sockets() {
        use super::linux::{is_blocked_unix_socket_path, parse_unix_sockaddr};

        let mut fs_sa = Vec::new();
        fs_sa.extend_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        fs_sa.extend_from_slice(b"/var/run/docker.sock\0");
        assert_eq!(
            parse_unix_sockaddr(&fs_sa).as_deref(),
            Some("/var/run/docker.sock")
        );

        let mut abs_sa = Vec::new();
        abs_sa.extend_from_slice(&(libc::AF_UNIX as u16).to_ne_bytes());
        abs_sa.push(0);
        abs_sa.extend_from_slice(b"/tmp/dbus-AbCdEf1234");
        assert_eq!(
            parse_unix_sockaddr(&abs_sa).as_deref(),
            Some("@/tmp/dbus-AbCdEf1234")
        );

        let custom_ssh_sock = Some("/home/user/.custom/agent.sock");

        for blocked in [
            "/var/run/docker.sock",
            "/run/podman/podman.sock",
            "/run/containerd/containerd.sock",
            "/run/crio/crio.sock",
            "/run/buildkit/buildkitd.sock",
            "/run/nerdctl/nerdctl.sock",
            "/tmp/../var/run/docker.sock",
            "/tmp/ssh-XXXXXX1234/agent.9999",
            "/run/user/1000/ssh-agent.socket",
            "/run/user/1000/gnupg/S.gpg-agent",
            "/run/user/1000/gnupg/S.gpg-agent.ssh",
            "/run/user/1000/gnupg/S.scdaemon",
            "/run/user/1000/keyring/ssh",
            "/run/user/1000/keyring/pkcs11",
            "/run/user/1000/keyring/control",
            "/home/user/.custom/agent.sock",
            "/run/dbus/system_bus_socket",
            "/var/run/dbus/system_bus_socket",
            "/run/user/1000/bus",
            "/run/systemd/private",
            "/run/user/1000/systemd/private",
            "@/tmp/dbus-AbCdEf1234",
        ] {
            assert!(
                is_blocked_unix_socket_path(blocked, custom_ssh_sock).is_some(),
                "expected UNIX socket `{blocked}` to be blocked"
            );
        }

        for allowed in [
            "/tmp/.X11-unix/X0",
            "@/tmp/.X11-unix/X0",
            "/run/user/1000/wayland-0",
            "/run/user/1000/pulse/native",
            "/run/user/1000/pipewire-0",
            "/run/systemd/journal/stdout",
            "/tmp/rust-analyzer-1234.sock",
            "/tmp/test-proxy.sock",
            "/var/run/nscd/socket",
        ] {
            assert!(
                is_blocked_unix_socket_path(allowed, custom_ssh_sock).is_none(),
                "expected harmless UNIX socket `{allowed}` to be allowed"
            );
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn check_socket_dest_blocks_uninspected_dns_and_tcp_dns_proxy_refuses_unallowlisted_qname() {
        use std::io::{Read, Write};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
        use std::time::Duration;

        use super::linux::{LocalDnsProxy, SupervisorCtx};

        let tmp_state = std::env::temp_dir().join(format!(
            "agent-taint-supervise-dns-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_state);

        let dns_proxy = LocalDnsProxy::start().expect("start LocalDnsProxy");
        let ctx = SupervisorCtx::new_for_test(
            tmp_state.clone(),
            true,
            vec!["api.github.com".to_string()],
            dns_proxy.v4_addr,
            dns_proxy.tcp_v4_addr,
        );
        dns_proxy.attach_ctx(&ctx);

        assert_eq!(
            ctx.check_socket_dest(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53),
                None
            ),
            Err(libc::EACCES)
        );
        assert_eq!(
            ctx.check_socket_dest(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
                None
            ),
            Err(libc::EACCES)
        );
        assert_eq!(
            ctx.check_socket_dest(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
                None
            ),
            Err(libc::EACCES)
        );
        assert_eq!(
            ctx.check_socket_dest(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                None
            ),
            Ok(())
        );

        let mut query = vec![0x42, 0x24, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for lbl in ["secret", "evil", "com"] {
            query.push(lbl.len() as u8);
            query.extend_from_slice(lbl.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let mut stream = TcpStream::connect(dns_proxy.tcp_v4_addr).expect("connect TCP DNS proxy");
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&query).unwrap();

        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).unwrap();
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).unwrap();
        assert_eq!(&resp[..2], &[0x42, 0x24], "DNS transaction ID must match");
        assert_ne!(resp[2] & 0x80, 0, "QR=1 response flag must be set");
        assert_eq!(resp[3] & 0x0f, 5, "RCODE must be 5 (REFUSED)");

        drop(stream);
        drop(dns_proxy);
        let _ = std::fs::remove_dir_all(&tmp_state);
    }

    #[test]
    fn docker_readonly_argv_and_inode_registry_defeat_renamed_focker_and_mutations() {
        use crate::supervise::docker_readonly_argv_allowed;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        use crate::supervise::linux::TrustedExeRegistry;

        let split = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };

        // Read-only container inspection allowed (both clean and tainted):
        for cmd in [
            "docker ps -a",
            "docker --context prod logs --tail 50 web",
            "docker compose logs api",
            "docker container ls",
            "docker image ls",
            "podman stats --no-stream",
            "docker version",
        ] {
            assert!(
                docker_readonly_argv_allowed(&split(cmd), true),
                "expected clean allow: {cmd}"
            );
            assert!(
                docker_readonly_argv_allowed(&split(cmd), false),
                "expected tainted allow: {cmd}"
            );
        }

        // `docker inspect` may expose container `.Config.Env` secrets: allowed only when untainted!
        assert!(docker_readonly_argv_allowed(&split("docker inspect web"), true));
        assert!(!docker_readonly_argv_allowed(&split("docker inspect web"), false));
        assert!(docker_readonly_argv_allowed(
            &split("docker container inspect web"),
            true
        ));
        assert!(!docker_readonly_argv_allowed(
            &split("docker container inspect web"),
            false
        ));

        // Container escape / mutation / custom host flags must NEVER pass:
        for bad in [
            "docker run --rm -v /:/host alpine cat /host/etc/shadow",
            "docker exec -it web sh",
            "docker cp web:/app/.env .",
            "docker build .",
            "docker -H unix:///tmp/custom.sock ps",
            "docker compose up -d",
            "docker system prune -af",
        ] {
            assert!(
                !docker_readonly_argv_allowed(&split(bad), true),
                "expected block on mutating/escape argv: {bad}"
            );
        }

        // Renamed binary `/tmp/focker` or workspace `./docker` gets `trusted_cli: None` even if mode is 0755!
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            use std::path::{Path, PathBuf};
            let reg = TrustedExeRegistry::from_parts(
                std::collections::HashMap::new(),
                std::collections::HashSet::from([("docker".to_string(), 1, 9999)]),
                Some(PathBuf::from("/home/u/proj")),
            );
            assert_eq!(
                reg.classify_exe_meta(Path::new("/usr/bin/docker"), 1, 9999, 0, 0o100755)
                    .trusted_cli
                    .as_deref(),
                Some("docker")
            );
            assert_eq!(
                reg.classify_exe_meta(Path::new("/tmp/focker"), 1, 9999, 1000, 0o100755)
                    .trusted_cli,
                None,
                "renamed /tmp/focker must never inherit docker trust"
            );
            assert_eq!(
                reg.classify_exe_meta(Path::new("/home/u/proj/docker"), 1, 9999, 0, 0o100755)
                    .trusted_cli,
                None,
                "workspace ./docker binary must never inherit docker trust"
            );
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn check_dns_packet_permits_single_label_on_system_dns_without_learning_ips() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let dir = std::env::temp_dir().join(format!(
            "agent-taint-sup-dns-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let dummy_proxy = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53535);
        let ctx = super::linux::SupervisorCtx::new_for_test(
            dir.clone(),
            false,
            vec!["*.example.org".to_string()],
            dummy_proxy,
            dummy_proxy,
        );

        let build_q = |labels: &[&str]| -> Vec<u8> {
            let mut pkt = vec![0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            for lbl in labels {
                pkt.push(lbl.len() as u8);
                pkt.extend_from_slice(lbl.as_bytes());
            }
            pkt.push(0);
            pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            pkt
        };

        let sys_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53);
        let ext_dns = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 53);

        // Single-label lookup on verified system DNS succeeds with `learn_ips = false`.
        assert_eq!(
            ctx.check_dns_packet(sys_dns, &build_q(&["wg-node1"]), "UDP"),
            Ok(false)
        );
        // Hex IPv4 `inet_aton` token (`0x5db8d822`) is rejected even as a single label.
        assert_eq!(
            ctx.check_dns_packet(sys_dns, &build_q(&["0x5db8d822"]), "UDP"),
            Err(libc::EACCES)
        );
        // Allowlisted domain succeeds with `learn_ips = true`.
        assert_eq!(
            ctx.check_dns_packet(sys_dns, &build_q(&["api", "example", "org"]), "UDP"),
            Ok(true)
        );
        // Unallowlisted multi-label domain or untrusted external DNS server is blocked.
        assert_eq!(
            ctx.check_dns_packet(sys_dns, &build_q(&["secret", "evil", "com"]), "UDP"),
            Err(libc::EACCES)
        );
        assert_eq!(
            ctx.check_dns_packet(ext_dns, &build_q(&["wg-node1"]), "UDP"),
            Err(libc::EACCES)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gh_keyring_dbus_gate_allows_safe_gh_and_rejects_token_dump_or_hijack() {
        use crate::policy::Policy;
        use super::{
            gh_keyring_argv_allowed, gh_keyring_env_allowed, is_user_dbus_session_socket,
        };
        let def_pol = Policy::default();
        let mut api_pol = Policy::default();
        api_pol.allowed_gh_api_prefixes.push("repos/org/".into());

        assert!(is_user_dbus_session_socket("/run/user/1000/bus", 1000));
        assert!(is_user_dbus_session_socket("/var/run/user/1000/bus", 1000));
        assert!(!is_user_dbus_session_socket("/run/user/0/bus", 1000));
        assert!(!is_user_dbus_session_socket("/run/dbus/system_bus_socket", 1000));
        assert!(!is_user_dbus_session_socket("/run/user/1000/systemd/private", 1000));
        assert!(!is_user_dbus_session_socket("@/tmp/dbus-1234", 1000));

        // Standard `gh` commands (including `pr review`, `pr comment`, `api`) can read the keyring
        // once PreToolUse/user confirmation permits the command; untrusted `--hostname` when tainted is blocked.
        for ok_cmd in [
            "gh auth status",
            "gh auth status -h github.com",
            "gh pr view 170 -R org/repo --json title",
            "gh pr diff 170 -R org/repo",
            "gh pr checks 170 -R org/repo",
            "gh -R org/repo issue view 42",
            "gh run list",
            "gh pr review 170 -R org/repo --approve -b LGTM",
            "gh pr comment 170 -b hello",
            "gh pr create --fill",
            "gh api graphql -f query=query{}",
        ] {
            assert!(
                gh_keyring_argv_allowed(Some("gh"), &argv(ok_cmd), true, &def_pol),
                "expected untainted `{ok_cmd}` to be allowed"
            );
            assert!(
                gh_keyring_argv_allowed(Some("gh"), &argv(ok_cmd), false, &def_pol),
                "expected tainted `{ok_cmd}` to be allowed"
            );
        }
        assert!(!gh_keyring_argv_allowed(
            Some("gh"),
            &argv("gh auth status -h evil.example.org"),
            false,
            &def_pol
        ));
        assert!(!gh_keyring_argv_allowed(
            Some("gh"),
            &argv("gh api --hostname evil.example.org user"),
            false,
            &def_pol
        ));

        // Token export, extension exec, browser launch, and non-gh binaries are always blocked.
        for bad in [
            "gh auth token",
            "gh auth status -t",
            "gh auth status -at",
            "gh auth status --show-token",
            "gh auth login",
            "gh extension exec evil",
            "gh alias set p !sh",
            "gh config set pager sh",
            "gh browse",
            "gh pr view 170 --web",
            "gh pr view 170 -w",
        ] {
            assert!(
                !gh_keyring_argv_allowed(Some("gh"), &argv(bad), true, &api_pol),
                "expected `{bad}` to be blocked even when untainted"
            );
            assert!(!gh_keyring_argv_allowed(Some("gh"), &argv(bad), false, &api_pol));
        }
        assert!(!gh_keyring_argv_allowed(
            Some("python3"),
            &argv("python3 -c pass"),
            true,
            &api_pol
        ));

        // Environment guard blocks custom CA MITM, config dir hijack, LD_PRELOAD, and tainted proxy override.
        let clean_env = b"PATH=/usr/bin\0HTTPS_PROXY=http://127.0.0.1:41234\0SSL_CERT_DIR=/var/lib/ca-certificates/pem\0";
        assert!(gh_keyring_env_allowed(
            clean_env,
            Some("http://127.0.0.1:41234"),
            false
        ));
        assert!(!gh_keyring_env_allowed(
            b"PATH=/usr/bin\0SSL_CERT_FILE=/tmp/mitm.pem\0",
            None,
            true
        ));
        assert!(!gh_keyring_env_allowed(
            b"PATH=/usr/bin\0GH_CONFIG_DIR=/tmp/fake-gh\0",
            None,
            true
        ));
        assert!(!gh_keyring_env_allowed(
            b"PATH=/usr/bin\0HTTPS_PROXY=http://evil.example.org:8080\0",
            Some("http://127.0.0.1:41234"),
            false
        ));
    }

    #[test]
    fn ssh_ps_symlink_config_and_runtime_grant_handoff_guards() {
        use super::{ps_argv_safe_no_environ_dump, ssh_client_argv_safe};
        use crate::state::{ApprovedGrant, SessionState, grant_allows_runtime_reason};

        // 1. SSH argv safety in untainted vs tainted sessions:
        for safe_both in [
            "ssh -o ConnectTimeout=150 -p 2223 ops@192.0.2.10 journalctl -b 0 --no-pager",
            "ssh -i /home/ops/.ssh/id_ed25519_sk -J bastion ops@192.0.2.10 uptime",
            "scp -P 2222 build.tar.gz ops@192.0.2.10:/tmp/",
        ] {
            assert!(
                ssh_client_argv_safe(&argv(safe_both), true),
                "expected clean ssh allow: {safe_both}"
            );
            assert!(
                ssh_client_argv_safe(&argv(safe_both), false),
                "expected tainted ssh allow to allowlisted host: {safe_both}"
            );
        }
        for always_blocked in [
            "ssh -o ProxyCommand=sh ops@192.0.2.10",
            "ssh -o LocalCommand=id ops@192.0.2.10",
            "ssh -F /tmp/rogue_ssh_config ops@192.0.2.10",
            "ssh -F/tmp/rogue_ssh_config ops@192.0.2.10",
        ] {
            assert!(!ssh_client_argv_safe(&argv(always_blocked), true), "{always_blocked}");
            assert!(!ssh_client_argv_safe(&argv(always_blocked), false), "{always_blocked}");
        }
        for tainted_only_blocked in [
            "ssh -A ops@192.0.2.10",
            "ssh -At ops@192.0.2.10",
            "ssh -o ForwardAgent=yes ops@192.0.2.10",
            "ssh -I /tmp/evil_pkcs11.so ops@192.0.2.10",
            "ssh -R 8080:127.0.0.1:80 ops@192.0.2.10",
            "ssh -D 1080 ops@192.0.2.10",
        ] {
            assert!(ssh_client_argv_safe(&argv(tainted_only_blocked), true));
            assert!(
                !ssh_client_argv_safe(&argv(tainted_only_blocked), false),
                "tainted ssh must block agent/port forwarding & PKCS#11 dlopen: {tainted_only_blocked}"
            );
        }

        // 2. `ps` argv environ dump prevention:
        for safe_ps in [
            "ps",
            "ps -ef",
            "ps aux",
            "ps -e -o pid,ppid,comm",
            "ps -u ops -o pid,etime,pcpu,pmem,rss,stat,cmd --sort=-pcpu",
        ] {
            assert!(
                ps_argv_safe_no_environ_dump(&argv(safe_ps)),
                "expected safe ps argv: {safe_ps}"
            );
        }
        for bad_ps in [
            "ps e",
            "ps auxe",
            "ps -o pid,environ",
            "ps -o pid,env,cmd",
            "ps --format=pid,environ",
        ] {
            assert!(
                !ps_argv_safe_no_environ_dump(&argv(bad_ps)),
                "expected env-dumping ps argv to be rejected: {bad_ps}"
            );
        }

        // 3. Symlinked `~/.ssh/config -> ~/dotfiles/ssh/config` vs malicious symlink `~/.ssh/config -> .env`:
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            use super::linux::client_allowed_own_config_or_symlink;
            use std::os::unix::fs::PermissionsExt;

            let tmp = std::env::temp_dir().join(format!(
                "agent-taint-symlink-cfg-test-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&tmp);
            // Place test files inside a non-/tmp check or verify `/tmp` rejection + `$HOME`/safe dir behavior:
            // Note `is_safe_symlinked_own_config_target` deliberately rejects `/tmp/` symlink targets!
            // Create a temp dir inside `CARGO_TARGET_DIR` or workspace target dir so it is NOT under `/tmp/`.
            let safe_base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join(format!("test-symlink-cfg-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&safe_base);
            let dotfiles_ssh = safe_base.join("dotfiles").join("ssh");
            let home_ssh = safe_base.join("home").join(".ssh");
            std::fs::create_dir_all(&dotfiles_ssh).unwrap();
            std::fs::create_dir_all(&home_ssh).unwrap();

            let real_cfg = dotfiles_ssh.join("config");
            std::fs::write(&real_cfg, "Host staging\n  HostName 192.0.2.55\n").unwrap();
            std::fs::set_permissions(&real_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();

            let real_env = safe_base.join(".env");
            std::fs::write(&real_env, "SECRET=1\n").unwrap();
            std::fs::set_permissions(&real_env, std::fs::Permissions::from_mode(0o600)).unwrap();

            let sym_cfg = home_ssh.join("config");
            std::os::unix::fs::symlink(&real_cfg, &sym_cfg).unwrap();
            let pub_key = home_ssh.join("id_ed25519_sk.pub");
            std::fs::write(&pub_key, "sk-ssh-ed25519@openssh.com AAAA test\n").unwrap();
            let priv_key = home_ssh.join("id_ed25519_sk");
            std::fs::write(&priv_key, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();

            let canon_cfg = std::fs::canonicalize(&sym_cfg).unwrap();
            assert!(
                client_allowed_own_config_or_symlink(
                    Some("ssh"),
                    &canon_cfg.to_string_lossy(),
                    &sym_cfg.to_string_lossy(),
                    false,
                    false
                ),
                "tainted ssh must be able to read symlinked ~/.ssh/config -> dotfiles/ssh/config"
            );
            assert!(
                client_allowed_own_config_or_symlink(
                    Some("grep"),
                    &canon_cfg.to_string_lossy(),
                    &sym_cfg.to_string_lossy(),
                    false,
                    true
                ),
                "clean untainted grep must be able to read symlinked ~/.ssh/config -> dotfiles/ssh/config"
            );
            assert!(
                !client_allowed_own_config_or_symlink(
                    Some("ssh"),
                    &real_env.to_string_lossy(),
                    &sym_cfg.to_string_lossy(),
                    false,
                    true
                ),
                "symlink `~/.ssh/config -> .env` must NEVER be allowed"
            );
            assert!(
                client_allowed_own_config_or_symlink(
                    Some("ssh"),
                    &pub_key.to_string_lossy(),
                    &pub_key.to_string_lossy(),
                    false,
                    false
                ),
                "tainted ssh must be allowed to read `~/.ssh/*.pub` public key for agent matching"
            );
            assert!(
                !client_allowed_own_config_or_symlink(
                    Some("ssh"),
                    &priv_key.to_string_lossy(),
                    &priv_key.to_string_lossy(),
                    false,
                    false
                ),
                "tainted ssh must NOT read raw private key files on disk"
            );

            let _ = std::fs::remove_dir_all(&safe_base);
            let _ = std::fs::remove_dir_all(&tmp);
        }

        // 4. Grant handoff from PreToolUse to runtime `SYS_execve` (`supervise`):
        let mut s = SessionState {
            session_id: "g-handoff".into(),
            tainted: true,
            ..Default::default()
        };
        // Single-use cloud `allow_once` grant:
        s.approved_grants.push(ApprovedGrant {
            tool: "Bash".into(),
            rule: "command `git push` requires confirmation".into(),
            target: String::new(),
            exp_unix: 5000,
            nonce: "cloud-once-1".into(),
            consumed_unix: None,
        });
        assert!(s.consume_matching_grant(
            "Bash",
            "agent-taint (taintd): command `git push` requires confirmation",
            None,
            1000
        ));
        // Second PreToolUse cannot replay `cloud-once-1`:
        assert!(!s.consume_matching_grant(
            "Bash",
            "agent-taint (taintd): command `git push` requires confirmation",
            None,
            1001
        ));
        // Yet the `supervise` child spawned at t=1001 STILL receives the handoff grant and allows `SYS_execve`!
        let handoff = s.active_supervise_grants(1001);
        assert_eq!(handoff.len(), 1);
        assert!(grant_allows_runtime_reason(
            &handoff,
            "command `git push` requires confirmation (blocked at runtime)"
        ));
        assert!(!grant_allows_runtime_reason(
            &handoff,
            "executing persistence path `/home/u/.bashrc` blocked at runtime"
        ));
    }
}
