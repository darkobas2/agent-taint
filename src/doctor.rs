use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::discover::discover_local;
use crate::ebpf;
use crate::policy::{PolicyMode, fleet_policy_path_for, load_policy};
use crate::state::list_sessions_with_mtime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: String,
    pub os: String,
    pub checks: Vec<DoctorCheck>,
    pub ok_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
}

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

fn check_binary() -> DoctorCheck {
    let exe = std::env::current_exe().ok();
    let on_path = find_on_path("agent-taint");
    match (exe, on_path) {
        (Some(cur), Some(p)) => {
            let cur_canon = fs::canonicalize(&cur).unwrap_or_else(|_| cur.clone());
            let p_canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if cur_canon == p_canon {
                DoctorCheck {
                    name: "binary".into(),
                    status: CheckStatus::Ok,
                    detail: format!("v{} at {}", env!("CARGO_PKG_VERSION"), p.display()),
                    hint: None,
                }
            } else {
                DoctorCheck {
                    name: "binary".into(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "running v{} ({}), but PATH resolves to {}",
                        env!("CARGO_PKG_VERSION"),
                        cur.display(),
                        p.display()
                    ),
                    hint: Some(
                        "Ensure the intended `agent-taint` binary is first on PATH (and run `agent-gate refresh-guards` after upgrading)."
                            .into(),
                    ),
                }
            }
        }
        (Some(cur), None) => DoctorCheck {
            name: "binary".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "running v{} ({}), but `agent-taint` is not on PATH",
                env!("CARGO_PKG_VERSION"),
                cur.display()
            ),
            hint: Some("Install `agent-taint` onto PATH so harness hooks can invoke it.".into()),
        },
        _ => DoctorCheck {
            name: "binary".into(),
            status: CheckStatus::Warn,
            detail: format!("v{} (could not resolve executable path)", env!("CARGO_PKG_VERSION")),
            hint: None,
        },
    }
}

fn check_policy(policy_path: &Path) -> DoctorCheck {
    let fleet_path = fleet_policy_path_for(policy_path);
    let has_fleet = fleet_path.is_file();

    if policy_path.is_file()
        && let Ok(raw) = fs::read_to_string(policy_path)
        && serde_json::from_str::<serde_json::Value>(&raw).is_err()
    {
        return DoctorCheck {
            name: "policy".into(),
            status: CheckStatus::Fail,
            detail: format!("invalid JSON in {}", policy_path.display()),
            hint: Some("Fix syntax errors in policy.json or run `agent-taint init-policy`.".into()),
        };
    }

    match load_policy(policy_path) {
        Ok(pol) => {
            let mode = pol.effective_mode();
            let mode_str = match mode {
                PolicyMode::Taintd => "taintd",
                PolicyMode::Enforce => "enforce",
                PolicyMode::Confirm => "confirm",
                PolicyMode::Guard => "guard",
                PolicyMode::Audit => "audit",
            };
            let fleet_note = if has_fleet {
                let ver = fs::read_to_string(policy_path.with_extension("json.version"))
                    .ok()
                    .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                    .and_then(|v| v.get("version").and_then(|x| x.as_u64()));
                match ver {
                    Some(v) => format!(", fleet-policy v{v}"),
                    None => ", fleet-policy active".into(),
                }
            } else {
                String::new()
            };
            let detail = format!(
                "mode={mode_str}, runtime_supervise={}, strict_shell={}, taint_all_mcp={}, allowed_hosts={}{fleet_note}",
                pol.runtime_supervise,
                pol.strict_shell,
                pol.taint_all_mcp,
                pol.allowed_hosts.len()
            );
            if mode == PolicyMode::Audit {
                DoctorCheck {
                    name: "policy".into(),
                    status: CheckStatus::Warn,
                    detail,
                    hint: Some(
                        "Audit mode logs without blocking. Run `agent-taint mode enforce` (or `guard` / `confirm`) when ready."
                            .into(),
                    ),
                }
            } else {
                DoctorCheck {
                    name: "policy".into(),
                    status: CheckStatus::Ok,
                    detail,
                    hint: None,
                }
            }
        }
        Err(e) => DoctorCheck {
            name: "policy".into(),
            status: CheckStatus::Fail,
            detail: format!("failed to load policy: {e}"),
            hint: Some(format!("Check {}", policy_path.display())),
        },
    }
}

fn check_harnesses(home: Option<&Path>) -> DoctorCheck {
    let report = match discover_local() {
        Ok(r) => r,
        Err(e) => {
            return DoctorCheck {
                name: "harnesses".into(),
                status: CheckStatus::Warn,
                detail: format!("could not scan local harnesses: {e}"),
                hint: None,
            };
        }
    };

    let hooked: Vec<String> = report
        .installed_harnesses
        .difference(&report.unhooked_harnesses)
        .cloned()
        .collect();
    let unhooked: Vec<String> = report.unhooked_harnesses.iter().cloned().collect();

    // Check if Claude Code hook is fail-closed when Claude is hooked.
    let claude_missing_fail_closed = hooked.iter().any(|h| h == "claude")
        && home.is_some_and(|h| {
            let settings = h.join(".claude").join("settings.json");
            fs::read_to_string(settings)
                .map(|s| s.contains("agent-taint") && !s.contains("exit 2"))
                .unwrap_or(false)
        });

    if report.installed_harnesses.is_empty() {
        DoctorCheck {
            name: "harnesses".into(),
            status: CheckStatus::Warn,
            detail: "no supported coding harnesses detected".into(),
            hint: Some(
                "Run `agent-taint install <claude|cursor|vscode|agy|opencode>` to hook a harness."
                    .into(),
            ),
        }
    } else if !unhooked.is_empty() {
        let cmds: Vec<String> = unhooked
            .iter()
            .map(|h| format!("agent-taint install {h}"))
            .collect();
        DoctorCheck {
            name: "harnesses".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "hooked=[{}], unhooked=[{}]",
                hooked.join(", "),
                unhooked.join(", ")
            ),
            hint: Some(format!("Hook remaining harnesses: {}", cmds.join(" && "))),
        }
    } else if claude_missing_fail_closed {
        DoctorCheck {
            name: "harnesses".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "hooked=[{}], but Claude PreToolUse hook is not fail-closed",
                hooked.join(", ")
            ),
            hint: Some("Run `agent-taint install claude --no-setup` to upgrade the hook in place.".into()),
        }
    } else {
        DoctorCheck {
            name: "harnesses".into(),
            status: CheckStatus::Ok,
            detail: format!("all detected harnesses hooked: {}", hooked.join(", ")),
            hint: None,
        }
    }
}

fn check_agent_gate(home: Option<&Path>) -> DoctorCheck {
    let gate_bin = find_on_path("agent-gate");
    let approved_path = home.map(|h| h.join(".config").join("agent-gate").join("approved.json"));
    let has_approved = approved_path.as_ref().is_some_and(|p| p.is_file());

    match (gate_bin, has_approved) {
        (Some(bin), true) => DoctorCheck {
            name: "agent-gate".into(),
            status: CheckStatus::Ok,
            detail: format!(
                "installed at {} (approved.json present)",
                bin.display()
            ),
            hint: None,
        },
        (Some(bin), false) => DoctorCheck {
            name: "agent-gate".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "installed at {}, but no approved.json found",
                bin.display()
            ),
            hint: Some("Run `agent-gate approve .` inside trusted repositories.".into()),
        },
        (None, _) => DoctorCheck {
            name: "agent-gate".into(),
            status: CheckStatus::Warn,
            detail: "not installed on PATH (optional companion for signed repo config pinning)".into(),
            hint: Some("Install from https://github.com/darkobas2/agent-gate to pin CLAUDE.md/hooks/agent-taint.".into()),
        },
    }
}

fn check_sandbox() -> DoctorCheck {
    #[cfg(target_os = "linux")]
    {
        let bwrap = find_on_path("bwrap");
        let landlock = crate::sandbox::landlock_lsm::abi_version();
        match (bwrap, landlock) {
            (Some(b), Some(abi)) => DoctorCheck {
                name: "sandbox".into(),
                status: CheckStatus::Ok,
                detail: format!("bwrap ({}) + Linux Landlock LSM ABI v{abi}", b.display()),
                hint: None,
            },
            (Some(b), None) => DoctorCheck {
                name: "sandbox".into(),
                status: CheckStatus::Ok,
                detail: format!("bwrap ({}); Landlock unavailable", b.display()),
                hint: None,
            },
            (None, Some(abi)) => DoctorCheck {
                name: "sandbox".into(),
                status: CheckStatus::Ok,
                detail: format!("Linux Landlock LSM ABI v{abi} (bwrap not installed)"),
                hint: Some("Install `bubblewrap` for full mount-namespace isolation (`agent-taint wrap`).".into()),
            },
            (None, None) => DoctorCheck {
                name: "sandbox".into(),
                status: CheckStatus::Warn,
                detail: "neither `bwrap` nor Linux Landlock LSM is available".into(),
                hint: Some("Install `bubblewrap` to enable `agent-taint sandbox` / `wrap`.".into()),
            },
        }
    }
    #[cfg(target_os = "macos")]
    {
        if Path::new("/usr/bin/sandbox-exec").is_file() {
            DoctorCheck {
                name: "sandbox".into(),
                status: CheckStatus::Ok,
                detail: "macOS Seatbelt (/usr/bin/sandbox-exec) available".into(),
                hint: None,
            }
        } else {
            DoctorCheck {
                name: "sandbox".into(),
                status: CheckStatus::Warn,
                detail: "/usr/bin/sandbox-exec not found".into(),
                hint: None,
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        DoctorCheck {
            name: "sandbox".into(),
            status: CheckStatus::Warn,
            detail: "OS kernel sandbox not supported on this platform".into(),
            hint: None,
        }
    }
}

fn check_egress() -> DoctorCheck {
    let diag = ebpf::check_support();
    if diag.ready {
        let token_note = if diag.bpf_token_available {
            " + BPF token delegation"
        } else {
            ""
        };
        DoctorCheck {
            name: "egress".into(),
            status: CheckStatus::Ok,
            detail: format!("Linux cgroup v2 eBPF ready{token_note}; --proxy-egress also available"),
            hint: None,
        }
    } else if diag.supported_os {
        let why = diag
            .bpf_error
            .unwrap_or_else(|| "requires CAP_BPF or Linux 6.9+ BPF token".into());
        DoctorCheck {
            name: "egress".into(),
            status: CheckStatus::Ok,
            detail: format!("--proxy-egress ready (eBPF unavailable: {why})"),
            hint: diag.remediation,
        }
    } else {
        DoctorCheck {
            name: "egress".into(),
            status: CheckStatus::Ok,
            detail: "--proxy-egress ready (eBPF is Linux-only)".into(),
            hint: None,
        }
    }
}

fn check_sessions(state_dir: &Path) -> DoctorCheck {
    match list_sessions_with_mtime(state_dir) {
        Ok(list) => {
            let total = list.len();
            let tainted = list.iter().filter(|(s, _)| s.tainted).count();
            let detail = format!("{total} active session(s), {tainted} tainted");
            if tainted > 0 {
                DoctorCheck {
                    name: "sessions".into(),
                    status: CheckStatus::Ok,
                    detail,
                    hint: Some("Run `agent-taint status` to inspect or `agent-taint clear --here` to reset.".into()),
                }
            } else {
                DoctorCheck {
                    name: "sessions".into(),
                    status: CheckStatus::Ok,
                    detail,
                    hint: None,
                }
            }
        }
        Err(e) => DoctorCheck {
            name: "sessions".into(),
            status: CheckStatus::Warn,
            detail: format!("could not read session state dir {}: {e}", state_dir.display()),
            hint: None,
        },
    }
}

fn check_supervise() -> DoctorCheck {
    if crate::supervise::is_supported() {
        DoctorCheck {
            name: "supervise".into(),
            status: CheckStatus::Ok,
            detail: "Linux seccomp_unotify runtime syscall & network supervisor ready".into(),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "supervise".into(),
            status: CheckStatus::Ok,
            detail: "seccomp_unotify unavailable on this platform (static policy active)".into(),
            hint: None,
        }
    }
}

pub fn build_report(policy_path: &Path, state_dir: &Path) -> DoctorReport {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let checks = vec![
        check_binary(),
        check_policy(policy_path),
        check_harnesses(home.as_deref()),
        check_agent_gate(home.as_deref()),
        check_sandbox(),
        check_supervise(),
        check_egress(),
        check_sessions(state_dir),
    ];
    let ok_count = checks.iter().filter(|c| c.status == CheckStatus::Ok).count();
    let warn_count = checks.iter().filter(|c| c.status == CheckStatus::Warn).count();
    let fail_count = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();
    DoctorReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        checks,
        ok_count,
        warn_count,
        fail_count,
    }
}

pub fn run_doctor(policy_path: &Path, state_dir: &Path, json: bool) -> Result<bool> {
    let report = build_report(policy_path, state_dir);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let st = crate::ui::Style::stdout();
        println!(
            "{} {}",
            st.bold("agent-taint doctor"),
            st.dim(&format!("(v{}, {})", report.version, report.os))
        );
        for c in &report.checks {
            let tag = match c.status {
                CheckStatus::Ok => st.ok(),
                CheckStatus::Warn => st.warn(),
                CheckStatus::Fail => st.fail(),
            };
            println!("  {tag} {:<11} {}", c.name, c.detail);
            if let Some(hint) = &c.hint {
                println!("                 {}", st.dim(&format!("-> {hint}")));
            }
        }
        println!(
            "\n{} {}, {}, {}",
            st.bold("Summary:"),
            st.green(&format!("{} ok", report.ok_count)),
            st.yellow(&format!("{} warn", report.warn_count)),
            st.red(&format!("{} fail", report.fail_count)),
        );
    }
    Ok(report.fail_count == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, save_policy};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(tag: &str) -> PathBuf {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-doctor-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn check_policy_warns_on_audit_mode_and_fails_on_corrupt_json() {
        let dir = make_temp_dir("policy");
        let pol_path = dir.join("policy.json");

        // Default (missing) policy -> enforce -> Ok
        let ok = check_policy(&pol_path);
        assert_eq!(ok.status, CheckStatus::Ok);
        assert!(ok.detail.contains("mode=enforce"));

        // Audit mode -> Warn
        let audit_pol = Policy {
            mode: Some(PolicyMode::Audit),
            audit_only: true,
            ..Default::default()
        };
        save_policy(&pol_path, &audit_pol).unwrap();
        let warn = check_policy(&pol_path);
        assert_eq!(warn.status, CheckStatus::Warn);
        assert!(warn.detail.contains("mode=audit"));

        // Corrupt JSON -> Fail
        fs::write(&pol_path, "{not valid json").unwrap();
        let fail = check_policy(&pol_path);
        assert_eq!(fail.status, CheckStatus::Fail);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_report_counts_checks_and_serializes_json() {
        let dir = make_temp_dir("report");
        let pol_path = dir.join("policy.json");
        let state_dir = dir.join("sessions");
        let report = build_report(&pol_path, &state_dir);
        assert_eq!(
            report.checks.len(),
            report.ok_count + report.warn_count + report.fail_count
        );
        assert_eq!(report.fail_count, 0);
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"checks\""));
        assert!(json.contains("\"egress\""));
        let _ = fs::remove_dir_all(&dir);
    }
}
