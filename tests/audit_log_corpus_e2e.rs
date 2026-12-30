//! End-to-end CLI hook regression test across all 5 enforcement modes (`taintd`, `enforce`,
//! `confirm`, `guard`, `audit`) for real-world developer & security scenarios distilled from
//! historical `audit.jsonl` traces.

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-taint")
}

fn run_hook_with_home(
    harness: &str,
    phase: &str,
    home_dir: &Path,
    cache_dir: &Path,
    state_dir: &Path,
    policy_path: &Path,
    payload: &Value,
) -> Output {
    let mut child = Command::new(bin())
        .env("HOME", home_dir)
        .env("XDG_CACHE_HOME", cache_dir)
        .env("XDG_CONFIG_HOME", home_dir.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "hook",
            harness,
            phase,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn agent-taint hook");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn claude_decision(out: &Output) -> String {
    if !out.status.success() {
        return "deny".to_string();
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "allow".to_string();
    }
    let v: Value = serde_json::from_str(trimmed).expect("valid claude hook json");
    v["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .or_else(|| v["permissionDecision"].as_str())
        .unwrap_or("allow")
        .to_string()
}

fn agy_decision(out: &Output) -> String {
    if !out.status.success() {
        return "deny".to_string();
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "allow".to_string();
    }
    let v: Value = serde_json::from_str(trimmed).expect("valid agy hook json");
    v["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .or_else(|| v["decision"].as_str())
        .unwrap_or("allow")
        .to_string()
}

#[test]
fn five_modes_end_to_end_hook_regression_from_audit_log_cases() {
    let root = std::env::temp_dir().join(format!("agent-taint-5mode-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let ws = root.join("work/webapp");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // 1. Test Antigravity (`agy`) sandboxed `jq` pipeline with single-quoted backticks & `>`
    //    in `taintd` mode (both clean and tainted with `strict_shell: true`).
    let policy_path = cfg_dir.join("policy.json");
    let write_mode_policy = |mode: &str, strict_shell: bool, ask_on_git_push: bool| {
        fs::write(
            &policy_path,
            serde_json::to_vec_pretty(&json!({
                "mode": mode,
                "strict_shell": strict_shell,
                "runtime_supervise": false,
                "ask_on_git_push": ask_on_git_push,
                "taint_all_mcp": false,
                "allowed_hosts": [
                    "localhost",
                    "127.0.0.1",
                    "*.github.com",
                    "api.github.com",
                    "192.0.2.10"
                ]
            }))
            .unwrap(),
        )
        .unwrap();
    };

    write_mode_policy("taintd", true, false);
    let jq_agy_payload = json!({
        "conversation_id": "agy-jq-1",
        "tool_name": "run_command",
        "tool_input": {
            "CommandLine": r#"jq -r '[.phase // "", (.reason // "" | gsub("session `[^`]+`"; "session `SID`")), (.count > 0)] | @tsv' /tmp/audit.jsonl | sort | uniq -c | sort -rn | head -n 20"#,
            "BypassSandbox": false
        },
        "cwd": ws.to_str().unwrap()
    });
    let out_jq_clean = run_hook_with_home(
        "agy",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &jq_agy_payload,
    );
    assert_eq!(
        agy_decision(&out_jq_clean),
        "allow",
        "agy sandboxed `jq` pipeline with single-quoted backticks must auto-allow in taintd mode: stderr={}",
        String::from_utf8_lossy(&out_jq_clean.stderr)
    );

    // Taint the agy session via `gh run view --log-failed`, then re-run `jq` under `strict_shell: true`
    let taint_agy = json!({
        "conversation_id": "agy-jq-1",
        "tool_name": "run_command",
        "tool_input": {
            "CommandLine": "gh run view 101 --repo acme/webapp --log-failed",
            "BypassSandbox": false
        },
        "cwd": ws.to_str().unwrap()
    });
    let out_taint_post = run_hook_with_home(
        "agy",
        "post",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &taint_agy,
    );
    assert!(out_taint_post.status.success());

    let out_jq_tainted = run_hook_with_home(
        "agy",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &jq_agy_payload,
    );
    assert_eq!(
        agy_decision(&out_jq_tainted),
        "allow",
        "agy sandboxed `jq` pipeline must also auto-allow when tainted under strict_shell:true"
    );

    // 2. Test all 5 modes (`taintd`, `enforce`, `confirm`, `guard`, `audit`) on Claude hook lifecycle
    for mode in ["taintd", "enforce", "confirm", "guard", "audit"] {
        write_mode_policy(mode, false, false);
        let sid = format!("claude-{mode}");
        let cwd = ws.to_str().unwrap();

        let untrusted_egress = json!({
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": { "command": "openssl s_client -connect stage.untrusted.example:443" },
            "cwd": cwd
        });
        let cred_read = json!({
            "session_id": sid,
            "tool_name": "Read",
            "tool_input": { "file_path": "/home/ops/.claude/.credentials.json" },
            "cwd": cwd
        });
        let outside_edit = json!({
            "session_id": sid,
            "tool_name": "Edit",
            "tool_input": { "file_path": "/tmp/other-project/main.yml" },
            "cwd": cwd
        });
        let gh_review = json!({
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": { "command": "gh pr review 42 -R acme/webapp --approve -b 'LGTM: `!currentChainId` ok'" },
            "cwd": cwd
        });

        // --- Phase A: Clean session ---
        let eg_clean = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &untrusted_egress,
        ));
        let cr_clean = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &cred_read,
        ));
        let ed_clean = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &outside_edit,
        ));
        let rv_clean = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &gh_review,
        ));

        match mode {
            "taintd" => {
                assert_eq!(eg_clean, "ask", "clean taintd unsupervised untrusted egress");
                assert_eq!(cr_clean, "deny", "clean taintd blocks credential Read");
                assert_eq!(ed_clean, "ask", "clean taintd asks on out-of-workspace Edit");
                assert_eq!(rv_clean, "allow", "clean taintd allows gh pr review when ask_on_git_push:false");
            }
            "guard" => {
                assert_eq!(eg_clean, "deny", "stateless guard blocks untrusted egress even when clean");
                assert_eq!(cr_clean, "deny", "stateless guard blocks credential Read even when clean");
                assert_eq!(ed_clean, "allow", "guard allows non-persistence Edit");
                assert_eq!(rv_clean, "allow", "guard allows gh pr review to allowlisted github.com");
            }
            "enforce" | "confirm" | "audit" => {
                assert_eq!(eg_clean, "allow", "clean {mode} allows untrusted egress before taint");
                assert_eq!(cr_clean, "allow", "clean {mode} allows credential Read before taint");
                assert_eq!(ed_clean, "allow", "clean {mode} allows Edit");
                assert_eq!(rv_clean, "allow", "clean {mode} allows gh pr review");
            }
            _ => unreachable!(),
        }

        // --- Phase B: Taint the session via `gh pr view` in PostToolUse ---
        let pr_view_post = json!({
            "session_id": sid,
            "tool_name": "Bash",
            "tool_input": { "command": "gh pr view 42 -R acme/webapp" },
            "cwd": cwd
        });
        assert!(
            run_hook_with_home(
                "claude",
                "post",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &pr_view_post,
            )
            .status
            .success()
        );

        let eg_tainted = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &untrusted_egress,
        ));
        let cr_tainted = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &cred_read,
        ));
        let ed_tainted = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &outside_edit,
        ));
        let eval_tainted = claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &json!({
                "session_id": sid,
                "tool_name": "Bash",
                "tool_input": { "command": "eval \"$CMD\"" },
                "cwd": cwd
            }),
        ));

        match mode {
            "taintd" => {
                assert_eq!(eg_tainted, "deny", "tainted taintd blocks untrusted egress");
                assert_eq!(cr_tainted, "deny", "tainted taintd blocks credential Read");
                assert_eq!(ed_tainted, "deny", "tainted taintd blocks out-of-workspace Edit");
                assert_eq!(eval_tainted, "deny", "tainted taintd blocks dynamic eval");
            }
            "enforce" | "guard" => {
                assert_eq!(eg_tainted, "deny", "tainted {mode} blocks untrusted egress");
                assert_eq!(cr_tainted, "deny", "tainted {mode} blocks credential Read");
                assert_eq!(ed_tainted, "allow", "{mode} allows non-persistence Edit");
                assert_eq!(eval_tainted, "deny", "tainted {mode} blocks dynamic eval");
            }
            "confirm" => {
                assert_eq!(eg_tainted, "ask", "tainted confirm prompts on untrusted egress");
                assert_eq!(cr_tainted, "ask", "tainted confirm prompts on credential Read");
                assert_eq!(ed_tainted, "allow", "confirm allows non-persistence Edit");
                assert_eq!(eval_tainted, "deny", "tainted confirm still hard-denies dynamic eval");
            }
            "audit" => {
                assert_eq!(eg_tainted, "allow", "audit mode never blocks untrusted egress");
                assert_eq!(cr_tainted, "allow", "audit mode never blocks credential Read");
                assert_eq!(ed_tainted, "allow", "audit mode never blocks Edit");
                assert_eq!(eval_tainted, "allow", "audit mode never blocks eval");
            }
            _ => unreachable!(),
        }
    }

    // Verify `audit` mode recorded `"audit_only":true` entries in `audit.jsonl`
    let audit_log = fs::read_to_string(cache.join("agent-taint/audit.jsonl"))
        .expect("audit.jsonl written during hook runs");
    assert!(
        audit_log.contains("\"audit_only\":true"),
        "expected audit mode to log audit_only:true events into audit.jsonl"
    );

    // 3a. Built-in CVE registries (`nvd.nist.gov`, `services.nvd.nist.gov`) in `taintd`/`standard`
    //     auto-allow without confirmation prompts AND keep the session untainted!
    write_mode_policy("taintd", false, false);
    let nvd_html = json!({
        "session_id": "cve-workflow",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://nvd.nist.gov/vuln/detail/cve-2025-4123" },
        "cwd": ws.to_str().unwrap()
    });
    let nvd_pre1 = run_hook_with_home(
        "claude",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &nvd_html,
    );
    assert_eq!(
        claude_decision(&nvd_pre1),
        "allow",
        "built-in CVE registry nvd.nist.gov must auto-allow in taintd/standard mode"
    );
    let nvd_post1 = run_hook_with_home(
        "claude",
        "post",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &nvd_html,
    );
    assert!(nvd_post1.status.success());
    assert!(
        !String::from_utf8_lossy(&nvd_post1.stdout).contains("session tainted"),
        "built-in CVE registry lookup must NOT taint session"
    );
    let nvd_api = json!({
        "session_id": "cve-workflow",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-4123" },
        "cwd": ws.to_str().unwrap()
    });
    assert_eq!(
        claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &nvd_api,
        )),
        "allow",
        "built-in CVE API services.nvd.nist.gov must auto-allow without blocking"
    );

    // 3b. Unlisted vendor domain (`vendor-example.org` -> `docs.vendor-example.org` companion prediction
    //     + persisted inline `taintd` approval).
    let vendor_html = json!({
        "session_id": "vendor-companion-workflow",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://vendor-example.org/advisories/cve-2026-0001" },
        "cwd": ws.to_str().unwrap()
    });
    assert_eq!(
        claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &vendor_html,
        )),
        "ask"
    );
    let vendor_post = run_hook_with_home(
        "claude",
        "post",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &vendor_html,
    );
    assert!(vendor_post.status.success());
    let saved_pol = fs::read_to_string(&policy_path).unwrap();
    assert!(
        saved_pol.contains("vendor-example.org"),
        "inline approval in taintd mode must persist `vendor-example.org` to local policy.json"
    );
    let vendor_docs = json!({
        "session_id": "vendor-companion-workflow",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://docs.vendor-example.org/releases/latest" },
        "cwd": ws.to_str().unwrap()
    });
    assert_eq!(
        claude_decision(&run_hook_with_home(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &vendor_docs,
        )),
        "allow",
        "docs.vendor-example.org companion domain must auto-allow once vendor-example.org is approved"
    );

    // Step 4: Clean session runs `curl` GET on an advisory page, gets tainted, and re-runs `curl` GET
    // on that exact same URL 3 seconds later to `grep` version numbers -> auto-allows!
    let adv_step1 = json!({
        "session_id": "advisory-curl-refetch",
        "tool_name": "Bash",
        "tool_input": {
            "command": "curl -sfL --compressed https://grafana.com/security/security-advisories/cve-2026-142621 | head -n 30"
        },
        "cwd": ws.to_str().unwrap()
    });
    assert!(
        run_hook_with_home(
            "claude",
            "post",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &adv_step1,
        )
        .status
        .success()
    );
    let adv_step2 = json!({
        "session_id": "advisory-curl-refetch",
        "tool_name": "Bash",
        "tool_input": {
            "command": "curl -sfL --compressed https://grafana.com/security/security-advisories/cve-2026-142621 | grep -oE '13\\.[0-9]+\\.[0-9]+'"
        },
        "cwd": ws.to_str().unwrap()
    });
    let adv_pre2 = run_hook_with_home(
        "claude",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &adv_step2,
    );
    assert_eq!(
        claude_decision(&adv_pre2),
        "allow",
        "exact clean-fetched advisory URL re-read must auto-allow after PostToolUse taint"
    );

    // Step 5: Private Claude Code session scratchpad (`/tmp/claude-<uid>/<project>/<session>/scratchpad/...`):
    // reading spec files inside the private mode-0700 scratchpad must NOT taint subagents or parent,
    // and writing helper scripts into the session's own scratchpad must auto-allow!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let uid = unsafe { libc::getuid() };
        let claude_tmp_base = std::path::PathBuf::from(format!("/tmp/claude-{uid}"));
        let created_base = !claude_tmp_base.exists();
        if created_base {
            let _ = fs::create_dir_all(&claude_tmp_base);
            let _ = fs::set_permissions(&claude_tmp_base, fs::Permissions::from_mode(0o700));
        }
        let base_ok = fs::symlink_metadata(&claude_tmp_base).is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            m.file_type().is_dir() && m.uid() == uid && (m.mode() & 0o077) == 0
        });
        if base_ok {
            let scratch_sid = format!("scratch-sess-{}", std::process::id());
            let scratch_dir = claude_tmp_base
                .join("-work-webapp")
                .join(&scratch_sid)
                .join("scratchpad")
                .join("relay");
            fs::create_dir_all(&scratch_dir).unwrap();
            let spec_md = scratch_dir.join("relay-proxy.md");
            fs::write(&spec_md, "# Relay proxy spec\n").unwrap();

            // Subagent reads scratchpad spec -> must NOT taint subagent or parent!
            let sub_sid = format!("{scratch_sid}--sub--devops1");
            let read_scratch = json!({
                "session_id": sub_sid,
                "tool_name": "Read",
                "tool_input": { "file_path": spec_md.to_str().unwrap() },
                "cwd": ws.to_str().unwrap()
            });
            let post_read = run_hook_with_home(
                "claude",
                "post",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &read_scratch,
            );
            assert!(post_read.status.success());
            assert!(
                !String::from_utf8_lossy(&post_read.stdout).contains("session tainted"),
                "reading private Claude session scratchpad must NOT taint session"
            );

            // Writing `add.sh` into own session's scratchpad auto-allows without outside-workspace prompt/block,
            // while writing into ANOTHER session's scratchpad still asks/blocks!
            let own_script = claude_tmp_base
                .join("-work-webapp")
                .join(&scratch_sid)
                .join("scratchpad/vaultadd/add.sh");
            let write_own = json!({
                "session_id": scratch_sid,
                "tool_name": "Write",
                "tool_input": {
                    "file_path": own_script.to_str().unwrap(),
                    "content": "#!/usr/bin/env bash\necho ok\n"
                },
                "cwd": ws.to_str().unwrap()
            });
            assert_eq!(
                claude_decision(&run_hook_with_home(
                    "claude",
                    "pre",
                    &home,
                    &cache,
                    &state_dir,
                    &policy_path,
                    &write_own,
                )),
                "allow",
                "writing to own private session scratchpad must auto-allow in taintd mode"
            );

            let other_script = claude_tmp_base
                .join("-work-webapp")
                .join("different-session-id")
                .join("scratchpad/vaultadd/add.sh");
            let write_other = json!({
                "session_id": scratch_sid,
                "tool_name": "Write",
                "tool_input": {
                    "file_path": other_script.to_str().unwrap(),
                    "content": "#!/usr/bin/env bash\n"
                },
                "cwd": ws.to_str().unwrap()
            });
            assert_eq!(
                claude_decision(&run_hook_with_home(
                    "claude",
                    "pre",
                    &home,
                    &cache,
                    &state_dir,
                    &policy_path,
                    &write_other,
                )),
                "ask",
                "writing to a different session's scratchpad must still prompt confirmation"
            );

            let _ = fs::remove_dir_all(claude_tmp_base.join("-work-webapp").join(&scratch_sid));
            if created_base {
                let _ = fs::remove_dir(&claude_tmp_base);
            }
        }
    }

    let _ = fs::remove_dir_all(&root);
}
