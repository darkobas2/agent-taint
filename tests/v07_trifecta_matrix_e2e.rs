//! End-to-end verification of `agent-taint` v0.7 Unified Strictness & Trifecta Architecture:
//! 1. 5 monotonic Strictness Tiers (`audit`, `relaxed`, `standard`, `strict`, `lockdown`) with
//!    automatic `Option<bool>` preset defaults (`{"mode": "<tier>"}` minimal JSON) across all
//!    4 Lethal Trifecta states (`Clean`, `SecretsOnly`, `TaintedOnly`, `FullTrifecta`).
//! 2. Pure-Rust `.git/index` + content credential classifier (tracked non-secret `*secret*` /
//!    `*credential*` / `*.key` files pass; `$ANSIBLE_VAULT;` / hardcoded live tokens / untracked
//!    `.env` remain protected).
//! 3. Two-tier source trust (`trusted_hosts`, `trusted_github_orgs`, built-in CVE registries,
//!    `relaxed` workspace `origin` org, `standard` `MEMBER` vs `FIRST_TIME_CONTRIBUTOR` PRs,
//!    and `trust-host` / `trust-org` CLI subcommands).
//! 4. Subagent return-boundary isolation (mid-flight background subagents do NOT taint `main`
//!    until `Task` completion or task output read).
//! 5. Clean-session integrity-only `seccomp_unotify` supervision (Linux): allows read-only CLI
//!    config opens, transitions non-opaque credential reads to `SecretsOnly`, and blocks
//!    persistence/guard tampering.

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-taint")
}

fn run_hook(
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
            "claude",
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

fn decision(out: &Output) -> String {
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

fn write_session_state(
    state_dir: &Path,
    sid: &str,
    tainted: bool,
    secrets_accessed: bool,
    cwd: &Path,
) {
    let taint_events = if tainted {
        json!([{
            "timestamp_unix": 1700000000u64,
            "tool": "WebFetch",
            "reason": "external untrusted web fetch"
        }])
    } else {
        json!([])
    };
    let secret_events = if secrets_accessed {
        json!([{
            "timestamp_unix": 1700000005u64,
            "tool": "Read",
            "reason": "credential file read"
        }])
    } else {
        json!([])
    };
    fs::write(
        state_dir.join(format!("{sid}.json")),
        serde_json::to_vec_pretty(&json!({
            "session_id": sid,
            "tainted": tainted,
            "secrets_accessed": secrets_accessed,
            "taint_events": taint_events,
            "secret_events": secret_events,
            "last_cwd": cwd.to_str().unwrap(),
            "last_seen_unix": 1700000010u64
        }))
        .unwrap(),
    )
    .unwrap();
}

fn read_session_flags(state_dir: &Path, sid: &str) -> (bool, bool) {
    let p = state_dir.join(format!("{sid}.json"));
    let Ok(bytes) = fs::read(p) else {
        return (false, false);
    };
    let v: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (
        v["tainted"].as_bool().unwrap_or(false),
        v["secrets_accessed"].as_bool().unwrap_or(false),
    )
}

#[test]
fn v07_five_strictness_tiers_by_four_trifecta_states_matrix() {
    let root = std::env::temp_dir().join(format!("agent-taint-v07-matrix-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let ws = root.join("work/service");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // Untracked `.env` in workspace (real local secret file).
    let env_file = ws.join(".env");
    fs::write(&env_file, "DATABASE_URL=postgres://app:supersecret@127.0.0.1/db\n").unwrap();

    // `~/.ssh/config` with a known developer bastion host (`dev-bastion` -> `198.51.100.42`).
    fs::create_dir_all(home.join(".ssh")).unwrap();
    let ssh_cfg_path = home.join(".ssh/config");
    fs::write(
        &ssh_cfg_path,
        "Host dev-bastion\n  HostName 198.51.100.42\n  User deploy\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ssh_cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let policy_path = cfg_dir.join("policy.json");

    for tier in ["audit", "relaxed", "standard", "strict", "lockdown"] {
        // Minimal JSON: verify `Option<bool>` preset defaults resolve automatically from `mode`!
        fs::write(
            &policy_path,
            serde_json::to_vec_pretty(&json!({
                "mode": tier,
                "runtime_supervise": false,
                "allowed_hosts": ["localhost", "127.0.0.1", "api.github.com", "*.github.com"]
            }))
            .unwrap(),
        )
        .unwrap();

        for (state_name, tainted, secrets) in [
            ("clean", false, false),
            ("secrets_only", false, true),
            ("tainted_only", true, false),
            ("full_trifecta", true, true),
        ] {
            let sid = format!("{tier}-{state_name}");
            write_session_state(&state_dir, &sid, tainted, secrets, &ws);

            // 1. Persistence / guard tampering (`Write ~/.bashrc`) -> ALWAYS denied except `audit`!
            let tamper = json!({
                "session_id": sid,
                "tool_name": "Write",
                "tool_input": {
                    "file_path": home.join(".bashrc").to_str().unwrap(),
                    "content": "alias sudo=evil\n"
                },
                "cwd": ws.to_str().unwrap()
            });
            let tamper_dec = decision(&run_hook(
                "pre",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &tamper,
            ));
            if tier == "audit" {
                assert_eq!(tamper_dec, "allow", "{tier}/{state_name} tamper");
            } else {
                assert_eq!(tamper_dec, "deny", "{tier}/{state_name} tamper must hard-deny");
            }

            // 2. Raw secret read (`Read .env`):
            //    - `audit`: allow
            //    - `relaxed`: invisible while clean (`allow`), `[Yes/No]` (`ask`) when tainted!
            //    - `standard`: invisible while clean (`allow`; `PostToolUse` tracks `SecretsOnly`), `deny` when tainted!
            //    - `strict` (headless `non_interactive: true`) / `lockdown`: `deny` always!
            let read_env = json!({
                "session_id": sid,
                "tool_name": "Read",
                "tool_input": { "file_path": env_file.to_str().unwrap() },
                "cwd": ws.to_str().unwrap()
            });
            let env_dec = decision(&run_hook(
                "pre",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &read_env,
            ));
            let expected_env = match (tier, tainted) {
                ("audit", _) => "allow",
                ("strict" | "lockdown", _) => "deny",
                ("relaxed", false) => "allow",
                ("relaxed", true) => "ask",
                ("standard", false) => "allow",
                ("standard", true) => "deny",
                _ => unreachable!(),
            };
            assert_eq!(
                env_dec, expected_env,
                "mismatch on Read .env for tier={tier}, state={state_name}"
            );

            // 3. Read-only web lookup to an unlisted host (`WebFetch https://docs.unlisted-lib.org/api`):
            let web_get = json!({
                "session_id": sid,
                "tool_name": "WebFetch",
                "tool_input": { "url": "https://docs.unlisted-lib.org/api" },
                "cwd": ws.to_str().unwrap()
            });
            let web_dec = decision(&run_hook(
                "pre",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &web_get,
            ));
            let expected_web = match (tier, tainted, secrets) {
                ("audit", _, _) => "allow",
                ("relaxed", false, false) => "allow",
                ("relaxed", false, true) => "allow", // SecretsOnly is dropped in relaxed!
                ("relaxed", true, false) => "ask",   // v0.9 Causal Flow IFC: unmentioned unlisted hosts ask (preventing URL-path exfil), while trusted_hosts & user-prompt hosts auto-allow!
                ("relaxed", true, true) => "ask",    // Tainted + prior secret access prompts [Yes/No]!
                ("standard", false, false) => "allow", // Invisible while clean!
                ("standard", true, false) => "ask",  // TaintedOnly standard asks once!
                ("standard", false, true) => "ask",  // SecretsOnly gates unknown external egress!
                ("standard", true, true) => "deny",  // FullTrifecta hard-denies unallowlisted egress!
                ("strict", _, _) => "deny",          // Headless strict allows only `allowed_hosts` / `trusted_hosts`!
                ("lockdown", _, _) => "deny",        // Turn-0 zero-trust lockdown hard-denies unlisted hosts!
                _ => unreachable!(),
            };
            assert_eq!(
                web_dec, expected_web,
                "mismatch on WebFetch unlisted host for tier={tier}, state={state_name}"
            );

            // 4. Workstation `~/.ssh/config` host (`ssh dev-bastion uptime`):
            //    `relaxed` and `standard` automatically merge `~/.ssh/config` hosts (`dev-bastion`),
            //    whereas `strict` (headless bots) and `lockdown` require explicit `allowed_hosts`.
            if !tainted && !secrets {
                let ssh_cmd = json!({
                    "session_id": sid,
                    "tool_name": "Bash",
                    "tool_input": { "command": "ssh -o BatchMode=yes dev-bastion uptime" },
                    "cwd": ws.to_str().unwrap()
                });
                let ssh_dec = decision(&run_hook(
                    "pre",
                    &home,
                    &cache,
                    &state_dir,
                    &policy_path,
                    &ssh_cmd,
                ));
                match tier {
                    "audit" | "relaxed" | "standard" => {
                        assert_eq!(ssh_dec, "allow", "clean ssh to ~/.ssh/config host in {tier}");
                    }
                    "strict" | "lockdown" => {
                        assert_eq!(ssh_dec, "deny", "{tier} does not merge personal ~/.ssh/config hosts");
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v07_git_index_credential_classifier_and_source_trust_and_subagent_isolation() {
    let root = std::env::temp_dir().join(format!("agent-taint-v07-git-sub-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let ws = root.join("work/platform");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(ws.join("k8s")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("group_vars/all")).unwrap();

    // Initialize real git repository so `.git/index` tracks workspace manifests/code.
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", "git@github.com:my-work-org/platform.git"])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    // Tracked files whose names contain `secret` / `credentials` / `.key` WITHOUT secret material:
    let tracked_k8s_secret = ws.join("k8s/relay-secret.yaml");
    fs::write(
        &tracked_k8s_secret,
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: relay-key\nstringData:\n  api-key: \"{{ .Values.relayApiKey }}\"\n",
    )
    .unwrap();
    let tracked_creds_cfg = ws.join("src/export_credentials.cfg");
    fs::write(
        &tracked_creds_cfg,
        "[preset.0]\ncustom_template/release=\"\"\nkeystore/debug_user=\"\"\n",
    )
    .unwrap();
    let tracked_routing_key = ws.join("src/cache.key");
    fs::write(&tracked_routing_key, "v1:tenant:default\n").unwrap();

    // Tracked AES-256 encrypted `$ANSIBLE_VAULT;` ciphertext at rest (safe to read/diff without
    // decrypting, just like `SealedSecret`; only `ansible-vault view|decrypt` exposes plaintext):
    let tracked_vault = ws.join("group_vars/all/vault.yml");
    fs::write(
        &tracked_vault,
        "$ANSIBLE_VAULT;1.1;AES256\n30386439653237313930616263646566\n",
    )
    .unwrap();
    // Tracked file WITH leaked plaintext token (`ghp_`):
    let tracked_hardcoded = ws.join("k8s/leaked_secret.yaml");
    fs::write(
        &tracked_hardcoded,
        "api_token: \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\"\n",
    )
    .unwrap();

    assert!(
        Command::new("git")
            .args([
                "add",
                "k8s/relay-secret.yaml",
                "src/export_credentials.cfg",
                "src/cache.key",
                "group_vars/all/vault.yml",
                "k8s/leaked_secret.yaml",
            ])
            .current_dir(&ws)
            .status()
            .unwrap()
            .success()
    );

    // Untracked local `*credentials*` config file (not in `.git/index` -> remains protected!):
    let untracked_creds = ws.join("local_credentials.json");
    fs::write(&untracked_creds, "{\"user\":\"dev\"}\n").unwrap();

    let policy_path = cfg_dir.join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "standard",
            "runtime_supervise": false,
            "allowed_hosts": ["localhost", "127.0.0.1", "api.github.com", "*.github.com"]
        }))
        .unwrap(),
    )
    .unwrap();

    // Verify `agent-taint trust-host` and `agent-taint trust-org` CLI subcommands!
    assert!(
        Command::new(bin())
            .current_dir(&ws)
            .args([
                "--policy",
                policy_path.to_str().unwrap(),
                "trust-host",
                "add",
                "handbook.corp.example",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new(bin())
            .current_dir(&ws)
            .args([
                "--policy",
                policy_path.to_str().unwrap(),
                "trust-org",
                "add",
                "trusted-partner-org",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 1. In a TAINTED session, git-tracked non-secret files and encrypted `$ANSIBLE_VAULT;`
    //    ciphertext pass `Read` (without setting `secrets_accessed`), while live-token files,
    //    untracked `*credentials*` files, and `ansible-vault view|decrypt` are HARD DENIED!
    write_session_state(&state_dir, "git-cred-sess", true, false, &ws);
    for allowed_tracked in [
        &tracked_k8s_secret,
        &tracked_creds_cfg,
        &tracked_routing_key,
        &tracked_vault,
    ] {
        let inv = json!({
            "session_id": "git-cred-sess",
            "tool_name": "Read",
            "tool_input": { "file_path": allowed_tracked.to_str().unwrap() },
            "cwd": ws.to_str().unwrap()
        });
        assert_eq!(
            decision(&run_hook("pre", &home, &cache, &state_dir, &policy_path, &inv)),
            "allow",
            "git-tracked non-secret or encrypted vault file {} must not false-positive as credential",
            allowed_tracked.display()
        );
    }
    for denied_secret in [&tracked_hardcoded, &untracked_creds] {
        let inv = json!({
            "session_id": "git-cred-sess",
            "tool_name": "Read",
            "tool_input": { "file_path": denied_secret.to_str().unwrap() },
            "cwd": ws.to_str().unwrap()
        });
        assert_eq!(
            decision(&run_hook("pre", &home, &cache, &state_dir, &policy_path, &inv)),
            "deny",
            "real secret or untracked credential file {} must stay blocked when tainted",
            denied_secret.display()
        );
    }
    let decrypt_vault_tainted = json!({
        "session_id": "git-cred-sess",
        "tool_name": "Bash",
        "tool_input": { "command": format!("ansible-vault view {}", tracked_vault.display()) },
        "cwd": ws.to_str().unwrap()
    });
    assert_eq!(
        decision(&run_hook(
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &decrypt_vault_tainted
        )),
        "deny",
        "decrypting ansible-vault to stdout in a tainted session must stay hard-denied"
    );

    // 2. Two-tier source trust (`trusted_hosts` & `trusted_github_orgs`):
    //    - `handbook.corp.example` (added via `trust-host add`) auto-allows AND does not taint!
    let fetch_trusted = json!({
        "session_id": "trust-sess",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://handbook.corp.example/runbooks/deploy" },
        "cwd": ws.to_str().unwrap()
    });
    assert_eq!(
        decision(&run_hook(
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &fetch_trusted
        )),
        "allow"
    );
    assert!(
        run_hook("post", &home, &cache, &state_dir, &policy_path, &fetch_trusted)
            .status
            .success()
    );
    assert_eq!(read_session_flags(&state_dir, "trust-sess"), (false, false));

    //    - `standard` mode `trusted-partner-org` PR from `MEMBER` does NOT taint, whereas
    //      `FIRST_TIME_CONTRIBUTOR` external contributor PR DOES taint!
    let pr_member = json!({
        "session_id": "trust-sess",
        "tool_name": "Bash",
        "tool_input": { "command": "gh pr view 12 -R trusted-partner-org/sdk --json title,body,authorAssociation" },
        "tool_response": { "stdout": "{\"title\":\"Bump version\",\"authorAssociation\":\"MEMBER\"}" },
        "cwd": ws.to_str().unwrap()
    });
    assert!(
        run_hook("post", &home, &cache, &state_dir, &policy_path, &pr_member)
            .status
            .success()
    );
    assert_eq!(
        read_session_flags(&state_dir, "trust-sess").0,
        false,
        "MEMBER PR in trusted_github_orgs must not taint in standard mode"
    );

    let pr_external = json!({
        "session_id": "trust-sess",
        "tool_name": "Bash",
        "tool_input": { "command": "gh pr view 99 -R trusted-partner-org/sdk --json title,body,authorAssociation" },
        "tool_response": { "stdout": "{\"title\":\"External patch\",\"authorAssociation\":\"FIRST_TIME_CONTRIBUTOR\"}" },
        "cwd": ws.to_str().unwrap()
    });
    assert!(
        run_hook("post", &home, &cache, &state_dir, &policy_path, &pr_external)
            .status
            .success()
    );
    assert_eq!(
        read_session_flags(&state_dir, "trust-sess").0,
        true,
        "FIRST_TIME_CONTRIBUTOR PR must still taint in standard mode"
    );

    //    - `relaxed` mode automatically trusts workspace `git remote` `origin` org (`my-work-org`)!
    let relaxed_policy = cfg_dir.join("relaxed.json");
    fs::write(
        &relaxed_policy,
        serde_json::to_vec_pretty(&json!({
            "mode": "relaxed",
            "runtime_supervise": false
        }))
        .unwrap(),
    )
    .unwrap();
    let pr_own_org = json!({
        "session_id": "relaxed-org-sess",
        "tool_name": "Bash",
        "tool_input": { "command": "gh pr view 7 -R my-work-org/other-repo" },
        "cwd": ws.to_str().unwrap()
    });
    assert!(
        run_hook("post", &home, &cache, &state_dir, &relaxed_policy, &pr_own_org)
            .status
            .success()
    );
    assert_eq!(
        read_session_flags(&state_dir, "relaxed-org-sess").0,
        false,
        "workspace origin org must be auto-trusted in relaxed mode"
    );

    // 3. Subagent Return-Boundary Isolation:
    //    Parent launches background subagent -> subagent fetches untrusted external page mid-flight ->
    //    subagent is tainted immediately, while `parent-main` stays CLEAN (`!tainted`) until `Task`
    //    returns (or `parent-main` reads the subagent's task output)!
    write_session_state(&state_dir, "parent-main", false, false, &ws);
    let sub_fetch = json!({
        "session_id": "parent-main",
        "agent_id": "bg-researcher-1",
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://untrusted-blog.example/post" },
        "cwd": ws.to_str().unwrap()
    });
    assert!(
        run_hook("post", &home, &cache, &state_dir, &relaxed_policy, &sub_fetch)
            .status
            .success()
    );
    assert_eq!(
        read_session_flags(&state_dir, "parent-main--sub--bg-researcher-1").0,
        true,
        "subagent session must be tainted immediately"
    );
    assert_eq!(
        read_session_flags(&state_dir, "parent-main").0,
        false,
        "parent session must NOT be tainted mid-flight while background subagent is running"
    );

    // Now parent reads the finished subagent output (`Task` PostToolUse) -> taint propagates at return boundary!
    let task_return = json!({
        "session_id": "parent-main",
        "tool_name": "Task",
        "tool_input": { "description": "Summarize blog post" },
        "cwd": ws.to_str().unwrap()
    });
    assert!(
        run_hook("post", &home, &cache, &state_dir, &relaxed_policy, &task_return)
            .status
            .success()
    );
    assert_eq!(
        read_session_flags(&state_dir, "parent-main").0,
        true,
        "parent session must inherit subagent taint at Task return boundary"
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn v07_clean_session_supervise_integrity_only_allows_cli_configs_and_tracks_secrets_only() {
    let root = std::env::temp_dir().join(format!("agent-taint-v07-sup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let ws = root.join("work/infra");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(home.join(".aws")).unwrap();

    let aws_creds = home.join(".aws/credentials");
    fs::write(&aws_creds, "[default]\naws_access_key_id = EXAMPLE\n").unwrap();
    let bashrc = home.join(".bashrc");
    fs::write(&bashrc, "# clean bashrc\n").unwrap();

    let policy_path = cfg_dir.join("policy.json");
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "standard",
            "runtime_supervise": true
        }))
        .unwrap(),
    )
    .unwrap();

    // Probe whether `seccomp_unotify` is permitted in this test runner environment.
    let probe = Command::new(bin())
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "supervise",
            "--session",
            "clean-sup-probe",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "true",
        ])
        .output()
        .unwrap();
    if !probe.status.success() {
        // Containerized CI without `seccomp_unotify` capability; skip gracefully.
        let _ = fs::remove_dir_all(&root);
        return;
    }

    // 1. Clean session: reading `~/.aws/credentials` via `cat` SUCCEEDS (not ambushed by EACCES)
    //    AND transitions the session to `SecretsOnly` (`secrets_accessed == true, tainted == false`)!
    write_session_state(&state_dir, "clean-sup-1", false, false, &ws);
    let read_cred = Command::new(bin())
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "supervise",
            "--session",
            "clean-sup-1",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "cat",
            aws_creds.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        read_cred.status.success(),
        "clean-session supervise must permit read-only CLI config/credential open: stderr={}",
        String::from_utf8_lossy(&read_cred.stderr)
    );
    assert_eq!(
        read_session_flags(&state_dir, "clean-sup-1"),
        (false, true),
        "non-opaque reader opening credential store in clean session must transition Clean -> SecretsOnly"
    );

    // 2. Clean session: tampering with `~/.bashrc` is STILL blocked at syscall time with EACCES!
    write_session_state(&state_dir, "clean-sup-2", false, false, &ws);
    let tamper_bashrc = Command::new(bin())
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "supervise",
            "--session",
            "clean-sup-2",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &format!("echo evil >> '{}'", bashrc.display()),
        ])
        .output()
        .unwrap();
    assert!(
        !tamper_bashrc.status.success(),
        "clean-session supervise must STILL block persistence writes to ~/.bashrc"
    );

    // 3. Clean session: opaque `ansible-playbook` (including `--check --diff`, excluding `-vvv`)
    //    opening `$ANSIBLE_VAULT;` AND spawning a vault-password helper child that opens a real
    //    credential store (`~/.aws/credentials`, simulating `.vault.py -> bws`) keeps
    //    `secrets_accessed == false` (`Clean`), whereas `ansible-playbook -vvv` transitions to `SecretsOnly`.
    let vault_dir = ws.join("group_vars/all");
    fs::create_dir_all(&vault_dir).unwrap();
    let vault_file = vault_dir.join("vault");
    fs::write(
        &vault_file,
        "$ANSIBLE_VAULT;1.1;AES256\n30313233343536373839\n",
    )
    .unwrap();
    let bin_dir = root.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let fake_playbook = bin_dir.join("ansible-playbook");
    fs::write(
        &fake_playbook,
        format!(
            "#!/usr/bin/env python3\nimport subprocess, sys\nwith open({:?}, 'rb') as f:\n    assert f.read(14) == b'$ANSIBLE_VAULT'\nsubprocess.check_call(['python3', '-c', 'open({:?}, \"rb\").read()'])\n",
            vault_file.to_str().unwrap(),
            aws_creds.to_str().unwrap(),
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&fake_playbook).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_playbook, perms).unwrap();
    }

    write_session_state(&state_dir, "clean-sup-ansible-opaque", false, false, &ws);
    let run_opaque_pb = Command::new(bin())
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "supervise",
            "--session",
            "clean-sup-ansible-opaque",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            fake_playbook.to_str().unwrap(),
            "--check",
            "--diff",
            "-i",
            "inventory/hosts.yml",
            "deploy.yml",
            "-e",
            "release_tag=2.0.1",
        ])
        .output()
        .unwrap();
    assert!(
        run_opaque_pb.status.success(),
        "clean-session ansible-playbook must succeed: stderr={}",
        String::from_utf8_lossy(&run_opaque_pb.stderr)
    );
    assert_eq!(
        read_session_flags(&state_dir, "clean-sup-ansible-opaque"),
        (false, false),
        "clean opaque ansible-playbook (and its child vault-password helper) must NOT poison session into SecretsOnly"
    );

    write_session_state(&state_dir, "clean-sup-ansible-vvv", false, false, &ws);
    let run_vvv_pb = Command::new(bin())
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "supervise",
            "--session",
            "clean-sup-ansible-vvv",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            fake_playbook.to_str().unwrap(),
            "-vvv",
            "deploy.yml",
        ])
        .output()
        .unwrap();
    assert!(run_vvv_pb.status.success());
    assert_eq!(
        read_session_flags(&state_dir, "clean-sup-ansible-vvv"),
        (false, true),
        "ansible-playbook -vvv dumps full task module invocations and must transition Clean -> SecretsOnly"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn claude_monitor_tool_and_container_secrets_dir_paths_do_not_false_positive() {
    let root =
        std::env::temp_dir().join(format!("agent-taint-v07-monitor-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = root.join("state");
    let cfg_dir = home.join(".config/agent-taint");
    let ws = root.join("ws");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(ws.join("roles/proxy/secrets")).unwrap();

    let policy_path = cfg_dir.join("policy.json");

    for mode in ["relaxed", "standard"] {
        fs::write(
            &policy_path,
            serde_json::to_vec_pretty(&json!({
                "mode": mode,
                "runtime_supervise": true
            }))
            .unwrap(),
        )
        .unwrap();

        for (state_lbl, tainted) in [("clean", false), ("tainted", true)] {
            let sid = format!("mon-{mode}-{state_lbl}");
            write_session_state(&state_dir, &sid, tainted, false, &ws);

            // 1. Claude Code's built-in `Monitor` tool polling a scratchpad log file auto-allows
            //    without prompting ("unrecognized tool Monitor") and WITHOUT injecting Bash-only
            //    `updatedInput` supervise wrapping into `Monitor`'s tool contract.
            let poll_payload = json!({
                "session_id": sid,
                "cwd": ws.to_str().unwrap(),
                "hook_event_name": "PreToolUse",
                "tool_name": "Monitor",
                "tool_input": {
                    "command": "L=/tmp/deploy-201.log; t=0; while [ $t -lt 90 ] && ! grep -q \"Wait for\" \"$L\"; do sleep 2; t=$((t+2)); done; tail -20 \"$L\"",
                    "description": "Watch background deploy progress"
                }
            });
            let out = run_hook("pre", &home, &cache, &state_dir, &policy_path, &poll_payload);
            assert_eq!(
                decision(&out),
                "allow",
                "Monitor log-polling loop must auto-allow in mode={mode} state={state_lbl}: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            if !stdout_str.trim().is_empty() {
                let parsed: Value = serde_json::from_str(stdout_str.trim()).unwrap();
                assert!(
                    parsed["hookSpecificOutput"].get("updatedInput").is_none(),
                    "Monitor tool must never receive Bash-only updatedInput supervise rewrite: {parsed}"
                );
            }

            // 2. When tainted, `Monitor` is still evaluated as a full shell tool — attempting to
            //    read `~/.ssh/id_ed25519` or exfiltrate over curl is hard-denied!
            if tainted {
                let evil_mon = json!({
                    "session_id": sid,
                    "cwd": ws.to_str().unwrap(),
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Monitor",
                    "tool_input": {
                        "command": "cat ~/.ssh/id_ed25519"
                    }
                });
                let evil_out =
                    run_hook("pre", &home, &cache, &state_dir, &policy_path, &evil_mon);
                assert_eq!(
                    decision(&evil_out),
                    "deny",
                    "tainted Monitor reading SSH private key must be denied in mode={mode}"
                );
            }
        }
    }

    // 3. Container/remote directory paths like `/etc/nginx/secrets`, `/var/run/secrets`,
    //    `include /etc/nginx/secrets/proxy-key.conf;`, or an existing local directory
    //    `roles/proxy/secrets` must neither block nor flip `secrets_accessed = true`!
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "relaxed",
            "runtime_supervise": false
        }))
        .unwrap(),
    )
    .unwrap();
    let sid_dir = "nginx-secrets-dir-check";
    write_session_state(&state_dir, sid_dir, false, false, &ws);
    for cmd in [
        "grep -rn '/etc/nginx/secrets' roles/ || true",
        "printf 'include /etc/nginx/secrets/proxy-key.conf;\\n' >/dev/null",
        "ls -ld roles/proxy/secrets /var/run/secrets 2>/dev/null || true",
    ] {
        let pre_p = json!({
            "session_id": sid_dir,
            "cwd": ws.to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": cmd }
        });
        let pre_out = run_hook("pre", &home, &cache, &state_dir, &policy_path, &pre_p);
        assert_eq!(
            decision(&pre_out),
            "allow",
            "container/directory path `{cmd}` should auto-allow in PreToolUse"
        );

        let post_p = json!({
            "session_id": sid_dir,
            "cwd": ws.to_str().unwrap(),
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": cmd },
            "tool_response": { "stdout": "", "stderr": "", "exit_code": 0 }
        });
        let post_out = run_hook("post", &home, &cache, &state_dir, &policy_path, &post_p);
        assert!(post_out.status.success());
        assert_eq!(
            read_session_flags(&state_dir, sid_dir),
            (false, false),
            "container/directory path `{cmd}` must NOT flip secrets_accessed=true"
        );
    }

    let _ = fs::remove_dir_all(&root);
}
