//! `agent-taint policy --explain`: per-entry policy & runtime grant provenance inspector.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::gate_grants::{
    GateFileManifestEntry, GateManifestProvenance, GrantScope, explain_verified_manifests,
};
use crate::policy::{
    Policy, RepoProfile, cwd_is_untrusted_repo, expand_tilde_path, fleet_policy_path_for,
    is_cloud_managed_agent, load_policy_for_context, load_policy_raw, path_pattern_matches_cwd,
};
use crate::state::load_session;
use crate::ui::Style;

#[derive(Debug, Clone, Serialize)]
pub struct PolicyExplainOptions {
    pub cwd: Option<PathBuf>,
    pub session_id: Option<String>,
    pub extra_skills: Vec<String>,
    pub verbose: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScalarProvenance {
    pub setting: String,
    pub value: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryProvenance {
    pub entry: String,
    pub sources: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub builtin_default: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RememberedGrantExplain {
    pub kind: String,
    pub target: String,
    pub write: bool,
    pub scope: String,
    pub active_now: bool,
    pub status_reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionExplainContext {
    pub session_id: String,
    pub trifecta_state: String,
    pub tainted: bool,
    pub secrets_accessed: bool,
    pub managed_zone: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subagent_type: Option<String>,
    pub active_skills: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyExplainReport {
    pub cwd: Option<String>,
    pub policy_path: String,
    pub local_policy_exists: bool,
    pub fleet_policy_path: String,
    pub fleet_policy_exists: bool,
    pub fleet_managed: bool,
    pub fleet_scoped: bool,
    pub lock_local_policy: bool,
    pub cloud_managed_agent: bool,
    pub matched_repo_profiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionExplainContext>,
    pub active_skills: Vec<String>,
    pub settings: Vec<ScalarProvenance>,
    pub allowed_hosts: Vec<EntryProvenance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_hosts: Vec<EntryProvenance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub trusted_github_orgs: Vec<EntryProvenance>,
    pub trusted_mcp_prefixes: Vec<EntryProvenance>,
    pub blocked_mcp_prefixes: Vec<EntryProvenance>,
    pub allowed_gh_api_prefixes: Vec<EntryProvenance>,
    pub allow_commands: Vec<EntryProvenance>,
    pub ask_commands: Vec<EntryProvenance>,
    pub deny_commands: Vec<EntryProvenance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allowed_credential_paths: Vec<EntryProvenance>,
    pub remembered_grants: Vec<RememberedGrantExplain>,
    pub agent_gate: GateManifestProvenance,
    pub notes: Vec<String>,
}

fn contains_ci(list: &[String], item: &str) -> bool {
    list.iter().any(|x| x.eq_ignore_ascii_case(item))
}

fn raw_json_has_key(val: Option<&Value>, key: &str) -> bool {
    val.and_then(Value::as_object)
        .is_some_and(|m| m.contains_key(key))
}

fn sorted_matching_profiles<'a>(
    policy: &'a Policy,
    cwd: Option<&str>,
) -> Vec<(&'a String, &'a RepoProfile)> {
    let Some(c) = cwd else {
        return Vec::new();
    };
    let mut matched: Vec<(&String, &RepoProfile)> = policy
        .repo_profiles
        .iter()
        .filter(|(repo, _)| path_pattern_matches_cwd(repo, c))
        .collect();
    matched.sort_by(|(a, _), (b, _)| {
        let ea = expand_tilde_path(a);
        let eb = expand_tilde_path(b);
        let ta = ea
            .trim_end_matches('/')
            .trim_end_matches("/**")
            .trim_end_matches("/*");
        let tb = eb
            .trim_end_matches('/')
            .trim_end_matches("/**")
            .trim_end_matches("/*");
        let exact_a = !ea.contains('*') && !ea.contains('?');
        let exact_b = !eb.contains('*') && !eb.contains('?');
        (ta.len(), exact_a, ea.len(), *a).cmp(&(tb.len(), exact_b, eb.len(), *b))
    });
    matched
}

pub fn build_policy_explain(
    policy_path: &Path,
    state_dir: &Path,
    opts: &PolicyExplainOptions,
) -> Result<PolicyExplainReport> {
    let mut active_skills: Vec<String> = Vec::new();
    let mut session_ctx: Option<SessionExplainContext> = None;
    let mut session_managed_zone = false;
    let mut session_tainted = false;
    let mut session_secrets = false;
    let mut session_last_cwd: Option<String> = None;

    if let Some(ref sid) = opts.session_id {
        let st = load_session(state_dir, sid);
        session_managed_zone = st.managed_zone;
        session_tainted = st.tainted;
        session_secrets = st.secrets_accessed;
        session_last_cwd = st.last_cwd.clone();
        let sk = st.active_skill_list();
        for s in &sk {
            if !contains_ci(&active_skills, s) {
                active_skills.push(s.clone());
            }
        }
        let trifecta_state = st.trifecta_state().as_str().to_string();
        session_ctx = Some(SessionExplainContext {
            session_id: st.session_id,
            trifecta_state,
            tainted: st.tainted,
            secrets_accessed: st.secrets_accessed,
            managed_zone: st.managed_zone,
            parent_session_id: st.parent_session_id,
            subagent_type: st.subagent_type,
            active_skills: sk,
        });
    }
    for s in &opts.extra_skills {
        let trimmed = s.trim();
        if !trimmed.is_empty() && !contains_ci(&active_skills, trimmed) {
            active_skills.push(trimmed.to_string());
        }
    }

    let cwd_string: Option<String> = opts
        .cwd
        .as_ref()
        .map(|p| {
            fs::canonicalize(p)
                .unwrap_or_else(|_| p.clone())
                .to_string_lossy()
                .into_owned()
        })
        .or(session_last_cwd)
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
        });
    let cwd = cwd_string.as_deref();

    let is_fleet_file = policy_path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "fleet-policy.json");
    let fleet_path = fleet_policy_path_for(policy_path);
    let fleet_exists = !is_fleet_file && fleet_path.exists();
    let local_exists = policy_path.exists();
    let cloud_agent = is_cloud_managed_agent(policy_path);

    let defaults = Policy::default();
    let raw_local_val: Option<Value> = if local_exists {
        let b = fs::read(policy_path)
            .with_context(|| format!("reading {}", policy_path.display()))?;
        Some(
            serde_json::from_slice(&b)
                .with_context(|| format!("parsing {}", policy_path.display()))?,
        )
    } else {
        None
    };
    let raw_local_pol: Option<Policy> = if local_exists {
        Some(load_policy_raw(policy_path)?)
    } else {
        None
    };

    let raw_fleet_val: Option<Value> = if fleet_exists {
        let b = fs::read(&fleet_path)
            .with_context(|| format!("reading {}", fleet_path.display()))?;
        Some(
            serde_json::from_slice(&b)
                .with_context(|| format!("parsing {}", fleet_path.display()))?,
        )
    } else {
        None
    };
    let raw_fleet_pol: Option<Policy> = if fleet_exists {
        Some(load_policy_raw(&fleet_path)?)
    } else {
        None
    };

    let resolved = load_policy_for_context(policy_path, cwd, None, session_managed_zone)?;
    let base_merged = &resolved.policy;
    let fleet_active = resolved.fleet_managed;
    let lock_local = fleet_active
        && (cloud_agent
            || raw_fleet_pol
                .as_ref()
                .is_some_and(|fp| fp.lock_local_policy));

    let matched_profiles = sorted_matching_profiles(base_merged, cwd);
    let matched_profile_names: Vec<String> =
        matched_profiles.iter().map(|(k, _)| (*k).clone()).collect();
    let network_denied_by_profile = matched_profiles
        .iter()
        .rev()
        .find(|(_, p)| p.deny_network)
        .map(|(k, _)| (*k).clone());

    let eff = base_merged.effective_for_cwd_and_skills(cwd, &active_skills);
    let untrusted_match = cwd_is_untrusted_repo(cwd, eff.as_ref());

    let gate_prov = match cwd {
        Some(c) if untrusted_match.is_none() => explain_verified_manifests(c, &active_skills),
        _ => GateManifestProvenance::default(),
    };

    let mut notes = Vec::new();
    if let Some(ref prof_key) = network_denied_by_profile {
        notes.push(format!(
            "repo_profile `{prof_key}` sets `deny_network: true`, clearing `allowed_hosts` and `allowed_gh_api_prefixes`"
        ));
    }
    if let Some(ref u) = untrusted_match {
        notes.push(format!(
            "cwd matches untrusted repo `{u}`: additive `agent-gate` permission manifests are suppressed"
        ));
    }
    for f in &gate_prov.files {
        if f.scope == GrantScope::Skill && !f.active {
            notes.push(format!(
                "`{}` declares `scope: skill` ({}) — currently dormant (pass `--skill {}` or activate in session)",
                f.path,
                f.skill_identifiers.join(" / "),
                f.skill_identifiers.first().map(String::as_str).unwrap_or("name")
            ));
        }
    }

    // Scalar setting provenance
    let mode_source = if fleet_active && cloud_agent {
        "fleet-policy.json (cloud agent)".to_string()
    } else if lock_local {
        "fleet-policy.json (lock_local_policy)".to_string()
    } else if fleet_active
        && raw_fleet_pol.as_ref().is_some_and(|fp| {
            let local_m = raw_local_pol
                .as_ref()
                .map(|lp| lp.effective_mode())
                .unwrap_or_else(|| defaults.effective_mode());
            eff.effective_mode() == fp.effective_mode() && eff.effective_mode() != local_m
        })
    {
        "fleet-policy.json (mode floor)".to_string()
    } else if raw_json_has_key(raw_local_val.as_ref(), "mode")
        || raw_json_has_key(raw_local_val.as_ref(), "audit_only")
    {
        "policy.json".to_string()
    } else if fleet_active
        && (raw_json_has_key(raw_fleet_val.as_ref(), "mode")
            || raw_json_has_key(raw_fleet_val.as_ref(), "audit_only"))
    {
        "fleet-policy.json".to_string()
    } else {
        "default".to_string()
    };

    let bool_source = |json_key: &str,
                       eff_val: bool,
                       fleet_val: Option<bool>,
                       local_val: Option<bool>,
                       default_val: bool,
                       profile_override: Option<&str>|
     -> String {
        if let Some(pk) = profile_override {
            return format!("repo_profile:{pk}");
        }
        if lock_local {
            return if raw_json_has_key(raw_fleet_val.as_ref(), json_key) {
                "fleet-policy.json (locked)".to_string()
            } else {
                "default (locked by fleet-policy.json)".to_string()
            };
        }
        if fleet_active
            && fleet_val == Some(eff_val)
            && local_val.is_some_and(|lv| lv != eff_val)
        {
            return "fleet-policy.json (floor)".to_string();
        }
        if !lock_local && raw_json_has_key(raw_local_val.as_ref(), json_key) && local_val == Some(eff_val) {
            return "policy.json".to_string();
        }
        if fleet_active && raw_json_has_key(raw_fleet_val.as_ref(), json_key) && fleet_val == Some(eff_val) {
            return "fleet-policy.json".to_string();
        }
        let _ = default_val;
        "default".to_string()
    };

    let strict_prof = matched_profiles
        .iter()
        .rev()
        .find(|(_, p)| p.strict_shell.is_some())
        .map(|(k, _)| k.as_str());

    let untrusted_source = match untrusted_match {
        Some(ref pat) => {
            if matched_profiles
                .iter()
                .any(|(k, p)| p.untrusted && k.as_str() == pat.as_str())
            {
                format!("repo_profile:{pat}")
            } else if fleet_active
                && raw_fleet_pol
                    .as_ref()
                    .is_some_and(|fp| contains_ci(&fp.untrusted_repos, pat))
            {
                "fleet-policy.json".to_string()
            } else {
                "policy.json".to_string()
            }
        }
        None => "default".to_string(),
    };

    let settings = vec![
        ScalarProvenance {
            setting: "mode".into(),
            value: eff.effective_mode().as_str().into(),
            source: mode_source,
        },
        ScalarProvenance {
            setting: "strict_shell".into(),
            value: eff.strict_shell.to_string(),
            source: bool_source(
                "strict_shell",
                eff.strict_shell,
                raw_fleet_pol.as_ref().map(|p| p.strict_shell),
                raw_local_pol.as_ref().map(|p| p.strict_shell),
                defaults.strict_shell,
                strict_prof,
            ),
        },
        ScalarProvenance {
            setting: "runtime_supervise".into(),
            value: eff.runtime_supervise.to_string(),
            source: bool_source(
                "runtime_supervise",
                eff.runtime_supervise,
                raw_fleet_pol.as_ref().map(|p| p.runtime_supervise),
                raw_local_pol.as_ref().map(|p| p.runtime_supervise),
                defaults.runtime_supervise,
                None,
            ),
        },
        ScalarProvenance {
            setting: "auto_sandbox_on_taint".into(),
            value: eff.auto_sandbox_on_taint.to_string(),
            source: bool_source(
                "auto_sandbox_on_taint",
                eff.auto_sandbox_on_taint,
                raw_fleet_pol.as_ref().map(|p| p.auto_sandbox_on_taint),
                raw_local_pol.as_ref().map(|p| p.auto_sandbox_on_taint),
                defaults.auto_sandbox_on_taint,
                None,
            ),
        },
        ScalarProvenance {
            setting: "taint_all_mcp".into(),
            value: eff.taint_all_mcp.to_string(),
            source: bool_source(
                "taint_all_mcp",
                eff.taint_all_mcp,
                raw_fleet_pol.as_ref().map(|p| p.taint_all_mcp),
                raw_local_pol.as_ref().map(|p| p.taint_all_mcp),
                defaults.taint_all_mcp,
                None,
            ),
        },
        ScalarProvenance {
            setting: "ask_on_git_push".into(),
            value: eff.ask_on_git_push.to_string(),
            source: bool_source(
                "ask_on_git_push",
                eff.ask_on_git_push,
                raw_fleet_pol.as_ref().map(|p| p.ask_on_git_push),
                raw_local_pol.as_ref().map(|p| p.ask_on_git_push),
                defaults.ask_on_git_push,
                None,
            ),
        },
        ScalarProvenance {
            setting: "auto_request_on_block".into(),
            value: eff.auto_request_on_block.to_string(),
            source: bool_source(
                "auto_request_on_block",
                eff.auto_request_on_block,
                raw_fleet_pol.as_ref().map(|p| p.auto_request_on_block),
                raw_local_pol.as_ref().map(|p| p.auto_request_on_block),
                defaults.auto_request_on_block,
                None,
            ),
        },
        ScalarProvenance {
            setting: "non_interactive".into(),
            value: eff.non_interactive.to_string(),
            source: bool_source(
                "non_interactive",
                eff.non_interactive,
                raw_fleet_pol.as_ref().map(|p| p.non_interactive),
                raw_local_pol.as_ref().map(|p| p.non_interactive),
                defaults.non_interactive,
                None,
            ),
        },
        ScalarProvenance {
            setting: "untrusted_repo".into(),
            value: untrusted_match.is_some().to_string(),
            source: untrusted_source,
        },
        ScalarProvenance {
            setting: "deny_network".into(),
            value: network_denied_by_profile.is_some().to_string(),
            source: network_denied_by_profile
                .as_ref()
                .map(|k| format!("repo_profile:{k}"))
                .unwrap_or_else(|| "default".to_string()),
        },
    ];

    let explain_list = |eff_items: &[String],
                        default_items: &[String],
                        json_key: &str,
                        fleet_getter: fn(&Policy) -> &[String],
                        local_getter: fn(&Policy) -> &[String],
                        prof_getter: fn(&RepoProfile) -> &[String],
                        gate_getter: Option<fn(&GateFileManifestEntry) -> &[String]>|
     -> Vec<EntryProvenance> {
        let fleet_explicit = fleet_active && raw_json_has_key(raw_fleet_val.as_ref(), json_key);
        let local_explicit = !lock_local && raw_json_has_key(raw_local_val.as_ref(), json_key);

        eff_items
            .iter()
            .map(|item| {
                let is_def = contains_ci(default_items, item);
                let mut sources = Vec::new();
                if fleet_explicit
                    && raw_fleet_pol
                        .as_ref()
                        .is_some_and(|fp| contains_ci(fleet_getter(fp), item))
                    && (!is_def || !local_explicit)
                {
                    sources.push("fleet-policy.json".to_string());
                }
                if local_explicit
                    && raw_local_pol
                        .as_ref()
                        .is_some_and(|lp| contains_ci(local_getter(lp), item))
                    && !is_def
                {
                    sources.push("policy.json".to_string());
                }
                for (rk, rp) in &matched_profiles {
                    if contains_ci(prof_getter(rp), item) {
                        sources.push(format!("repo_profile:{rk}"));
                    }
                }
                if let Some(gg) = gate_getter {
                    for gf in &gate_prov.files {
                        if gf.active && contains_ci(gg(gf), item) {
                            let scope_lbl = match gf.scope {
                                GrantScope::Repo => "scope:repo".to_string(),
                                GrantScope::Skill => "scope:skill, active".to_string(),
                            };
                            sources.push(format!("agent-gate:{} ({scope_lbl})", gf.path));
                        }
                    }
                }
                if is_def && sources.is_empty() {
                    sources.push("default".to_string());
                } else if sources.is_empty() {
                    if fleet_active {
                        sources.push("fleet-policy.json".to_string());
                    } else {
                        sources.push("policy.json".to_string());
                    }
                }
                let only_default = sources.len() == 1 && sources[0] == "default";
                EntryProvenance {
                    entry: item.clone(),
                    sources,
                    builtin_default: only_default,
                }
            })
            .collect()
    };

    let allowed_hosts = explain_list(
        &eff.allowed_hosts,
        &defaults.allowed_hosts,
        "allowed_hosts",
        |p| &p.allowed_hosts,
        |p| &p.allowed_hosts,
        |rp| &rp.allowed_hosts,
        Some(|gf| &gf.permissions.destinations),
    );
    let trusted_hosts = explain_list(
        &eff.trusted_hosts,
        &defaults.trusted_hosts,
        "trusted_hosts",
        |p| &p.trusted_hosts,
        |p| &p.trusted_hosts,
        |rp| &rp.trusted_hosts,
        None,
    );
    let trusted_github_orgs = explain_list(
        &eff.trusted_github_orgs,
        &defaults.trusted_github_orgs,
        "trusted_github_orgs",
        |p| &p.trusted_github_orgs,
        |p| &p.trusted_github_orgs,
        |rp| &rp.trusted_github_orgs,
        None,
    );
    let trusted_mcp_prefixes = explain_list(
        &eff.trusted_mcp_prefixes,
        &defaults.trusted_mcp_prefixes,
        "trusted_mcp_prefixes",
        |p| &p.trusted_mcp_prefixes,
        |p| &p.trusted_mcp_prefixes,
        |rp| &rp.trusted_mcp_prefixes,
        Some(|gf| &gf.permissions.mcps),
    );
    let blocked_mcp_prefixes = explain_list(
        &eff.blocked_mcp_prefixes,
        &defaults.blocked_mcp_prefixes,
        "blocked_mcp_prefixes",
        |p| &p.blocked_mcp_prefixes,
        |p| &p.blocked_mcp_prefixes,
        |rp| &rp.blocked_mcp_prefixes,
        None,
    );
    let allowed_gh_api_prefixes = explain_list(
        &eff.allowed_gh_api_prefixes,
        &defaults.allowed_gh_api_prefixes,
        "allowed_gh_api_prefixes",
        |p| &p.allowed_gh_api_prefixes,
        |p| &p.allowed_gh_api_prefixes,
        |rp| &rp.allowed_gh_api_prefixes,
        Some(|gf| &gf.permissions.gh_api),
    );
    let allow_commands = explain_list(
        &eff.allow_commands,
        &defaults.allow_commands,
        "allow_commands",
        |p| &p.allow_commands,
        |p| &p.allow_commands,
        |rp| &rp.allow_commands,
        Some(|gf| &gf.permissions.tools),
    );
    let ask_commands = explain_list(
        &eff.ask_commands,
        &defaults.ask_commands,
        "ask_commands",
        |p| &p.ask_commands,
        |p| &p.ask_commands,
        |rp| &rp.ask_commands,
        None,
    );
    let deny_commands = explain_list(
        &eff.deny_commands,
        &defaults.deny_commands,
        "deny_commands",
        |p| &p.deny_commands,
        |p| &p.deny_commands,
        |rp| &rp.deny_commands,
        None,
    );
    let allowed_credential_paths = explain_list(
        &eff.allowed_credential_paths,
        &defaults.allowed_credential_paths,
        "allowed_credential_paths",
        |p| &p.allowed_credential_paths,
        |p| &p.allowed_credential_paths,
        |rp| &rp.allowed_credential_paths,
        None,
    );

    let cwd_path = cwd.map(Path::new).unwrap_or_else(|| Path::new("/"));
    let (active_egress, active_paths) =
        crate::grants::active(&eff.grants, cwd_path, session_tainted, session_secrets);
    let remembered_grants: Vec<RememberedGrantExplain> = eff
        .grants
        .iter()
        .map(|g| {
            let scope_lbl = g
                .scope
                .as_deref()
                .map(|s| format!("workspace:{s}"))
                .unwrap_or_else(|| "global".to_string());
            let active_now = if g.kind == "egress" {
                active_egress.iter().any(|h| h.eq_ignore_ascii_case(&g.target))
            } else {
                active_paths
                    .iter()
                    .any(|p| p.prefix == g.target && p.write == g.write)
            };
            let status_reason = if active_now {
                "active (clean session in scope)".to_string()
            } else if session_tainted {
                "suppressed (session is tainted)".to_string()
            } else if g.kind == "egress" && session_secrets {
                "suppressed (session accessed credentials)".to_string()
            } else {
                "inactive (outside grant workspace scope)".to_string()
            };
            RememberedGrantExplain {
                kind: g.kind.clone(),
                target: g.target.clone(),
                write: g.write,
                scope: scope_lbl,
                active_now,
                status_reason,
            }
        })
        .collect();

    Ok(PolicyExplainReport {
        cwd: cwd_string,
        policy_path: policy_path.display().to_string(),
        local_policy_exists: local_exists,
        fleet_policy_path: fleet_path.display().to_string(),
        fleet_policy_exists: fleet_exists,
        fleet_managed: fleet_active,
        fleet_scoped: resolved.fleet_scoped,
        lock_local_policy: lock_local,
        cloud_managed_agent: cloud_agent,
        matched_repo_profiles: matched_profile_names,
        session: session_ctx,
        active_skills,
        settings,
        allowed_hosts,
        trusted_hosts,
        trusted_github_orgs,
        trusted_mcp_prefixes,
        blocked_mcp_prefixes,
        allowed_gh_api_prefixes,
        allow_commands,
        ask_commands,
        deny_commands,
        allowed_credential_paths,
        remembered_grants,
        agent_gate: gate_prov,
        notes,
    })
}

pub fn print_policy_explain(
    policy_path: &Path,
    state_dir: &Path,
    opts: &PolicyExplainOptions,
) -> Result<()> {
    let report = build_policy_explain(policy_path, state_dir, opts)?;
    if opts.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    let st = Style::stdout();
    println!("{}", st.bold("Policy & Grant Provenance (`--explain`)"));
    println!(
        "  {:<18} {}",
        st.dim("cwd:"),
        report.cwd.as_deref().unwrap_or("(none)")
    );
    println!(
        "  {:<18} {} {}",
        st.dim("local policy:"),
        report.policy_path,
        if report.local_policy_exists {
            st.green("(loaded)")
        } else {
            st.dim("(not present — using defaults)")
        }
    );
    println!(
        "  {:<18} {} {}",
        st.dim("fleet policy:"),
        report.fleet_policy_path,
        if !report.fleet_policy_exists {
            st.dim("(not enrolled)")
        } else if report.lock_local_policy {
            st.yellow("(active · lock_local_policy=true)")
        } else if report.fleet_managed {
            st.green("(active)")
        } else {
            st.dim("(outside managed_paths/managed_remotes)")
        }
    );
    if !report.matched_repo_profiles.is_empty() {
        println!(
            "  {:<18} {}",
            st.dim("repo_profiles:"),
            report.matched_repo_profiles.join(" → ")
        );
    }
    if let Some(ref s) = report.session {
        println!(
            "  {:<18} {} (tainted={}, secrets={}{})",
            st.dim("session:"),
            s.session_id,
            s.tainted,
            s.secrets_accessed,
            s.subagent_type
                .as_deref()
                .map(|t| format!(", subagent={t}"))
                .unwrap_or_default()
        );
    }
    if !report.active_skills.is_empty() {
        println!(
            "  {:<18} {}",
            st.dim("active skills:"),
            report.active_skills.join(", ")
        );
    }
    if let Some(ref src) = report.agent_gate.verified_source {
        println!(
            "  {:<18} {} ({} manifest file(s) in {})",
            st.dim("agent-gate:"),
            st.green(src),
            report.agent_gate.files.len(),
            report.agent_gate.repo_root.as_deref().unwrap_or("?")
        );
    }

    println!("\n{}", st.bold("Effective Core Settings"));
    for s in &report.settings {
        println!(
            "  {:<22} {:<10} {}",
            s.setting,
            st.cyan(&s.value),
            st.dim(&format!("← {}", s.source))
        );
    }

    let print_section = |title: &str, items: &[EntryProvenance], summarize_defaults: bool| {
        if items.is_empty() {
            return;
        }
        let custom: Vec<&EntryProvenance> = if summarize_defaults && !opts.verbose {
            items.iter().filter(|e| !e.builtin_default).collect()
        } else {
            items.iter().collect()
        };
        let default_cnt = items.len().saturating_sub(custom.len());
        println!("\n{} ({})", st.bold(title), items.len());
        for e in custom {
            println!(
                "  {:<34} {}",
                e.entry,
                st.dim(&format!("← {}", e.sources.join(" + ")))
            );
        }
        if default_cnt > 0 {
            println!(
                "  {}",
                st.dim(&format!(
                    "(+ {default_cnt} built-in default entries; pass --verbose or --json to list all)"
                ))
            );
        }
    };

    print_section("Allowed Hosts (`allowed_hosts`)", &report.allowed_hosts, false);
    print_section("Trusted Hosts (`trusted_hosts`)", &report.trusted_hosts, false);
    print_section(
        "Trusted GitHub/GitLab Orgs (`trusted_github_orgs`)",
        &report.trusted_github_orgs,
        false,
    );
    print_section(
        "Trusted MCP Prefixes (`trusted_mcp_prefixes`)",
        &report.trusted_mcp_prefixes,
        false,
    );
    print_section(
        "Blocked MCP Prefixes (`blocked_mcp_prefixes`)",
        &report.blocked_mcp_prefixes,
        false,
    );
    print_section(
        "Allowed GitHub API Prefixes (`allowed_gh_api_prefixes`)",
        &report.allowed_gh_api_prefixes,
        false,
    );
    print_section("Allow Commands (`allow_commands`)", &report.allow_commands, true);
    print_section("Ask Commands (`ask_commands`)", &report.ask_commands, true);
    print_section("Deny Commands (`deny_commands`)", &report.deny_commands, true);
    print_section(
        "Exempted Credential Paths (`allowed_credential_paths`)",
        &report.allowed_credential_paths,
        false,
    );

    if !report.remembered_grants.is_empty() {
        println!(
            "\n{} ({})",
            st.bold("Remembered Operator Grants (`agent-taint allow`)"),
            report.remembered_grants.len()
        );
        for g in &report.remembered_grants {
            let rw = if g.kind == "path" && g.write { " (rw)" } else { "" };
            let badge = if g.active_now {
                st.green(&g.status_reason)
            } else {
                st.yellow(&g.status_reason)
            };
            println!(
                "  {}:{}{:<24} {} · {}",
                g.kind,
                g.target,
                rw,
                st.dim(&g.scope),
                badge
            );
        }
    }

    if !report.agent_gate.files.is_empty() {
        println!(
            "\n{} ({})",
            st.bold("Signed `agent-gate` Permission Manifests"),
            report.agent_gate.files.len()
        );
        for f in &report.agent_gate.files {
            let scope_str = match f.scope {
                GrantScope::Repo => "scope:repo".to_string(),
                GrantScope::Skill => {
                    format!("scope:skill [{}]", f.skill_identifiers.join(", "))
                }
            };
            let status = if f.active {
                st.green("ACTIVE")
            } else {
                st.dim("dormant")
            };
            println!(
                "  {} ({}) — {} · tools={} dests={} mcps={} gh_api={}",
                f.path,
                st.dim(&scope_str),
                status,
                f.permissions.tools.len(),
                f.permissions.destinations.len(),
                f.permissions.mcps.len(),
                f.permissions.gh_api.len()
            );
        }
    }

    if !report.notes.is_empty() {
        println!("\n{}", st.bold("Notes"));
        for n in &report.notes {
            println!("  • {n}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    #[test]
    fn explain_attributes_fleet_local_repo_profile_and_scoped_skill_manifests() {
        let dir = std::env::temp_dir().join(format!(
            "agent-taint-explain-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let cfg_dir = dir.join("cfg");
        let state_dir = dir.join("state");
        let gate_dir = dir.join("gate");
        let repo_dir = dir.join("repo");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&gate_dir).unwrap();
        fs::create_dir_all(repo_dir.join(".git")).unwrap();
        fs::create_dir_all(repo_dir.join(".claude/skills/deploy")).unwrap();

        let canon_repo = fs::canonicalize(&repo_dir).unwrap();
        let repo_str = canon_repo.to_string_lossy().into_owned();

        // Fleet policy with `lock_local_policy: true` sets `mode: enforce` floor and `fleet.internal` host
        let fleet_path = cfg_dir.join("fleet-policy.json");
        fs::write(
            &fleet_path,
            serde_json::to_vec_pretty(&json!({
                "mode": "enforce",
                "lock_local_policy": true,
                "allowed_hosts": ["fleet.internal"]
            }))
            .unwrap(),
        )
        .unwrap();

        // Local policy tries looser `mode: audit` (overridden when `lock_local_policy: true`!), adds `local.internal`
        // and a repo_profile adding `profile.internal` + `strict_shell: true`.
        let policy_path = cfg_dir.join("policy.json");
        fs::write(
            &policy_path,
            serde_json::to_vec_pretty(&json!({
                "mode": "audit",
                "allowed_hosts": ["local.internal"],
                "repo_profiles": {
                    repo_str.clone(): {
                        "strict_shell": true,
                        "allowed_hosts": ["profile.internal"]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        // Signed org-pins.json (`gate-pins:v1`) with `CLAUDE.md` (scope: repo) and `deploy/SKILL.md` (scope: skill)
        let claude_md = "---\npermissions:\n  scope: repo\n  destinations: [gate-repo.internal]\n---\n# Guide\n";
        let skill_md = "---\nname: deploy\npermissions:\n  scope: skill\n  destinations: [gate-skill.internal]\n  mcps: [deploy-mcp]\n---\n# Deploy\n";
        fs::write(repo_dir.join("CLAUDE.md"), claude_md).unwrap();
        fs::write(repo_dir.join(".claude/skills/deploy/SKILL.md"), skill_md).unwrap();
        let h_claude = blake3::hash(claude_md.as_bytes()).to_hex().to_string();
        let h_skill = blake3::hash(skill_md.as_bytes()).to_hex().to_string();

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().as_bytes());
        let cloud_json = cfg_dir.join("cloud.json");
        fs::write(
            &cloud_json,
            serde_json::to_vec(&json!({ "server_pubkey_b64": pk_b64 })).unwrap(),
        )
        .unwrap();

        let mut pins = std::collections::BTreeMap::new();
        pins.insert(format!("{repo_str}::CLAUDE.md"), h_claude);
        pins.insert(
            format!("{repo_str}::.claude/skills/deploy/SKILL.md"),
            h_skill,
        );
        let payload_json = serde_json::to_string(&pins).unwrap();
        let msg = format!(
            "gate-pins:v1:{}",
            json!([1i64, "2026-12-28T00:00:00Z", payload_json])
        );
        let sig_b64 = B64.encode(sk.sign(msg.as_bytes()).to_bytes());
        fs::write(
            gate_dir.join("org-pins.json"),
            serde_json::to_vec(&json!({
                "version": 1,
                "updated_at": "2026-12-28T00:00:00Z",
                "pins": pins,
                "server_pubkey_b64": pk_b64,
                "signature_b64": sig_b64,
            }))
            .unwrap(),
        )
        .unwrap();

        crate::gate_grants::with_test_gate_env(Some(&gate_dir), Some(&cloud_json), || {
            // 1. Without `deploy` skill active: `gate-repo.internal` is active, `gate-skill.internal` is dormant
            let rep_inactive = build_policy_explain(
                &policy_path,
                &state_dir,
                &PolicyExplainOptions {
                    cwd: Some(canon_repo.clone()),
                    session_id: None,
                    extra_skills: vec![],
                    verbose: false,
                    json: true,
                },
            )
            .unwrap();

            let mode_row = rep_inactive
                .settings
                .iter()
                .find(|s| s.setting == "mode")
                .unwrap();
            assert_eq!(mode_row.value, "enforce");
            assert!(mode_row.source.contains("fleet-policy.json"), "{mode_row:?}");

            // When `lock_local_policy` is `false` (workstation mode), local `policy.json` mode & repo_profile
            // apply while additive `fleet.internal` + `local.internal` + `profile.internal` merge!
            fs::write(
                &fleet_path,
                serde_json::to_vec_pretty(&json!({
                    "mode": "enforce",
                    "lock_local_policy": false,
                    "allowed_hosts": ["fleet.internal"]
                }))
                .unwrap(),
            )
            .unwrap();
            let rep_inactive = build_policy_explain(
                &policy_path,
                &state_dir,
                &PolicyExplainOptions {
                    cwd: Some(canon_repo.clone()),
                    session_id: None,
                    extra_skills: vec![],
                    verbose: false,
                    json: true,
                },
            )
            .unwrap();
            let unlocked_mode_row = rep_inactive
                .settings
                .iter()
                .find(|s| s.setting == "mode")
                .unwrap();
            assert_eq!(unlocked_mode_row.value, "audit");
            assert_eq!(unlocked_mode_row.source, "policy.json");

            let strict_row = rep_inactive
                .settings
                .iter()
                .find(|s| s.setting == "strict_shell")
                .unwrap();
            assert_eq!(strict_row.value, "true");
            assert!(strict_row.source.starts_with("repo_profile:"), "{strict_row:?}");

            let host_src = |rep: &PolicyExplainReport, h: &str| -> Option<Vec<String>> {
                rep.allowed_hosts
                    .iter()
                    .find(|e| e.entry == h)
                    .map(|e| e.sources.clone())
            };
            assert_eq!(
                host_src(&rep_inactive, "fleet.internal"),
                Some(vec!["fleet-policy.json".into()])
            );
            assert_eq!(
                host_src(&rep_inactive, "local.internal"),
                Some(vec!["policy.json".into()])
            );
            assert_eq!(
                host_src(&rep_inactive, "profile.internal"),
                Some(vec![format!("repo_profile:{repo_str}")])
            );
            assert_eq!(
                host_src(&rep_inactive, "gate-repo.internal"),
                Some(vec!["agent-gate:CLAUDE.md (scope:repo)".into()])
            );
            assert_eq!(host_src(&rep_inactive, "gate-skill.internal"), None);

            // 2. With `--skill deploy`: `gate-skill.internal` and `deploy-mcp` become active with provenance!
            let rep_active = build_policy_explain(
                &policy_path,
                &state_dir,
                &PolicyExplainOptions {
                    cwd: Some(canon_repo.clone()),
                    session_id: None,
                    extra_skills: vec!["deploy".into()],
                    verbose: false,
                    json: true,
                },
            )
            .unwrap();
            assert_eq!(
                host_src(&rep_active, "gate-skill.internal"),
                Some(vec![
                    "agent-gate:.claude/skills/deploy/SKILL.md (scope:skill, active)".into()
                ])
            );
            assert!(
                rep_active
                    .trusted_mcp_prefixes
                    .iter()
                    .any(|e| e.entry == "deploy-mcp"
                        && e.sources
                            .iter()
                            .any(|s| s.contains(".claude/skills/deploy/SKILL.md")))
            );
        });

        let _ = fs::remove_dir_all(&dir);
    }
}
