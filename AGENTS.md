# taintd.dev (`agent-taint`) — Project Rules

`docs/` in this repository powers the live **https://taintd.dev** website covering all three `taintd` components (`agent-taint`, `agent-gate`, and `agent-taint-cloud`).

## Mandatory Documentation & Website Sync Rule

Whenever you add, change, rename, or remove user-facing behavior in `agent-taint`, `../agent-gate`, or `../agent-taint-cloud` — including CLI subcommands/flags, `Policy` or `RepoProfile` fields and defaults, enforcement modes, harness hooks, sandbox/supervisor rules, cloud API routes, MCP tools, or crate versions — you **must** update the website and reference files in the **same task / release**:

1. **`docs/docs.html` (primary technical spec — highest priority):**
   - Keep Section 5 (`Policy Schema` & `RepoProfile` tables + default values + example JSON) strictly aligned with `src/policy.rs` (`impl Default for Policy`).
   - Keep Section 13 (`Full CLI Reference`) strictly aligned with `clap` definitions in `src/main.rs` and `../agent-gate/src/main.rs` (exact flag names and value types — never invent subcommands or duration suffixes).
   - Keep Sections 1–12, 14, and 15 aligned with current harness behavior, `seccomp_unotify` / sandbox rules, `agent-gate` scanning/pinning behavior, and `taintd cloud` governance/auth requirements.
2. **`docs/llms-full.txt` & `docs/llms.txt`:**
   - Mirror every policy schema field, default value, CLI signature, and component capability update in `docs/docs.html` so LLM-consumable specs never drift from the HTML docs.
3. **`docs/index.html` & `docs/lethal-trifecta.html`:**
   - Keep crate version badges (`Cargo.toml` versions across all three repos), component summary cards, tier feature bullets, and architectural caveats accurate.
4. **`docs/install.sh` & root `install.sh`:**
   - Keep root `install.sh` byte-identical to `docs/install.sh`, with current `VERSION` / `GATE_VERSION` examples.
5. **`docs/sitemap.xml` (and `README.md`):**
   - Bump `<lastmod>` in `docs/sitemap.xml` whenever `docs/*.html` or `docs/llms*.txt` changes, and keep `README.md` consistent with any changed CLI flags or defaults.
