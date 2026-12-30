//! Fast, pure-Rust `.git/index` (DIRC v2/v3/v4) reader for O(1) git-tracked path checks.
//!
//! Spawning `git ls-files` inside `PreToolUse` hooks or `seccomp_unotify` syscall handlers would
//! add subprocess latency and risk deadlocks. Parsing `.git/index` directly in memory takes <0.5ms
//! and caches the tracked path set keyed by `(worktree_root, mtime, size)`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

const MAX_INDEX_BYTES: u64 = 32 * 1024 * 1024;
const MAX_INDEX_ENTRIES: usize = 500_000;
const MAX_CACHED_REPOS: usize = 32;

struct CachedIndex {
    mtime: Option<SystemTime>,
    len: u64,
    paths: Arc<HashSet<String>>,
}

static INDEX_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedIndex>>> = OnceLock::new();

/// Returns `true` if `file_path` is an existing file inside a Git worktree and its repo-relative
/// path is currently tracked in `.git/index`.
pub fn is_git_tracked_file(file_path: &Path) -> bool {
    let canon_file = match fs::canonicalize(file_path) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let Some((worktree_root, index_path)) = find_worktree_and_index(&canon_file) else {
        return false;
    };
    let Ok(rel) = canon_file.strip_prefix(&worktree_root) else {
        return false;
    };
    let Some(rel_str) = rel_path_to_git_slashes(rel) else {
        return false;
    };
    let Some(tracked) = load_cached_index(&worktree_root, &index_path) else {
        return false;
    };
    tracked.contains(&rel_str)
}

fn rel_path_to_git_slashes(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(os) => parts.push(os.to_str()?),
            _ => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn find_worktree_and_index(canon_file: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = canon_file.parent();
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() {
                let idx = dot_git.join("index");
                if idx.is_file() {
                    let root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                    return Some((root, idx));
                }
                return None;
            } else if meta.is_file() {
                let raw = fs::read_to_string(&dot_git).ok()?;
                let gitdir_raw = raw.trim().strip_prefix("gitdir:")?.trim();
                let gd = PathBuf::from(gitdir_raw);
                let resolved = if gd.is_absolute() { gd } else { dir.join(gd) };
                let idx = resolved.join("index");
                if idx.is_file() {
                    let root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
                    return Some((root, idx));
                }
                return None;
            }
        }
        cur = dir.parent();
    }
    None
}

fn load_cached_index(worktree_root: &Path, index_path: &Path) -> Option<Arc<HashSet<String>>> {
    let meta = fs::metadata(index_path).ok()?;
    if !meta.is_file() || meta.len() < 12 || meta.len() > MAX_INDEX_BYTES {
        return None;
    }
    let mtime = meta.modified().ok();
    let len = meta.len();

    let cache_mutex = INDEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache_mutex.lock()
        && let Some(hit) = guard.get(worktree_root)
        && hit.len == len
        && hit.mtime == mtime
    {
        return Some(Arc::clone(&hit.paths));
    }

    let bytes = fs::read(index_path).ok()?;
    let parsed = Arc::new(parse_dirc_index(&bytes)?);

    if let Ok(mut guard) = cache_mutex.lock() {
        if guard.len() >= MAX_CACHED_REPOS && !guard.contains_key(worktree_root) {
            guard.clear();
        }
        guard.insert(
            worktree_root.to_path_buf(),
            CachedIndex {
                mtime,
                len,
                paths: Arc::clone(&parsed),
            },
        );
    }
    Some(parsed)
}

/// Parses Git `.git/index` binary format (`DIRC` version 2, 3, or 4; SHA-1 20-byte or SHA-256 32-byte).
pub fn parse_dirc_index(bytes: &[u8]) -> Option<HashSet<String>> {
    if bytes.len() < 12 || &bytes[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if !matches!(version, 2..=4) {
        return None;
    }
    let count = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    if count > MAX_INDEX_ENTRIES {
        return None;
    }
    if count == 0 {
        return Some(HashSet::new());
    }
    parse_dirc_entries_with_hash_len(bytes, version, count, 20)
        .or_else(|| parse_dirc_entries_with_hash_len(bytes, version, count, 32))
}

fn parse_dirc_entries_with_hash_len(
    bytes: &[u8],
    version: u32,
    count: usize,
    hash_len: usize,
) -> Option<HashSet<String>> {
    // Exclude trailing checksum (`hash_len` bytes at the very end of `.git/index`).
    if bytes.len() < 12 + hash_len {
        return None;
    }
    let end_limit = bytes.len() - hash_len;
    let mut cursor = 12usize;
    let mut out = HashSet::with_capacity(count.min(16_384));
    let mut prev_path: Vec<u8> = Vec::new();

    for _ in 0..count {
        let entry_start = cursor;
        // 40 bytes stat metadata + `hash_len` + 2 bytes flags
        let base_hdr = 40 + hash_len + 2;
        if entry_start.checked_add(base_hdr)? > end_limit {
            return None;
        }
        let flags_off = entry_start + 40 + hash_len;
        let flags = u16::from_be_bytes([bytes[flags_off], bytes[flags_off + 1]]);
        let has_extended = version >= 3 && (flags & 0x4000) != 0;
        let name_off = flags_off + 2 + usize::from(has_extended) * 2;
        if name_off > end_limit {
            return None;
        }

        if version == 4 {
            let (strip_len, after_varint) = read_git_varint(bytes, name_off, end_limit)?;
            if strip_len > prev_path.len() {
                return None;
            }
            let nul_pos = bytes[after_varint..end_limit]
                .iter()
                .position(|&b| b == 0)
                .map(|rel| after_varint + rel)?;
            let keep = prev_path.len() - strip_len;
            prev_path.truncate(keep);
            prev_path.extend_from_slice(&bytes[after_varint..nul_pos]);
            if prev_path.is_empty() {
                return None;
            }
            if let Ok(s) = std::str::from_utf8(&prev_path) {
                out.insert(s.to_string());
            }
            cursor = nul_pos + 1;
        } else {
            let nul_pos = bytes[name_off..end_limit]
                .iter()
                .position(|&b| b == 0)
                .map(|rel| name_off + rel)?;
            let name_bytes = &bytes[name_off..nul_pos];
            if name_bytes.is_empty() {
                return None;
            }
            let decl_len = usize::from(flags & 0x0fff);
            if decl_len < 0x0fff && decl_len != name_bytes.len() {
                return None;
            }
            if let Ok(s) = std::str::from_utf8(name_bytes) {
                out.insert(s.to_string());
            }
            let hdr_len = name_off - entry_start;
            let entry_size = (hdr_len + name_bytes.len() + 8) & !7;
            cursor = entry_start.checked_add(entry_size)?;
            if cursor > end_limit {
                return None;
            }
        }
    }
    Some(out)
}

fn read_git_varint(bytes: &[u8], mut pos: usize, limit: usize) -> Option<(usize, usize)> {
    if pos >= limit {
        return None;
    }
    let mut b = bytes[pos];
    pos += 1;
    let mut val = usize::from(b & 0x7f);
    let mut steps = 0usize;
    while (b & 0x80) != 0 {
        steps += 1;
        if pos >= limit || steps > 8 {
            return None;
        }
        b = bytes[pos];
        pos += 1;
        val = val.checked_add(1)?.checked_shl(7)? | usize::from(b & 0x7f);
    }
    Some((val, pos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn parses_real_git_index_v2_and_v4_and_worktree_gitdir_pointer() {
        let tmp = std::env::temp_dir().join(format!(
            "agent-taint-git-index-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let repo = tmp.join("repo");
        fs::create_dir_all(repo.join("charts/app/templates")).unwrap();
        fs::create_dir_all(repo.join("config")).unwrap();

        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .expect("git binary available in test env");
        assert!(status.success());

        let tracked_secret_yaml = repo.join("charts/app/templates/secret.yaml");
        let tracked_export_cfg = repo.join("config/export_credentials.cfg");
        let untracked_secret_cfg = repo.join("config/local_secret.cfg");
        fs::write(&tracked_secret_yaml, "kind: Secret\n").unwrap();
        fs::write(&tracked_export_cfg, "[preset.0]\n").unwrap();
        fs::write(&untracked_secret_cfg, "api_secret = \"live\"\n").unwrap();

        assert!(
            Command::new("git")
                .args([
                    "add",
                    "charts/app/templates/secret.yaml",
                    "config/export_credentials.cfg"
                ])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );

        assert!(is_git_tracked_file(&tracked_secret_yaml));
        assert!(is_git_tracked_file(&tracked_export_cfg));
        assert!(!is_git_tracked_file(&untracked_secret_cfg));

        // Also test index v4 prefix compression!
        if Command::new("git")
            .args(["update-index", "--index-version", "4"])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success())
        {
            assert!(is_git_tracked_file(&tracked_secret_yaml));
            assert!(is_git_tracked_file(&tracked_export_cfg));
            assert!(!is_git_tracked_file(&untracked_secret_cfg));
        }

        // Also test `.git` file (`gitdir: ...`) worktree/submodule layout!
        let wt = tmp.join("worktree_sim");
        fs::create_dir_all(wt.join("config")).unwrap();
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", repo.join(".git").display()),
        )
        .unwrap();
        let wt_tracked = wt.join("config/export_credentials.cfg");
        let wt_untracked = wt.join("config/local_secret.cfg");
        fs::write(&wt_tracked, "[preset.0]\n").unwrap();
        fs::write(&wt_untracked, "secret=1\n").unwrap();
        assert!(is_git_tracked_file(&wt_tracked));
        assert!(!is_git_tracked_file(&wt_untracked));

        let _ = fs::remove_dir_all(&tmp);
    }
}
