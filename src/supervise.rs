//! Linux unprivileged runtime syscall & network supervisor (`seccomp_unotify` + `LocalEgressProxy`).
//!
//! Instead of trying to statically parse Turing-complete Bash/Python/Makefile text before execution,
//! `agent-taint supervise` runs the command under a kernel `SECCOMP_RET_USER_NOTIF` filter paired
//! with `LocalEgressProxy`:
//! - Intercepts actual `openat`/`openat2`/`open` and filesystem mutation syscalls (`unlinkat`,
//!   `unlink`, `renameat`, `renameat2`, `symlinkat`, `linkat`), checking resolved paths against
//!   credential-read and persistence-write policy rules (with `/proc/<pid>/exe` client-config
//!   awareness and zero-TOCTOU `SECCOMP_IOCTL_NOTIF_ADDFD` FD injection on regular file reads).
//! - Intercepts `connect`, non-NULL `sendto`, and `sendmsg` syscalls to enforce `allowed_hosts`
//!   (exact hosts, `*.domain` wildcards via `LocalEgressProxy` + live UDP DNS QNAME inspection,
//!   literal IPs, and CIDR ranges) and records any blocked host or file straight into `audit.jsonl`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};

use crate::policy::{Policy, PolicyMode};

/// Options for `agent-taint supervise`.
pub struct SuperviseOptions<'a> {
    pub state_dir: &'a Path,
    pub policy: &'a Policy,
    pub cwd: &'a Path,
    pub session_id: Option<&'a str>,
    pub extra_allow_hosts: &'a [String],
    pub allow_all_net: bool,
    pub audit_only: bool,
    pub cmd: &'a [String],
}

/// Probe whether the running kernel & architecture support unprivileged `seccomp_unotify`.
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

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux {
    use super::*;
    use std::collections::{BTreeSet, HashSet};
    use std::ffi::CString;
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
    use std::os::fd::RawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use anyhow::Context;

    use crate::audit::record_block;
    use crate::ebpf::{EgressAllowlist, is_disallowed_resolved_hostname_ip, parse_resolv_conf};
    use crate::policy::{
        host_is_allowed, matches_credential_path, matches_persistence_write_path_with_cwd,
    };
    use crate::proxy::{self, LocalEgressProxy};

    // --- Linux seccomp & BPF UAPI definitions ---
    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;

    const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;
    const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;

    #[cfg(target_arch = "x86_64")]
    const CURRENT_AUDIT_ARCH: u32 = 62 | 0x8000_0000 | 0x4000_0000; // AUDIT_ARCH_X86_64 (0xc000003e)
    #[cfg(target_arch = "aarch64")]
    const CURRENT_AUDIT_ARCH: u32 = 183 | 0x8000_0000 | 0x4000_0000; // AUDIT_ARCH_AARCH64 (0xc00000b7)

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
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

    // Classic BPF opcodes
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JA: u16 = 0x05;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;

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

    fn build_seccomp_filter() -> Vec<SockFilter> {
        let mut insns: Vec<SockFilter> = Vec::with_capacity(32);

        // 0. Verify `seccomp_data.arch == CURRENT_AUDIT_ARCH` (offset 4)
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

        // 1. Load `seccomp_data.nr` (offset 0)
        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });

        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut direct_notif_syscalls: Vec<u32> = vec![
            libc::SYS_openat as u32,
            libc::SYS_openat2 as u32,
            libc::SYS_unlinkat as u32,
            libc::SYS_renameat2 as u32,
            libc::SYS_symlinkat as u32,
            libc::SYS_linkat as u32,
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
        }

        // Fast-path `SYS_sendto`: allow in-kernel when `args[4]` (`dest_addr`) == NULL (0).
        // Layout after direct syscall checks:
        //   [allow_idx]       RET ALLOW
        //   [notif_idx]       RET USER_NOTIF
        //   [sendto_chk_idx]  LD args[4] low (offset 48)
        //                     JEQ 0 -> jt=0 (next), jf=2 (jump to RET USER_NOTIF)
        //                     LD args[4] high (offset 52)
        //                     JEQ 0 -> jt=0 (RET ALLOW), jf=1 (RET USER_NOTIF)
        //                     RET ALLOW
        //                     RET USER_NOTIF
        let n_direct = direct_notif_syscalls.len();
        // Remaining instructions after direct checks:
        // 1 (`JEQ SYS_sendto`) + 1 (`RET ALLOW`) + 4 (`sendto` null check) + 1 (`RET ALLOW`) + 1 (`RET USER_NOTIF`)
        // Let's lay them out linearly without tricky jumps:
        for (idx, &sys_nr) in direct_notif_syscalls.iter().enumerate() {
            let rem_direct = n_direct - 1 - idx;
            // After all direct checks come:
            //   [+0] JEQ SYS_sendto
            //   [+1] RET ALLOW
            //   [+2] LD args[4] lo
            //   [+3] JEQ 0
            //   [+4] LD args[4] hi
            //   [+5] JEQ 0
            //   [+6] RET ALLOW
            //   [+7] RET USER_NOTIF
            let jump_to_notif = (rem_direct + 7) as u8;
            insns.push(SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: jump_to_notif,
                jf: 0,
                k: sys_nr,
            });
        }

        // [+0] Check SYS_sendto
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1, // jump to [+2] LD args[4] lo
            jf: 0, // fall through to [+1] RET ALLOW
            k: libc::SYS_sendto as u32,
        });
        // [+1] Default allow
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        // [+2] SYS_sendto: load low 32 bits of args[4] (offset 16 + 4*8 = 48)
        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 48,
        });
        // [+3] If lo != 0 -> jump to [+7] RET USER_NOTIF (jf = 3)
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: 0,
        });
        // [+4] Load high 32 bits of args[4] (offset 52)
        insns.push(SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 52,
        });
        // [+5] If hi != 0 -> jump to [+7] RET USER_NOTIF (jf = 1)
        insns.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: 0,
        });
        // [+6] args[4] == NULL -> connected socket write, allow in kernel
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        // [+7] Notify supervisor
        insns.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_USER_NOTIF,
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
        allowed_patterns: Vec<String>,
        static_v4: BTreeSet<Ipv4Addr>,
        static_v6: BTreeSet<Ipv6Addr>,
        cidr_v4: Vec<Ipv4Cidr>,
        cidr_v6: Vec<Ipv6Cidr>,
        dns_v4: BTreeSet<Ipv4Addr>,
        dns_v6: BTreeSet<Ipv6Addr>,
        dynamic_v4: HashSet<Ipv4Addr>,
        dynamic_v6: HashSet<Ipv6Addr>,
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

    /// Parse the first QNAME from a raw DNS query packet (12-byte header + RFC 1035 labels).
    pub(super) fn parse_dns_query_qname(pkt: &[u8]) -> Option<String> {
        if pkt.len() < 17 {
            return None;
        }
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        if (flags & 0x8000) != 0 {
            // QR=1 (response), not a query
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
        // Fallback to `/proc/<pid>/mem` (e.g., partial page crossing at end of mapping)
        let mem_path = format!("/proc/{pid}/mem");
        let Ok(cpath) = CString::new(mem_path) else {
            return Err(libc::EFAULT);
        };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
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

    fn resolve_child_path(pid: u32, dirfd: i32, raw_path: &str) -> (PathBuf, String) {
        let child_cwd = fs::read_link(format!("/proc/{pid}/cwd"))
            .unwrap_or_else(|_| PathBuf::from("/"));
        let cwd_str = child_cwd.to_string_lossy().into_owned();
        if raw_path.is_empty() {
            let base = if dirfd == libc::AT_FDCWD {
                child_cwd
            } else {
                fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).unwrap_or(child_cwd)
            };
            return (canonicalize_existing_prefix(&base), cwd_str);
        }
        let p = Path::new(raw_path);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else if dirfd == libc::AT_FDCWD {
            child_cwd.join(p)
        } else {
            let base = fs::read_link(format!("/proc/{pid}/fd/{dirfd}")).unwrap_or(child_cwd);
            base.join(p)
        };
        (canonicalize_existing_prefix(&joined), cwd_str)
    }

    fn child_exe_basename(pid: u32) -> Option<String> {
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let name = exe.file_name()?.to_str()?;
        Some(
            name.strip_suffix(" (deleted)")
                .unwrap_or(name)
                .to_ascii_lowercase(),
        )
    }

    /// Client binaries permitted to read their OWN non-key config files when executing directly.
    fn client_allowed_own_config(exe_base: Option<&str>, resolved_str: &str, write_intent: bool) -> bool {
        if write_intent {
            return false;
        }
        let Some(exe) = exe_base else {
            return false;
        };
        let lower = resolved_str.to_ascii_lowercase();
        match exe {
            "ssh" | "scp" | "sftp" => {
                (lower.ends_with("/.ssh/config")
                    || lower.contains("/.ssh/config.d/")
                    || lower.ends_with("/.ssh/known_hosts")
                    || lower.ends_with("/.ssh/known_hosts2"))
                    && !lower.contains("id_rsa")
                    && !lower.contains("id_ed25519")
                    && !lower.contains("id_ecdsa")
            }
            "gh" => lower.contains("/.config/gh/"),
            "glab" => lower.contains("/.config/glab-cli/"),
            "kubectl" | "helm" => lower.contains("/.kube/config") || lower.ends_with("kubeconfig"),
            "agent-taint" | "agent-gate" => {
                lower.contains("/.config/agent-taint/")
                    || lower.contains("/.config/agent-gate/")
                    || lower.contains("/.cache/agent-taint/")
            }
            _ => false,
        }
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

    struct SupervisorCtx {
        state_dir: PathBuf,
        session_id: String,
        cwd_str: String,
        policy: Policy,
        audit_only: bool,
        net: Mutex<NetState>,
    }

    impl SupervisorCtx {
        fn record_runtime_block(&self, target_host: Option<String>, reason: &str, detail: Option<String>) {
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
            if matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
                || matches_persistence_write_path_with_cwd(&raw_path, Some(&child_cwd))
            {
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

        fn handle_open_notif(
            &self,
            listener_fd: RawFd,
            notif: &SeccompNotif,
            dirfd: i32,
            path_ptr: u64,
            flags: i32,
            can_addfd: bool,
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

            let acc_mode = flags & libc::O_ACCMODE;
            let write_intent = acc_mode == libc::O_WRONLY
                || acc_mode == libc::O_RDWR
                || (flags & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0;

            let (resolved, child_cwd) = resolve_child_path(notif.pid, dirfd, &raw_path);
            let resolved_str = resolved.to_string_lossy();
            let exe_base = child_exe_basename(notif.pid);

            if write_intent
                && (matches_persistence_write_path_with_cwd(&resolved_str, Some(&child_cwd))
                    || matches_persistence_write_path_with_cwd(&raw_path, Some(&child_cwd)))
                && exe_base.as_deref() != Some("agent-taint")
                && exe_base.as_deref() != Some("agent-gate")
            {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED write open to persistence/guard path `{resolved_str}`"
                );
                self.record_runtime_block(None, &reason, Some(raw_path.clone()));
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            }

            // Check `/proc/self/environ` -> resolve to `/proc/<pid>/environ`
            let proc_normalized = if raw_path == "/proc/self/environ"
                || raw_path == "/proc/thread-self/environ"
            {
                format!("/proc/{}/environ", notif.pid)
            } else {
                resolved_str.to_string()
            };

            if let Some(why) =
                matches_credential_path(&proc_normalized, Some(&child_cwd), &self.policy)
                    .or_else(|| matches_credential_path(&raw_path, Some(&child_cwd), &self.policy))
                && !client_allowed_own_config(exe_base.as_deref(), &proc_normalized, write_intent)
            {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED credential open ({why}: `{proc_normalized}`)"
                );
                self.record_runtime_block(None, &reason, Some(raw_path.clone()));
                if !self.audit_only {
                    send_resp(listener_fd, notif.id, 0, -libc::EACCES, 0);
                    return;
                }
            }

            // Zero-TOCTOU `SECCOMP_IOCTL_NOTIF_ADDFD` fast-path for read-only regular file opens
            // outside `/proc`, `/dev`, `/sys` (avoids FIFO blocking and `/proc/self` aliasing).
            if can_addfd
                && !write_intent
                && (flags & libc::O_TMPFILE) == 0
                && !raw_path.starts_with("/proc")
                && !raw_path.starts_with("/dev")
                && !raw_path.starts_with("/sys")
                && !resolved_str.starts_with("/proc")
                && !resolved_str.starts_with("/dev")
                && !resolved_str.starts_with("/sys")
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

        fn check_udp_dns_packet(&self, dst: SocketAddr, pkt: &[u8]) -> Result<(), i32> {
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
                return Ok(());
            }
            if !is_sys_dns {
                let host_str = dst.ip().to_string();
                let reason = format!(
                    "agent-taint (runtime): BLOCKED UDP DNS query to untrusted resolver `{host_str}:53`"
                );
                self.record_runtime_block(Some(host_str), &reason, None);
                return if self.audit_only {
                    Ok(())
                } else {
                    Err(libc::EACCES)
                };
            }
            let Some(qname) = parse_dns_query_qname(pkt) else {
                return if self.audit_only {
                    Ok(())
                } else {
                    Err(libc::EACCES)
                };
            };
            if proxy::host_is_allowed(&qname, &patterns) || host_is_allowed(&qname, &self.policy) {
                // Pre-populate dynamic IP cache for this verified allowlisted domain so subsequent
                // direct `connect()` calls (SSH, non-proxy clients, `curl --noproxy`) succeed.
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
                Ok(())
            } else {
                let reason = format!(
                    "agent-taint (runtime): BLOCKED DNS resolution/query for unallowlisted host `{qname}`"
                );
                self.record_runtime_block(Some(qname), &reason, None);
                if self.audit_only {
                    Ok(())
                } else {
                    Err(libc::EACCES)
                }
            }
        }

        fn check_socket_dest(&self, dst: SocketAddr, udp_payload: Option<&[u8]>) -> Result<(), i32> {
            // 1. Always permit connections to our own `LocalEgressProxy` listener (which enforces
            //    HTTP `Host` and TLS `ClientHello` SNI hostname rules itself).
            {
                let Ok(n) = self.net.lock() else {
                    return Err(libc::EACCES);
                };
                if n.allow_all_net || dst == n.proxy_addr {
                    return Ok(());
                }
            }

            // 2. UDP DNS packet on port 53 with readable packet payload -> inspect QNAME!
            if dst.port() == 53
                && let Some(pkt) = udp_payload
            {
                return self.check_udp_dns_packet(dst, pkt);
            }

            // 3. System DNS `connect(udp_fd, resolver:53)` (glibc connects UDP socket before `send`/`sendmmsg`):
            //    permit `connect()` to system loopback/configured DNS resolver on port 53 ONLY when the
            //    resolver is loopback/`/etc/resolv.conf` (not arbitrary external `:53` servers!).
            //    Wait: if glibc calls `connect()` on a UDP socket and then `sendto(NULL)`/`write()`,
            //    `sendto(NULL)` wouldn't inspect QNAME unless `sendmmsg`/`sendmsg` or proxy is used,
            //    so only allow direct `:53` `connect()` when destination IP itself is in `ip_allowed`
            //    OR system loopback `127.0.0.53:53` (systemd-resolved local stub).
            let allowed = {
                let Ok(n) = self.net.lock() else {
                    return Err(libc::EACCES);
                };
                (dst.port() == 53
                    && dst.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)))
                    || n.ip_allowed(dst.ip())
            };
            if allowed {
                return Ok(());
            }

            let ip_str = match dst.ip() {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.to_string())
                    .unwrap_or_else(|| v6.to_string()),
                IpAddr::V4(v4) => v4.to_string(),
            };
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
                // `open_how` struct starts with `u64 flags` at offset 0.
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

            if nr == libc::SYS_connect {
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
                // Non-IP socket families (`AF_UNIX`, `AF_NETLINK`, `AF_UNSPEC` UDP disconnect) proceed.
                if let Some(dst) = parse_sockaddr(&sbuf[..addr_len])
                    && let Err(e) = self.check_socket_dest(dst, None)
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
                if let Some(dst) = parse_sockaddr(&sbuf[..addr_len])
                    && let Err(e) = self.check_socket_dest(dst, pkt_slice)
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
                // `mmsghdr` starts with `msghdr msg_hdr` at offset 0.
                let msghdr_ptr = args[1];
                let mut mhdr_bytes = [0u8; std::mem::size_of::<libc::msghdr>()];
                if msghdr_ptr != 0
                    && read_child_bytes(notif.pid, msghdr_ptr, &mut mhdr_bytes).is_ok()
                {
                    let mhdr: libc::msghdr =
                        unsafe { std::ptr::read_unaligned(mhdr_bytes.as_ptr() as *const _) };
                    let name_ptr = mhdr.msg_name as usize as u64;
                    let name_len = (mhdr.msg_namelen as usize).min(128);
                    if name_ptr != 0 && name_len >= 2 {
                        let mut sbuf = [0u8; 128];
                        if read_child_bytes(notif.pid, name_ptr, &mut sbuf[..name_len]).is_ok()
                            && let Some(dst) = parse_sockaddr(&sbuf[..name_len])
                        {
                            let mut pkt = [0u8; 512];
                            let mut pkt_len = 0usize;
                            if (mhdr.msg_iovlen as usize) > 0 && !mhdr.msg_iov.is_null() {
                                let mut iov_bytes = [0u8; std::mem::size_of::<libc::iovec>()];
                                if read_child_bytes(
                                    notif.pid,
                                    mhdr.msg_iov as usize as u64,
                                    &mut iov_bytes,
                                )
                                .is_ok()
                                {
                                    let first_iov: libc::iovec = unsafe {
                                        std::ptr::read_unaligned(iov_bytes.as_ptr() as *const _)
                                    };
                                    let want = first_iov.iov_len.min(512);
                                    if want > 0
                                        && let Ok(n) = read_child_bytes(
                                            notif.pid,
                                            first_iov.iov_base as usize as u64,
                                            &mut pkt[..want],
                                        )
                                    {
                                        pkt_len = n;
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

        let eff = opts
            .policy
            .effective_for_cwd(opts.cwd.to_str());
        let audit_only = opts.audit_only || eff.effective_mode() == PolicyMode::Audit;

        let mut allowed_patterns = eff.allowed_hosts.clone();
        for h in opts.extra_allow_hosts {
            if !allowed_patterns.contains(h) {
                allowed_patterns.push(h.clone());
            }
        }
        // When `allowed_gh_api_prefixes` is non-empty, `gh` needs `api.github.com` (and `github.com`).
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

        // Start `LocalEgressProxy` in the supervisor process BEFORE forking so the proxy threads
        // never inherit the child's seccomp filter!
        let proxy = LocalEgressProxy::start(allowed_patterns.clone())
            .context("starting local egress proxy for runtime supervisor")?;
        let proxy_addr = proxy.local_addr();
        let proxy_url = proxy.proxy_url();

        let filter = build_seccomp_filter();
        let c_prog = CString::new(opts.cmd[0].as_str())
            .context("command name contains interior NUL byte")?;
        let c_args: Vec<CString> = opts
            .cmd
            .iter()
            .map(|a| CString::new(a.as_str()).context("command argument contains interior NUL byte"))
            .collect::<Result<_>>()?;
        let mut c_arg_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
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

        // --- Supervisor parent process ---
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
            Ok(fd) => {
                let ack = [1u8];
                unsafe {
                    let _ = libc::write(p2c_pipe[1], ack.as_ptr() as *const libc::c_void, 1);
                    libc::close(p2c_pipe[1]);
                }
                fd
            }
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
            net: Mutex::new(NetState {
                allow_all_net: opts.allow_all_net,
                allow_loopback,
                proxy_addr,
                allowed_patterns,
                static_v4: resolved_allow.ipv4,
                static_v6: resolved_allow.ipv6,
                cidr_v4,
                cidr_v6,
                dns_v4,
                dns_v6,
                dynamic_v4: HashSet::new(),
                dynamic_v6: HashSet::new(),
                logged_blocks: HashSet::new(),
            }),
        });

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

        // Signal background supervisor loop to finish, join cleanly, then close `listener_fd`.
        stop_bg.store(true, Ordering::Release);
        let _ = bg_handle.join();
        unsafe {
            libc::close(listener_fd);
        }

        // Record any hostnames rejected by `LocalEgressProxy` during this command run.
        for host in proxy.drain_blocked_hosts() {
            let reason = format!(
                "agent-taint (runtime): BLOCKED HTTP/HTTPS egress to unallowlisted host `{host}`"
            );
            ctx.record_runtime_block(Some(host), &reason, None);
        }
        drop(proxy);

        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status) as u8
        } else if libc::WIFSIGNALED(status) {
            (128 + libc::WTERMSIG(status)).min(255) as u8
        } else {
            1
        };
        Ok(ExitCode::from(code))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    #[test]
    fn parse_dns_query_qname_extracts_domain_and_rejects_responses_or_pointers() {
        // Minimal DNS query for `projects.stage.egeologija.si`
        let mut pkt = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: standard query (RD=1, QR=0)
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
        ];
        for lbl in ["projects", "stage", "egeologija", "si"] {
            pkt.push(lbl.len() as u8);
            pkt.extend_from_slice(lbl.as_bytes());
        }
        pkt.push(0); // root label
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        assert_eq!(
            super::linux::parse_dns_query_qname(&pkt).as_deref(),
            Some("projects.stage.egeologija.si")
        );

        // QR=1 (response) must be rejected
        let mut resp = pkt.clone();
        resp[2] |= 0x80;
        assert!(super::linux::parse_dns_query_qname(&resp).is_none());

        // Compression pointer `0xc0` in first QNAME must be rejected
        let mut ptr_pkt = pkt[..12].to_vec();
        ptr_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert!(super::linux::parse_dns_query_qname(&ptr_pkt).is_none());
    }
}
