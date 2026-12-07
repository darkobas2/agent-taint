use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};

use anyhow::{Context, Result, bail};

/// Map value stored in BPF hash maps:
/// - `1` = allow all ports to this IP (allowlisted host)
/// - `2` = allow port 53 only (DNS resolver from /etc/resolv.conf)
pub const ALLOW_ALL_PORTS: u8 = 1;
pub const ALLOW_DNS_ONLY: u8 = 2;

/// Resolved per-host IP allowlist ready to be loaded into Linux cgroup v2 eBPF socket filters.
#[derive(Debug, Clone, Default)]
pub struct EgressAllowlist {
    pub hosts: Vec<String>,
    pub skipped_wildcards: Vec<String>,
    pub ipv4: BTreeSet<Ipv4Addr>,
    pub ipv6: BTreeSet<Ipv6Addr>,
    pub dns_v4: BTreeSet<Ipv4Addr>,
    pub dns_v6: BTreeSet<Ipv6Addr>,
}

/// Normalize a host/URL entry (e.g. `https://api.github.com:443/foo` -> `api.github.com`).
pub fn normalize_host_entry(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
    }
    // Strip path/query/fragment
    if let Some(idx) = s.find(['/', '?', '#']) {
        s = &s[..idx];
    }
    // Strip userinfo if present
    if let Some(idx) = s.rfind('@') {
        s = &s[idx + 1..];
    }
    // Handle bracketed IPv6 `[::1]:443`
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].trim();
            return if host.is_empty() {
                None
            } else {
                Some(host.to_ascii_lowercase())
            };
        }
    }
    // Strip :port for IPv4 or hostname (only if there is a single colon, so raw IPv6 isn't mangled)
    if s.matches(':').count() == 1 {
        if let Some((h, _port)) = s.split_once(':') {
            s = h;
        }
    }
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() { None } else { Some(s) }
}

/// Parse `nameserver <ip>` lines from `/etc/resolv.conf` content.
pub fn parse_resolv_conf(contents: &str) -> (BTreeSet<Ipv4Addr>, BTreeSet<Ipv6Addr>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(addr_str) = parts.next() {
                // Strip IPv6 zone id like fe80::1%eth0
                let clean = addr_str.split('%').next().unwrap_or(addr_str);
                if let Ok(ip) = clean.parse::<IpAddr>() {
                    match ip {
                        IpAddr::V4(ip4) => {
                            v4.insert(ip4);
                        }
                        IpAddr::V6(ip6) => {
                            v6.insert(ip6);
                        }
                    }
                }
            }
        }
    }
    (v4, v6)
}

impl EgressAllowlist {
    /// Resolve a list of hostnames or literal IPs into concrete IPv4/IPv6 addresses,
    /// plus `/etc/resolv.conf` nameservers (restricted to port 53).
    pub fn resolve(raw_hosts: &[String]) -> Result<Self> {
        let mut out = Self::default();
        for raw in raw_hosts {
            let Some(host) = normalize_host_entry(raw) else {
                continue;
            };
            if host.contains('*') {
                out.skipped_wildcards.push(host);
                continue;
            }
            out.hosts.push(host.clone());
            if let Ok(ip) = host.parse::<IpAddr>() {
                out.insert_ip(ip);
                continue;
            }
            let addrs = (host.as_str(), 443)
                .to_socket_addrs()
                .with_context(|| format!("failed to resolve --allow-host `{host}` via DNS"))?;
            let mut count = 0usize;
            for sock in addrs {
                out.insert_ip(sock.ip());
                count += 1;
            }
            if count == 0 {
                bail!("DNS returned no A/AAAA records for `{host}`");
            }
        }

        if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
            let (dns_v4, dns_v6) = parse_resolv_conf(&resolv);
            for ip4 in dns_v4 {
                out.dns_v4.insert(ip4);
                // Also allow dual-stack IPv4-mapped IPv6 DNS sockets
                out.dns_v6.insert(ip4.to_ipv6_mapped());
            }
            for ip6 in dns_v6 {
                out.dns_v6.insert(ip6);
            }
        }

        if out.ipv4.is_empty() && out.ipv6.is_empty() {
            bail!(
                "eBPF per-host egress allowlist resolved to 0 concrete IPs (wildcards like `*.example.com` must be specified as concrete hostnames)"
            );
        }

        Ok(out)
    }

    fn insert_ip(&mut self, ip: IpAddr) {
        match ip {
            IpAddr::V4(ip4) => {
                self.ipv4.insert(ip4);
                // Dual-stack AF_INET6 sockets connect to IPv4 peers using ::ffff:a.b.c.d
                self.ipv6.insert(ip4.to_ipv6_mapped());
            }
            IpAddr::V6(ip6) => {
                self.ipv6.insert(ip6);
                if let Some(ip4) = ip6.to_ipv4_mapped() {
                    self.ipv4.insert(ip4);
                }
            }
        }
    }

    /// Human-readable summary for `--print` dry-run output.
    pub fn describe(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "# eBPF cgroup v2 per-host egress filter ({} hosts -> {} IPv4, {} IPv6 + loopback)",
            self.hosts.len(),
            self.ipv4.len(),
            self.ipv6.len()
        ));
        if !self.hosts.is_empty() {
            lines.push(format!("#   hosts: {}", self.hosts.join(", ")));
        }
        if !self.ipv4.is_empty() {
            let ips: Vec<String> = self.ipv4.iter().map(|ip| ip.to_string()).collect();
            lines.push(format!("#   ipv4:  {}", ips.join(", ")));
        }
        if !self.dns_v4.is_empty() {
            let dns: Vec<String> = self.dns_v4.iter().map(|ip| ip.to_string()).collect();
            lines.push(format!("#   dns53: {}", dns.join(", ")));
        }
        if !self.skipped_wildcards.is_empty() {
            lines.push(format!(
                "#   skipped wildcards (need concrete hostnames for eBPF): {}",
                self.skipped_wildcards.join(", ")
            ));
        }
        lines.join("\n")
    }
}

/// Raw eBPF instruction (`struct bpf_insn` in `<linux/bpf.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        #[cfg(target_endian = "little")]
        let regs = (dst & 0x0f) | ((src & 0x0f) << 4);
        #[cfg(target_endian = "big")]
        let regs = ((dst & 0x0f) << 4) | (src & 0x0f);
        Self {
            code,
            regs,
            off,
            imm,
        }
    }
}

// eBPF instruction opcodes (from <linux/bpf_common.h> & <linux/bpf.h>)
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_STX: u8 = 0x03;
const BPF_ALU: u8 = 0x04;
const BPF_JMP: u8 = 0x05;
const BPF_ALU64: u8 = 0x07;

const BPF_W: u8 = 0x00;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;

const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;

const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;

const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_MOV: u8 = 0xb0;

const BPF_JEQ: u8 = 0x10;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;

const BPF_PSEUDO_MAP_FD: u8 = 1;
const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;

// struct bpf_sock_addr field offsets (verified against <linux/bpf.h>)
const SOCK_ADDR_USER_IP4: i16 = 4;
const SOCK_ADDR_USER_IP6_0: i16 = 8;
const SOCK_ADDR_USER_IP6_1: i16 = 12;
const SOCK_ADDR_USER_IP6_2: i16 = 16;
const SOCK_ADDR_USER_IP6_3: i16 = 20;
const SOCK_ADDR_USER_PORT: i16 = 24;

// Registers
const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R6: u8 = 6;
const R10: u8 = 10;

fn ldx_mem(size: u8, dst: u8, src: u8, off: i16) -> BpfInsn {
    BpfInsn::new(BPF_LDX | size | BPF_MEM, dst, src, off, 0)
}

fn stx_mem(size: u8, dst: u8, src: u8, off: i16) -> BpfInsn {
    BpfInsn::new(BPF_STX | size | BPF_MEM, dst, src, off, 0)
}

fn mov64_imm(dst: u8, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm)
}

fn mov64_reg(dst: u8, src: u8) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, dst, src, 0, 0)
}

fn add64_imm(dst: u8, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm)
}

fn and32_imm(dst: u8, imm: i32) -> BpfInsn {
    BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, dst, 0, 0, imm)
}

fn jeq_imm(dst: u8, imm: i32, off: i16) -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, dst, 0, off, imm)
}

fn jne_imm(dst: u8, imm: i32, off: i16) -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, dst, 0, off, imm)
}

fn call_helper(func_id: i32) -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, func_id)
}

fn exit_insn() -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)
}

fn ld_map_fd(dst: u8, map_fd: i32) -> [BpfInsn; 2] {
    [
        BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, dst, BPF_PSEUDO_MAP_FD, 0, map_fd),
        BpfInsn::new(0, 0, 0, 0, 0),
    ]
}

/// Build the eBPF program for `BPF_CGROUP_INET4_CONNECT` and `BPF_CGROUP_UDP4_SENDMSG`.
///
/// Logic:
/// 1. Allow `127.0.0.0/8` loopback.
/// 2. Look up `ctx->user_ip4` in the IPv4 `BPF_MAP_TYPE_HASH` (`map_fd`).
/// 3. If found and value == `ALLOW_ALL_PORTS` (1), return 1 (allow).
/// 4. If found and value == `ALLOW_DNS_ONLY` (2) and `ctx->user_port == htons(53)`, return 1 (allow).
/// 5. Otherwise return 0 (deny with `EPERM`).
pub fn build_ipv4_egress_prog(map_fd: i32) -> Vec<BpfInsn> {
    let loopback_mask = u32::from_ne_bytes([0xff, 0, 0, 0]) as i32;
    let loopback_net = u32::from_ne_bytes([127, 0, 0, 0]) as i32;
    let dns_port_be = (53u16.to_be() as u32) as i32;
    let map_load = ld_map_fd(R1, map_fd);

    // Instruction layout (indices 0..19):
    //  0: r2 = *(u32 *)(r1 + 4)          // user_ip4 (network byte order)
    //  1: r3 = r2
    //  2: r3 &= loopback_mask
    //  3: if r3 == loopback_net goto +13 // -> 17 (allow)
    //  4: *(u32 *)(r10 - 4) = r2         // key on stack
    //  5: r6 = *(u32 *)(r1 + 24)         // user_port (network byte order, callee-saved)
    //  6: ld_imm64 r1, map_fd (low)
    //  7: ld_imm64 (high)
    //  8: r2 = r10
    //  9: r2 += -4
    // 10: call bpf_map_lookup_elem
    // 11: if r0 == 0 goto +3             // -> 15 (deny)
    // 12: r3 = *(u8 *)(r0 + 0)
    // 13: if r3 == 1 goto +3             // -> 17 (allow)
    // 14: if r6 == dns_port_be goto +2   // -> 17 (allow)
    // 15: r0 = 0                         // deny
    // 16: exit
    // 17: r0 = 1                         // allow
    // 18: exit
    vec![
        ldx_mem(BPF_W, R2, R1, SOCK_ADDR_USER_IP4),
        mov64_reg(R3, R2),
        and32_imm(R3, loopback_mask),
        jeq_imm(R3, loopback_net, 13),
        stx_mem(BPF_W, R10, R2, -4),
        ldx_mem(BPF_W, R6, R1, SOCK_ADDR_USER_PORT),
        map_load[0],
        map_load[1],
        mov64_reg(R2, R10),
        add64_imm(R2, -4),
        call_helper(BPF_FUNC_MAP_LOOKUP_ELEM),
        jeq_imm(R0, 0, 3),
        ldx_mem(BPF_B, R3, R0, 0),
        jeq_imm(R3, ALLOW_ALL_PORTS as i32, 3),
        jeq_imm(R6, dns_port_be, 2),
        mov64_imm(R0, 0),
        exit_insn(),
        mov64_imm(R0, 1),
        exit_insn(),
    ]
}

/// Build the eBPF program for `BPF_CGROUP_INET6_CONNECT` and `BPF_CGROUP_UDP6_SENDMSG`.
///
/// Logic:
/// 1. Copy `ctx->user_ip6[0..4]` onto stack `[r10-16..r10]`.
/// 2. Allow `::1` loopback (`w0 == 0 && w1 == 0 && w2 == 0 && w3 == htonl(1)`).
/// 3. Look up the 16-byte address in the IPv6 `BPF_MAP_TYPE_HASH` (`map_fd`) —
///    note that `EgressAllowlist` also populates `::ffff:<ipv4>` entries for dual-stack sockets.
/// 4. Allow if value == `ALLOW_ALL_PORTS` (1), or value == `ALLOW_DNS_ONLY` (2) and port == 53.
/// 5. Otherwise return 0 (deny with `EPERM`).
pub fn build_ipv6_egress_prog(map_fd: i32) -> Vec<BpfInsn> {
    let v6_lo_word3 = u32::from_ne_bytes([0, 0, 0, 1]) as i32;
    let dns_port_be = (53u16.to_be() as u32) as i32;
    let map_load = ld_map_fd(R1, map_fd);

    // Instruction layout (indices 0..29):
    //  0: r2 = *(u32 *)(r1 + 8)          // user_ip6[0]
    //  1: *(u32 *)(r10 - 16) = r2
    //  2: r3 = *(u32 *)(r1 + 12)         // user_ip6[1]
    //  3: *(u32 *)(r10 - 12) = r3
    //  4: r4 = *(u32 *)(r1 + 16)         // user_ip6[2]
    //  5: *(u32 *)(r10 - 8) = r4
    //  6: r5 = *(u32 *)(r1 + 20)         // user_ip6[3]
    //  7: *(u32 *)(r10 - 4) = r5
    //  8: r6 = *(u32 *)(r1 + 24)         // user_port (callee-saved)
    //  9: if r2 != 0 goto +3             // -> 13 (lookup)
    // 10: if r3 != 0 goto +2             // -> 13 (lookup)
    // 11: if r4 != 0 goto +1             // -> 13 (lookup)
    // 12: if r5 == v6_lo_word3 goto +14  // -> 27 (allow ::1)
    // 13: ld_imm64 r1, map_fd (low)
    // 14: ld_imm64 (high)
    // 15: r2 = r10
    // 16: r2 += -16
    // 17: call bpf_map_lookup_elem
    // 18: if r0 == 0 goto +6             // -> 25 (deny)
    // 19: r3 = *(u8 *)(r0 + 0)
    // 20: if r3 == 1 goto +6             // -> 27 (allow)
    // 21: if r6 == dns_port_be goto +5   // -> 27 (allow)
    // 22: r0 = 0                         // deny (fallthrough)
    // 23: exit
    // (Wait — let's keep it tight without dead instructions: 18->22 deny, 20->24 allow, 21->24 allow)
    vec![
        ldx_mem(BPF_W, R2, R1, SOCK_ADDR_USER_IP6_0), // 0
        stx_mem(BPF_W, R10, R2, -16),                 // 1
        ldx_mem(BPF_W, R3, R1, SOCK_ADDR_USER_IP6_1), // 2
        stx_mem(BPF_W, R10, R3, -12),                 // 3
        ldx_mem(BPF_W, 4, R1, SOCK_ADDR_USER_IP6_2),  // 4
        stx_mem(BPF_W, R10, 4, -8),                   // 5
        ldx_mem(BPF_W, 5, R1, SOCK_ADDR_USER_IP6_3),  // 6
        stx_mem(BPF_W, R10, 5, -4),                   // 7
        ldx_mem(BPF_W, R6, R1, SOCK_ADDR_USER_PORT),  // 8
        jne_imm(R2, 0, 3),                            // 9 -> 13
        jne_imm(R3, 0, 2),                            // 10 -> 13
        jne_imm(4, 0, 1),                             // 11 -> 13
        jeq_imm(5, v6_lo_word3, 11),                  // 12 -> 24 (allow ::1)
        map_load[0],                                  // 13
        map_load[1],                                  // 14
        mov64_reg(R2, R10),                           // 15
        add64_imm(R2, -16),                           // 16
        call_helper(BPF_FUNC_MAP_LOOKUP_ELEM),        // 17
        jeq_imm(R0, 0, 3),                            // 18 -> 22 (deny)
        ldx_mem(BPF_B, R3, R0, 0),                    // 19
        jeq_imm(R3, ALLOW_ALL_PORTS as i32, 3),       // 20 -> 24 (allow)
        jeq_imm(R6, dns_port_be, 2),                  // 21 -> 24 (allow)
        mov64_imm(R0, 0),                             // 22 (deny)
        exit_insn(),                                  // 23
        mov64_imm(R0, 1),                             // 24 (allow)
        exit_insn(),                                  // 25
    ]
}

/// Diagnostic snapshot returned by `agent-taint ebpf check`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EbpfDiagnostics {
    pub supported_os: bool,
    pub cgroup_v2_mounted: bool,
    pub writable_cgroup_parent: Option<String>,
    pub bpf_syscall_available: bool,
    pub bpf_error: Option<String>,
    pub ready: bool,
    pub remediation: Option<String>,
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::{AsRawFd, RawFd};
    use std::path::{Path, PathBuf};

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_PROG_ATTACH: libc::c_long = 8;
    const BPF_PROG_DETACH: libc::c_long = 9;

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

    const BPF_CGROUP_INET4_CONNECT: u32 = 10;
    const BPF_CGROUP_INET6_CONNECT: u32 = 11;
    const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
    const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;

    const BPF_F_ALLOW_MULTI: u32 = 1 << 1;
    const BPF_ANY: u64 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfMapCreateAttr {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfMapUpdateAttr {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfProgLoadAttr {
        prog_type: u32,
        insn_cnt: u32,
        insns: u64,
        license: u64,
        log_level: u32,
        log_size: u32,
        log_buf: u64,
        kern_version: u32,
        prog_flags: u32,
        prog_name: [u8; 16],
        prog_ifindex: u32,
        expected_attach_type: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfProgAttachAttr {
        target_fd: u32,
        attach_bpf_fd: u32,
        attach_type: u32,
        attach_flags: u32,
        replace_bpf_fd: u32,
    }

    unsafe fn sys_bpf(cmd: libc::c_long, attr: *const libc::c_void, size: usize) -> libc::c_long {
        unsafe { libc::syscall(libc::SYS_bpf, cmd, attr, size) }
    }

    fn create_hash_map(key_size: u32, value_size: u32, max_entries: u32) -> Result<RawFd> {
        let attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_HASH,
            key_size,
            value_size,
            max_entries: max_entries.max(16),
            map_flags: 0,
        };
        let fd = unsafe {
            sys_bpf(
                BPF_MAP_CREATE,
                &attr as *const BpfMapCreateAttr as *const libc::c_void,
                std::mem::size_of::<BpfMapCreateAttr>(),
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            bail!(
                "bpf(BPF_MAP_CREATE) failed: {err}. eBPF per-host egress requires CAP_BPF + CAP_NET_ADMIN (run with `sudo` or `sudo setcap cap_bpf,cap_net_admin+ep $(which agent-taint)`)"
            );
        }
        Ok(fd as RawFd)
    }

    fn map_update_elem(map_fd: RawFd, key: &[u8], value: u8) -> Result<()> {
        let val = value;
        let attr = BpfMapUpdateAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: key.as_ptr() as u64,
            value: &val as *const u8 as u64,
            flags: BPF_ANY,
        };
        let res = unsafe {
            sys_bpf(
                BPF_MAP_UPDATE_ELEM,
                &attr as *const BpfMapUpdateAttr as *const libc::c_void,
                std::mem::size_of::<BpfMapUpdateAttr>(),
            )
        };
        if res != 0 {
            bail!(
                "bpf(BPF_MAP_UPDATE_ELEM) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn load_sock_addr_prog(
        name: &str,
        expected_attach_type: u32,
        insns: &[BpfInsn],
    ) -> Result<RawFd> {
        let license = CString::new("Dual MIT/GPL").unwrap();
        let mut prog_name = [0u8; 16];
        let bytes = name.as_bytes();
        let len = bytes.len().min(15);
        prog_name[..len].copy_from_slice(&bytes[..len]);

        let mut log_buf = vec![0u8; 64 * 1024];
        let attr = BpfProgLoadAttr {
            prog_type: BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: 1,
            log_size: log_buf.len() as u32,
            log_buf: log_buf.as_mut_ptr() as u64,
            kern_version: 0,
            prog_flags: 0,
            prog_name,
            prog_ifindex: 0,
            expected_attach_type,
        };

        let fd = unsafe {
            sys_bpf(
                BPF_PROG_LOAD,
                &attr as *const BpfProgLoadAttr as *const libc::c_void,
                std::mem::size_of::<BpfProgLoadAttr>(),
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            let end = log_buf.iter().position(|&b| b == 0).unwrap_or(log_buf.len());
            let verifier_log = String::from_utf8_lossy(&log_buf[..end]).trim().to_string();
            if verifier_log.is_empty() {
                bail!("bpf(BPF_PROG_LOAD, {name}) failed: {err}");
            } else {
                bail!("bpf(BPF_PROG_LOAD, {name}) failed: {err}\nverifier log:\n{verifier_log}");
            }
        }
        Ok(fd as RawFd)
    }

    fn attach_cgroup_prog(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32) -> Result<()> {
        let attr = BpfProgAttachAttr {
            target_fd: cgroup_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            attach_flags: BPF_F_ALLOW_MULTI,
            replace_bpf_fd: 0,
        };
        let res = unsafe {
            sys_bpf(
                BPF_PROG_ATTACH,
                &attr as *const BpfProgAttachAttr as *const libc::c_void,
                std::mem::size_of::<BpfProgAttachAttr>(),
            )
        };
        if res != 0 {
            bail!(
                "bpf(BPF_PROG_ATTACH, type={attach_type}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    fn detach_cgroup_prog(cgroup_fd: RawFd, prog_fd: RawFd, attach_type: u32) {
        let attr = BpfProgAttachAttr {
            target_fd: cgroup_fd as u32,
            attach_bpf_fd: prog_fd as u32,
            attach_type,
            attach_flags: 0,
            replace_bpf_fd: 0,
        };
        unsafe {
            sys_bpf(
                BPF_PROG_DETACH,
                &attr as *const BpfProgAttachAttr as *const libc::c_void,
                std::mem::size_of::<BpfProgAttachAttr>(),
            );
        }
    }

    /// Find a writable cgroup v2 directory where we can create a transient child cgroup.
    pub fn find_writable_cgroup_parent() -> Option<PathBuf> {
        let root = Path::new("/sys/fs/cgroup");
        if !root.join("cgroup.controllers").exists() {
            return None;
        }
        let mut candidates = Vec::new();
        if let Ok(proc_cg) = std::fs::read_to_string("/proc/self/cgroup") {
            for line in proc_cg.lines() {
                if let Some(rel) = line.strip_prefix("0::") {
                    let rel = rel.trim().trim_start_matches('/');
                    let cur = if rel.is_empty() {
                        root.to_path_buf()
                    } else {
                        root.join(rel)
                    };
                    // Prefer parent of current scope (so we don't hit cgroup v2 no-internal-process issues)
                    if let Some(parent) = cur.parent() {
                        if parent.starts_with(root) {
                            candidates.push(parent.to_path_buf());
                        }
                    }
                    candidates.push(cur);
                }
            }
        }
        candidates.push(root.to_path_buf());

        for dir in candidates {
            let probe = dir.join(format!(".agent-taint-probe-{}", std::process::id()));
            if std::fs::create_dir(&probe).is_ok() {
                let _ = std::fs::remove_dir(&probe);
                return Some(dir);
            }
        }
        None
    }

    /// Probe kernel, cgroup v2, and CAP_BPF/CAP_NET_ADMIN readiness.
    pub fn check_support() -> EbpfDiagnostics {
        let cgroup_v2_mounted = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let writable_cgroup_parent = find_writable_cgroup_parent()
            .map(|p| p.to_string_lossy().to_string());

        let (bpf_syscall_available, bpf_error) = match create_hash_map(4, 1, 16) {
            Ok(fd) => {
                unsafe { libc::close(fd) };
                (true, None)
            }
            Err(e) => (false, Some(e.to_string())),
        };

        let ready = cgroup_v2_mounted && writable_cgroup_parent.is_some() && bpf_syscall_available;
        let remediation = if ready {
            None
        } else if !cgroup_v2_mounted {
            Some("Mount cgroup v2 at /sys/fs/cgroup (unified cgroup hierarchy).".into())
        } else {
            Some(
                "Run with `sudo agent-taint ...` or grant capabilities to the binary: \
                 `sudo setcap cap_bpf,cap_net_admin,cap_dac_override+ep $(which agent-taint)`"
                    .into(),
            )
        };

        EbpfDiagnostics {
            supported_os: true,
            cgroup_v2_mounted,
            writable_cgroup_parent,
            bpf_syscall_available,
            bpf_error,
            ready,
            remediation,
        }
    }

    /// RAII guard that owns a transient cgroup v2 directory with attached eBPF egress filters.
    /// Dropping the guard detaches all BPF programs, closes FDs, and removes the cgroup directory.
    pub struct CgroupEgressGuard {
        cgroup_dir: PathBuf,
        cgroup_fd: File,
        procs_fd: File,
        map_v4_fd: RawFd,
        map_v6_fd: RawFd,
        attached: Vec<(RawFd, u32)>,
    }

    impl CgroupEgressGuard {
        pub fn install(allowlist: &EgressAllowlist) -> Result<Self> {
            let parent = find_writable_cgroup_parent().ok_or_else(|| {
                anyhow::anyhow!(
                    "no writable cgroup v2 parent under /sys/fs/cgroup (run with `sudo` or delegate a systemd user slice)"
                )
            })?;

            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let cgroup_dir = parent.join(format!(
                "agent-taint-{}-{}",
                std::process::id(),
                nonce % 1_000_000
            ));
            std::fs::create_dir(&cgroup_dir).with_context(|| {
                format!("failed to create transient cgroup {}", cgroup_dir.display())
            })?;

            let cgroup_fd = File::open(&cgroup_dir).with_context(|| {
                format!("failed to open cgroup dir {}", cgroup_dir.display())
            })?;
            let procs_fd = OpenOptions::new()
                .write(true)
                .open(cgroup_dir.join("cgroup.procs"))
                .with_context(|| {
                    format!(
                        "failed to open {}/cgroup.procs for writing",
                        cgroup_dir.display()
                    )
                })?;

            let max_v4 = (allowlist.ipv4.len() + allowlist.dns_v4.len() + 16) as u32;
            let max_v6 = (allowlist.ipv6.len() + allowlist.dns_v6.len() + 16) as u32;

            let map_v4_fd = create_hash_map(4, 1, max_v4)?;
            let map_v6_fd = match create_hash_map(16, 1, max_v6) {
                Ok(fd) => fd,
                Err(e) => {
                    unsafe { libc::close(map_v4_fd) };
                    let _ = std::fs::remove_dir(&cgroup_dir);
                    return Err(e);
                }
            };

            let mut guard = Self {
                cgroup_dir,
                cgroup_fd,
                procs_fd,
                map_v4_fd,
                map_v6_fd,
                attached: Vec::new(),
            };

            // Insert DNS resolvers first (port 53 only), then allowlisted hosts (all ports)
            // so if a host IP also happens to be a DNS resolver, ALLOW_ALL_PORTS wins.
            for ip4 in &allowlist.dns_v4 {
                map_update_elem(guard.map_v4_fd, &ip4.octets(), ALLOW_DNS_ONLY)?;
            }
            for ip4 in &allowlist.ipv4 {
                map_update_elem(guard.map_v4_fd, &ip4.octets(), ALLOW_ALL_PORTS)?;
            }
            for ip6 in &allowlist.dns_v6 {
                map_update_elem(guard.map_v6_fd, &ip6.octets(), ALLOW_DNS_ONLY)?;
            }
            for ip6 in &allowlist.ipv6 {
                map_update_elem(guard.map_v6_fd, &ip6.octets(), ALLOW_ALL_PORTS)?;
            }

            let v4_insns = build_ipv4_egress_prog(guard.map_v4_fd);
            let v6_insns = build_ipv6_egress_prog(guard.map_v6_fd);

            let cg_raw = guard.cgroup_fd.as_raw_fd();
            for (name, attach_type, insns) in [
                ("taint_c4", BPF_CGROUP_INET4_CONNECT, &v4_insns),
                ("taint_u4", BPF_CGROUP_UDP4_SENDMSG, &v4_insns),
                ("taint_c6", BPF_CGROUP_INET6_CONNECT, &v6_insns),
                ("taint_u6", BPF_CGROUP_UDP6_SENDMSG, &v6_insns),
            ] {
                let prog_fd = load_sock_addr_prog(name, attach_type, insns)?;
                if let Err(e) = attach_cgroup_prog(cg_raw, prog_fd, attach_type) {
                    unsafe { libc::close(prog_fd) };
                    return Err(e);
                }
                guard.attached.push((prog_fd, attach_type));
            }

            Ok(guard)
        }

        /// Raw file descriptor of `<cgroup>/cgroup.procs` for race-free enrollment in `pre_exec`.
        pub fn procs_raw_fd(&self) -> RawFd {
            self.procs_fd.as_raw_fd()
        }

        /// Move the calling process into the guarded cgroup (safe to call in `CommandExt::pre_exec`).
        pub fn enroll_self_fd(procs_fd: RawFd) -> std::io::Result<()> {
            let buf = b"0\n";
            let written = unsafe {
                libc::write(
                    procs_fd,
                    buf.as_ptr() as *const libc::c_void,
                    buf.len(),
                )
            };
            if written < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for CgroupEgressGuard {
        fn drop(&mut self) {
            let cg_raw = self.cgroup_fd.as_raw_fd();
            for (prog_fd, attach_type) in self.attached.drain(..) {
                detach_cgroup_prog(cg_raw, prog_fd, attach_type);
                unsafe { libc::close(prog_fd) };
            }
            unsafe {
                libc::close(self.map_v4_fd);
                libc::close(self.map_v6_fd);
            }
            let _ = self.procs_fd.flush();
            let _ = std::fs::remove_dir(&self.cgroup_dir);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn check_support() -> EbpfDiagnostics {
    EbpfDiagnostics {
        supported_os: false,
        cgroup_v2_mounted: false,
        writable_cgroup_parent: None,
        bpf_syscall_available: false,
        bpf_error: Some("eBPF cgroup v2 socket filters require Linux".into()),
        ready: false,
        remediation: Some("eBPF per-host egress enforcement is Linux-only. On macOS, use Seatbelt (`--no-net` / `sandbox`) or hook-level `allowed_hosts`.".into()),
    }
}

#[cfg(target_os = "linux")]
pub fn check_support() -> EbpfDiagnostics {
    linux::check_support()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host_strips_scheme_port_path_and_brackets() {
        assert_eq!(
            normalize_host_entry("https://API.GitHub.com:443/repos/foo"),
            Some("api.github.com".into())
        );
        assert_eq!(
            normalize_host_entry("http://crates.io/"),
            Some("crates.io".into())
        );
        assert_eq!(
            normalize_host_entry("[2001:db8::1]:443"),
            Some("2001:db8::1".into())
        );
        assert_eq!(
            normalize_host_entry("2001:db8::1"),
            Some("2001:db8::1".into())
        );
        assert_eq!(normalize_host_entry("  "), None);
    }

    #[test]
    fn parse_resolv_conf_extracts_v4_and_v6_nameservers() {
        let sample = "\
# Generated by NetworkManager
search example.local
nameserver 1.1.1.1
nameserver 127.0.0.53 # systemd-resolved
nameserver 2606:4700:4700::1111
nameserver fe80::1%eth0
";
        let (v4, v6) = parse_resolv_conf(sample);
        assert!(v4.contains(&Ipv4Addr::new(1, 1, 1, 1)));
        assert!(v4.contains(&Ipv4Addr::new(127, 0, 0, 53)));
        assert!(v6.contains(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()));
        assert!(v6.contains(&"fe80::1".parse::<Ipv6Addr>().unwrap()));
    }

    #[test]
    fn resolve_literal_ips_populates_dual_stack_and_skips_wildcards() {
        let al = EgressAllowlist::resolve(&[
            "1.1.1.1".into(),
            "2606:4700:4700::1111".into(),
            "*.example.com".into(),
        ])
        .unwrap();
        assert!(al.ipv4.contains(&Ipv4Addr::new(1, 1, 1, 1)));
        assert!(al.ipv6.contains(&Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped()));
        assert!(al.ipv6.contains(&"2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(al.skipped_wildcards, vec!["*.example.com".to_string()]);
        let desc = al.describe();
        assert!(desc.contains("1.1.1.1"));
        assert!(desc.contains("skipped wildcards"));
    }

    /// Verify all jump targets in a BPF program land strictly in bounds and every path exits.
    fn assert_valid_bpf_control_flow(insns: &[BpfInsn]) {
        assert!(!insns.is_empty());
        assert_eq!(insns.last().unwrap().code, BPF_JMP | BPF_EXIT);
        let mut i = 0;
        while i < insns.len() {
            let insn = insns[i];
            let class = insn.code & 0x07;
            let op = insn.code & 0xf0;
            if insn.code == (BPF_LD | BPF_DW | BPF_IMM) {
                assert!(i + 1 < insns.len(), "LD_IMM64 must have a 2nd slot");
                i += 2;
                continue;
            }
            if class == BPF_JMP && op != BPF_CALL && op != BPF_EXIT {
                let target = (i as isize) + 1 + (insn.off as isize);
                assert!(
                    target >= 0 && (target as usize) < insns.len(),
                    "jump at {i} targets out-of-bounds {target} (len={})",
                    insns.len()
                );
            }
            i += 1;
        }
    }

    #[test]
    fn ipv4_and_ipv6_bpf_programs_have_valid_jumps_and_returns() {
        let v4 = build_ipv4_egress_prog(42);
        assert_eq!(v4.len(), 19);
        assert_valid_bpf_control_flow(&v4);
        // Check deny block at 15..16 and allow block at 17..18
        assert_eq!(v4[15], mov64_imm(R0, 0));
        assert_eq!(v4[16], exit_insn());
        assert_eq!(v4[17], mov64_imm(R0, 1));
        assert_eq!(v4[18], exit_insn());
        // Check loopback jump lands on allow (3 + 1 + 13 == 17)
        assert_eq!(3 + 1 + v4[3].off, 17);
        // Check map_fd embedded at index 6
        assert_eq!(v4[6].imm, 42);

        let v6 = build_ipv6_egress_prog(99);
        assert_eq!(v6.len(), 26);
        assert_valid_bpf_control_flow(&v6);
        // Check deny block at 22..23 and allow block at 24..25
        assert_eq!(v6[22], mov64_imm(R0, 0));
        assert_eq!(v6[23], exit_insn());
        assert_eq!(v6[24], mov64_imm(R0, 1));
        assert_eq!(v6[25], exit_insn());
        // Check ::1 loopback jump lands on allow (12 + 1 + 11 == 24)
        assert_eq!(12 + 1 + v6[12].off, 24);
        // Check map_fd embedded at index 13
        assert_eq!(v6[13].imm, 99);
    }
}
