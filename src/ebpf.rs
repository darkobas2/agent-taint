#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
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
    pub static_v4: BTreeSet<Ipv4Addr>,
    pub static_v6: BTreeSet<Ipv6Addr>,
    pub dynamic_host_ips: BTreeMap<String, (BTreeSet<Ipv4Addr>, BTreeSet<Ipv6Addr>)>,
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
    if let Some(rest) = s.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = rest[..end].trim();
        return if host.is_empty() {
            None
        } else {
            Some(host.to_ascii_lowercase())
        };
    }
    // Strip :port for IPv4 or hostname (only if there is a single colon, so raw IPv6 isn't mangled)
    if s.matches(':').count() == 1
        && let Some((h, _port)) = s.split_once(':')
    {
        s = h;
    }
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() { None } else { Some(s) }
}

/// Alibaba Cloud instance metadata IPv4 address (`100.100.100.200`).
/// Blocked specifically rather than all of `100.64.0.0/10` so Tailscale CGNAT continues working.
const ALIBABA_IMDS_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);

fn is_cloud_imds_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4 == ALIBABA_IMDS_V4,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_cloud_imds_ip(IpAddr::V4(v4));
            }
            let segs = v6.segments();
            (segs[0] & 0xffc0) == 0xfe80 || segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
        }
    }
}

/// Return true if a DNS-resolved IP for a non-literal hostname is disallowed (link-local/cloud IMDS
/// `169.254.0.0/16`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`, unspecified `0.0.0.0`/`::`, or
/// loopback for non-`localhost` hostnames, including IPv4-mapped IPv6 equivalents).
pub fn is_disallowed_resolved_hostname_ip(ip: IpAddr, host: &str) -> bool {
    let is_localhost_name = host.eq_ignore_ascii_case("localhost");
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_link_local()
                || v4 == ALIBABA_IMDS_V4
                || v4.is_broadcast()
                || v4.is_multicast()
                || (!is_localhost_name && v4.is_loopback())
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_resolved_hostname_ip(IpAddr::V4(v4), host);
            }
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unspecified()
                || is_link_local
                || is_aws_imds
                || v6.is_multicast()
                || (!is_localhost_name && v6.is_loopback())
        }
    }
}

/// Parse `nameserver <ip>` lines from `/etc/resolv.conf` content.
pub fn parse_resolv_conf(contents: &str) -> (BTreeSet<Ipv4Addr>, BTreeSet<Ipv6Addr>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(addr_str) = parts.next()
        {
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
    (v4, v6)
}

impl EgressAllowlist {
    /// Resolve a list of hostnames or literal IPs into concrete IPv4/IPv6 addresses,
    /// filtering out link-local/IMDS and rebinding loopback results on non-literal hostnames,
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
                if !is_cloud_imds_ip(ip) {
                    out.insert_static_ip(ip);
                }
                continue;
            }
            let addrs = (host.as_str(), 443)
                .to_socket_addrs()
                .with_context(|| format!("failed to resolve --allow-host `{host}` via DNS"))?;
            let mut host_v4 = BTreeSet::new();
            let mut host_v6 = BTreeSet::new();
            let mut count = 0usize;
            for sock in addrs {
                let ip = sock.ip();
                if is_disallowed_resolved_hostname_ip(ip, &host) {
                    continue;
                }
                if host == "localhost" {
                    out.insert_static_ip(ip);
                } else {
                    out.insert_ip(ip);
                    match ip {
                        IpAddr::V4(ip4) => {
                            host_v4.insert(ip4);
                            host_v6.insert(ip4.to_ipv6_mapped());
                        }
                        IpAddr::V6(ip6) => {
                            host_v6.insert(ip6);
                            if let Some(ip4) = ip6.to_ipv4_mapped() {
                                host_v4.insert(ip4);
                            }
                        }
                    }
                }
                count += 1;
            }
            if count == 0 {
                bail!(
                    "DNS returned no usable non-loopback/non-IMDS A/AAAA records for `{host}`"
                );
            }
            if host != "localhost" {
                out.dynamic_host_ips.insert(host, (host_v4, host_v6));
            }
        }

        if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
            let (dns_v4, dns_v6) = parse_resolv_conf(&resolv);
            for ip4 in dns_v4 {
                if is_cloud_imds_ip(IpAddr::V4(ip4)) {
                    continue;
                }
                out.dns_v4.insert(ip4);
                // Also allow dual-stack IPv4-mapped IPv6 DNS sockets
                out.dns_v6.insert(ip4.to_ipv6_mapped());
            }
            for ip6 in dns_v6 {
                if is_cloud_imds_ip(IpAddr::V6(ip6)) {
                    continue;
                }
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

    fn insert_static_ip(&mut self, ip: IpAddr) {
        self.insert_ip(ip);
        match ip {
            IpAddr::V4(ip4) => {
                self.static_v4.insert(ip4);
                self.static_v6.insert(ip4.to_ipv6_mapped());
            }
            IpAddr::V6(ip6) => {
                self.static_v6.insert(ip6);
                if let Some(ip4) = ip6.to_ipv4_mapped() {
                    self.static_v4.insert(ip4);
                }
            }
        }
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

const BPF_JA: u8 = 0x00;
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
const SOCK_ADDR_TYPE: i16 = 32;

// struct bpf_sock field offsets (verified against <linux/bpf.h>)
const SOCK_FAMILY: i16 = 4;
const SOCK_TYPE: i16 = 8;
const SOCK_PROTOCOL: i16 = 12;

// Linux socket constants
const LINUX_AF_INET: i32 = 2;
const LINUX_AF_INET6: i32 = 10;
const LINUX_AF_PACKET: i32 = 17;
const LINUX_SOCK_STREAM: i32 = 1;
const LINUX_SOCK_DGRAM: i32 = 2;
const LINUX_IPPROTO_TCP: i32 = 6;
const LINUX_IPPROTO_UDP: i32 = 17;

// Registers
const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;
const R6: u8 = 6;
const R7: u8 = 7;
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

fn ja_imm(off: i16) -> BpfInsn {
    BpfInsn::new(BPF_JMP | BPF_JA, 0, 0, off, 0)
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

/// Build the `BPF_PROG_TYPE_CGROUP_SOCK` (`BPF_CGROUP_INET_SOCK_CREATE`) program.
///
/// Blocks any `AF_PACKET` socket and any `AF_INET` / `AF_INET6` socket that is not
/// `(SOCK_STREAM, IPPROTO_TCP)` or `(SOCK_DGRAM, IPPROTO_UDP)` — preventing bypass of
/// `CONNECT`/`SENDMSG` hooks via unprivileged `IPPROTO_ICMP`/`ICMPV6` ping sockets,
/// `IPPROTO_SCTP`, or `SOCK_RAW`!
pub fn build_sock_create_prog() -> Vec<BpfInsn> {
    // Instruction layout (indices 0..15):
    //  0: r2 = *(u32 *)(r1 + 4)          // ctx->family
    //  1: if r2 == AF_PACKET goto +10    // -> 12 (deny)
    //  2: if r2 == AF_INET goto +2       // -> 5  (check_inet)
    //  3: if r2 == AF_INET6 goto +1      // -> 5  (check_inet)
    //  4: goto +9                        // -> 14 (allow non-inet families e.g. AF_UNIX)
    //  5: r3 = *(u32 *)(r1 + 8)          // ctx->type
    //  6: r4 = *(u32 *)(r1 + 12)         // ctx->protocol
    //  7: if r3 != SOCK_STREAM goto +2   // -> 10 (check_dgram)
    //  8: if r4 == IPPROTO_TCP goto +5   // -> 14 (allow)
    //  9: goto +2                        // -> 12 (deny)
    // 10: if r3 != SOCK_DGRAM goto +1    // -> 12 (deny)
    // 11: if r4 == IPPROTO_UDP goto +2   // -> 14 (allow)
    // 12: r0 = 0                         // deny
    // 13: exit
    // 14: r0 = 1                         // allow
    // 15: exit
    vec![
        ldx_mem(BPF_W, R2, R1, SOCK_FAMILY),     // 0
        jeq_imm(R2, LINUX_AF_PACKET, 10),        // 1 -> 12 (deny)
        jeq_imm(R2, LINUX_AF_INET, 2),           // 2 -> 5
        jeq_imm(R2, LINUX_AF_INET6, 1),          // 3 -> 5
        ja_imm(9),                               // 4 -> 14 (allow)
        ldx_mem(BPF_W, R3, R1, SOCK_TYPE),       // 5
        ldx_mem(BPF_W, R4, R1, SOCK_PROTOCOL),   // 6
        jne_imm(R3, LINUX_SOCK_STREAM, 2),       // 7 -> 10
        jeq_imm(R4, LINUX_IPPROTO_TCP, 5),       // 8 -> 14 (allow)
        ja_imm(2),                               // 9 -> 12 (deny)
        jne_imm(R3, LINUX_SOCK_DGRAM, 1),        // 10 -> 12 (deny)
        jeq_imm(R4, LINUX_IPPROTO_UDP, 2),       // 11 -> 14 (allow)
        mov64_imm(R0, 0),                        // 12 (deny)
        exit_insn(),                             // 13
        mov64_imm(R0, 1),                        // 14 (allow)
        exit_insn(),                             // 15
    ]
}

/// Build the eBPF program for `BPF_CGROUP_INET4_CONNECT` and `BPF_CGROUP_UDP4_SENDMSG`.
///
/// Logic:
/// 1. Allow `127.0.0.0/8` loopback on non-53 ports, and UDP (`SOCK_DGRAM`) only on port 53
///    (blocking TCP `:53` DNS exfiltration bypass to `127.0.0.53:53` / `127.0.0.1:53`).
/// 2. Look up `ctx->user_ip4` in the IPv4 `BPF_MAP_TYPE_HASH` (`map_fd`).
/// 3. If found and value == `ALLOW_ALL_PORTS` (1), return 1 (allow).
/// 4. If found and value == `ALLOW_DNS_ONLY` (2), `ctx->user_port == htons(53)`, and
///    `ctx->type == SOCK_DGRAM` (UDP only; TCP `:53` is denied), return 1 (allow).
/// 5. Otherwise return 0 (deny with `EPERM`).
pub fn build_ipv4_egress_prog(map_fd: i32) -> Vec<BpfInsn> {
    let loopback_mask = u32::from_ne_bytes([0xff, 0, 0, 0]) as i32;
    let loopback_net = u32::from_ne_bytes([127, 0, 0, 0]) as i32;
    let dns_port_be = (53u16.to_be() as u32) as i32;
    let map_load = ld_map_fd(R1, map_fd);

    // Instruction layout (indices 0..24):
    //  0: r2 = *(u32 *)(r1 + 4)            // user_ip4 (network byte order)
    //  1: r6 = *(u32 *)(r1 + 24)           // user_port (network byte order, callee-saved)
    //  2: r7 = *(u32 *)(r1 + 32)           // socket type (SOCK_STREAM/SOCK_DGRAM, callee-saved)
    //  3: r3 = r2
    //  4: r3 &= loopback_mask
    //  5: if r3 != loopback_net goto +3    // -> 9 (map lookup)
    //  6: if r6 != dns_port_be goto +16    // -> 23 (allow loopback non-53)
    //  7: if r7 == SOCK_DGRAM goto +15     // -> 23 (allow loopback UDP :53)
    //  8: goto +12                         // -> 21 (deny loopback TCP/non-UDP :53)
    //  9: *(u32 *)(r10 - 4) = r2           // key on stack
    // 10: ld_imm64 r1, map_fd (low)
    // 11: ld_imm64 (high)
    // 12: r2 = r10
    // 13: r2 += -4
    // 14: call bpf_map_lookup_elem
    // 15: if r0 == 0 goto +5               // -> 21 (deny)
    // 16: r3 = *(u8 *)(r0 + 0)
    // 17: if r3 == ALLOW_ALL_PORTS goto +5 // -> 23 (allow)
    // 18: if r3 != ALLOW_DNS_ONLY goto +2  // -> 21 (deny)
    // 19: if r6 != dns_port_be goto +1     // -> 21 (deny)
    // 20: if r7 == SOCK_DGRAM goto +2      // -> 23 (allow UDP :53)
    // 21: r0 = 0                           // deny
    // 22: exit
    // 23: r0 = 1                           // allow
    // 24: exit
    vec![
        ldx_mem(BPF_W, R2, R1, SOCK_ADDR_USER_IP4),  // 0
        ldx_mem(BPF_W, R6, R1, SOCK_ADDR_USER_PORT), // 1
        ldx_mem(BPF_W, R7, R1, SOCK_ADDR_TYPE),      // 2
        mov64_reg(R3, R2),                           // 3
        and32_imm(R3, loopback_mask),                // 4
        jne_imm(R3, loopback_net, 3),                // 5 -> 9
        jne_imm(R6, dns_port_be, 16),                // 6 -> 23 (allow)
        jeq_imm(R7, LINUX_SOCK_DGRAM, 15),           // 7 -> 23 (allow)
        ja_imm(12),                                  // 8 -> 21 (deny)
        stx_mem(BPF_W, R10, R2, -4),                 // 9
        map_load[0],                                 // 10
        map_load[1],                                 // 11
        mov64_reg(R2, R10),                          // 12
        add64_imm(R2, -4),                           // 13
        call_helper(BPF_FUNC_MAP_LOOKUP_ELEM),       // 14
        jeq_imm(R0, 0, 5),                           // 15 -> 21 (deny)
        ldx_mem(BPF_B, R3, R0, 0),                   // 16
        jeq_imm(R3, ALLOW_ALL_PORTS as i32, 5),      // 17 -> 23 (allow)
        jne_imm(R3, ALLOW_DNS_ONLY as i32, 2),       // 18 -> 21 (deny)
        jne_imm(R6, dns_port_be, 1),                 // 19 -> 21 (deny)
        jeq_imm(R7, LINUX_SOCK_DGRAM, 2),            // 20 -> 23 (allow)
        mov64_imm(R0, 0),                            // 21 (deny)
        exit_insn(),                                 // 22
        mov64_imm(R0, 1),                            // 23 (allow)
        exit_insn(),                                 // 24
    ]
}

/// Build the eBPF program for `BPF_CGROUP_INET6_CONNECT` and `BPF_CGROUP_UDP6_SENDMSG`.
///
/// Logic:
/// 1. Copy `ctx->user_ip6[0..4]` onto stack `[r10-16..r10]`.
/// 2. Allow `::1` loopback on non-53 ports, and UDP (`SOCK_DGRAM`) only on port 53 (blocking TCP `:53`).
/// 3. Look up the 16-byte address in the IPv6 `BPF_MAP_TYPE_HASH` (`map_fd`).
/// 4. Allow if value == `ALLOW_ALL_PORTS` (1), or value == `ALLOW_DNS_ONLY` (2), port == 53, and `SOCK_DGRAM`.
/// 5. Otherwise return 0 (deny with `EPERM`).
pub fn build_ipv6_egress_prog(map_fd: i32) -> Vec<BpfInsn> {
    let v6_lo_word3 = u32::from_ne_bytes([0, 0, 0, 1]) as i32;
    let dns_port_be = (53u16.to_be() as u32) as i32;
    let map_load = ld_map_fd(R1, map_fd);

    vec![
        ldx_mem(BPF_W, R2, R1, SOCK_ADDR_USER_IP6_0), // 0
        stx_mem(BPF_W, R10, R2, -16),                 // 1
        ldx_mem(BPF_W, R3, R1, SOCK_ADDR_USER_IP6_1), // 2
        stx_mem(BPF_W, R10, R3, -12),                 // 3
        ldx_mem(BPF_W, R4, R1, SOCK_ADDR_USER_IP6_2), // 4
        stx_mem(BPF_W, R10, R4, -8),                  // 5
        ldx_mem(BPF_W, R5, R1, SOCK_ADDR_USER_IP6_3), // 6
        stx_mem(BPF_W, R10, R5, -4),                  // 7
        ldx_mem(BPF_W, R6, R1, SOCK_ADDR_USER_PORT),  // 8
        ldx_mem(BPF_W, R7, R1, SOCK_ADDR_TYPE),       // 9
        jne_imm(R2, 0, 6),                            // 10 -> 17
        jne_imm(R3, 0, 5),                            // 11 -> 17
        jne_imm(R4, 0, 4),                            // 12 -> 17
        jne_imm(R5, v6_lo_word3, 3),                  // 13 -> 17
        jne_imm(R6, dns_port_be, 15),                 // 14 -> 30 (allow ::1 non-53)
        jeq_imm(R7, LINUX_SOCK_DGRAM, 14),            // 15 -> 30 (allow ::1 UDP :53)
        ja_imm(11),                                   // 16 -> 28 (deny ::1 TCP/non-UDP :53)
        map_load[0],                                  // 17
        map_load[1],                                  // 18
        mov64_reg(R2, R10),                           // 19
        add64_imm(R2, -16),                           // 20
        call_helper(BPF_FUNC_MAP_LOOKUP_ELEM),        // 21
        jeq_imm(R0, 0, 5),                            // 22 -> 28 (deny)
        ldx_mem(BPF_B, R3, R0, 0),                    // 23
        jeq_imm(R3, ALLOW_ALL_PORTS as i32, 5),       // 24 -> 30 (allow)
        jne_imm(R3, ALLOW_DNS_ONLY as i32, 2),        // 25 -> 28 (deny)
        jne_imm(R6, dns_port_be, 1),                  // 26 -> 28 (deny)
        jeq_imm(R7, LINUX_SOCK_DGRAM, 2),             // 27 -> 30 (allow)
        mov64_imm(R0, 0),                             // 28 (deny)
        exit_insn(),                                  // 29
        mov64_imm(R0, 1),                             // 30 (allow)
        exit_insn(),                                  // 31
    ]
}

/// Diagnostic snapshot returned by `agent-taint ebpf check`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EbpfDiagnostics {
    pub supported_os: bool,
    pub cgroup_v2_mounted: bool,
    pub writable_cgroup_parent: Option<String>,
    pub bpf_syscall_available: bool,
    pub bpf_token_available: bool,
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
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    const BPF_MAP_CREATE: libc::c_long = 0;
    const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_PROG_LOAD: libc::c_long = 5;
    const BPF_PROG_ATTACH: libc::c_long = 8;
    const BPF_PROG_DETACH: libc::c_long = 9;
    const BPF_TOKEN_CREATE: libc::c_long = 36;

    const BPF_MAP_TYPE_HASH: u32 = 1;
    const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
    const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;

    const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
    const BPF_CGROUP_INET4_CONNECT: u32 = 10;
    const BPF_CGROUP_INET6_CONNECT: u32 = 11;
    const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
    const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;

    const BPF_F_ALLOW_MULTI: u32 = 1 << 1;
    const BPF_F_TOKEN_FD: u32 = 1 << 16;
    const BPF_ANY: u64 = 0;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfTokenCreateAttr {
        flags: u32,
        bpffs_fd: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfMapCreateAttr {
        map_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        map_flags: u32,
        inner_map_fd: u32,
        numa_node: u32,
        map_name: [u8; 16],
        map_ifindex: u32,
        btf_fd: u32,
        btf_key_type_id: u32,
        btf_value_type_id: u32,
        btf_vmlinux_value_type_id: u32,
        map_extra: u64,
        value_type_btf_obj_fd: i32,
        map_token_fd: i32,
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
        prog_btf_fd: u32,
        func_info_rec_size: u32,
        func_info: u64,
        func_info_cnt: u32,
        line_info_rec_size: u32,
        line_info: u64,
        line_info_cnt: u32,
        attach_btf_id: u32,
        attach_prog_fd: u32,
        core_relo_cnt: u32,
        fd_array: u64,
        core_relos: u64,
        core_relo_rec_size: u32,
        log_true_size: u32,
        prog_token_fd: i32,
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

    /// Attempt to obtain a delegated Linux 6.9+ BPF token FD from `AGENT_TAINT_BPFFS` or `/sys/fs/bpf`.
    fn try_create_bpf_token() -> Option<RawFd> {
        let bpffs_path = std::env::var("AGENT_TAINT_BPFFS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/sys/fs/bpf".to_string());
        let dir = File::open(&bpffs_path).ok()?;
        let attr = BpfTokenCreateAttr {
            flags: 0,
            bpffs_fd: dir.as_raw_fd() as u32,
        };
        let fd = unsafe {
            sys_bpf(
                BPF_TOKEN_CREATE,
                &attr as *const BpfTokenCreateAttr as *const libc::c_void,
                std::mem::size_of::<BpfTokenCreateAttr>(),
            )
        };
        if fd >= 0 { Some(fd as RawFd) } else { None }
    }

    fn create_hash_map(
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        token_fd: Option<RawFd>,
    ) -> Result<RawFd> {
        let mut attr = BpfMapCreateAttr {
            map_type: BPF_MAP_TYPE_HASH,
            key_size,
            value_size,
            max_entries: max_entries.max(64),
            map_flags: 0,
            inner_map_fd: 0,
            numa_node: 0,
            map_name: [0u8; 16],
            map_ifindex: 0,
            btf_fd: 0,
            btf_key_type_id: 0,
            btf_value_type_id: 0,
            btf_vmlinux_value_type_id: 0,
            map_extra: 0,
            value_type_btf_obj_fd: 0,
            map_token_fd: 0,
        };
        if let Some(tfd) = token_fd {
            attr.map_flags |= BPF_F_TOKEN_FD;
            attr.map_token_fd = tfd;
        }
        let attr_size = if token_fd.is_some() {
            std::mem::size_of::<BpfMapCreateAttr>()
        } else {
            20
        };
        let fd = unsafe {
            sys_bpf(
                BPF_MAP_CREATE,
                &attr as *const BpfMapCreateAttr as *const libc::c_void,
                attr_size,
            )
        };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            bail!("bpf(BPF_MAP_CREATE) failed: {err} (requires CAP_BPF + CAP_NET_ADMIN)");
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

    fn map_delete_elem(map_fd: RawFd, key: &[u8]) -> Result<()> {
        let attr = BpfMapUpdateAttr {
            map_fd: map_fd as u32,
            _pad: 0,
            key: key.as_ptr() as u64,
            value: 0,
            flags: 0,
        };
        let res = unsafe {
            sys_bpf(
                BPF_MAP_DELETE_ELEM,
                &attr as *const BpfMapUpdateAttr as *const libc::c_void,
                std::mem::size_of::<BpfMapUpdateAttr>(),
            )
        };
        if res != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                bail!("bpf(BPF_MAP_DELETE_ELEM) failed: {err}");
            }
        }
        Ok(())
    }

    fn load_cgroup_prog(
        name: &str,
        prog_type: u32,
        expected_attach_type: u32,
        insns: &[BpfInsn],
        token_fd: Option<RawFd>,
    ) -> Result<RawFd> {
        let license = CString::new("Dual MIT/GPL").unwrap();
        let mut prog_name = [0u8; 16];
        let bytes = name.as_bytes();
        let len = bytes.len().min(15);
        prog_name[..len].copy_from_slice(&bytes[..len]);

        let mut log_buf = vec![0u8; 64 * 1024];
        let mut attr = BpfProgLoadAttr {
            prog_type,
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
            prog_btf_fd: 0,
            func_info_rec_size: 0,
            func_info: 0,
            func_info_cnt: 0,
            line_info_rec_size: 0,
            line_info: 0,
            line_info_cnt: 0,
            attach_btf_id: 0,
            attach_prog_fd: 0,
            core_relo_cnt: 0,
            fd_array: 0,
            core_relos: 0,
            core_relo_rec_size: 0,
            log_true_size: 0,
            prog_token_fd: 0,
        };
        if let Some(tfd) = token_fd {
            attr.prog_flags |= BPF_F_TOKEN_FD;
            attr.prog_token_fd = tfd;
        }
        let attr_size = if token_fd.is_some() {
            std::mem::size_of::<BpfProgLoadAttr>()
        } else {
            72
        };

        let mut fd = unsafe {
            sys_bpf(
                BPF_PROG_LOAD,
                &attr as *const BpfProgLoadAttr as *const libc::c_void,
                attr_size,
            )
        };
        // Older kernels rejected non-zero expected_attach_type for BPF_PROG_TYPE_CGROUP_SOCK.
        if fd < 0
            && prog_type == BPF_PROG_TYPE_CGROUP_SOCK
            && expected_attach_type != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL)
        {
            attr.expected_attach_type = 0;
            log_buf.fill(0);
            fd = unsafe {
                sys_bpf(
                    BPF_PROG_LOAD,
                    &attr as *const BpfProgLoadAttr as *const libc::c_void,
                    attr_size,
                )
            };
        }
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
                    if let Some(parent) = cur.parent()
                        && parent.starts_with(root)
                    {
                        candidates.push(parent.to_path_buf());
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

    /// Probe kernel, cgroup v2, BPF token delegation (Linux 6.9+), and CAP_BPF/CAP_NET_ADMIN readiness.
    pub fn check_support() -> EbpfDiagnostics {
        let cgroup_v2_mounted = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let writable_cgroup_parent = find_writable_cgroup_parent()
            .map(|p| p.to_string_lossy().to_string());

        let token_fd = try_create_bpf_token();
        let bpf_token_available = token_fd.is_some();

        let (bpf_syscall_available, bpf_error) = match create_hash_map(4, 1, 16, None)
            .or_else(|e| {
                if token_fd.is_some() {
                    create_hash_map(4, 1, 16, token_fd)
                } else {
                    Err(e)
                }
            }) {
            Ok(fd) => {
                unsafe { libc::close(fd) };
                (true, None)
            }
            Err(e) => (false, Some(e.to_string())),
        };
        if let Some(tfd) = token_fd {
            unsafe { libc::close(tfd) };
        }

        let ready = cgroup_v2_mounted && writable_cgroup_parent.is_some() && bpf_syscall_available;
        let remediation = if ready {
            None
        } else if !cgroup_v2_mounted {
            Some("Mount cgroup v2 at /sys/fs/cgroup (unified cgroup hierarchy).".into())
        } else {
            Some(
                "Use `--proxy-egress` (no privileges needed), or run `agent-taint ebpf check` for CAP_BPF setup."
                    .into(),
            )
        };

        EbpfDiagnostics {
            supported_os: true,
            cgroup_v2_mounted,
            writable_cgroup_parent,
            bpf_syscall_available,
            bpf_token_available,
            bpf_error,
            ready,
            remediation,
        }
    }

    /// RAII guard that owns a transient cgroup v2 directory with attached eBPF egress filters
    /// and a background DNS TTL refresher thread for rotating CDN IPs.
    pub struct CgroupEgressGuard {
        cgroup_dir: PathBuf,
        cgroup_fd: File,
        procs_fd: File,
        map_v4_fd: RawFd,
        map_v6_fd: RawFd,
        token_fd: Option<RawFd>,
        attached: Vec<(RawFd, u32)>,
        refresh_stop: Arc<AtomicBool>,
        refresh_thread: Option<JoinHandle<()>>,
    }

    impl CgroupEgressGuard {
        pub fn install(allowlist: &EgressAllowlist) -> Result<Self> {
            let parent = find_writable_cgroup_parent().ok_or_else(|| {
                anyhow::anyhow!(
                    "no writable cgroup v2 parent under /sys/fs/cgroup (run with `sudo`, delegate a systemd user slice, or use `--proxy-egress`)"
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

            let max_v4 = (allowlist.ipv4.len() + allowlist.dns_v4.len() + 256) as u32;
            let max_v6 = (allowlist.ipv6.len() + allowlist.dns_v6.len() + 256) as u32;

            let mut token_fd: Option<RawFd> = None;
            let map_v4_fd = match create_hash_map(4, 1, max_v4, None) {
                Ok(fd) => fd,
                Err(direct_err) => {
                    if let Some(tfd) = try_create_bpf_token() {
                        match create_hash_map(4, 1, max_v4, Some(tfd)) {
                            Ok(fd) => {
                                token_fd = Some(tfd);
                                fd
                            }
                            Err(_) => {
                                unsafe { libc::close(tfd) };
                                let _ = std::fs::remove_dir(&cgroup_dir);
                                return Err(direct_err);
                            }
                        }
                    } else {
                        let _ = std::fs::remove_dir(&cgroup_dir);
                        return Err(direct_err);
                    }
                }
            };
            let map_v6_fd = match create_hash_map(16, 1, max_v6, token_fd) {
                Ok(fd) => fd,
                Err(e) => {
                    unsafe { libc::close(map_v4_fd) };
                    if let Some(tfd) = token_fd {
                        unsafe { libc::close(tfd) };
                    }
                    let _ = std::fs::remove_dir(&cgroup_dir);
                    return Err(e);
                }
            };

            let refresh_stop = Arc::new(AtomicBool::new(false));
            let mut guard = Self {
                cgroup_dir,
                cgroup_fd,
                procs_fd,
                map_v4_fd,
                map_v6_fd,
                token_fd,
                attached: Vec::new(),
                refresh_stop,
                refresh_thread: None,
            };

            // Insert DNS resolvers first (port 53 only), then allowlisted hosts (all ports)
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

            let sock_create_insns = build_sock_create_prog();
            let v4_insns = build_ipv4_egress_prog(guard.map_v4_fd);
            let v6_insns = build_ipv6_egress_prog(guard.map_v6_fd);

            let cg_raw = guard.cgroup_fd.as_raw_fd();

            // 1. Attach BPF_CGROUP_INET_SOCK_CREATE to block non-TCP/UDP protocols (ICMP ping, SCTP, SOCK_RAW).
            let sock_prog_fd = load_cgroup_prog(
                "taint_sc",
                BPF_PROG_TYPE_CGROUP_SOCK,
                BPF_CGROUP_INET_SOCK_CREATE,
                &sock_create_insns,
                guard.token_fd,
            )?;
            if let Err(e) = attach_cgroup_prog(cg_raw, sock_prog_fd, BPF_CGROUP_INET_SOCK_CREATE) {
                unsafe { libc::close(sock_prog_fd) };
                return Err(e);
            }
            guard.attached.push((sock_prog_fd, BPF_CGROUP_INET_SOCK_CREATE));

            // 2. Attach IPv4/IPv6 TCP connect + UDP sendmsg per-destination filters.
            for (name, attach_type, insns) in [
                ("taint_c4", BPF_CGROUP_INET4_CONNECT, &v4_insns),
                ("taint_u4", BPF_CGROUP_UDP4_SENDMSG, &v4_insns),
                ("taint_c6", BPF_CGROUP_INET6_CONNECT, &v6_insns),
                ("taint_u6", BPF_CGROUP_UDP6_SENDMSG, &v6_insns),
            ] {
                let prog_fd = load_cgroup_prog(
                    name,
                    BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
                    attach_type,
                    insns,
                    guard.token_fd,
                )?;
                if let Err(e) = attach_cgroup_prog(cg_raw, prog_fd, attach_type) {
                    unsafe { libc::close(prog_fd) };
                    return Err(e);
                }
                guard.attached.push((prog_fd, attach_type));
            }

            // Spawn background DNS refresher for non-literal external hostnames:
            // filters out rebinding loopback/IMDS records and deletes stale rotated CDN IPs via BPF_MAP_DELETE_ELEM.
            let refresh_hosts: Vec<String> = allowlist
                .hosts
                .iter()
                .filter(|h| h.as_str() != "localhost" && h.parse::<IpAddr>().is_err())
                .cloned()
                .collect();
            if !refresh_hosts.is_empty() {
                let interval_secs = std::env::var("AGENT_TAINT_EBPF_DNS_REFRESH_SECS")
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(30)
                    .clamp(5, 3600);
                let stop_bg = Arc::clone(&guard.refresh_stop);
                let v4_fd = guard.map_v4_fd;
                let v6_fd = guard.map_v6_fd;
                let static_v4 = allowlist.static_v4.clone();
                let static_v6 = allowlist.static_v6.clone();
                let dns_v4 = allowlist.dns_v4.clone();
                let dns_v6 = allowlist.dns_v6.clone();
                let mut host_ips = allowlist.dynamic_host_ips.clone();

                guard.refresh_thread = Some(thread::spawn(move || {
                    let mut prev_dyn_v4 = BTreeSet::new();
                    let mut prev_dyn_v6 = BTreeSet::new();
                    for (hv4, hv6) in host_ips.values() {
                        prev_dyn_v4.extend(hv4.iter().copied());
                        prev_dyn_v6.extend(hv6.iter().copied());
                    }

                    let mut ticks = 0u64;
                    while !stop_bg.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(250));
                        ticks += 1;
                        if ticks < interval_secs * 4 {
                            continue;
                        }
                        ticks = 0;

                        for host in &refresh_hosts {
                            if stop_bg.load(Ordering::Relaxed) {
                                break;
                            }
                            if let Ok(addrs) = (host.as_str(), 443).to_socket_addrs() {
                                let mut next_v4 = BTreeSet::new();
                                let mut next_v6 = BTreeSet::new();
                                for sock in addrs {
                                    let ip = sock.ip();
                                    if is_disallowed_resolved_hostname_ip(ip, host) {
                                        continue;
                                    }
                                    match ip {
                                        IpAddr::V4(ip4) => {
                                            next_v4.insert(ip4);
                                            next_v6.insert(ip4.to_ipv6_mapped());
                                        }
                                        IpAddr::V6(ip6) => {
                                            next_v6.insert(ip6);
                                            if let Some(ip4) = ip6.to_ipv4_mapped() {
                                                next_v4.insert(ip4);
                                            }
                                        }
                                    }
                                }
                                if !next_v4.is_empty() || !next_v6.is_empty() {
                                    host_ips.insert(host.clone(), (next_v4, next_v6));
                                }
                            }
                        }

                        let mut new_dyn_v4 = BTreeSet::new();
                        let mut new_dyn_v6 = BTreeSet::new();
                        for (hv4, hv6) in host_ips.values() {
                            new_dyn_v4.extend(hv4.iter().copied());
                            new_dyn_v6.extend(hv6.iter().copied());
                        }

                        for ip4 in &new_dyn_v4 {
                            let _ = map_update_elem(v4_fd, &ip4.octets(), ALLOW_ALL_PORTS);
                        }
                        for ip6 in &new_dyn_v6 {
                            let _ = map_update_elem(v6_fd, &ip6.octets(), ALLOW_ALL_PORTS);
                        }

                        for stale_v4 in prev_dyn_v4.difference(&new_dyn_v4) {
                            if static_v4.contains(stale_v4) {
                                continue;
                            }
                            if dns_v4.contains(stale_v4) {
                                let _ = map_update_elem(v4_fd, &stale_v4.octets(), ALLOW_DNS_ONLY);
                            } else {
                                let _ = map_delete_elem(v4_fd, &stale_v4.octets());
                            }
                        }
                        for stale_v6 in prev_dyn_v6.difference(&new_dyn_v6) {
                            if static_v6.contains(stale_v6) {
                                continue;
                            }
                            if dns_v6.contains(stale_v6) {
                                let _ = map_update_elem(v6_fd, &stale_v6.octets(), ALLOW_DNS_ONLY);
                            } else {
                                let _ = map_delete_elem(v6_fd, &stale_v6.octets());
                            }
                        }

                        prev_dyn_v4 = new_dyn_v4;
                        prev_dyn_v6 = new_dyn_v6;
                    }
                }));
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
            self.refresh_stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.refresh_thread.take() {
                let _ = h.join();
            }
            let cg_raw = self.cgroup_fd.as_raw_fd();
            for (prog_fd, attach_type) in self.attached.drain(..) {
                detach_cgroup_prog(cg_raw, prog_fd, attach_type);
                unsafe { libc::close(prog_fd) };
            }
            unsafe {
                libc::close(self.map_v4_fd);
                libc::close(self.map_v6_fd);
                if let Some(tfd) = self.token_fd {
                    libc::close(tfd);
                }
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
        bpf_token_available: false,
        bpf_error: Some("eBPF cgroup v2 socket filters require Linux".into()),
        ready: false,
        remediation: Some("eBPF per-host egress enforcement is Linux-only. On macOS, use `--proxy-egress --allow-host <host>`, Seatbelt (`--no-net` / `sandbox`), or hook-level `allowed_hosts`.".into()),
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
    fn resolve_literal_ips_populates_dual_stack_and_filters_disallowed_hostname_ips() {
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

        // Non-literal external hostnames must filter out IMDS (including Alibaba 100.100.100.200), link-local, and loopback
        for bad in [
            "169.254.169.254".parse::<IpAddr>().unwrap(),
            "100.100.100.200".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "fd00:ec2::254".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "::ffff:169.254.169.254".parse().unwrap(),
            "::ffff:100.100.100.200".parse().unwrap(),
        ] {
            assert!(is_disallowed_resolved_hostname_ip(bad, "api.example.com"));
        }
        assert!(!is_disallowed_resolved_hostname_ip(
            "93.184.216.34".parse().unwrap(),
            "api.example.com"
        ));
        // Tailscale CGNAT (100.64.0.0/10 excluding Alibaba IMDS) remains allowed
        assert!(!is_disallowed_resolved_hostname_ip(
            "100.64.1.2".parse().unwrap(),
            "api.example.com"
        ));
        // Literal Alibaba IMDS must also be refused by EgressAllowlist::resolve
        assert!(EgressAllowlist::resolve(&["100.100.100.200".into()]).is_err());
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

    /// Minimal pure-Rust BPF interpreter for verifying `build_sock_create_prog`, `build_ipv4_egress_prog`,
    /// and `build_ipv6_egress_prog` semantics across all socket types and map values.
    fn eval_bpf_prog(insns: &[BpfInsn], ctx: &[u8], map_lookup: Option<u8>) -> u64 {
        let mut regs = [0u64; 11];
        let mut stack = [0u8; 64];
        let ctx_base: u64 = 0x1000_0000;
        let stack_top: u64 = 0x2000_0000 + stack.len() as u64;
        let map_val_addr: u64 = 0x3000_0000;
        regs[1] = ctx_base;
        regs[10] = stack_top;

        let mut pc = 0usize;
        while pc < insns.len() {
            let insn = insns[pc];
            let dst = (insn.regs & 0x0f) as usize;
            let src = ((insn.regs >> 4) & 0x0f) as usize;

            if insn.code == (BPF_LD | BPF_DW | BPF_IMM) {
                regs[dst] = insn.imm as u32 as u64;
                pc += 2;
                continue;
            }
            match insn.code {
                c if c == (BPF_LDX | BPF_W | BPF_MEM) => {
                    let addr = (regs[src] as i64 + insn.off as i64) as u64;
                    let off = (addr - ctx_base) as usize;
                    let word = u32::from_ne_bytes(ctx[off..off + 4].try_into().unwrap());
                    regs[dst] = word as u64;
                }
                c if c == (BPF_LDX | BPF_B | BPF_MEM) => {
                    let addr = (regs[src] as i64 + insn.off as i64) as u64;
                    assert_eq!(addr, map_val_addr);
                    regs[dst] = map_lookup.unwrap() as u64;
                }
                c if c == (BPF_STX | BPF_W | BPF_MEM) => {
                    let addr = (regs[dst] as i64 + insn.off as i64) as u64;
                    let off = (addr - (stack_top - stack.len() as u64)) as usize;
                    stack[off..off + 4].copy_from_slice(&(regs[src] as u32).to_ne_bytes());
                }
                c if c == (BPF_ALU64 | BPF_MOV | BPF_K) => regs[dst] = insn.imm as i64 as u64,
                c if c == (BPF_ALU64 | BPF_MOV | BPF_X) => regs[dst] = regs[src],
                c if c == (BPF_ALU64 | BPF_ADD | BPF_K) => {
                    regs[dst] = (regs[dst] as i64 + insn.imm as i64) as u64
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                    regs[dst] = ((regs[dst] as u32) & (insn.imm as u32)) as u64
                }
                c if c == (BPF_JMP | BPF_JA) => {
                    pc = ((pc as isize) + 1 + (insn.off as isize)) as usize;
                    continue;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    if regs[dst] == (insn.imm as i64 as u64) {
                        pc = ((pc as isize) + 1 + (insn.off as isize)) as usize;
                        continue;
                    }
                }
                c if c == (BPF_JMP | BPF_JNE | BPF_K) => {
                    if regs[dst] != (insn.imm as i64 as u64) {
                        pc = ((pc as isize) + 1 + (insn.off as isize)) as usize;
                        continue;
                    }
                }
                c if c == (BPF_JMP | BPF_CALL) => {
                    assert_eq!(insn.imm, BPF_FUNC_MAP_LOOKUP_ELEM);
                    regs[0] = if map_lookup.is_some() { map_val_addr } else { 0 };
                }
                c if c == (BPF_JMP | BPF_EXIT) => return regs[0],
                other => panic!("unhandled BPF opcode 0x{other:02x}"),
            }
            pc += 1;
        }
        panic!("BPF program did not exit");
    }

    #[test]
    fn sock_create_ipv4_and_ipv6_bpf_programs_have_valid_jumps_and_exact_semantics() {
        // 1. Verify BPF_CGROUP_INET_SOCK_CREATE program blocks ICMP/ICMPv6/SCTP/SOCK_RAW/AF_PACKET
        let sc = build_sock_create_prog();
        assert_eq!(sc.len(), 16);
        assert_valid_bpf_control_flow(&sc);
        let mk_sock = |family: u32, ty: u32, proto: u32| -> [u8; 16] {
            let mut b = [0u8; 16];
            b[4..8].copy_from_slice(&family.to_ne_bytes());
            b[8..12].copy_from_slice(&ty.to_ne_bytes());
            b[12..16].copy_from_slice(&proto.to_ne_bytes());
            b
        };
        // Allowed: AF_INET/AF_INET6 TCP & UDP, plus AF_UNIX (1)
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(2, 1, 6), None), 1);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(2, 2, 17), None), 1);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(10, 1, 6), None), 1);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(10, 2, 17), None), 1);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(1, 1, 0), None), 1);
        // Blocked: ICMP ping (proto=1), ICMPv6 ping (proto=58), SCTP (proto=132), SOCK_RAW (ty=3, even with proto=6!), AF_PACKET (17)
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(2, 2, 1), None), 0);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(10, 2, 58), None), 0);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(2, 1, 132), None), 0);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(2, 3, 6), None), 0);
        assert_eq!(eval_bpf_prog(&sc, &mk_sock(17, 3, 6), None), 0);

        // 2. Verify IPv4 program checks R3 == ALLOW_DNS_ONLY and blocks TCP :53 on both loopback and DNS resolvers
        let v4 = build_ipv4_egress_prog(42);
        assert_eq!(v4.len(), 25);
        assert_valid_bpf_control_flow(&v4);
        assert_eq!(v4[10].imm, 42);
        let mk_v4_ctx = |ip: [u8; 4], port: u16, sock_type: u32| -> [u8; 40] {
            let mut b = [0u8; 40];
            b[4..8].copy_from_slice(&ip);
            b[24..28].copy_from_slice(&(port.to_be() as u32).to_ne_bytes());
            b[32..36].copy_from_slice(&sock_type.to_ne_bytes());
            b
        };
        assert_eq!(
            eval_bpf_prog(&v4, &mk_v4_ctx([127, 0, 0, 1], 8080, LINUX_SOCK_STREAM as u32), None),
            1
        );
        // Loopback DNS: UDP :53 allowed, TCP :53 DENIED (prevents dig +tcp @127.0.0.53 bypass)
        assert_eq!(
            eval_bpf_prog(&v4, &mk_v4_ctx([127, 0, 0, 53], 53, LINUX_SOCK_DGRAM as u32), None),
            1
        );
        assert_eq!(
            eval_bpf_prog(&v4, &mk_v4_ctx([127, 0, 0, 53], 53, LINUX_SOCK_STREAM as u32), None),
            0
        );
        assert_eq!(
            eval_bpf_prog(
                &v4,
                &mk_v4_ctx([1, 1, 1, 1], 443, LINUX_SOCK_STREAM as u32),
                Some(ALLOW_ALL_PORTS)
            ),
            1
        );
        // ALLOW_DNS_ONLY: UDP :53 allowed, TCP :53 DENIED, port 443 DENIED
        assert_eq!(
            eval_bpf_prog(
                &v4,
                &mk_v4_ctx([1, 1, 1, 1], 53, LINUX_SOCK_DGRAM as u32),
                Some(ALLOW_DNS_ONLY)
            ),
            1
        );
        assert_eq!(
            eval_bpf_prog(
                &v4,
                &mk_v4_ctx([1, 1, 1, 1], 53, LINUX_SOCK_STREAM as u32),
                Some(ALLOW_DNS_ONLY)
            ),
            0
        );
        assert_eq!(
            eval_bpf_prog(
                &v4,
                &mk_v4_ctx([1, 1, 1, 1], 443, LINUX_SOCK_STREAM as u32),
                Some(ALLOW_DNS_ONLY)
            ),
            0
        );
        // Unexpected map value `0` on port 53 MUST be denied (R3 == ALLOW_DNS_ONLY check!)
        assert_eq!(
            eval_bpf_prog(
                &v4,
                &mk_v4_ctx([1, 1, 1, 1], 53, LINUX_SOCK_DGRAM as u32),
                Some(0)
            ),
            0
        );
        assert_eq!(
            eval_bpf_prog(
                &v4,
                &mk_v4_ctx([1, 1, 1, 1], 53, LINUX_SOCK_DGRAM as u32),
                None
            ),
            0
        );

        // 3. Verify IPv6 program checks R3 == ALLOW_DNS_ONLY and blocks TCP :53 on ::1 and DNS resolvers
        let v6 = build_ipv6_egress_prog(99);
        assert_eq!(v6.len(), 32);
        assert_valid_bpf_control_flow(&v6);
        assert_eq!(v6[17].imm, 99);
        let mk_v6_ctx = |ip: Ipv6Addr, port: u16, sock_type: u32| -> [u8; 40] {
            let mut b = [0u8; 40];
            b[8..24].copy_from_slice(&ip.octets());
            b[24..28].copy_from_slice(&(port.to_be() as u32).to_ne_bytes());
            b[32..36].copy_from_slice(&sock_type.to_ne_bytes());
            b
        };
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(Ipv6Addr::LOCALHOST, 8080, LINUX_SOCK_STREAM as u32),
                None
            ),
            1
        );
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(Ipv6Addr::LOCALHOST, 53, LINUX_SOCK_DGRAM as u32),
                None
            ),
            1
        );
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(Ipv6Addr::LOCALHOST, 53, LINUX_SOCK_STREAM as u32),
                None
            ),
            0
        );
        let dns6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(dns6, 53, LINUX_SOCK_DGRAM as u32),
                Some(ALLOW_DNS_ONLY)
            ),
            1
        );
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(dns6, 53, LINUX_SOCK_STREAM as u32),
                Some(ALLOW_DNS_ONLY)
            ),
            0
        );
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(dns6, 443, LINUX_SOCK_STREAM as u32),
                Some(ALLOW_DNS_ONLY)
            ),
            0
        );
        assert_eq!(
            eval_bpf_prog(
                &v6,
                &mk_v6_ctx(dns6, 53, LINUX_SOCK_DGRAM as u32),
                Some(0)
            ),
            0
        );
    }
}
