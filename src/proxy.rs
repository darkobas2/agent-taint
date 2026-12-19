use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};

const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_TLS_RECORD_PAYLOAD: usize = 16 * 1024 + 2048;
const MAX_TLS_HANDSHAKE_STREAM: usize = 32 * 1024;
const MAX_TLS_RECORDS_FOR_HELLO: usize = 8;

fn percent_decode_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let decoded = ((hi << 4) | lo) as u8;
            // Reject NUL, control bytes, and percent-encoded path separators (`%2f` / `%5c`) to block path smuggling.
            if decoded <= 0x1f || decoded == 0x7f || decoded == b'/' || decoded == b'\\' {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            if bytes[i] <= 0x1f || bytes[i] == 0x7f || bytes[i] == b'\\' {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Normalize a URL subpath or HTTP origin-form path into canonical `"/seg1/seg2"` (no trailing slash,
/// `""` for root `/`), rejecting `..` parent traversal, backslashes, percent-encoded slashes, or control bytes.
fn normalize_subpath_segments(raw_path: &str) -> Option<String> {
    let path_only = raw_path.split(['?', '#']).next().unwrap_or("");
    let decoded = percent_decode_path(path_only)?;
    let mut segs: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        Some(String::new())
    } else {
        Some(format!("/{}", segs.join("/")))
    }
}

/// Parse an allowlist pattern or raw authority into `(lowercase_host, optional_non_empty_subpath)`.
fn parse_pattern_host_and_subpath(raw: &str) -> Option<(String, Option<String>)> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://") {
        s = &s[8..];
    } else if s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://") {
        s = &s[7..];
    }
    if s.contains(['?', '#']) {
        return None;
    }
    let (authority, subpath) = match s.split_once('/') {
        Some((auth, rest)) => {
            let norm_sub = normalize_subpath_segments(rest)?;
            let opt_sub = if norm_sub.is_empty() {
                None
            } else {
                Some(norm_sub)
            };
            (auth, opt_sub)
        }
        None => (s, None),
    };
    let s = authority;
    if s.is_empty() || s.contains('@') || s.chars().any(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_part, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
        }
        let clean = ip_part.trim().to_ascii_lowercase();
        return if clean.is_empty() {
            None
        } else {
            Some((clean, subpath))
        };
    }
    let host_part = if s.matches(':').count() == 1 {
        let (h_part, port_part) = s.split_once(':')?;
        let port = port_part.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        h_part
    } else {
        s
    };
    let clean = host_part.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        None
    } else {
        Some((clean, subpath))
    }
}

/// Normalize a pure host (with no non-empty `/subpath`) into a lowercase hostname or literal IP.
fn normalize_pattern_host(raw: &str) -> Option<String> {
    let (host, subpath) = parse_pattern_host_and_subpath(raw)?;
    if subpath.is_some() {
        None
    } else {
        Some(host)
    }
}

fn normalized_host_matches(h: &str, p: &str) -> bool {
    if h.contains('*') {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        // Require >= 2 DNS labels in suffix (rejecting `*` and single-TLD `*.com`), and match subdomains ONLY (never apex).
        if suffix.is_empty()
            || !suffix.contains('.')
            || suffix.starts_with('.')
            || suffix.contains('*')
            || h.parse::<IpAddr>().is_ok()
        {
            return false;
        }
        let dot_suffix = format!(".{suffix}");
        h.len() > dot_suffix.len() && h.ends_with(&dot_suffix)
    } else {
        if p.contains('*') {
            return false;
        }
        if h == p {
            return true;
        }
        if let (Ok(h_ip), Ok(p_ip)) = (h.parse::<IpAddr>(), p.parse::<IpAddr>()) {
            canonical_ip(h_ip) == canonical_ip(p_ip)
        } else {
            false
        }
    }
}

/// Match a concrete `(host, optional_http_request_path)` against an allowlist pattern.
/// - Patterns containing a `/subpath` (e.g. `raw.githubusercontent.com/myorg/myrepo/`) NEVER match
///   when `request_path` is `None` (HTTPS `CONNECT`, TLS SNI, or DNS QNAME whole-host checks);
///   for plain HTTP proxy requests (`Some(path)`), they match only when the normalized path equals
///   or lies under the pattern's `/subpath` segment boundary.
/// - Wildcards `*.example.com` require `suffix.contains('.')` and match subdomains only (not apex).
pub fn target_matches_pattern(host: &str, request_path: Option<&str>, pattern: &str) -> bool {
    let Some(h) = normalize_pattern_host(host) else {
        return false;
    };
    let Some((p_host, p_subpath)) = parse_pattern_host_and_subpath(pattern) else {
        return false;
    };
    if !normalized_host_matches(&h, &p_host) {
        return false;
    }
    match p_subpath {
        None => true,
        Some(pat_prefix) => {
            let Some(raw_req_path) = request_path else {
                return false;
            };
            let Some(norm_req) = normalize_subpath_segments(raw_req_path) else {
                return false;
            };
            norm_req == pat_prefix
                || norm_req
                    .strip_prefix(&pat_prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    }
}

pub fn target_is_allowed(host: &str, request_path: Option<&str>, patterns: &[String]) -> bool {
    patterns
        .iter()
        .any(|p| target_matches_pattern(host, request_path, p))
}

pub fn host_is_allowed(host: &str, patterns: &[String]) -> bool {
    target_is_allowed(host, None, patterns)
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn is_aws_ipv6_imds(v6: Ipv6Addr) -> bool {
    // fd00:ec2::254
    v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
}

fn is_alibaba_imds(v4: Ipv4Addr) -> bool {
    // 100.100.100.200 (Alibaba Cloud instance metadata service; intentionally NOT all of 100.64.0.0/10 so Tailscale works)
    v4 == Ipv4Addr::new(100, 100, 100, 200)
}

fn is_private_or_ula_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 && !is_aws_ipv6_imds(v6),
    }
}

fn is_restricted_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_link_local()
                || is_alibaba_imds(v4)
                || v4.is_private()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            // IPv4-compatible `::a.b.c.d` (deprecated)
            let is_v4_compat = v6.segments()[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback();
            v6.is_loopback()
                || v6.is_unspecified()
                || is_link_local
                || is_unique_local
                || v6.is_multicast()
                || is_v4_compat
        }
    }
}

/// Check whether a resolved IP address is permitted by the matching allowlist pattern(s) for `host`.
/// Non-public addresses (loopback, unspecified, link-local/IMDS, unique-local, RFC1918, and IPv4-mapped
/// equivalents) are rejected unless a matching pattern itself is `"localhost"` (for loopback IPs) or
/// a literal private/loopback IP equal to the resolved IP.
fn resolved_ip_allowed_for_target(
    host: &str,
    ip: IpAddr,
    request_path: Option<&str>,
    patterns: &[String],
) -> bool {
    let canon = canonical_ip(ip);
    if !is_restricted_ip(canon) {
        return true;
    }
    // Never permit unspecified (`0.0.0.0/8`, `::`) or link-local / cloud IMDS (`169.254.0.0/16`, `100.100.100.200`, `fe80::/10`, `fd00:ec2::254`).
    match canon {
        IpAddr::V4(v4)
            if v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_link_local()
                || is_alibaba_imds(v4) =>
        {
            return false;
        }
        IpAddr::V6(v6)
            if v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || is_aws_ipv6_imds(v6) =>
        {
            return false;
        }
        _ => {}
    }

    for pat in patterns {
        if !target_matches_pattern(host, request_path, pat) {
            continue;
        }
        let Some((norm_pat, _)) = parse_pattern_host_and_subpath(pat) else {
            continue;
        };
        if norm_pat == "localhost" && is_loopback_ip(canon) {
            return true;
        }
        if let Ok(pat_ip) = norm_pat.parse::<IpAddr>() {
            let pat_canon = canonical_ip(pat_ip);
            if (is_loopback_ip(pat_canon) || is_private_or_ula_ip(pat_canon)) && pat_canon == canon
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
fn resolved_ip_allowed_for_host(host: &str, ip: IpAddr, patterns: &[String]) -> bool {
    resolved_ip_allowed_for_target(host, ip, None, patterns)
}

enum ResolvedUpstream {
    Allowed(Vec<SocketAddr>),
    BlockedIp(IpAddr),
    ResolveError(String),
}

fn resolve_and_validate_upstream(
    host: &str,
    port: u16,
    request_path: Option<&str>,
    patterns: &[String],
) -> ResolvedUpstream {
    let addrs: Vec<SocketAddr> = match (host, port).to_socket_addrs() {
        Ok(it) => it.collect(),
        Err(e) => return ResolvedUpstream::ResolveError(e.to_string()),
    };
    if addrs.is_empty() {
        return ResolvedUpstream::ResolveError("DNS returned no addresses".into());
    }
    for sa in &addrs {
        if !resolved_ip_allowed_for_target(host, sa.ip(), request_path, patterns) {
            return ResolvedUpstream::BlockedIp(canonical_ip(sa.ip()));
        }
    }
    ResolvedUpstream::Allowed(addrs)
}

fn connect_any(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(addr, Duration::from_secs(15)) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no upstream address")
    }))
}

/// Extract `(host, port)` from a `CONNECT host:port HTTP/1.1` target or an absolute HTTP URL.
/// Rejects `https://` targets in non-`CONNECT` mode.
pub fn parse_proxy_target(method: &str, target: &str) -> Option<(String, u16)> {
    let t = target.trim();
    if t.is_empty() || t.chars().any(char::is_control) {
        return None;
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        // Handle `[::1]:443` or `api.github.com:443`
        if let Some(rest) = t.strip_prefix('[') {
            let (host, port_part) = rest.split_once("]:")?;
            let port = port_part.parse::<u16>().ok()?;
            if host.is_empty() || port == 0 || host.contains(['/', '?', '#', '@']) {
                return None;
            }
            return Some((host.to_ascii_lowercase(), port));
        }
        let (host, port_str) = t.rsplit_once(':')?;
        if host.is_empty() || host.contains([':', '/', '?', '#', '@']) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_ascii_lowercase(), port));
    }

    // Plain-HTTP proxy mode: reject `https://` (must use CONNECT for TLS).
    if t.len() >= 8 && t[..8].eq_ignore_ascii_case("https://") {
        return None;
    }
    if t.len() < 7 || !t[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let after_scheme = &t[7..];
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = if after.is_empty() {
            80
        } else {
            let p_str = after.strip_prefix(':')?;
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host.to_ascii_lowercase(), port));
    }
    Some((authority.to_ascii_lowercase(), 80))
}

fn extract_origin_form_path(target: &str) -> Option<String> {
    if target.len() < 7 || !target[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let after_scheme = &target[7..];
    let raw_tail = match after_scheme.find(['/', '?', '#']) {
        Some(i) => &after_scheme[i..],
        None => "/",
    };
    let without_frag = raw_tail.split('#').next().unwrap_or("");
    let path = if without_frag.is_empty() {
        "/".to_string()
    } else if without_frag.starts_with('?') {
        format!("/{without_frag}")
    } else {
        without_frag.to_string()
    };
    if path.chars().any(|c| c.is_control() || c == ' ') {
        return None;
    }
    Some(path)
}

fn format_canonical_host_header(host: &str, port: u16) -> String {
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 80 {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

/// Parse a TLS `ClientHello` handshake body (excluding the 4-byte HandshakeType + u24 length header)
/// and extract the `server_name` (`0x0000`) `host_name` (`0x00`) string, if present.
/// Returns `Err` if the `ClientHello` structure or `server_name` extension is malformed or duplicated.
pub fn parse_tls_client_hello_sni(body: &[u8]) -> Result<Option<String>> {
    fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if buf.len() < n {
            bail!("truncated TLS ClientHello");
        }
        let (head, tail) = buf.split_at(n);
        *buf = tail;
        Ok(head)
    }
    fn take_u8(buf: &mut &[u8]) -> Result<u8> {
        Ok(take(buf, 1)?[0])
    }
    fn take_u16(buf: &mut &[u8]) -> Result<u16> {
        let b = take(buf, 2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    let mut cur = body;
    // client_version (2) + random (32)
    let ver = take(&mut cur, 2)?;
    if ver[0] != 0x03 {
        bail!("unsupported TLS ClientHello major version 0x{:02x}", ver[0]);
    }
    let _random = take(&mut cur, 32)?;

    let sid_len = take_u8(&mut cur)? as usize;
    if sid_len > 32 {
        bail!("invalid TLS session_id length {sid_len}");
    }
    let _sid = take(&mut cur, sid_len)?;

    let cs_len = take_u16(&mut cur)? as usize;
    if cs_len < 2 || !cs_len.is_multiple_of(2) {
        bail!("invalid TLS cipher_suites length {cs_len}");
    }
    let _cs = take(&mut cur, cs_len)?;

    let comp_len = take_u8(&mut cur)? as usize;
    if comp_len == 0 {
        bail!("empty TLS compression_methods");
    }
    let _comp = take(&mut cur, comp_len)?;

    if cur.is_empty() {
        return Ok(None);
    }

    let ext_total_len = take_u16(&mut cur)? as usize;
    if cur.len() != ext_total_len {
        bail!("TLS extensions length mismatch");
    }

    let mut sni: Option<String> = None;
    let mut seen_sni_ext = false;
    while !cur.is_empty() {
        let ext_type = take_u16(&mut cur)?;
        let ext_len = take_u16(&mut cur)? as usize;
        let mut ext_data = take(&mut cur, ext_len)?;
        if ext_type == 0x0000 {
            if seen_sni_ext {
                bail!("duplicate TLS server_name extension");
            }
            seen_sni_ext = true;
            let list_len = take_u16(&mut ext_data)? as usize;
            if list_len == 0 || ext_data.len() != list_len {
                bail!("invalid TLS server_name_list length");
            }
            while !ext_data.is_empty() {
                let name_type = take_u8(&mut ext_data)?;
                let name_len = take_u16(&mut ext_data)? as usize;
                let name_bytes = take(&mut ext_data, name_len)?;
                if name_type == 0x00 {
                    if sni.is_some() {
                        bail!("duplicate host_name in TLS server_name extension");
                    }
                    if name_len == 0 {
                        bail!("empty host_name in TLS server_name extension");
                    }
                    let name_str = std::str::from_utf8(name_bytes)
                        .context("non-UTF8 TLS SNI host_name")?;
                    if name_str
                        .bytes()
                        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b':' | b'\\'))
                    {
                        bail!("invalid character in TLS SNI host_name");
                    }
                    sni = Some(name_str.to_string());
                }
            }
        }
    }

    Ok(sni)
}

fn read_exact_into<R: Read>(r: &mut R, dst: &mut Vec<u8>, target_len: usize) -> std::io::Result<bool> {
    while dst.len() < target_len {
        let mut chunk = [0u8; 4096];
        let want = (target_len - dst.len()).min(chunk.len());
        let n = r.read(&mut chunk[..want])?;
        if n == 0 {
            return Ok(false);
        }
        dst.extend_from_slice(&chunk[..n]);
    }
    Ok(true)
}

/// Read the initial bytes sent by the client after `200 Connection Established`, reassembling up to
/// `MAX_TLS_RECORDS_FOR_HELLO` TLS Handshake (`0x16`) records if needed to extract and verify SNI.
/// Returns `Ok(raw_wire_bytes)` if permitted to open and forward to `upstream`.
fn inspect_connect_initial_bytes<R: Read>(
    client_in: &mut R,
    mut wire: Vec<u8>,
    host: &str,
    port: u16,
    patterns: &[String],
) -> Result<Vec<u8>> {
    let host_is_literal_ip = host.parse::<IpAddr>().is_ok();
    let require_tls_sni = !host_is_literal_ip || port == 443;

    if wire.is_empty() {
        let mut first = [0u8; 1024];
        let n = client_in.read(&mut first)?;
        if n == 0 {
            if require_tls_sni && !host_is_literal_ip {
                bail!("EOF before TLS ClientHello");
            }
            return Ok(wire);
        }
        wire.extend_from_slice(&first[..n]);
    }

    if wire[0] != 0x16 {
        if require_tls_sni && !host_is_literal_ip {
            bail!(
                "non-TLS payload (first byte 0x{:02x}) rejected on CONNECT to `{host}:{port}`",
                wire[0]
            );
        }
        return Ok(wire);
    }

    // Parse 1..=MAX_TLS_RECORDS_FOR_HELLO TLS Handshake records until full ClientHello is buffered.
    let mut hs_stream = Vec::new();
    let mut wire_cursor = 0usize;
    let mut records_seen = 0usize;
    let mut needed_hs_bytes: Option<usize> = None;

    loop {
        records_seen += 1;
        if records_seen > MAX_TLS_RECORDS_FOR_HELLO {
            bail!("too many fragmented TLS records before ClientHello completion");
        }
        if !read_exact_into(client_in, &mut wire, wire_cursor + 5)? {
            bail!("EOF reading TLS record header");
        }
        let rec_type = wire[wire_cursor];
        let rec_major = wire[wire_cursor + 1];
        let rec_len = u16::from_be_bytes([wire[wire_cursor + 3], wire[wire_cursor + 4]]) as usize;
        if rec_type != 0x16 || rec_major != 0x03 || rec_len == 0 || rec_len > MAX_TLS_RECORD_PAYLOAD
        {
            bail!("invalid TLS Handshake record header");
        }
        if hs_stream.len() + rec_len > MAX_TLS_HANDSHAKE_STREAM {
            bail!("TLS ClientHello exceeds maximum size");
        }
        let rec_end = wire_cursor + 5 + rec_len;
        if !read_exact_into(client_in, &mut wire, rec_end)? {
            bail!("EOF reading TLS ClientHello record payload");
        }
        hs_stream.extend_from_slice(&wire[wire_cursor + 5..rec_end]);
        wire_cursor = rec_end;

        if needed_hs_bytes.is_none() && hs_stream.len() >= 4 {
            if hs_stream[0] != 0x01 {
                bail!("initial TLS handshake message is not ClientHello");
            }
            let ch_len = ((hs_stream[1] as usize) << 16)
                | ((hs_stream[2] as usize) << 8)
                | (hs_stream[3] as usize);
            if ch_len == 0 || 4 + ch_len > MAX_TLS_HANDSHAKE_STREAM {
                bail!("invalid TLS ClientHello length {ch_len}");
            }
            needed_hs_bytes = Some(4 + ch_len);
        }

        if let Some(need) = needed_hs_bytes
            && hs_stream.len() >= need
        {
            let sni = parse_tls_client_hello_sni(&hs_stream[4..need])?;
            let norm_host = host.trim_end_matches('.');
            match sni {
                Some(ref sni_name) => {
                    let norm_sni = sni_name.trim_end_matches('.');
                    if !norm_sni.eq_ignore_ascii_case(norm_host)
                        || !host_is_allowed(norm_sni, patterns)
                    {
                        bail!("TLS SNI `{norm_sni}` does not match CONNECT host `{norm_host}`");
                    }
                }
                None => {
                    if !host_is_literal_ip {
                        bail!("missing TLS SNI extension on CONNECT to `{norm_host}`");
                    }
                }
            }
            return Ok(wire);
        }
    }
}

enum BoundedLine {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> std::io::Result<BoundedLine> {
    let mut buf = Vec::new();
    let n = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(BoundedLine::Eof);
    }
    if buf.len() > max_bytes {
        return Ok(BoundedLine::TooLong);
    }
    let s = String::from_utf8(buf)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-ASCII HTTP header"))?;
    Ok(BoundedLine::Line(s))
}

fn write_http_error(client: &mut TcpStream, status: &str, extra_headers: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = client.write_all(resp.as_bytes());
}

/// Lightweight local HTTP/HTTPS CONNECT egress proxy that enforces exact + `*.domain` host
/// allowlists, SSRF/DNS-rebinding IP checks, and TLS `ClientHello` SNI verification on macOS
/// and unprivileged Linux (no `CAP_BPF` required).
pub struct LocalEgressProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    blocked_hosts: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl LocalEgressProxy {
    pub fn start(allowed_patterns: Vec<String>) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .context("failed to bind local egress proxy on 127.0.0.1:0")?;
        listener
            .set_nonblocking(true)
            .context("setting nonblocking on local egress proxy")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let patterns = Arc::new(allowed_patterns);
        let blocked_hosts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let blocked_bg = Arc::clone(&blocked_hosts);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let pats = Arc::clone(&patterns);
                        let blk = Arc::clone(&blocked_bg);
                        thread::spawn(move || {
                            let _ = handle_client(stream, &pats, &blk);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            blocked_hosts,
            handle: Some(handle),
        })
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn drain_blocked_hosts(&self) -> Vec<String> {
        match self.blocked_hosts.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(_) => Vec::new(),
        }
    }
}

impl Drop for LocalEgressProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn handle_client(
    mut client: TcpStream,
    patterns: &[String],
    blocked_hosts: &Mutex<Vec<String>>,
) -> Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;

    let mut reader = BufReader::new(client.try_clone()?);
    let request_line = match read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) {
        Ok(BoundedLine::Eof) => return Ok(()),
        Ok(BoundedLine::Line(l)) => l,
        Ok(BoundedLine::TooLong) | Err(_) => {
            write_http_error(&mut client, "400 Bad Request", "", "Invalid or oversized request line\n");
            return Ok(());
        }
    };

    let trimmed_req = request_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed_req.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if !is_valid_http_token(method)
        || target.is_empty()
        || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || parts.next().is_some()
    {
        write_http_error(&mut client, "400 Bad Request", "", "Malformed HTTP request line\n");
        return Ok(());
    }

    // Read remaining headers with strict line-size & header-count bounds
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;

    loop {
        let line = match read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES) {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::Line(l)) => l,
            Ok(BoundedLine::TooLong) | Err(_) => {
                write_http_error(&mut client, "400 Bad Request", "", "Oversized or invalid HTTP header\n");
                return Ok(());
            }
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            write_http_error(&mut client, "431 Request Header Fields Too Large", "", "Too many HTTP headers\n");
            return Ok(());
        }
        // Reject obs-fold leading whitespace to prevent header smuggling
        if line.starts_with([' ', '\t']) {
            write_http_error(&mut client, "400 Bad Request", "", "Folded HTTP headers are not allowed\n");
            return Ok(());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some((raw_name, raw_val)) = trimmed.split_once(':') else {
            write_http_error(&mut client, "400 Bad Request", "", "Malformed HTTP header\n");
            return Ok(());
        };
        if !is_valid_http_token(raw_name) || raw_val.chars().any(|c| c == '\r' || c == '\n') {
            write_http_error(&mut client, "400 Bad Request", "", "Invalid HTTP header token\n");
            return Ok(());
        }
        let nl = raw_name.to_ascii_lowercase();
        let val = raw_val.trim();
        if nl == "transfer-encoding" {
            saw_transfer_encoding = true;
        } else if nl == "content-length" {
            let Ok(parsed_len) = val.parse::<usize>() else {
                write_http_error(&mut client, "400 Bad Request", "", "Invalid Content-Length\n");
                return Ok(());
            };
            if let Some(prev) = content_length
                && prev != parsed_len
            {
                write_http_error(&mut client, "400 Bad Request", "", "Conflicting Content-Length headers\n");
                return Ok(());
            }
            content_length = Some(parsed_len);
        }
        headers.push((raw_name.to_string(), val.to_string()));
    }

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    if !is_connect && target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://") {
        write_http_error(
            &mut client,
            "400 Bad Request",
            "",
            "HTTPS URLs require CONNECT tunneling\n",
        );
        return Ok(());
    }

    let Some((host, port)) = parse_proxy_target(method, target) else {
        write_http_error(&mut client, "400 Bad Request", "", "Invalid proxy target");
        return Ok(());
    };

    let http_path = if !is_connect {
        if saw_transfer_encoding {
            write_http_error(
                &mut client,
                "501 Not Implemented",
                "",
                "Transfer-Encoding is not supported by agent-taint egress proxy\n",
            );
            return Ok(());
        }
        if content_length.unwrap_or(0) > MAX_HTTP_BODY_BYTES {
            write_http_error(
                &mut client,
                "413 Payload Too Large",
                "",
                "HTTP request body exceeds 16 MiB limit\n",
            );
            return Ok(());
        }
        let Some(p) = extract_origin_form_path(target) else {
            write_http_error(&mut client, "400 Bad Request", "", "Invalid HTTP request path\n");
            return Ok(());
        };
        Some(p)
    } else {
        None
    };

    if !target_is_allowed(&host, http_path.as_deref(), patterns) {
        if let Ok(mut g) = blocked_hosts.lock()
            && !g.contains(&host)
        {
            g.push(host.clone());
        }
        let body = format!("Blocked by agent-taint egress proxy: target on `{host}` is not allowlisted\n");
        write_http_error(&mut client, "403 Forbidden", "X-Agent-Taint-Blocked: 1\r\n", &body);
        return Ok(());
    }

    let upstream_addrs =
        match resolve_and_validate_upstream(&host, port, http_path.as_deref(), patterns) {
        ResolvedUpstream::Allowed(addrs) => addrs,
        ResolvedUpstream::BlockedIp(ip) => {
            let body = format!(
                "Blocked by agent-taint egress proxy: `{host}` resolved to non-public address `{ip}`\n"
            );
            write_http_error(&mut client, "403 Forbidden", "X-Agent-Taint-Blocked: 1\r\n", &body);
            return Ok(());
        }
        ResolvedUpstream::ResolveError(e) => {
            let body = format!("Upstream DNS resolution failed for {host}:{port}: {e}\n");
            write_http_error(&mut client, "502 Bad Gateway", "", &body);
            return Ok(());
        }
    };

    if is_connect {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let buffered = reader.buffer().to_vec();
        let mut client_in = reader.into_inner();
        let _ = client_in.set_read_timeout(Some(Duration::from_secs(10)));
        let initial_bytes = match inspect_connect_initial_bytes(
            &mut client_in,
            buffered,
            &host,
            port,
            patterns,
        ) {
            Ok(b) => b,
            Err(_) => {
                let _ = client.shutdown(std::net::Shutdown::Both);
                return Ok(());
            }
        };
        let _ = client_in.set_read_timeout(Some(Duration::from_secs(30)));

        let mut upstream = match connect_any(&upstream_addrs) {
            Ok(s) => s,
            Err(_) => {
                let _ = client.shutdown(std::net::Shutdown::Both);
                return Ok(());
            }
        };
        if !initial_bytes.is_empty() {
            upstream.write_all(&initial_bytes)?;
        }
        let mut upstream_out = upstream.try_clone()?;
        let t1 = thread::spawn(move || {
            let _ = std::io::copy(&mut client_in, &mut upstream_out);
            let _ = upstream_out.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = t1.join();
    } else {
        let path = http_path.expect("validated for non-CONNECT requests above");
        let mut upstream = match connect_any(&upstream_addrs) {
            Ok(s) => s,
            Err(e) => {
                let body = format!("Upstream connect failed for {host}:{port}: {e}\n");
                write_http_error(&mut client, "502 Bad Gateway", "", &body);
                return Ok(());
            }
        };
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));

        let canonical_host = format_canonical_host_header(&host, port);
        write!(upstream, "{method} {path} {version}\r\n")?;
        write!(upstream, "Host: {canonical_host}\r\n")?;
        for (name, val) in &headers {
            let nl = name.to_ascii_lowercase();
            if nl == "host"
                || nl == "connection"
                || nl == "keep-alive"
                || nl == "upgrade"
                || nl == "proxy-authorization"
                || nl.starts_with("proxy-")
            {
                continue;
            }
            write!(upstream, "{name}: {val}\r\n")?;
        }
        upstream.write_all(b"Connection: close\r\n\r\n")?;

        if let Some(body_len) = content_length
            && body_len > 0
        {
            let mut body_take = (&mut reader).take(body_len as u64);
            let copied = std::io::copy(&mut body_take, &mut upstream)?;
            if copied != body_len as u64 {
                return Ok(());
            }
        }
        upstream.flush()?;

        let mut buf = [0u8; 8192];
        loop {
            let n = upstream.read(&mut buf)?;
            if n == 0 {
                break;
            }
            client.write_all(&buf[..n])?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Construct a minimal, RFC-compliant TLS 1.2/1.3 `ClientHello` record (`0x16`) with optional SNI.
    fn build_tls_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let list_len = (3 + hb.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        ch_body.extend_from_slice(&[0x42u8; 32]); // random
        ch_body.push(0); // session_id_len = 0
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len = 2
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.push(1); // compression_methods_len = 1
        ch_body.push(0x00); // null compression
        if !exts.is_empty() {
            ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            ch_body.extend_from_slice(&exts);
        }

        let ch_len = ch_body.len();
        let mut hs = Vec::with_capacity(4 + ch_len);
        hs.push(0x01); // HandshakeType::client_hello
        hs.push(((ch_len >> 16) & 0xff) as u8);
        hs.push(((ch_len >> 8) & 0xff) as u8);
        hs.push((ch_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16); // ContentType::handshake
        rec.extend_from_slice(&[0x03, 0x01]); // record version
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn host_matching_enforces_subpath_scope_subdomain_only_wildcards_and_no_implicit_loopback() {
        let pats = vec![
            "api.github.com".into(),
            "*.crates.io".into(),
            "*.com".into(),
            "https://raw.githubusercontent.com:443/org/repo/".into(),
        ];
        assert!(host_is_allowed("api.github.com", &pats));
        assert!(host_is_allowed("API.GITHUB.COM.", &pats));
        assert!(host_is_allowed("static.crates.io", &pats));
        assert!(host_is_allowed("a.b.crates.io", &pats));
        // Wildcard `*.crates.io` must match subdomains ONLY, NOT apex `crates.io`!
        assert!(!host_is_allowed("crates.io", &pats));
        // Single-TLD wildcard `*.com` must be rejected!
        assert!(!host_is_allowed("example.com", &pats));
        assert!(!host_is_allowed("sub.example.com", &pats));
        // Subpath entry `raw.githubusercontent.com/org/repo/` MUST NOT turn into whole-host allowlist on CONNECT!
        assert!(!host_is_allowed("raw.githubusercontent.com", &pats));
        // Plain HTTP with visible request path matches ONLY under `/org/repo` prefix (blocking traversal & sibling paths)!
        assert!(target_is_allowed(
            "raw.githubusercontent.com",
            Some("/org/repo/main/README.md"),
            &pats
        ));
        assert!(target_is_allowed(
            "raw.githubusercontent.com",
            Some("/org/repo"),
            &pats
        ));
        assert!(!target_is_allowed(
            "raw.githubusercontent.com",
            Some("/org/repo-evil/secret"),
            &pats
        ));
        assert!(!target_is_allowed(
            "raw.githubusercontent.com",
            Some("/other-org/exfil"),
            &pats
        ));
        assert!(!target_is_allowed(
            "raw.githubusercontent.com",
            Some("/org/repo/../../other-org/exfil"),
            &pats
        ));
        assert!(!target_is_allowed(
            "raw.githubusercontent.com",
            Some("/org/repo/%2e%2e/%2e%2e/other-org/exfil"),
            &pats
        ));

        // Loopback is NOT allowed unless explicitly listed
        assert!(!host_is_allowed("127.0.0.1", &pats));
        assert!(!host_is_allowed("localhost", &pats));
        assert!(!host_is_allowed("::1", &pats));
        assert!(!host_is_allowed("evil.com", &pats));
        assert!(!host_is_allowed("notcrates.io", &pats));

        let with_loopback = vec!["http://localhost:8080/".into(), "127.0.0.1:9000".into()];
        assert!(host_is_allowed("localhost", &with_loopback));
        assert!(host_is_allowed("127.0.0.1", &with_loopback));
        assert!(!host_is_allowed("::1", &with_loopback));
    }

    #[test]
    fn local_egress_proxy_enforces_subpath_for_plain_http_and_blocks_connect_on_subpath_pattern() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                );
            }
        });

        let proxy = LocalEgressProxy::start(vec![format!("127.0.0.1:{}/allowed/prefix/", up_addr.port())]).unwrap();

        // 1. HTTPS CONNECT on subpath-only entry MUST be rejected with 403!
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            write!(
                c,
                "CONNECT {up_addr} HTTP/1.1\r\nHost: {up_addr}\r\n\r\n"
            )
            .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
        }

        // 2. Plain HTTP to disallowed path on same host MUST be rejected with 403!
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            write!(
                c,
                "GET http://{up_addr}/other/exfil HTTP/1.1\r\nHost: {up_addr}\r\n\r\n"
            )
            .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "got: {resp}");
        }

        // 3. Plain HTTP matching `/allowed/prefix/...` succeeds!
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            write!(
                c,
                "GET http://{up_addr}/allowed/prefix/data.json HTTP/1.1\r\nHost: {up_addr}\r\n\r\n"
            )
            .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
        }

        let _ = up_thread.join();
    }

    #[test]
    fn ssrf_ip_filter_rejects_private_loopback_imds_and_mapped_unless_literal_allowed() {
        let wildcard = vec!["*.example.com".into(), "localhost".into()];
        // Rebinding `rebind.example.com` -> loopback / RFC1918 / IMDS / ULA / mapped must be blocked
        // even when `localhost` is also in the allowlist!
        for blocked_ip in [
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "0.0.0.0".parse().unwrap(),
            "169.254.169.254".parse().unwrap(),
            "100.100.100.200".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            "172.16.5.4".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "::".parse().unwrap(),
            "fe80::1".parse().unwrap(),
            "fd00:ec2::254".parse().unwrap(),
            "fc00::1234".parse().unwrap(),
            "::ffff:127.0.0.1".parse().unwrap(),
            "::ffff:169.254.169.254".parse().unwrap(),
            "::ffff:100.100.100.200".parse().unwrap(),
        ] {
            assert!(
                !resolved_ip_allowed_for_host("rebind.example.com", blocked_ip, &wildcard),
                "expected {blocked_ip} to be rejected for rebind.example.com"
            );
        }
        // Public IP and Tailscale CGNAT (100.64.0.0/10 other than Alibaba IMDS 100.100.100.200) are allowed
        assert!(resolved_ip_allowed_for_host(
            "sub.example.com",
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            &wildcard
        ));
        assert!(resolved_ip_allowed_for_host(
            "sub.example.com",
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)),
            &wildcard
        ));
        // `localhost` pattern permits loopback IPs for `localhost`, but NOT IMDS or RFC1918
        assert!(resolved_ip_allowed_for_host(
            "localhost",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            &wildcard
        ));
        assert!(!resolved_ip_allowed_for_host(
            "localhost",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            &wildcard
        ));
        // Explicit literal private IP allows only that IP (and never IMDS / unspecified)
        let priv_pat = vec![
            "10.20.30.40".into(),
            "169.254.169.254".into(),
            "100.100.100.200".into(),
        ];
        assert!(resolved_ip_allowed_for_host(
            "10.20.30.40",
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            &priv_pat
        ));
        assert!(!resolved_ip_allowed_for_host(
            "169.254.169.254",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            &priv_pat
        ));
        assert!(!resolved_ip_allowed_for_host(
            "100.100.100.200",
            IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
            &priv_pat
        ));
    }

    #[test]
    fn parse_proxy_target_handles_connect_and_http_urls() {
        assert_eq!(
            parse_proxy_target("CONNECT", "api.github.com:443"),
            Some(("api.github.com".into(), 443))
        );
        assert_eq!(
            parse_proxy_target("CONNECT", "[2001:db8::1]:443"),
            Some(("2001:db8::1".into(), 443))
        );
        assert_eq!(
            parse_proxy_target("GET", "http://example.com:8080/hello"),
            Some(("example.com".into(), 8080))
        );
        assert_eq!(
            parse_proxy_target("GET", "http://example.com/"),
            Some(("example.com".into(), 80))
        );
        // Reject https:// in non-CONNECT mode
        assert_eq!(parse_proxy_target("GET", "https://example.com/secret"), None);
    }

    #[test]
    fn local_egress_proxy_blocks_disallowed_hosts_with_403() {
        let proxy = LocalEgressProxy::start(vec!["api.github.com".into()]).unwrap();
        let mut stream = TcpStream::connect(proxy.addr).unwrap();
        stream
            .write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(resp.contains("X-Agent-Taint-Blocked: 1"));
    }

    #[test]
    fn connect_tls_sni_inspection_allows_matching_sni_and_aborts_mismatch_or_non_tls() {
        // Mock upstream TCP server that records received bytes and replies with a marker byte.
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let up_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let _ = tx.send(n);
                let _ = s.write_all(b"TLS-SERVER-HELLO");
            }
        });

        let proxy = LocalEgressProxy::start(vec!["localhost".into()]).unwrap();

        // 1. Mismatched SNI (`evil.example` over `CONNECT localhost:<port>`) -> aborted BEFORE upstream accept!
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            write!(
                c,
                "CONNECT localhost:{up_port} HTTP/1.1\r\nHost: localhost:{up_port}\r\n\r\n"
            )
            .unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut status = String::new();
            r.read_line(&mut status).unwrap();
            assert!(status.starts_with("HTTP/1.1 200"));
            let mut blank = String::new();
            r.read_line(&mut blank).unwrap();

            let bad_hello = build_tls_client_hello(Some("evil.example"));
            c.write_all(&bad_hello).unwrap();
            let mut rest = Vec::new();
            let _ = r.read_to_end(&mut rest);
            assert!(rest.is_empty(), "mismatched SNI must abort without upstream response");
            assert!(
                rx.try_recv().is_err(),
                "upstream must NOT receive connection when SNI mismatches"
            );
        }

        // 2. Non-TLS payload on non-IP hostname `CONNECT localhost:<port>` -> aborted BEFORE upstream accept!
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            write!(
                c,
                "CONNECT localhost:{up_port} HTTP/1.1\r\nHost: localhost:{up_port}\r\n\r\n"
            )
            .unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut status = String::new();
            r.read_line(&mut status).unwrap();
            let mut blank = String::new();
            r.read_line(&mut blank).unwrap();

            c.write_all(b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n")
                .unwrap();
            let mut rest = Vec::new();
            let _ = r.read_to_end(&mut rest);
            assert!(rest.is_empty());
            assert!(rx.try_recv().is_err());
        }

        // 3. Matching SNI (`LOCALHOST` case-insensitive, fragmented across 2 writes) -> forwarded!
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            write!(
                c,
                "CONNECT localhost:{up_port} HTTP/1.1\r\nHost: localhost:{up_port}\r\n\r\n"
            )
            .unwrap();
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut status = String::new();
            r.read_line(&mut status).unwrap();
            let mut blank = String::new();
            r.read_line(&mut blank).unwrap();

            let good_hello = build_tls_client_hello(Some("LOCALHOST"));
            c.write_all(&good_hello[..7]).unwrap();
            c.write_all(&good_hello[7..]).unwrap();
            let mut reply = String::new();
            r.read_to_string(&mut reply).unwrap();
            assert_eq!(reply, "TLS-SERVER-HELLO");
            assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), good_hello.len());
        }

        let _ = up_thread.join();
    }

    #[test]
    fn plain_http_proxy_rewrites_host_query_forwards_body_and_rejects_https_or_chunked() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let up_thread = thread::spawn(move || {
            let (mut s, _) = upstream.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut br = BufReader::new(s.try_clone().unwrap());
            let mut req_headers = String::new();
            let mut cl = 0usize;
            loop {
                let mut line = String::new();
                if br.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    cl = v.trim().parse().unwrap_or(0);
                }
                req_headers.push_str(&line);
            }
            let mut body = vec![0u8; cl];
            br.read_exact(&mut body).unwrap();
            let payload = format!(
                "{req_headers}---BODY---\n{}",
                String::from_utf8_lossy(&body)
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            s.write_all(resp.as_bytes()).unwrap();
        });

        let proxy = LocalEgressProxy::start(vec!["127.0.0.1".into()]).unwrap();

        // 1. Reject https:// in non-CONNECT mode with 400
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            c.write_all(b"GET https://127.0.0.1/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));
        }

        // 2. Reject Transfer-Encoding: chunked with 501
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            write!(
                c,
                "POST http://{up_addr}/upload HTTP/1.1\r\nHost: {up_addr}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            )
            .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 501 Not Implemented"));
        }

        // 3. Valid POST with `?query#frag` (no `/`), spoofed `Host:`, `Proxy-Authorization:`, and body
        {
            let mut c = TcpStream::connect(proxy.addr).unwrap();
            let body = "hello-post-body";
            write!(
                c,
                "POST http://{up_addr}?foo=1#frag HTTP/1.1\r\nHost: spoofed.internal\r\nProxy-Authorization: Basic secret\r\nProxy-Custom: leak\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
            assert!(resp.contains("POST /?foo=1 HTTP/1.1\r\n"));
            assert!(resp.contains(&format!("Host: {up_addr}\r\n")));
            assert!(!resp.contains("spoofed.internal"));
            assert!(!resp.contains("Proxy-Authorization"));
            assert!(!resp.contains("Proxy-Custom"));
            assert!(resp.ends_with("---BODY---\nhello-post-body"));
        }

        let _ = up_thread.join();
    }
}
