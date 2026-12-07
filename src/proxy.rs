use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result};

/// Match a concrete hostname against an allowlist pattern (exact match, `*.example.com`,
/// or a host+subpath entry like `raw.githubusercontent.com/org/repo/`).
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let raw_p = pattern.trim().to_ascii_lowercase();
    let no_scheme = raw_p
        .strip_prefix("https://")
        .or_else(|| raw_p.strip_prefix("http://"))
        .unwrap_or(&raw_p);
    let host_part = no_scheme.split('/').next().unwrap_or("");
    let p = host_part.trim_end_matches('.');
    if h.is_empty() || p.is_empty() {
        return false;
    }
    if h == "localhost" || h == "127.0.0.1" || h == "::1" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        // Matches `sub.example.com` and `a.b.example.com`, as well as apex `example.com`
        h == suffix || h.ends_with(&format!(".{suffix}"))
    } else {
        h == p
    }
}

pub fn host_is_allowed(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| host_matches_pattern(host, p))
}

/// Extract `(host, port)` from a `CONNECT host:port HTTP/1.1` target or an absolute HTTP URL.
pub fn parse_proxy_target(method: &str, target: &str) -> Option<(String, u16)> {
    let t = target.trim();
    if method.eq_ignore_ascii_case("CONNECT") {
        // Handle `[::1]:443` or `api.github.com:443`
        if let Some(rest) = t.strip_prefix('[')
            && let Some((host, port_part)) = rest.split_once("]:")
        {
            let port = port_part.parse::<u16>().ok()?;
            return Some((host.to_ascii_lowercase(), port));
        }
        let (host, port_str) = t.rsplit_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host.to_ascii_lowercase(), port));
    }

    // Absolute-form HTTP request: `GET http://example.com:8080/path HTTP/1.1`
    let after_scheme = t
        .strip_prefix("http://")
        .or_else(|| t.strip_prefix("https://"))?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(if t.starts_with("https://") { 443 } else { 80 });
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host, port_str)) = host_port.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((host.to_ascii_lowercase(), port));
    }
    let default_port = if t.starts_with("https://") { 443 } else { 80 };
    Some((host_port.to_ascii_lowercase(), default_port))
}

/// Lightweight local HTTP/HTTPS CONNECT egress proxy that enforces exact + `*.domain` host
/// allowlists on macOS and unprivileged Linux (no `CAP_BPF` required).
pub struct LocalEgressProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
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

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let pats = Arc::clone(&patterns);
                        thread::spawn(move || {
                            let _ = handle_client(stream, &pats);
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
            handle: Some(handle),
        })
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.addr)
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

fn handle_client(mut client: TcpStream, patterns: &[String]) -> Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    client.set_write_timeout(Some(Duration::from_secs(30)))?;

    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    // Read remaining headers
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
    }

    let Some((host, port)) = parse_proxy_target(method, target) else {
        let _ = client.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 19\r\nConnection: close\r\n\r\nInvalid proxy target",
        );
        return Ok(());
    };

    if !host_is_allowed(&host, patterns) {
        let body = format!("Blocked by agent-taint egress proxy: host `{host}` is not allowlisted\n");
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nX-Agent-Taint-Blocked: 1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes());
        return Ok(());
    }

    let mut upstream = match TcpStream::connect((host.as_str(), port)) {
        Ok(s) => s,
        Err(e) => {
            let body = format!("Upstream connect failed for {host}:{port}: {e}\n");
            let resp = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes());
            return Ok(());
        }
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        // Flush any buffered bytes from BufReader before raw bidirectional copy
        let buffered = reader.buffer().to_vec();
        if !buffered.is_empty() {
            upstream.write_all(&buffered)?;
        }
        let mut client_in = reader.into_inner();
        let mut upstream_out = upstream.try_clone()?;
        let t1 = thread::spawn(move || {
            let _ = std::io::copy(&mut client_in, &mut upstream_out);
            let _ = upstream_out.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Write);
        let _ = t1.join();
    } else {
        // Rewrite absolute-form URL to origin-form path for upstream HTTP/1.1 server
        let path = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
            .and_then(|s| s.find('/').map(|i| &s[i..]))
            .unwrap_or("/");
        write!(upstream, "{method} {path} {version}\r\n")?;
        for h in &headers {
            if !h.to_ascii_lowercase().starts_with("proxy-connection:") {
                upstream.write_all(h.as_bytes())?;
            }
        }
        upstream.write_all(b"Connection: close\r\n\r\n")?;
        // Forward any remaining body bytes if Content-Length is present
        let mut buf = [0u8; 8192];
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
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

    #[test]
    fn host_matching_supports_exact_and_wildcard_subdomains() {
        let pats = vec!["api.github.com".into(), "*.crates.io".into()];
        assert!(host_is_allowed("api.github.com", &pats));
        assert!(host_is_allowed("API.GITHUB.COM.", &pats));
        assert!(host_is_allowed("static.crates.io", &pats));
        assert!(host_is_allowed("a.b.crates.io", &pats));
        assert!(host_is_allowed("crates.io", &pats));
        assert!(host_is_allowed("127.0.0.1", &pats));
        assert!(!host_is_allowed("evil.com", &pats));
        assert!(!host_is_allowed("notcrates.io", &pats));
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
}
