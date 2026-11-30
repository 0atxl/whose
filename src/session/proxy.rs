use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use chrono::Utc;

use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub struct ProxyFlow {
    pub host: String,
    pub port: u16,
    pub remote_addr: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub first_seen: String,
    pub last_seen: String,
}

/// Loopback-only HTTP / HTTPS CONNECT proxy for opt-in exact hostname capture.
/// Never intercepts TLS: CONNECT tunnels raw ciphertext between client and origin.
pub struct ConnectProxy {
    port: u16,
    shutdown: Arc<AtomicBool>,
    flows: Arc<Mutex<Vec<ProxyFlow>>>,
    thread: Option<JoinHandle<()>>,
}

impl ConnectProxy {
    pub fn start() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| Error::new(format!("bind loopback proxy: {err}")))?;
        let port = listener
            .local_addr()
            .map_err(|err| Error::new(err.to_string()))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|err| Error::new(err.to_string()))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let flows = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::clone(&shutdown);
        let shared = Arc::clone(&flows);

        let thread = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let sink = Arc::clone(&shared);
                        workers.push(thread::spawn(move || {
                            let _ = handle_client(stream, sink);
                        }));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => break,
                }
                workers.retain(|handle| !handle.is_finished());
            }
            for worker in workers {
                let _ = worker.join();
            }
        });

        Ok(Self {
            port,
            shutdown,
            flows,
            thread: Some(thread),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(mut self) -> Vec<ProxyFlow> {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.flows
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl Drop for ConnectProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

fn handle_client(stream: TcpStream, sink: Arc<Mutex<Vec<ProxyFlow>>>) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first_line = String::new();
    if reader.read_line(&mut first_line)? == 0 {
        return Ok(());
    }
    let mut headers = Vec::new();
    let mut total_hdr = first_line.len();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        total_hdr += n;
        if total_hdr > 64 * 1024 {
            let mut client = stream;
            let _ = client.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
            return Ok(());
        }
        headers.push(line);
    }

    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else {
        return Ok(());
    };
    let Some(target) = parts.next() else {
        return Ok(());
    };
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(stream, reader, target, sink)
    } else {
        handle_http(stream, reader, method, target, version, &headers, sink)
    }
}

fn handle_connect(
    mut client: TcpStream,
    reader: BufReader<TcpStream>,
    target: &str,
    sink: Arc<Mutex<Vec<ProxyFlow>>>,
) -> io::Result<()> {
    let Some((host, port)) = parse_authority(target, 443) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    let started = now_rfc3339();
    let upstream = match connect_upstream(&host, port) {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    let remote_addr = upstream.peer_addr().ok().map(|addr| addr.to_string());
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;

    // Clear short header timeout before long-lived tunnel relay.
    let _ = client.set_read_timeout(None);
    let _ = upstream.set_read_timeout(None);

    let buffered = reader.buffer().to_vec();
    let client_read = reader.into_inner();
    let mut upstream_write = upstream.try_clone()?;
    let mut upstream_read = upstream;
    let mut client_write = client;

    let t_out = thread::spawn(move || -> u64 {
        let mut total = 0u64;
        if !buffered.is_empty() && upstream_write.write_all(&buffered).is_ok() {
            total += buffered.len() as u64;
        }
        let mut cr = client_read;
        total += copy_bytes(&mut cr, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
        total
    });
    let bytes_in = copy_bytes(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let bytes_out = t_out.join().unwrap_or(0);

    record_flow(
        &sink,
        ProxyFlow {
            host,
            port,
            remote_addr,
            bytes_sent: bytes_out,
            bytes_received: bytes_in,
            first_seen: started,
            last_seen: now_rfc3339(),
        },
    );
    Ok(())
}

fn handle_http(
    mut client: TcpStream,
    reader: BufReader<TcpStream>,
    method: &str,
    target: &str,
    version: &str,
    headers: &[String],
    sink: Arc<Mutex<Vec<ProxyFlow>>>,
) -> io::Result<()> {
    let Some((host, port, path)) = parse_http_target(target, headers) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    let started = now_rfc3339();
    let mut upstream = match connect_upstream(&host, port) {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    let remote_addr = upstream.peer_addr().ok().map(|addr| addr.to_string());
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));

    let mut req = format!("{method} {path} {version}\r\n");
    let mut has_host = false;
    let mut has_conn = false;
    let mut content_len: usize = 0;
    for line in headers {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        if lower.starts_with("host:") {
            has_host = true;
        }
        if lower.starts_with("connection:") {
            has_conn = true;
            req.push_str("Connection: close\r\n");
            continue;
        }
        if let Some((_, val)) = line.split_once(':') {
            if lower.starts_with("content-length:") {
                content_len = val.trim().parse().unwrap_or(0);
            }
        }
        req.push_str(line);
        if !line.ends_with('\n') {
            req.push_str("\r\n");
        }
    }
    if !has_host {
        if port == 80 {
            req.push_str(&format!("Host: {host}\r\n"));
        } else {
            req.push_str(&format!("Host: {host}:{port}\r\n"));
        }
    }
    if !has_conn {
        req.push_str("Connection: close\r\n");
    }
    req.push_str("\r\n");

    upstream.write_all(req.as_bytes())?;
    let mut bytes_out = req.len() as u64;
    if content_len > 0 {
        let mut limited = reader.take(content_len as u64);
        bytes_out += copy_bytes(&mut limited, &mut upstream);
    }
    upstream.flush()?;
    let bytes_in = copy_bytes(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Both);

    record_flow(
        &sink,
        ProxyFlow {
            host,
            port,
            remote_addr,
            bytes_sent: bytes_out,
            bytes_received: bytes_in,
            first_seen: started,
            last_seen: now_rfc3339(),
        },
    );
    Ok(())
}

fn connect_upstream(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved address");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn copy_bytes(reader: &mut impl Read, writer: &mut impl Write) -> u64 {
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_all(&buf[..n]).is_err() {
                    break;
                }
                total = total.saturating_add(n as u64);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    total
}

fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let text = authority.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse().ok()?
        } else {
            default_port
        };
        return Some((host.to_string(), port));
    }
    if let Some((host, p)) = text.rsplit_once(':') {
        if !host.is_empty() {
            if let Ok(port) = p.parse::<u16>() {
                return Some((host.to_string(), port));
            }
        }
    }
    Some((text.to_string(), default_port))
}

fn parse_http_target(target: &str, headers: &[String]) -> Option<(String, u16, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        // Strip any embedded userinfo from authority so credentials are never stored.
        let authority = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        let (host, port) = parse_authority(authority, 80)?;
        return Some((host, port, path.to_string()));
    }
    // Fallback to Host header for origin-form requests.
    for line in headers {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let (host, port) = parse_authority(v.trim(), 80)?;
                return Some((host, port, target.to_string()));
            }
        }
    }
    None
}

fn record_flow(sink: &Arc<Mutex<Vec<ProxyFlow>>>, flow: ProxyFlow) {
    if let Ok(mut guard) = sink.lock() {
        guard.push(flow);
    }
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_and_http_proxy_forward_and_count_bytes() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = upstream.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            // 1. CONNECT echo
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).unwrap_or(0);
                let _ = s.write_all(&buf[..n]);
                let _ = s.shutdown(Shutdown::Both);
            }
            // 2. Plain HTTP response
            if let Ok((mut s, _)) = upstream.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
                let _ = s.shutdown(Shutdown::Both);
            }
        });

        let proxy = ConnectProxy::start().unwrap();
        let pport = proxy.port();

        // Test CONNECT tunnel
        let mut c1 = TcpStream::connect(("127.0.0.1", pport)).unwrap();
        write!(
            c1,
            "CONNECT 127.0.0.1:{up_port} HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n"
        )
        .unwrap();
        let mut r1 = BufReader::new(c1.try_clone().unwrap());
        let mut status = String::new();
        r1.read_line(&mut status).unwrap();
        assert!(status.contains("200"), "{status}");
        let mut blank = String::new();
        r1.read_line(&mut blank).unwrap();
        c1.write_all(b"tunnel-payload-123").unwrap();
        let _ = c1.shutdown(Shutdown::Write);
        let mut echoed = String::new();
        r1.read_to_string(&mut echoed).unwrap();
        assert_eq!(echoed, "tunnel-payload-123");

        // Test plain HTTP request (with credentials in URL stripped from host)
        let mut c2 = TcpStream::connect(("127.0.0.1", pport)).unwrap();
        write!(
            c2,
            "GET http://user:secret@127.0.0.1:{up_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        c2.read_to_string(&mut resp).unwrap();
        assert!(resp.ends_with("hello"), "{resp}");

        let flows = proxy.stop();
        let _ = srv.join();
        assert_eq!(flows.len(), 2, "{flows:?}");
        assert!(flows.iter().all(|f| !f.host.contains("secret")));
        assert!(flows
            .iter()
            .any(|f| f.bytes_sent == 18 && f.bytes_received == 18));
        assert!(flows.iter().any(|f| f.bytes_received > 20));
    }
}
