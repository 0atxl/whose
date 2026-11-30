#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp_state_dir(tag: &str) -> Tmp {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("whose-session-{tag}-{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    Tmp(dir)
}

#[test]
fn run_records_100ms_connection_exit_code_and_redacts_secrets() {
    let state = temp_state_dir("short");
    let srv_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let srv_port = srv_listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        if let Ok((mut stream, _)) = srv_listener.accept() {
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).unwrap_or(0);
            let _ = stream.write_all(&buf[..n]);
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(120));
            let _ = stream.shutdown(Shutdown::Both);
        }
    });

    let child_code = format!(
        r#"
import os, socket, sys, time
assert os.environ.get("WHOSE_SESSION"), "missing WHOSE_SESSION"
s = socket.create_connection(("127.0.0.1", {srv_port}))
s.sendall(b"A" * 512)
got = b""
while len(got) < 512:
    chunk = s.recv(1024)
    if not chunk:
        break
    got += chunk
time.sleep(0.1)
s.close()
print("SESSION=" + os.environ["WHOSE_SESSION"], flush=True)
sys.exit(7)
"#
    );

    let run = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args([
            "run",
            "--",
            "python3",
            "-c",
            &child_code,
            "--api-token=sk-live-SESSION-SECRET-99",
        ])
        .output()
        .unwrap();
    let _ = srv.join();

    assert_eq!(
        run.status.code(),
        Some(7),
        "expected forwarded exit code 7; stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(stdout.contains("SESSION="), "{stdout}");
    assert!(
        !stderr.contains("sk-live-SESSION-SECRET-99"),
        "secret leaked to stderr: {stderr}"
    );

    // Inspect via `whose session latest --json`
    let inspect = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["session", "latest", "--json"])
        .output()
        .unwrap();
    assert!(inspect.status.success());
    let json_text = String::from_utf8_lossy(&inspect.stdout);
    assert!(
        !json_text.contains("sk-live-SESSION-SECRET-99"),
        "secret leaked in session json: {json_text}"
    );
    assert!(json_text.contains("<redacted>"), "{json_text}");
    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["exit_code"], 7);
    let remotes = report["remotes"].as_array().unwrap();
    let hit = remotes
        .iter()
        .find(|r| r["port"] == srv_port)
        .unwrap_or_else(|| panic!("100ms remote :{srv_port} missing from {json_text}"));
    assert!(
        hit["bytes_sent"].as_u64().unwrap_or(0) >= 512,
        "expected >= 512 bytes_sent: {hit}"
    );
    assert!(
        hit["bytes_received"].as_u64().unwrap_or(0) >= 512,
        "expected >= 512 bytes_received: {hit}"
    );

    // Verify raw JSONL file on disk is also redacted
    let sessions_dir = state.0.join("sessions");
    for entry in fs::read_dir(&sessions_dir).unwrap().flatten() {
        let raw = fs::read_to_string(entry.path()).unwrap();
        assert!(!raw.contains("sk-live-SESSION-SECRET-99"), "{raw}");
    }

    // Verify MCP `whose_session` tool lists and loads the session
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let mcp_out = mcp.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let mut reader = BufReader::new(mcp_out);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"whose_session","arguments":{{}}}}}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"whose_session","arguments":{{"id":"latest"}}}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();
    let r1 = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    let r2 = rx.recv_timeout(Duration::from_secs(8)).unwrap();
    drop(stdin);
    let _ = mcp.kill();
    let _ = mcp.wait();

    let v1: Value = serde_json::from_str(r1.trim()).unwrap();
    assert_eq!(v1["result"]["isError"], false);
    let list_body: Value =
        serde_json::from_str(v1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list_body["sessions"].as_array().unwrap().len(), 1);

    let v2: Value = serde_json::from_str(r2.trim()).unwrap();
    assert_eq!(v2["result"]["isError"], false);
    let sess_text = v2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!sess_text.contains("sk-live-SESSION-SECRET-99"));
    let sess_body: Value = serde_json::from_str(sess_text).unwrap();
    assert_eq!(sess_body["exit_code"], 7);
}

#[test]
fn run_detects_leftover_orphan_listener_without_killing_it() {
    let state = temp_state_dir("leftover");
    let info_file = state.0.join("orphan.info");

    let child_code = format!(
        r#"
import os, socket, sys, time
info_path = {info_path:?}
r_fd, w_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_fd)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 0))
    s.listen(4)
    port = s.getsockname()[1]
    with open(info_path, "w") as f:
        f.write(f"{{port}} {{os.getpid()}}\n")
    os.write(w_fd, b"ok\n")
    os.close(w_fd)
    # Close inherited stdio so `Command::output()` does not wait on the orphan.
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    os.close(devnull)
    while True:
        time.sleep(3600)
else:
    os.close(w_fd)
    os.read(r_fd, 16)
    os.close(r_fd)
    time.sleep(0.15)
    sys.exit(0)
"#,
        info_path = info_file.to_string_lossy()
    );

    let run = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["run", "--", "python3", "-c", &child_code])
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let info = fs::read_to_string(&info_file).unwrap();
    let mut parts = info.split_whitespace();
    let orphan_port: u16 = parts.next().unwrap().parse().unwrap();
    let orphan_pid: u32 = parts.next().unwrap().parse().unwrap();

    // Ensure the orphan is cleaned up no matter what happens in assertions.
    struct KillGuard(u32);
    impl Drop for KillGuard {
        fn drop(&mut self) {
            unsafe {
                libc::kill(self.0 as i32, libc::SIGKILL);
            }
        }
    }
    let _guard = KillGuard(orphan_pid);

    // Must NOT have been killed automatically.
    assert!(
        TcpListener::bind(("127.0.0.1", orphan_port)).is_err(),
        "whose run must not auto-kill leftover port :{orphan_port}"
    );

    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        stderr.contains(&format!("whose kill :{orphan_port}")),
        "expected kill suggestion in stderr:\n{stderr}"
    );

    let inspect = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["session", "latest", "--json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&inspect.stdout).unwrap();
    let leftover_ports = report["leftover_ports"].as_array().unwrap();
    assert!(
        leftover_ports
            .iter()
            .any(|p| p["port"] == orphan_port && p["pid"] == orphan_pid),
        "expected leftover port :{orphan_port} pid {orphan_pid} in {report}"
    );
    let leftover_procs = report["leftover_processes"].as_array().unwrap();
    assert!(
        leftover_procs.iter().any(|p| p["pid"] == orphan_pid),
        "expected leftover pid {orphan_pid} in {report}"
    );
}

#[test]
fn run_with_proxy_captures_proxied_host_and_marks_bypassed_flow() {
    let state = temp_state_dir("proxy");

    // Upstream A: reached through CONNECT proxy
    let up_a = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_a = up_a.local_addr().unwrap().port();
    let th_a = thread::spawn(move || {
        if let Ok((mut s, _)) = up_a.accept() {
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).unwrap_or(0);
            let _ = s.write_all(&buf[..n]);
            let _ = s.shutdown(Shutdown::Both);
        }
    });

    // Upstream B: reached directly, bypassing proxy
    let up_b = TcpListener::bind("127.0.0.1:0").unwrap();
    let port_b = up_b.local_addr().unwrap().port();
    let th_b = thread::spawn(move || {
        if let Ok((mut s, _)) = up_b.accept() {
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).unwrap_or(0);
            let _ = s.write_all(&buf[..n]);
            let _ = s.flush();
            thread::sleep(Duration::from_millis(120));
            let _ = s.shutdown(Shutdown::Both);
        }
    });

    let child_code = format!(
        r#"
import os, socket, time, urllib.parse

proxy_url = os.environ["HTTPS_PROXY"]
parsed = urllib.parse.urlparse(proxy_url)

# 1. Proxied CONNECT tunnel to 127.0.0.1:{port_a}
p = socket.create_connection((parsed.hostname, parsed.port))
p.sendall(b"CONNECT 127.0.0.1:{port_a} HTTP/1.1\r\nHost: 127.0.0.1:{port_a}\r\n\r\n")
resp = b""
while b"\r\n\r\n" not in resp:
    resp += p.recv(256)
assert b"200" in resp, resp
p.sendall(b"P" * 200)
p.shutdown(socket.SHUT_WR)
got = b""
while True:
    chunk = p.recv(512)
    if not chunk:
        break
    got += chunk
assert len(got) == 200
p.close()

# 2. Direct socket bypassing proxy to 127.0.0.1:{port_b}
d = socket.create_connection(("127.0.0.1", {port_b}))
d.sendall(b"B" * 300)
got_b = b""
while len(got_b) < 300:
    chunk = d.recv(512)
    if not chunk:
        break
    got_b += chunk
time.sleep(0.1)
d.close()
"#
    );

    let run = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["run", "--proxy", "--", "python3", "-c", &child_code])
        .output()
        .unwrap();
    let _ = th_a.join();
    let _ = th_b.join();

    assert!(
        run.status.success(),
        "stderr:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let inspect = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["session", "latest", "--json"])
        .output()
        .unwrap();
    let json_text = String::from_utf8_lossy(&inspect.stdout);
    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["proxy_enabled"], true);
    let remotes = report["remotes"].as_array().unwrap();

    let proxied = remotes
        .iter()
        .find(|r| r["port"] == port_a && r["via_proxy"] == true)
        .unwrap_or_else(|| panic!("expected proxied flow to :{port_a} in {json_text}"));
    assert_eq!(proxied["bypassed_proxy"], false);
    assert_eq!(proxied["host"], "127.0.0.1");
    assert_eq!(proxied["bytes_sent"], 200);
    assert_eq!(proxied["bytes_received"], 200);

    let bypassed = remotes
        .iter()
        .find(|r| r["port"] == port_b && r["bypassed_proxy"] == true)
        .unwrap_or_else(|| panic!("expected bypassed flow to :{port_b} in {json_text}"));
    assert_eq!(bypassed["via_proxy"], false);
    assert!(bypassed["bytes_sent"].as_u64().unwrap_or(0) >= 300);
}
