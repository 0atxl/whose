#![cfg(target_os = "linux")]

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct KillGuard(u32);
impl Drop for KillGuard {
    fn drop(&mut self) {
        unsafe {
            libc::kill(self.0 as i32, libc::SIGKILL);
        }
    }
}

fn temp_state_dir(tag: &str) -> Tmp {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("whose-sweep-{tag}-{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    Tmp(dir)
}

#[test]
fn sweep_dry_run_and_apply_frees_ended_session_leftover() {
    let state = temp_state_dir("session");
    let info_file = state.0.join("leftover.info");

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
        "whose run failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    let info = fs::read_to_string(&info_file).unwrap();
    let mut parts = info.split_whitespace();
    let port: u16 = parts.next().unwrap().parse().unwrap();
    let pid: u32 = parts.next().unwrap().parse().unwrap();
    let _guard = KillGuard(pid);

    // 1. Dry-run sweep (using a 100-year idle threshold so only Tier 1 session leftover matches).
    let dry = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["sweep", "--idle", "876000h", "--json"])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "dry sweep failed:\n{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_json["applied"], false);
    let cand = dry_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["port"] == port && c["pid"] == pid)
        .unwrap_or_else(|| panic!("expected Tier 1 candidate :{port} pid {pid} in {dry_json}"));
    assert_eq!(cand["tier"], "session");
    assert!(cand["session_id"].as_str().is_some());

    // Dry-run must NOT have killed the listener.
    assert!(
        TcpListener::bind(("127.0.0.1", port)).is_err(),
        "dry-run sweep signaled :{port}"
    );

    assert_eq!(
        cand["kill_command"],
        format!("whose kill :{port} --dry-run")
    );
    // A second, unrelated socket now uses the same number. The old sweep
    // reduced candidates to ports and would also try to signal the UDP owner.
    let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let shared = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["sweep", "--idle", "876000h", "--apply", "--json"])
        .output()
        .unwrap();
    let result: Value = serde_json::from_slice(&shared.stdout).unwrap();
    assert_eq!(shared.status.code(), Some(1));
    assert_eq!(result["skipped_ports"], serde_json::json!([port]));
    assert_eq!(result["candidates"][0]["shared"], true);
    assert_eq!(result["candidates"][0]["result"]["executed"], false);
    assert!(TcpListener::bind(("127.0.0.1", port)).is_err());
    assert!(udp.local_addr().is_ok());
    drop(udp);

    // 2. Apply sweep: frees the surviving session listener.
    let applied = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["sweep", "--idle", "876000h", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(
        applied.status.success(),
        "sweep --apply failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&applied.stdout),
        String::from_utf8_lossy(&applied.stderr)
    );
    let app_json: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(app_json["applied"], true);
    assert!(
        app_json["freed_ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == port),
        "expected :{port} in freed_ports: {app_json}"
    );
    assert!(
        TcpListener::bind(("127.0.0.1", port)).is_ok(),
        "port :{port} still bound after sweep --apply"
    );
}

#[test]
fn sweep_ignores_pid_reuse_with_mismatched_start_ticks() {
    let state = temp_state_dir("pidreuse");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let my_pid = std::process::id();

    let sessions_dir = state.0.join("sessions");
    fs::create_dir_all(&sessions_dir).unwrap();
    // Write a synthetic ended session pointing to our PID with bogus start_ticks=1.
    let fake_jsonl = format!(
        concat!(
            "{{\"type\":\"meta\",\"id\":\"20261201-000000-0001\",\"command\":[\"node\"],\"started_at\":\"2026-12-01T00:00:00Z\",\"proxy_enabled\":false}}\n",
            "{{\"type\":\"process\",\"pid\":{pid},\"ppid\":1,\"start_ticks\":1,\"comm\":\"node\",\"cmdline\":\"node\",\"first_seen\":\"2026-12-01T00:00:00Z\",\"last_seen\":\"2026-12-01T00:00:01Z\"}}\n",
            "{{\"type\":\"summary\",\"ended_at\":\"2026-12-01T00:00:01Z\",\"exit_code\":0,\"leftover_processes\":[{{\"pid\":{pid},\"start_ticks\":1,\"comm\":\"node\",\"cmdline\":\"node\"}}],\"leftover_ports\":[]}}\n"
        ),
        pid = my_pid
    );
    fs::write(sessions_dir.join("20261201-000000-0001.jsonl"), fake_jsonl).unwrap();

    let dry = Command::new(env!("CARGO_BIN_EXE_whose"))
        .env("WHOSE_STATE_DIR", &state.0)
        .args(["sweep", "--idle", "876000h", "--json"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_json: Value = serde_json::from_slice(&dry.stdout).unwrap();
    let matched = dry_json["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["port"] == port);
    assert!(
        !matched,
        "mismatched start_ticks must not match reused PID: {dry_json}"
    );
    drop(listener);
}
