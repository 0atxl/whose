#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use whose::{free_port, parse_port_spec, KillOpts};

const SCRIPT: &str = r#"
import os, socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(8)
port = s.getsockname()[1]
pid = os.fork()
if pid == 0:
    try:
        import sys
        sys.stdout.close()
    except Exception:
        pass
    while True:
        time.sleep(3600)
else:
    print(f"ready {port} {os.getpid()} {pid}", flush=True)
    while True:
        time.sleep(3600)
"#;

#[test]
fn kill_frees_parent_and_child_process_group() {
    let mut command = Command::new("python3");
    command
        .arg("-c")
        .arg(SCRIPT)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.process_group(0);
    let mut child = command.spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    assert_eq!(parts.next(), Some("ready"), "{line}");
    let port: u16 = parts.next().unwrap().parse().unwrap();
    let parent: u32 = parts.next().unwrap().parse().unwrap();
    let kid: u32 = parts.next().unwrap().parse().unwrap();

    let report = free_port(
        parse_port_spec(&port.to_string()).unwrap(),
        KillOpts {
            yes: true,
            force: false,
            grace_ms: 2000,
            interactive: false,
            dry_run: false,
            require_yes: false,
            tree: true,
            show_secrets: false,
        },
    )
    .unwrap();
    assert!(
        report.executed,
        "expected a signal, got {}",
        serde_json::to_string(&report).unwrap()
    );
    assert!(
        report.freed,
        "port still busy: {}",
        serde_json::to_string(&report).unwrap()
    );

    let mut kid_stopped = false;
    for _ in 0..20 {
        match proc_state(kid) {
            None | Some('Z') => {
                kid_stopped = true;
                break;
            }
            _ => thread::sleep(Duration::from_millis(50)),
        }
    }
    assert!(
        kid_stopped,
        "child {kid} still running ({:?})",
        proc_state(kid)
    );

    let status = child.wait().unwrap();
    assert!(!status.success() || proc_state(parent).is_none());
    assert!(
        proc_state(parent).is_none(),
        "parent {parent} still visible as {:?}",
        proc_state(parent)
    );

    let mut rebound = false;
    for _ in 0..20 {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            rebound = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(rebound, "could not bind :{port} after free");
}

#[test]
fn kill_spares_an_ancestor_that_shares_the_process_group() {
    let script = r#"
import os, socket, time
os.setpgid(0, 0)
read_fd, write_fd = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(read_fd)
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    os.write(write_fd, f"ready {sock.getsockname()[1]} {os.getpid()} {os.getppid()}\n".encode())
    os.close(write_fd)
    while True:
        time.sleep(3600)
else:
    os.close(write_fd)
    line = os.fdopen(read_fd).readline()
    print(line, end="", flush=True)
    while True:
        time.sleep(3600)
"#;
    let mut command = Command::new("python3");
    command
        .arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command.process_group(0);
    let mut child = command.spawn().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let mut parts = line.split_whitespace();
    assert_eq!(parts.next(), Some("ready"), "{line}");
    let port: u16 = parts.next().unwrap().parse().unwrap();
    let listener: u32 = parts.next().unwrap().parse().unwrap();
    let ancestor: u32 = parts.next().unwrap().parse().unwrap();
    assert_eq!(ancestor, child.id());

    let dry = free_port(
        parse_port_spec(&port.to_string()).unwrap(),
        KillOpts {
            yes: true,
            force: false,
            grace_ms: 2000,
            interactive: false,
            dry_run: true,
            require_yes: false,
            tree: true,
            show_secrets: false,
        },
    )
    .unwrap();
    assert!(dry.dry_run, "{}", dry.message);
    assert!(!dry.executed, "{}", dry.message);
    assert!(dry.pids.contains(&listener), "{}", dry.message);
    assert!(!dry.pids.contains(&ancestor), "ancestor in {}", dry.message);
    assert_eq!(proc_state(ancestor), Some('S'));
    assert_eq!(proc_state(listener), Some('S'));

    let report = free_port(
        parse_port_spec(&port.to_string()).unwrap(),
        KillOpts {
            yes: true,
            force: false,
            grace_ms: 2000,
            interactive: false,
            dry_run: false,
            require_yes: false,
            tree: true,
            show_secrets: false,
        },
    )
    .unwrap();
    assert!(report.executed, "{}", report.message);
    assert!(report.freed, "{}", report.message);
    assert!(report.pids.contains(&listener), "{}", report.message);
    assert!(!report.pids.contains(&ancestor), "{}", report.message);
    let mut listener_stopped = false;
    for _ in 0..20 {
        match proc_state(listener) {
            None | Some('Z') => {
                listener_stopped = true;
                break;
            }
            _ => thread::sleep(Duration::from_millis(50)),
        }
    }
    assert!(
        listener_stopped,
        "listener still {:?}",
        proc_state(listener)
    );
    assert_eq!(proc_state(ancestor), Some('S'), "ancestor was signaled");
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn kill_frees_background_listener_in_non_interactive_agent_shell() {
    // Reproduces an agent non-interactive shell (bash is session leader, PID == PGID == SID)
    // that starts a background server (inheriting PGID == SID) and then runs `whose kill`.
    let whose_bin = env!("CARGO_BIN_EXE_whose");
    let script = r#"
import os, shlex, subprocess, sys

os.setsid()
port_file = sys.argv[1]
whose_bin = sys.argv[2]

server_code = """
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(8)
with open(sys.argv[1], "w") as f:
    f.write(str(s.getsockname()[1]))
while True:
    time.sleep(3600)
"""

# Run in a non-interactive bash subshell that shares our session/pgid
q_code = shlex.quote(server_code)
q_port_file = shlex.quote(port_file)
q_whose = shlex.quote(whose_bin)
cmd = f'''
python3 -c {q_code} {q_port_file} &
srv=$!
for _ in $(seq 1 40); do
  [ -s {q_port_file} ] && break
  sleep 0.05
done
port=$(cat {q_port_file})
{q_whose} kill ":$port" --json
rc=$?
echo "EXIT=$rc"
echo "SHELL_SURVIVED=1"
kill "$srv" 2>/dev/null || true
wait "$srv" 2>/dev/null || true
'''
proc = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
sys.stdout.write(proc.stdout)
sys.stderr.write(proc.stderr)
sys.exit(proc.returncode)
"#;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let port_file = std::env::temp_dir().join(format!("whose-agent-shell-{nonce}.port"));
    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(&port_file)
        .arg(whose_bin)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&port_file);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.contains("SHELL_SURVIVED=1"),
        "non-interactive shell did not survive:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("EXIT=0"),
        "whose kill failed inside non-interactive shell:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("\"freed\": true") && stdout.contains("\"executed\": true"),
        "expected freed report:\n{stdout}"
    );
}

#[test]
fn kill_still_refuses_session_leader_listener() {
    // When the listener ITSELF is our session leader (PID == me.sid), `whose kill` must refuse.
    let whose_bin = env!("CARGO_BIN_EXE_whose");
    let script = r#"
import os, socket, subprocess, sys

os.setsid()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(8)
port = s.getsockname()[1]

res = subprocess.run([sys.argv[1], "kill", f":{port}", "--json"], capture_output=True, text=True)
print(f"RC={res.returncode}")
print(res.stdout)
print("LEADER_ALIVE=1")
s.close()
"#;
    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(whose_bin)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("LEADER_ALIVE=1"),
        "session leader was signaled:\n{stdout}"
    );
    assert!(
        stdout.contains("RC=1"),
        "expected non-zero exit code:\n{stdout}"
    );
    assert!(
        stdout.contains("\"result\": \"refused\""),
        "expected refused action:\n{stdout}"
    );
}

fn proc_state(pid: u32) -> Option<char> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let end = text.rfind(')')?;
    text[end + 1..].split_whitespace().next()?.chars().next()
}

#[test]
fn escalation_does_not_follow_rebound_socket_even_with_same_pid() {
    let script = r#"
import os, signal, socket, time
def listener(port):
    s = socket.socket()
    s.bind(('127.0.0.1', port))
    s.listen()
    return s
s = listener(0)
port = s.getsockname()[1]
def rebound(*args):
    global s
    s.close()
    s = listener(port)
    print('rebound', flush=True)
signal.signal(signal.SIGTERM, rebound)
print(port, flush=True)
time.sleep(8)
"#;
    let mut child = Command::new("python3")
        .args(["-c", script])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let spec = parse_port_spec(line.trim()).unwrap();
    let result = free_port(
        spec,
        KillOpts {
            grace_ms: 250,
            ..Default::default()
        },
    )
    .unwrap();
    let alive = child.try_wait().unwrap().is_none();
    let _ = child.kill();
    let _ = child.wait();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "rebound");
    assert!(alive && result.executed && !result.freed, "{result:?}");
    assert_eq!(result.actions[0].result, "signaled");
}
