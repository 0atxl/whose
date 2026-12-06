#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use whose::{
    inspect_ports, list_listening, outbound_report, overview, parse_port_spec, topology,
    OutboundFilter, QueryOpts,
};

const LISTENER_SCRIPT: &str = r#"
import socket, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0))
s.listen(8)
print(s.getsockname()[1], flush=True)
conns = []
s.settimeout(0.2)
while True:
    try:
        conn, _ = s.accept()
        conns.append(conn)
    except socket.timeout:
        pass
"#;

#[test]
fn secrets_are_redacted_across_every_output_surface() {
    let secrets = [
        "sk-live-TEST-SECRET-42",
        "hunter2-url-pass",
        "ghp_TESTTOKEN1234567890",
        "env-secret-99",
        "db-pass-88",
        "hidden-pw-77",
        "SECRET_NONALLOWLISTED_URL",
        "corp.internal",
    ];

    let mut cmd = Command::new("python3");
    cmd.args([
        "-c",
        LISTENER_SCRIPT,
        "--api-token=sk-live-TEST-SECRET-42",
        "https://admin:hunter2-url-pass@api.example.com/v1",
        "ghp_TESTTOKEN1234567890",
    ])
    .env("VITE_API_KEY", "env-secret-99")
    .env("DATABASE_URL", "postgres://u:db-pass-88@localhost/app")
    .env(
        "SECRET_NONALLOWLISTED_URL",
        "https://hidden:hidden-pw-77@corp.internal/x",
    )
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    cmd.process_group(0);
    let mut server = cmd.spawn().unwrap();
    let mut reader = BufReader::new(server.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let port: u16 = line.trim().parse().unwrap();

    // Open a loopback connection so the listener also appears in outbound_report(--inbound).
    let _client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    thread::sleep(Duration::from_millis(100));

    let opts = QueryOpts {
        show_secrets: false,
    };
    let spec = parse_port_spec(&port.to_string()).unwrap();

    // 1. InspectReport
    let inspect_json = serde_json::to_string(&inspect_ports(spec, &opts).unwrap()).unwrap();
    assert!(inspect_json.contains("<redacted>"), "{inspect_json}");
    assert_no_secrets("InspectReport", &inspect_json, &secrets);

    // 2. ListenReport
    let listen_json = serde_json::to_string(&list_listening(&opts).unwrap()).unwrap();
    assert_no_secrets("ListenReport", &listen_json, &secrets);

    // 3. OutboundReport (with inbound included)
    let outbound_json = serde_json::to_string(
        &outbound_report(
            &OutboundFilter {
                pid: Some(server.id()),
                process: None,
                include_inbound: true,
            },
            &opts,
        )
        .unwrap(),
    )
    .unwrap();
    assert_no_secrets("OutboundReport", &outbound_json, &secrets);

    // 4. Topology & OverviewReport
    let topo_json = serde_json::to_string(&topology(&opts).unwrap()).unwrap();
    assert_no_secrets("Topology", &topo_json, &secrets);
    let overview_json = serde_json::to_string(&overview(&opts).unwrap()).unwrap();
    assert_no_secrets("OverviewReport", &overview_json, &secrets);

    // 5. CLI `whose kill :PORT --dry-run` (text)
    let dry_text = Command::new(env!("CARGO_BIN_EXE_whose"))
        .args(["kill", &format!(":{port}"), "--dry-run"])
        .output()
        .unwrap();
    assert!(dry_text.status.success());
    let dry_stdout = String::from_utf8_lossy(&dry_text.stdout);
    assert!(dry_stdout.contains("<redacted>"), "{dry_stdout}");
    assert_no_secrets("CLI kill --dry-run", &dry_stdout, &secrets);

    // 6. CLI `whose kill :PORT --dry-run --json`
    let dry_json = Command::new(env!("CARGO_BIN_EXE_whose"))
        .args(["kill", &format!(":{port}"), "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry_json.status.success());
    let dry_json_out = String::from_utf8_lossy(&dry_json.stdout);
    assert!(dry_json_out.contains("<redacted>"), "{dry_json_out}");
    assert_no_secrets("CLI kill --dry-run --json", &dry_json_out, &secrets);

    // 7. Web dashboard /api/topology, /api/ports, /api/outbound
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dash_port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut dash = Command::new(env!("CARGO_BIN_EXE_whose"))
        .args(["serve", "--port", &dash_port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", dash_port)).is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    for path in [
        "/api/topology",
        "/api/overview",
        "/api/ports",
        "/api/outbound",
    ] {
        let body = http_get(dash_port, path);
        assert!(body.contains("200"), "{path}: {body}");
        assert_no_secrets(&format!("web {path}"), &body, &secrets);
    }
    let _ = dash.kill();
    let _ = dash.wait();

    // 8. MCP whose_port, whose_list_ports, whose_free_port (yes: false AND yes: true), plus denied gates
    let mut mcp = Command::new(env!("CARGO_BIN_EXE_whose"))
        .arg("mcp")
        .env_remove("WHOSE_MCP_ALLOW_SECRETS")
        .env_remove("WHOSE_MCP_ALLOW_FORCE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let stdout = mcp.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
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
    let requests = [
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"whose_port","arguments":{{"port":{port}}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"whose_port","arguments":{{"port":{port},"show_secrets":true}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"whose_free_port","arguments":{{"port":{port},"yes":true,"force":true}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"whose_free_port","arguments":{{"port":{port}}}}}}}"#
        ),
        format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"whose_free_port","arguments":{{"port":{port},"yes":true}}}}}}"#
        ),
    ];
    for req in &requests {
        writeln!(stdin, "{req}").unwrap();
    }
    stdin.flush().unwrap();

    let mut replies = Vec::new();
    for _ in 0..requests.len() {
        replies.push(rx.recv_timeout(Duration::from_secs(10)).unwrap());
    }
    drop(stdin);
    let _ = mcp.kill();
    let _ = mcp.wait();

    // Reply 1: whose_port redacted
    assert_no_secrets("MCP whose_port", &replies[0], &secrets);
    assert!(replies[0].contains("<redacted>"), "{}", replies[0]);

    // Reply 2: show_secrets: true rejected
    let r2: Value = serde_json::from_str(replies[1].trim()).unwrap();
    assert_eq!(r2["result"]["isError"], true, "{}", replies[1]);
    assert_no_secrets("MCP show_secrets error", &replies[1], &secrets);

    // Reply 3: force: true rejected
    let r3: Value = serde_json::from_str(replies[2].trim()).unwrap();
    assert_eq!(r3["result"]["isError"], true, "{}", replies[2]);

    // Reply 4: whose_free_port without yes (dry-run) redacted
    assert_no_secrets("MCP whose_free_port dry-run", &replies[3], &secrets);
    assert!(replies[3].contains("<redacted>"), "{}", replies[3]);

    // Reply 5: whose_free_port with yes: true frees port AND stays redacted
    assert_no_secrets("MCP whose_free_port yes=true", &replies[4], &secrets);
    assert!(replies[4].contains("<redacted>"), "{}", replies[4]);
    let r5: Value = serde_json::from_str(replies[4].trim()).unwrap();
    let body5: Value =
        serde_json::from_str(r5["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body5["executed"], true, "{}", replies[4]);
    assert_eq!(body5["freed"], true, "{}", replies[4]);

    let _ = server.kill();
    let _ = server.wait();
}

fn assert_no_secrets(surface: &str, text: &str, secrets: &[&str]) {
    for secret in secrets {
        assert!(
            !text.contains(secret),
            "secret {secret:?} leaked on {surface}: {text}"
        );
    }
}

fn http_get(port: u16, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut body = String::new();
    let _ = stream.read_to_string(&mut body);
    body
}
