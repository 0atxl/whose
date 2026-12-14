#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use whose::{inspect_ports, parse_port_spec, QueryOpts};

#[test]
fn dashboard_binds_loopback_and_serves_json() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut child = Command::new(env!("CARGO_BIN_EXE_whose"))
        .args(["serve", "--port", &port.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut connected = false;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            connected = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(connected, "dashboard did not accept connections");

    let page = http_get(port, "/");
    assert!(page.contains("200"));
    assert!(page.contains("whose"));
    for path in [
        "/dashboard.js",
        "/dashboard.css",
        "/model.js",
        "/liveline.js",
        "/inspector.js",
        "/icons/vite",
        "/icons/NOTICE.txt",
    ] {
        let asset = http_get(port, path);
        assert!(asset.starts_with("HTTP/1.1 200"), "{path}");
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n");
        assert!(
            http_get_raw(port, &request).starts_with("HTTP/1.1 403"),
            "{path}"
        );
    }
    let icon = http_get(port, "/icons/vite");
    assert!(icon.contains("content-type: image/svg+xml"));
    assert!(icon.contains("x-content-type-options: nosniff"));
    assert!(icon.contains("cross-origin-resource-policy: same-origin"));
    assert!(icon.contains("<svg "));
    for path in [
        "/icons/unknown",
        "/icons/%2e%2e%2fCargo.toml",
        "/icons/desktop.png",
    ] {
        assert!(http_get(port, path).starts_with("HTTP/1.1 404"), "{path}");
    }
    let api = http_get(port, "/api/ports");
    assert!(api.contains("200"));
    assert!(api.contains("groups"));
    let topo = http_get(port, "/api/topology");
    assert!(topo.contains("projects"));
    let ov = http_get(port, "/api/overview");
    assert!(ov.contains("200"));
    assert!(ov.contains("triage"));
    assert!(ov.contains("sweep"));
    assert!(ov.contains("sessions"));
    let data: serde_json::Value =
        serde_json::from_str(ov.split_once("\r\n\r\n").unwrap().1).unwrap();
    let process = data["projects"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["processes"].as_array().unwrap())
        .find(|p| p["pid"] == child.id())
        .unwrap();
    assert!(process["start_ticks"].as_u64().unwrap() > 0);
    assert!(process["listens"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["port"] == port && l["inode"].as_u64().unwrap() > 0));

    let report = inspect_ports(
        parse_port_spec(&port.to_string()).unwrap(),
        &QueryOpts {
            show_secrets: false,
        },
    )
    .unwrap();
    assert!(report.ports.iter().any(|item| {
        item.port == port && item.local.starts_with("127.0.0.1:") && item.exposure == "loopback"
    }));

    let evil = http_get_raw(
        port,
        "GET /api/ports HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    );
    assert!(
        evil.starts_with("HTTP/1.1 403") || evil.contains("403"),
        "rebinding host should be rejected, got {evil}"
    );
    let post = http_get_raw(
        port,
        &format!(
            "POST /api/ports HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert!(
        post.contains("403"),
        "non-GET with a foreign Origin should be rejected, got {post}"
    );
    let post_ok = http_get_raw(
        port,
        &format!(
            "POST /api/ports HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert!(
        post_ok.starts_with("HTTP/1.1 405"),
        "loopback requests must still be read-only"
    );

    let _ = child.kill();
    let _ = child.wait();
}

fn http_get_raw(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut body = String::new();
    let _ = stream.read_to_string(&mut body);
    body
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
