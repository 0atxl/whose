#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use whose::{
    inspect_ports, list_listening_filtered, outbound_report, parse_port_spec, ListFilter,
    OutboundFilter, QueryOpts,
};

#[test]
fn established_socket_exposes_tcp_info() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 128];
        let _ = sock.read(&mut buf);
        thread::sleep(Duration::from_secs(3));
    });
    let mut client = TcpStream::connect(("127.0.0.1", port)).unwrap();
    client.set_nodelay(true).unwrap();
    client
        .write_all(b"hello whose outbound tcp_info payload")
        .unwrap();
    client.flush().unwrap();

    let opts = QueryOpts {
        show_secrets: false,
    };
    let filter = OutboundFilter {
        pid: Some(std::process::id()),
        process: None,
        include_inbound: false,
    };
    let mut saw = false;
    let mut detail = String::new();
    for _ in 0..30 {
        let report = outbound_report(&filter, &opts).unwrap();
        for group in &report.groups {
            for flow in &group.sockets {
                let touches = flow.local.ends_with(&format!(":{port}"))
                    || flow.remote.ends_with(&format!(":{port}"));
                if !touches || flow.state != "ESTABLISHED" {
                    continue;
                }
                detail = format!("{flow:?}");
                let acked = flow.bytes_acked.unwrap_or(0);
                let received = flow.bytes_received.unwrap_or(0);
                if flow.rtt_us.is_some() && acked + received > 0 {
                    saw = true;
                    break;
                }
            }
        }
        if saw {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        saw,
        "expected ESTABLISHED tcp_info with bytes on :{port}, last {detail}"
    );
    let report = outbound_report(&filter, &opts).unwrap();
    let accepted = report
        .groups
        .iter()
        .flat_map(|group| &group.sockets)
        .any(|flow| flow.local.ends_with(&format!(":{port}")) && flow.state == "ESTABLISHED");
    assert!(
        !accepted,
        "accepted socket on the listen port should be omitted by default"
    );
    let mut with_inbound = filter.clone();
    with_inbound.include_inbound = true;
    let report = outbound_report(&with_inbound, &opts).unwrap();
    let accepted = report
        .groups
        .iter()
        .flat_map(|group| &group.sockets)
        .any(|flow| {
            flow.local.ends_with(&format!(":{port}"))
                && flow.state == "ESTABLISHED"
                && flow.direction == "inbound"
        });
    assert!(accepted, "include_inbound should show the accepted socket");
    drop(client);
    let _ = server.join();
}

#[test]
fn listener_tracks_kernel_idle_ms_bytes_sent_and_no_clients() {
    let busy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy_listener.local_addr().unwrap().port();
    let empty_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let empty_port = empty_listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut sock, _) = busy_listener.accept().unwrap();
        let mut buf = [0u8; 64];
        let _ = sock.read(&mut buf);
        let _ = sock.write_all(b"server-response-payload-bytes");
        let _ = sock.flush();
        // Hold the accepted connection idle for > 2s so the test can measure idle_ms.
        thread::sleep(Duration::from_millis(2500));
    });

    let mut client = TcpStream::connect(("127.0.0.1", busy_port)).unwrap();
    client.set_nodelay(true).unwrap();
    client.write_all(b"client-request-payload-bytes").unwrap();
    client.flush().unwrap();
    let mut reply = [0u8; 64];
    let n = client.read(&mut reply).unwrap();
    assert!(n > 0);

    // Wait >= 1.5s with zero traffic on the connection.
    thread::sleep(Duration::from_millis(1500));

    let opts = QueryOpts {
        show_secrets: false,
    };

    // Inspect the active listener: must omit LISTEN tcp_info, report idle_ms >= 1000 & bytes_sent.
    let inspected = inspect_ports(parse_port_spec(&busy_port.to_string()).unwrap(), &opts).unwrap();
    let hit = inspected
        .ports
        .iter()
        .find(|p| p.port == busy_port && p.protocol == "tcp")
        .expect("busy listener port");
    assert!(
        hit.tcp.is_none(),
        "LISTEN socket must not report zeroed tcp_info: {hit:?}"
    );
    assert_eq!(hit.idle_status.as_deref(), Some("active"), "{hit:?}");
    assert_eq!(hit.active_clients, Some(1), "{hit:?}");
    assert!(
        hit.idle_ms.unwrap_or(0) >= 1000,
        "expected idle_ms >= 1000, got {:?}",
        hit.idle_ms
    );
    assert!(
        hit.bytes_sent.unwrap_or(0) >= 29,
        "expected bytes_sent >= 29, got {:?}",
        hit.bytes_sent
    );
    assert!(
        hit.bytes_received.unwrap_or(0) >= 28,
        "expected bytes_received >= 28, got {:?}",
        hit.bytes_received
    );

    // Inspect the 0-client listener: must report no_clients and idle_ms: None.
    let empty_inspected =
        inspect_ports(parse_port_spec(&empty_port.to_string()).unwrap(), &opts).unwrap();
    let empty_hit = empty_inspected
        .ports
        .iter()
        .find(|p| p.port == empty_port && p.protocol == "tcp")
        .expect("empty listener port");
    assert!(empty_hit.tcp.is_none(), "{empty_hit:?}");
    assert_eq!(
        empty_hit.idle_status.as_deref(),
        Some("no_clients"),
        "{empty_hit:?}"
    );
    assert_eq!(empty_hit.active_clients, Some(0), "{empty_hit:?}");
    assert_eq!(empty_hit.idle_ms, None, "{empty_hit:?}");

    // `whose ls --idle 1s` includes the 1.5s-idle listener; `--idle 1h` excludes it.
    let matched = list_listening_filtered(
        &ListFilter {
            idle_min: Some(Duration::from_secs(1)),
        },
        &opts,
    )
    .unwrap();
    assert!(
        matched
            .groups
            .iter()
            .flat_map(|g| &g.ports)
            .any(|p| p.port == busy_port),
        "1.5s-idle listener should match --idle 1s"
    );
    let strict = list_listening_filtered(
        &ListFilter {
            idle_min: Some(Duration::from_secs(3600)),
        },
        &opts,
    )
    .unwrap();
    assert!(
        !strict
            .groups
            .iter()
            .flat_map(|g| &g.ports)
            .any(|p| p.port == busy_port),
        "1.5s-idle listener should not match --idle 1h"
    );

    // Outbound client flow also exposes bytes_sent and idle_ms >= 1000.
    let out = outbound_report(
        &OutboundFilter {
            pid: Some(std::process::id()),
            process: None,
            include_inbound: false,
        },
        &opts,
    )
    .unwrap();
    let client_flow = out
        .groups
        .iter()
        .flat_map(|g| &g.sockets)
        .find(|f| f.remote.ends_with(&format!(":{busy_port}")) && f.state == "ESTABLISHED")
        .expect("outbound client flow");
    assert!(
        client_flow.bytes_sent.unwrap_or(0) >= 28,
        "expected outbound bytes_sent >= 28: {client_flow:?}"
    );
    assert!(
        client_flow.idle_ms.unwrap_or(0) >= 1000,
        "expected outbound idle_ms >= 1000: {client_flow:?}"
    );

    drop(client);
    drop(empty_listener);
    let _ = server.join();
}
