use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
#[cfg(unix)]
use nix::sys::signal::{self, SaFlags, SigAction, SigHandler, SigSet, Signal};
#[cfg(unix)]
use nix::unistd::Pid;

use super::proxy::{ConnectProxy, ProxyFlow};
use super::store;
use crate::context::redact_cmdline;
use crate::engine;
use crate::error::{Error, Result};
use crate::model::{
    format_addr, format_bytes, format_idle_ms, is_listener, is_outbound_state, normalize_ip,
    QueryOpts, SessionLeftoverPort, SessionLeftoverProcess, SessionPort, SessionProcess,
    SessionRemote, SessionReport,
};
use crate::netlink::{self, DestroyListener};
use crate::proc;

#[derive(Debug, Clone)]
pub struct RunOpts {
    pub command: Vec<String>,
    pub proxy: bool,
    pub json: bool,
}

static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn record_signal(sig: libc::c_int) {
    PENDING_SIGNAL.store(sig, Ordering::Relaxed);
}

#[cfg(unix)]
struct SignalGuard;

#[cfg(unix)]
impl SignalGuard {
    fn install() -> Self {
        PENDING_SIGNAL.store(0, Ordering::Relaxed);
        let action = SigAction::new(
            SigHandler::Handler(record_signal),
            SaFlags::SA_RESTART,
            SigSet::empty(),
        );
        for sig in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            unsafe {
                let _ = signal::sigaction(sig, &action);
            }
        }
        Self
    }
}

#[cfg(unix)]
impl Drop for SignalGuard {
    fn drop(&mut self) {
        let dfl = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
        for sig in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
            unsafe {
                let _ = signal::sigaction(sig, &dfl);
            }
        }
    }
}

#[derive(Debug, Clone)]
struct TrackedSocket {
    protocol: String,
    remote: String,
    remote_port: u16,
    pid: u32,
    comm: String,
    bytes_sent: u64,
    bytes_received: u64,
    first_seen: String,
    last_seen: String,
}

struct MonitorOutput {
    processes: Vec<SessionProcess>,
    ports: Vec<SessionPort>,
    remotes: Vec<SessionRemote>,
}

pub fn run_session(opts: &RunOpts) -> Result<i32> {
    if opts.command.is_empty() {
        return Err(Error::new("whose run requires a command after --"));
    }

    #[cfg(target_os = "linux")]
    {
        // Make this process a subreaper so orphaned grandchildren reparent to us
        // instead of PID 1, allowing exact leftover detection on exit.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
    }

    let session_id = store::generate_session_id();
    let started_at = Utc::now().to_rfc3339();
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let redacted_cmd = redact_cmdline(&opts.command);

    let mut report = SessionReport {
        id: session_id.clone(),
        command: redacted_cmd,
        cwd,
        started_at,
        ended_at: None,
        exit_code: None,
        proxy_enabled: opts.proxy,
        processes: Vec::new(),
        ports: Vec::new(),
        remotes: Vec::new(),
        leftover_processes: Vec::new(),
        leftover_ports: Vec::new(),
    };
    let _ = store::init_session_file(&report);

    let proxy = if opts.proxy {
        Some(ConnectProxy::start()?)
    } else {
        None
    };
    let proxy_port = proxy.as_ref().map(ConnectProxy::port);

    // Subscribe to sock_diag destroy multicast groups before spawning the child
    // so short-lived connections closing during the session deliver final counters.
    let destroy = DestroyListener::open();
    let stop_monitor = Arc::new(AtomicBool::new(false));
    let my_pid = std::process::id();
    let monitor_stop = Arc::clone(&stop_monitor);
    let monitor = thread::spawn(move || monitor_loop(my_pid, proxy_port, destroy, monitor_stop));

    #[cfg(unix)]
    let _sig_guard = SignalGuard::install();

    let mut cmd = Command::new(&opts.command[0]);
    cmd.args(&opts.command[1..])
        .env("WHOSE_SESSION", &session_id)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        cmd.env("HTTP_PROXY", &proxy_url)
            .env("HTTPS_PROXY", &proxy_url)
            .env("http_proxy", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("NO_PROXY", "localhost,127.0.0.1,::1")
            .env("no_proxy", "localhost,127.0.0.1,::1");
    }

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            stop_monitor.store(true, Ordering::Relaxed);
            let _ = monitor.join();
            if let Some(p) = proxy {
                let _ = p.stop();
            }
            return Err(Error::new(format!("spawn {}: {err}", opts.command[0])));
        }
    };
    let child_pid = child.id();

    let status = loop {
        #[cfg(unix)]
        {
            let sig = PENDING_SIGNAL.swap(0, Ordering::Relaxed);
            if sig != 0 {
                if let Ok(named) = Signal::try_from(sig) {
                    let _ = signal::kill(Pid::from_raw(child_pid as i32), named);
                }
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(err) => {
                stop_monitor.store(true, Ordering::Relaxed);
                let _ = monitor.join();
                if let Some(p) = proxy {
                    let _ = p.stop();
                }
                return Err(Error::new(format!("wait on child: {err}")));
            }
        }
    };

    let exit_code = status_to_exit_code(&status);

    // Give the monitor one final sweep + brief destroy-event drain.
    stop_monitor.store(true, Ordering::Relaxed);
    let monitored = monitor.join().unwrap_or(MonitorOutput {
        processes: Vec::new(),
        ports: Vec::new(),
        remotes: Vec::new(),
    });
    let proxy_flows = proxy.map(ConnectProxy::stop).unwrap_or_default();

    let (leftover_processes, leftover_ports) = collect_leftovers(my_pid);
    let mut remotes = monitored.remotes;
    merge_proxy_flows(&mut remotes, proxy_flows);
    remotes.sort_by(|a, b| {
        (b.bytes_sent + b.bytes_received)
            .cmp(&(a.bytes_sent + a.bytes_received))
            .then(a.remote.cmp(&b.remote))
    });

    report.ended_at = Some(Utc::now().to_rfc3339());
    report.exit_code = Some(exit_code);
    report.processes = monitored.processes;
    report.ports = monitored.ports;
    report.remotes = remotes;
    report.leftover_processes = leftover_processes;
    report.leftover_ports = leftover_ports;

    let _ = store::write_session(&report);
    emit_exit_report(&report, opts.json);

    Ok(exit_code)
}

fn status_to_exit_code(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = status.signal() {
        return 128 + sig;
    }
    1
}

fn monitor_loop(
    my_pid: u32,
    proxy_port: Option<u16>,
    mut destroy: DestroyListener,
    stop: Arc<AtomicBool>,
) -> MonitorOutput {
    let mut processes: BTreeMap<(u32, u64), SessionProcess> = BTreeMap::new();
    let mut ports: BTreeMap<(String, u16, u32), SessionPort> = BTreeMap::new();
    let mut listen_ports_by_pid: HashMap<u32, HashSet<u16>> = HashMap::new();
    let mut tracked_by_cookie: HashMap<u64, TrackedSocket> = HashMap::new();
    let mut tracked_nocookie: HashMap<(u64, u16, String, u32), TrackedSocket> = HashMap::new();

    let mut sample = |destroy: &mut DestroyListener| {
        let now = Utc::now().to_rfc3339();
        let snap = proc::scan_subtree(my_pid);
        for proc_rec in snap.procs.values() {
            let cmdline = if proc_rec.args.is_empty() {
                format!("[{}]", proc_rec.comm)
            } else {
                redact_cmdline(&proc_rec.args).join(" ")
            };
            processes
                .entry((proc_rec.pid, proc_rec.start_ticks))
                .and_modify(|existing| {
                    existing.last_seen = now.clone();
                    if existing.cmdline.starts_with('[') && !cmdline.starts_with('[') {
                        existing.cmdline = cmdline.clone();
                    }
                })
                .or_insert_with(|| SessionProcess {
                    pid: proc_rec.pid,
                    ppid: proc_rec.ppid,
                    start_ticks: proc_rec.start_ticks,
                    comm: proc_rec.comm.clone(),
                    cmdline,
                    first_seen: now.clone(),
                    last_seen: now.clone(),
                });
        }

        if let Ok((sockets, _)) = netlink::list_sockets() {
            // Pass 1: record listeners first so accepted inbound sockets are excluded from remotes.
            for sock in &sockets {
                if sock.inode == 0 || !is_listener(sock) {
                    continue;
                }
                let Some(pids) = snap.inodes.get(&sock.inode) else {
                    continue;
                };
                for pid in pids {
                    let Some(proc_rec) = snap.procs.get(pid) else {
                        continue;
                    };
                    listen_ports_by_pid
                        .entry(*pid)
                        .or_default()
                        .insert(sock.local_port);
                    let proto = sock.protocol.as_str().to_string();
                    let local = format_addr(sock.local_addr, sock.local_port);
                    ports
                        .entry((proto.clone(), sock.local_port, *pid))
                        .and_modify(|existing| existing.last_seen = now.clone())
                        .or_insert_with(|| SessionPort {
                            protocol: proto,
                            local,
                            port: sock.local_port,
                            pid: *pid,
                            comm: proc_rec.comm.clone(),
                            first_seen: now.clone(),
                            last_seen: now.clone(),
                        });
                }
            }

            // Pass 2: record outbound flows opened by session processes.
            for sock in &sockets {
                if sock.inode == 0 || !is_outbound_state(sock.state) || sock.remote_port == 0 {
                    continue;
                }
                let Some(pids) = snap.inodes.get(&sock.inode) else {
                    continue;
                };
                let remote_ip = normalize_ip(sock.remote_addr);
                if proxy_port.is_some_and(|p| sock.remote_port == p && remote_ip.is_loopback()) {
                    continue;
                }
                for pid in pids {
                    let Some(proc_rec) = snap.procs.get(pid) else {
                        continue;
                    };
                    if listen_ports_by_pid
                        .get(pid)
                        .is_some_and(|set| set.contains(&sock.local_port))
                    {
                        continue;
                    }
                    let remote = format_addr(sock.remote_addr, sock.remote_port);
                    let (sent, recv) = sock
                        .tcp
                        .as_ref()
                        .map(|t| (t.bytes_sent.unwrap_or(t.bytes_acked), t.bytes_received))
                        .unwrap_or((0, 0));
                    if sock.cookie != 0 {
                        tracked_by_cookie
                            .entry(sock.cookie)
                            .and_modify(|entry| {
                                entry.bytes_sent = entry.bytes_sent.max(sent);
                                entry.bytes_received = entry.bytes_received.max(recv);
                                entry.last_seen = now.clone();
                            })
                            .or_insert_with(|| TrackedSocket {
                                protocol: sock.protocol.as_str().to_string(),
                                remote,
                                remote_port: sock.remote_port,
                                pid: *pid,
                                comm: proc_rec.comm.clone(),
                                bytes_sent: sent,
                                bytes_received: recv,
                                first_seen: now.clone(),
                                last_seen: now.clone(),
                            });
                    } else {
                        tracked_nocookie
                            .entry((sock.inode, sock.local_port, remote.clone(), *pid))
                            .and_modify(|entry| {
                                entry.bytes_sent = entry.bytes_sent.max(sent);
                                entry.bytes_received = entry.bytes_received.max(recv);
                                entry.last_seen = now.clone();
                            })
                            .or_insert_with(|| TrackedSocket {
                                protocol: sock.protocol.as_str().to_string(),
                                remote,
                                remote_port: sock.remote_port,
                                pid: *pid,
                                comm: proc_rec.comm.clone(),
                                bytes_sent: sent,
                                bytes_received: recv,
                                first_seen: now.clone(),
                                last_seen: now.clone(),
                            });
                    }
                }
            }
        }

        // Drain destroy multicast broadcasts and join final tcp_info counters by cookie.
        for event in destroy.drain() {
            if let Some(entry) = tracked_by_cookie.get_mut(&event.cookie) {
                if let Some(tcp) = &event.tcp {
                    let sent = tcp.bytes_sent.unwrap_or(tcp.bytes_acked);
                    entry.bytes_sent = entry.bytes_sent.max(sent);
                    entry.bytes_received = entry.bytes_received.max(tcp.bytes_received);
                }
                entry.last_seen = now.clone();
            }
        }
    };

    while !stop.load(Ordering::Relaxed) {
        sample(&mut destroy);
        thread::sleep(Duration::from_millis(30));
    }
    // Final sweep + brief destroy drain so last-millisecond closes land final bytes.
    sample(&mut destroy);
    let drain_end = Instant::now() + Duration::from_millis(60);
    while Instant::now() < drain_end {
        let now = Utc::now().to_rfc3339();
        for event in destroy.drain() {
            if let Some(entry) = tracked_by_cookie.get_mut(&event.cookie) {
                if let Some(tcp) = &event.tcp {
                    let sent = tcp.bytes_sent.unwrap_or(tcp.bytes_acked);
                    entry.bytes_sent = entry.bytes_sent.max(sent);
                    entry.bytes_received = entry.bytes_received.max(tcp.bytes_received);
                }
                entry.last_seen = now.clone();
            }
        }
        thread::sleep(Duration::from_millis(15));
    }

    let bypassed = proxy_port.is_some();
    let mut agg: BTreeMap<(String, String, u16, u32), SessionRemote> = BTreeMap::new();
    for tracked in tracked_by_cookie
        .into_values()
        .chain(tracked_nocookie.into_values())
    {
        let key = (
            tracked.protocol.clone(),
            tracked.remote.clone(),
            tracked.remote_port,
            tracked.pid,
        );
        agg.entry(key)
            .and_modify(|existing| {
                existing.bytes_sent = existing.bytes_sent.saturating_add(tracked.bytes_sent);
                existing.bytes_received = existing
                    .bytes_received
                    .saturating_add(tracked.bytes_received);
                if tracked.first_seen < existing.first_seen {
                    existing.first_seen = tracked.first_seen.clone();
                }
                if tracked.last_seen > existing.last_seen {
                    existing.last_seen = tracked.last_seen.clone();
                }
            })
            .or_insert_with(|| SessionRemote {
                protocol: tracked.protocol,
                remote: tracked.remote,
                host: None,
                port: tracked.remote_port,
                pid: Some(tracked.pid),
                comm: Some(tracked.comm),
                bytes_sent: tracked.bytes_sent,
                bytes_received: tracked.bytes_received,
                via_proxy: false,
                bypassed_proxy: bypassed,
                first_seen: tracked.first_seen,
                last_seen: tracked.last_seen,
            });
    }

    MonitorOutput {
        processes: processes.into_values().collect(),
        ports: ports.into_values().collect(),
        remotes: agg.into_values().collect(),
    }
}

fn merge_proxy_flows(remotes: &mut Vec<SessionRemote>, flows: Vec<ProxyFlow>) {
    let mut agg: BTreeMap<(String, u16), SessionRemote> = BTreeMap::new();
    for flow in flows {
        let key = (flow.host.clone(), flow.port);
        let remote_display = flow
            .remote_addr
            .clone()
            .unwrap_or_else(|| format!("{}:{}", flow.host, flow.port));
        agg.entry(key)
            .and_modify(|existing| {
                existing.bytes_sent = existing.bytes_sent.saturating_add(flow.bytes_sent);
                existing.bytes_received =
                    existing.bytes_received.saturating_add(flow.bytes_received);
                if flow.first_seen < existing.first_seen {
                    existing.first_seen = flow.first_seen.clone();
                }
                if flow.last_seen > existing.last_seen {
                    existing.last_seen = flow.last_seen.clone();
                }
            })
            .or_insert_with(|| SessionRemote {
                protocol: "tcp".to_string(),
                remote: remote_display,
                host: Some(flow.host),
                port: flow.port,
                pid: None,
                comm: None,
                bytes_sent: flow.bytes_sent,
                bytes_received: flow.bytes_received,
                via_proxy: true,
                bypassed_proxy: false,
                first_seen: flow.first_seen,
                last_seen: flow.last_seen,
            });
    }
    remotes.extend(agg.into_values());
}

fn collect_leftovers(my_pid: u32) -> (Vec<SessionLeftoverProcess>, Vec<SessionLeftoverPort>) {
    let snap = proc::scan_subtree(my_pid);
    if snap.procs.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut leftover_procs: Vec<SessionLeftoverProcess> = snap
        .procs
        .values()
        .map(|proc_rec| {
            let cmdline = if proc_rec.args.is_empty() {
                format!("[{}]", proc_rec.comm)
            } else {
                redact_cmdline(&proc_rec.args).join(" ")
            };
            SessionLeftoverProcess {
                pid: proc_rec.pid,
                start_ticks: proc_rec.start_ticks,
                comm: proc_rec.comm.clone(),
                cmdline,
            }
        })
        .collect();
    leftover_procs.sort_by_key(|p| p.pid);

    let live_pids: HashSet<u32> = leftover_procs.iter().map(|p| p.pid).collect();
    let mut leftover_ports = Vec::new();
    if let Ok(listen) = engine::list_listening(&QueryOpts {
        show_secrets: false,
    }) {
        for group in listen.groups {
            for port in group.ports {
                for owner in &port.owners {
                    if live_pids.contains(&owner.pid) {
                        leftover_ports.push(SessionLeftoverPort {
                            protocol: port.protocol.clone(),
                            local: port.local.clone(),
                            port: port.port,
                            pid: owner.pid,
                            comm: owner.comm.clone(),
                            idle_ms: port.idle_ms,
                            idle_status: port.idle_status.clone(),
                            kill_command: format!("whose kill :{} --dry-run", port.port),
                        });
                    }
                }
            }
        }
    }
    leftover_ports.sort_by(|a, b| a.port.cmp(&b.port).then(a.pid.cmp(&b.pid)));
    (leftover_procs, leftover_ports)
}

fn emit_exit_report(report: &SessionReport, json: bool) {
    let mut err = io::stderr();
    if json {
        if let Ok(text) = serde_json::to_string_pretty(report) {
            let _ = writeln!(err, "{text}");
        }
        return;
    }
    let _ = writeln!(
        err,
        "\nwhose session {}  exit {}  procs {}  ports {}  remotes {}",
        report.id,
        report.exit_code.unwrap_or(0),
        report.processes.len(),
        report.ports.len(),
        report.remotes.len()
    );
    if !report.remotes.is_empty() {
        for remote in report.remotes.iter().take(8) {
            let dest = match &remote.host {
                Some(host) => format!("{host}:{}", remote.port),
                None => remote.remote.clone(),
            };
            let tag = if remote.via_proxy {
                " [proxy]"
            } else if remote.bypassed_proxy {
                " [bypassed-proxy]"
            } else {
                ""
            };
            let _ = writeln!(
                err,
                "  remote {} {}  sent {}  recv {}{tag}",
                remote.protocol,
                dest,
                format_bytes(remote.bytes_sent),
                format_bytes(remote.bytes_received)
            );
        }
    }
    if !report.leftover_processes.is_empty() || !report.leftover_ports.is_empty() {
        let _ = writeln!(
            err,
            "  leftovers: {} live process(es), {} held port(s) (not killed automatically)",
            report.leftover_processes.len(),
            report.leftover_ports.len()
        );
        for proc in &report.leftover_processes {
            let _ = writeln!(err, "    pid {} {}  {}", proc.pid, proc.comm, proc.cmdline);
        }
        for port in &report.leftover_ports {
            let idle = if let Some(ms) = port.idle_ms {
                format!("idle {}", format_idle_ms(ms))
            } else if port.idle_status.as_deref() == Some("no_clients") {
                "no clients".to_string()
            } else {
                String::new()
            };
            let _ = writeln!(
                err,
                "    {} {} pid {} {} {} -> {}",
                port.protocol, port.local, port.pid, port.comm, idle, port.kill_command
            );
        }
    }
    let _ = writeln!(err, "  inspect: whose session {}", report.id);
}
