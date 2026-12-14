use owo_colors::OwoColorize;

use crate::model::{
    format_bytes, format_idle_ms, FlowReport, FreeReport, InspectReport, ListenReport,
    OutboundReport, OwnerReport, PortReport, SessionListReport, SessionReport, SweepReport,
};

enum Tone {
    Port,
    Ok,
    Warn,
    Bad,
    Dim,
}

fn paint(color: bool, text: &str, tone: Tone) -> String {
    if !color {
        return text.to_string();
    }
    match tone {
        Tone::Port => text.cyan().bold().to_string(),
        Tone::Ok => text.green().to_string(),
        Tone::Warn => text.yellow().to_string(),
        Tone::Bad => text.red().to_string(),
        Tone::Dim => text.dimmed().to_string(),
    }
}

pub fn inspect(report: &InspectReport, color: bool) -> String {
    if report.ports.is_empty() {
        return "no socket matched".to_string();
    }
    let mut lines = Vec::new();
    if report.socket_source != "sock_diag" {
        lines.push(paint(
            color,
            &format!("socket source: {}", report.socket_source),
            Tone::Warn,
        ));
    }
    for port in &report.ports {
        lines.push(port_block(port, color));
    }
    lines.join("\n")
}

pub fn list(report: &ListenReport, color: bool) -> String {
    if report.groups.is_empty() {
        return "no listening tcp or udp sockets".to_string();
    }
    let mut lines = Vec::new();
    if report.socket_source != "sock_diag" {
        lines.push(paint(
            color,
            &format!("socket source: {}", report.socket_source),
            Tone::Warn,
        ));
    }
    for group in &report.groups {
        lines.push(paint(color, &group.project, Tone::Port));
        for port in &group.ports {
            lines.push(format!("  {}", port_line(port, color)));
        }
    }
    lines.join("\n")
}

pub fn outbound(report: &OutboundReport, color: bool) -> String {
    let mut lines = Vec::new();
    if report.socket_source != "sock_diag" {
        lines.push(paint(
            color,
            &format!("socket source: {}", report.socket_source),
            Tone::Warn,
        ));
    }
    if report.groups.is_empty() {
        lines.push("no outbound sockets".to_string());
    }
    for group in &report.groups {
        let title = match group.pid {
            Some(pid) => format!("{pid} {}", group.cmdline),
            None => group.cmdline.clone(),
        };
        let place = match (&group.repo, &group.branch) {
            (Some(repo), Some(branch)) => format!("  {repo} ({branch})"),
            _ => String::new(),
        };
        lines.push(format!("{}{}", paint(color, &title, Tone::Port), place));
        for flow in &group.sockets {
            lines.push(format!("  {}", flow_line(flow, color)));
        }
    }
    for warning in &report.warnings {
        lines.push(paint(color, warning, Tone::Warn));
    }
    lines.join("\n")
}

pub fn free(report: &FreeReport, color: bool) -> String {
    let tone = if report.freed {
        Tone::Ok
    } else if report.dry_run && !report.pids.is_empty() {
        Tone::Port
    } else {
        Tone::Bad
    };
    let mut lines = vec![paint(color, &report.message, tone)];
    for action in &report.actions {
        let who = match action.pid {
            Some(pid) => format!(
                "pid {pid} pgid {:?} {}",
                action.pgid.unwrap_or(0),
                action.cmdline
            ),
            None => action.cmdline.clone(),
        };
        lines.push(format!(
            "  {}  {who}  {}",
            action.result,
            paint(color, &action.detail, Tone::Dim)
        ));
    }
    lines.join("\n")
}

fn port_block(port: &PortReport, color: bool) -> String {
    let mut lines = vec![port_line(port, color)];
    if let Some(warning) = &port.warning {
        lines.push(format!("  {}", paint(color, warning, Tone::Warn)));
    }
    for owner in &port.owners {
        lines.extend(owner_lines(owner, color));
    }
    if let Some(activity) = listener_activity_line(port) {
        lines.push(format!("  {}", paint(color, &activity, Tone::Dim)));
    }
    if let Some(tcp) = &port.tcp {
        let sent = tcp
            .bytes_sent
            .map(|n| format!("  sent {}", format_bytes(n)))
            .unwrap_or_default();
        lines.push(format!(
            "  tcp   rtt {:.2} ms  retrans {}  acked {}  recv {}{sent}",
            tcp.rtt_ms,
            tcp.total_retrans,
            format_bytes(tcp.bytes_acked),
            format_bytes(tcp.bytes_received)
        ));
    }
    lines.join("\n")
}

fn port_line(port: &PortReport, color: bool) -> String {
    let head = format!(
        "{}  {:3} {:6}",
        paint(color, &format!("{:15}", port.local), Tone::Port),
        port.protocol,
        port.state,
    );
    let owner = if let Some(owner) = port.owners.first() {
        let name = owner.display_name.as_deref().unwrap_or(&owner.comm);
        let launcher = owner
            .launcher
            .as_ref()
            .map(|s| format!(" via {s}"))
            .unwrap_or_default();
        let extra = match port.owners.len() {
            1 => String::new(),
            n => format!(" +{} more", n - 1),
        };
        format!("{name}  pid {}{launcher}{extra}", owner.pid)
    } else {
        paint(
            color,
            &format!("uid {}  {}", port.uid, port.owner_status),
            Tone::Warn,
        )
    };
    let idle = idle_badge(port)
        .map(|tag| format!("  {}", paint(color, &tag, Tone::Dim)))
        .unwrap_or_default();
    format!("{head}  {owner}  {}{idle}", port.exposure)
}

fn idle_badge(port: &PortReport) -> Option<String> {
    if let Some(ms) = port.idle_ms {
        return Some(format!("idle {}", format_idle_ms(ms)));
    }
    if port.idle_status.as_deref() == Some("no_clients") {
        if let Some(owner) = port.owners.first() {
            return Some(format!("no clients (up {})", owner.uptime));
        }
        return Some("no clients".to_string());
    }
    None
}

fn listener_activity_line(port: &PortReport) -> Option<String> {
    let clients = port.active_clients?;
    if clients == 0 {
        return None;
    }
    let mut parts = vec![format!("clients {clients}")];
    if let Some(sent) = port.bytes_sent {
        parts.push(format!("sent {}", format_bytes(sent)));
    }
    if let Some(recv) = port.bytes_received {
        parts.push(format!("recv {}", format_bytes(recv)));
    }
    Some(format!("flow  {}", parts.join("  ")))
}

fn owner_lines(owner: &OwnerReport, color: bool) -> Vec<String> {
    let chain = owner
        .ancestry
        .iter()
        .map(|item| item.comm.as_str())
        .collect::<Vec<_>>()
        .join(" → ");
    let mut lines = vec![format!(
        "  owner {}  {}  up {}  rss {}",
        owner.pid,
        owner.cmdline,
        owner.uptime,
        format_bytes(owner.rss_bytes)
    )];
    if !chain.is_empty() {
        lines.push(format!("  chain {chain}"));
    }
    if let Some(cwd) = &owner.cwd {
        lines.push(format!("  cwd   {cwd}"));
    }
    if let Some(git) = &owner.git {
        lines.push(format!(
            "  git   {} @ {} ({})",
            git.repo_name, git.worktree, git.branch
        ));
    }
    if let Some(supervisor) = &owner.supervisor {
        let tone = if supervisor.blocks_kill {
            Tone::Warn
        } else {
            Tone::Dim
        };
        lines.push(format!(
            "  svc   {}",
            paint(
                color,
                &format!(
                    "{} {} — {}",
                    supervisor.kind, supervisor.name, supervisor.stop
                ),
                tone
            )
        ));
    }
    if !owner.env.is_empty() {
        let env = owner
            .env
            .iter()
            .map(|item| format!("{}={}", item.key, item.value))
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(format!("  env   {env}"));
    }
    lines
}

fn flow_line(flow: &FlowReport, color: bool) -> String {
    let stats = match (
        flow.rtt_ms,
        flow.total_retrans,
        flow.bytes_acked,
        flow.bytes_received,
    ) {
        (Some(rtt), Some(retrans), Some(acked), Some(recv)) => {
            let sent = flow
                .bytes_sent
                .map(|n| format!("  sent {}", format_bytes(n)))
                .unwrap_or_default();
            let idle = flow
                .idle_ms
                .map(|ms| format!("  idle {}", format_idle_ms(ms)))
                .unwrap_or_default();
            format!(
                "rtt {rtt:.2} ms  retrans {retrans}  acked {}  recv {}{sent}{idle}",
                format_bytes(acked),
                format_bytes(recv)
            )
        }
        _ => "tcp_info unavailable".to_string(),
    };
    let state_tone = if flow.state == "CLOSE_WAIT" {
        Tone::Warn
    } else {
        Tone::Dim
    };
    format!(
        "{} {} {} -> {}  {}",
        flow.protocol,
        paint(color, &flow.state, state_tone),
        flow.local,
        flow.remote,
        stats
    )
}

pub fn session_list(report: &SessionListReport, color: bool) -> String {
    if report.sessions.is_empty() {
        return format!("no sessions recorded in {}", report.state_dir);
    }
    let mut lines = Vec::new();
    for entry in &report.sessions {
        let exit = entry
            .exit_code
            .map(|c| format!("exit {c}"))
            .unwrap_or_else(|| "running".to_string());
        let proxy = if entry.proxy_enabled { " [proxy]" } else { "" };
        let leftovers = if entry.leftover_port_count > 0 {
            format!(
                "  {}",
                paint(
                    color,
                    &format!("{} leftover port(s)", entry.leftover_port_count),
                    Tone::Warn
                )
            )
        } else {
            String::new()
        };
        lines.push(format!(
            "{}  {}  procs {}  ports {}  remotes {}{proxy}{leftovers}  {}",
            paint(color, &entry.id, Tone::Port),
            exit,
            entry.process_count,
            entry.port_count,
            entry.remote_count,
            entry.command.join(" ")
        ));
    }
    lines.join("\n")
}

pub fn session(report: &SessionReport, color: bool) -> String {
    let mut lines = Vec::new();
    let exit = report
        .exit_code
        .map(|c| format!("exit {c}"))
        .unwrap_or_else(|| "running".to_string());
    let proxy = if report.proxy_enabled {
        "  proxy on"
    } else {
        ""
    };
    lines.push(format!(
        "{}  {}  {}{proxy}",
        paint(color, &report.id, Tone::Port),
        exit,
        report.command.join(" ")
    ));
    if let Some(cwd) = &report.cwd {
        lines.push(format!("  cwd     {cwd}"));
    }
    lines.push(format!(
        "  started {}  ended {}",
        report.started_at,
        report.ended_at.as_deref().unwrap_or("running")
    ));
    if !report.processes.is_empty() {
        lines.push(format!("  processes ({})", report.processes.len()));
        for proc in &report.processes {
            lines.push(format!(
                "    pid {} (ppid {}) {}  {}",
                proc.pid, proc.ppid, proc.comm, proc.cmdline
            ));
        }
    }
    if !report.ports.is_empty() {
        lines.push(format!("  ports ({})", report.ports.len()));
        for port in &report.ports {
            lines.push(format!(
                "    {} {}  pid {} {}  ({} .. {})",
                port.protocol, port.local, port.pid, port.comm, port.first_seen, port.last_seen
            ));
        }
    }
    if !report.remotes.is_empty() {
        lines.push(format!("  remotes ({})", report.remotes.len()));
        for remote in &report.remotes {
            let dest = match &remote.host {
                Some(host) => format!("{host}:{} ({})", remote.port, remote.remote),
                None => remote.remote.clone(),
            };
            let tag = if remote.via_proxy {
                " [proxy]"
            } else if remote.bypassed_proxy {
                " [bypassed-proxy]"
            } else {
                ""
            };
            let who = match (remote.pid, remote.comm.as_deref()) {
                (Some(pid), Some(comm)) => format!("  pid {pid} {comm}"),
                _ => String::new(),
            };
            lines.push(format!(
                "    {} {}  sent {}  recv {}{tag}{who}",
                remote.protocol,
                dest,
                format_bytes(remote.bytes_sent),
                format_bytes(remote.bytes_received)
            ));
        }
    }
    if !report.leftover_processes.is_empty() || !report.leftover_ports.is_empty() {
        lines.push(paint(
            color,
            &format!(
                "  leftovers: {} process(es), {} port(s)",
                report.leftover_processes.len(),
                report.leftover_ports.len()
            ),
            Tone::Warn,
        ));
        for proc in &report.leftover_processes {
            lines.push(format!(
                "    pid {} {}  {}",
                proc.pid, proc.comm, proc.cmdline
            ));
        }
        for port in &report.leftover_ports {
            let idle = if let Some(ms) = port.idle_ms {
                format!("idle {}", format_idle_ms(ms))
            } else if port.idle_status.as_deref() == Some("no_clients") {
                "no clients".to_string()
            } else {
                String::new()
            };
            lines.push(format!(
                "    {} {}  pid {} {}  {}  -> {}",
                port.protocol, port.local, port.pid, port.comm, idle, port.kill_command
            ));
        }
    }
    lines.join("\n")
}

pub fn sweep(report: &SweepReport, color: bool) -> String {
    let tone = if !report.applied {
        Tone::Port
    } else if report.skipped_ports.is_empty() {
        Tone::Ok
    } else {
        Tone::Warn
    };
    let mut lines = vec![paint(color, &report.message, tone)];
    for item in &report.candidates {
        let tier = paint(color, &format!("[{}]", item.tier), Tone::Warn);
        let outcome = match &item.result {
            Some(free) if free.freed && free.executed => {
                format!("  {}", paint(color, "freed", Tone::Ok))
            }
            Some(free) => format!("  {}", paint(color, &free.message, Tone::Bad)),
            None if item.shared => {
                format!("  {}", paint(color, "shared port, will skip", Tone::Warn))
            }
            None => format!("  {}", paint(color, &item.kill_command, Tone::Dim)),
        };
        lines.push(format!(
            "  {tier} {} {}  pid {} {}  {}  ({}){outcome}",
            item.protocol,
            paint(color, &item.local, Tone::Port),
            item.pid,
            item.comm,
            item.cmdline,
            item.reason
        ));
    }
    lines.join("\n")
}
