use std::collections::HashMap;

use crate::model::{
    format_bytes, format_idle_ms, FlowReport, PortBrief, ProcessNode, ProjectNode, SessionListEntry,
};

use super::history::{flow_key, port_key};
use super::{App, ListenerId, Tab};

pub struct Row {
    pub key: String,
    pub group: String,
    pub cells: [String; 6],
    pub warning: bool,
    pub fields: Vec<(&'static str, String)>,
    pub listener: Option<ListenerId>,
    pub folded: bool,
}

pub(super) struct Worktree<'a> {
    pub id: &'a str,
    pub name: String,
    pub git: Option<(&'a str, &'a str)>,
    pub count: usize,
}

fn place(g: &ProjectNode) -> String {
    match (&g.repo, &g.branch) {
        (Some(repo), Some(branch)) => format!("{repo}/{branch}"),
        _ if g.label == "(no project)" => "No worktree".into(),
        _ if g.label.starts_with("unknown ") => format!(
            "Unknown · {}",
            g.label.split_whitespace().last().unwrap_or("")
        ),
        _ => g.label.clone(),
    }
}

fn count(g: &ProjectNode, tab: Tab) -> usize {
    g.processes
        .iter()
        .map(|p| match tab {
            Tab::Ports => p.listens.len(),
            Tab::Outbound => p.outbound.len(),
            Tab::Sessions => 0,
        })
        .sum()
}

pub(super) fn total(app: &App, tab: Tab) -> usize {
    if tab == Tab::Sessions {
        app.sessions.len()
    } else {
        app.data.projects.iter().map(|g| count(g, tab)).sum()
    }
}

pub(super) fn worktrees(app: &App) -> Vec<Worktree<'_>> {
    app.data
        .projects
        .iter()
        .filter_map(|g| {
            let n = count(g, app.tab);
            (n > 0).then(|| Worktree {
                id: &g.label,
                name: place(g),
                git: g.repo.as_deref().zip(g.branch.as_deref()),
                count: n,
            })
        })
        .collect()
}

fn process(p: &ProcessNode, uid: u32) -> (String, String) {
    if p.pid == 0 {
        return (format!("uid {uid}"), "—".into());
    }
    (
        p.display_name.as_ref().unwrap_or(&p.comm).clone(),
        p.pid.to_string(),
    )
}

fn ownership(p: &ProcessNode, g: &ProjectNode, fields: &mut Vec<(&'static str, String)>) {
    if p.pid == 0 {
        return;
    }
    let launcher = p
        .launcher
        .as_ref()
        .map(|name| format!(" via {name}"))
        .unwrap_or_default();
    fields.push(("Process", format!("{} · PID {}{launcher}", p.comm, p.pid)));
    fields.push((
        "Resources",
        format!("up {} · rss {}", p.uptime, format_bytes(p.rss_bytes)),
    ));
    fields.push(("Command", p.cmdline.clone()));
    fields.push(("Worktree", g.label.clone()));
    if let Some(cwd) = &p.cwd {
        fields.push(("Directory", cwd.clone()));
    }
    if !p.ancestry.is_empty() {
        fields.push(("Ancestry", p.ancestry.join(" → ")));
    }
    if let Some(s) = &p.supervisor {
        fields.push(("Supervisor", s.clone()));
    }
    if let Some(stop) = &p.stop {
        fields.push(("Stop", stop.clone()));
    }
    if !p.env.is_empty() {
        fields.push((
            "Environment",
            p.env
                .iter()
                .map(|e| format!("{}={}", e.key, e.value))
                .collect::<Vec<_>>()
                .join("  "),
        ));
    }
}

fn activity(l: &PortBrief, p: &ProcessNode) -> String {
    if l.protocol == "udp" {
        return "UDP".into();
    }
    if l.idle_status.as_deref() == Some("no_clients") {
        return if p.uptime.is_empty() {
            "no clients".into()
        } else {
            format!("no clients (up {})", p.uptime)
        };
    }
    if let Some(ms) = l.idle_ms.filter(|ms| *ms >= 60_000) {
        return format!("idle {}", format_idle_ms(ms));
    }
    match l.active_clients {
        Some(1) => "● 1 client".into(),
        Some(n) => format!("● {n} clients"),
        None => l
            .idle_ms
            .map(|ms| format!("idle {}", format_idle_ms(ms)))
            .unwrap_or_else(|| "—".into()),
    }
}

fn listener(g: &ProjectNode, p: &ProcessNode, l: &PortBrief, shared: bool) -> Row {
    let (owner, pid) = process(p, l.uid);
    let binding = if l.protocol == "udp" {
        format!(":{} udp", l.port)
    } else {
        format!(":{}", l.port)
    };
    let mut summary = format!("{} {} · {}", l.protocol.to_uppercase(), l.local, l.state);
    if shared {
        summary.insert_str(0, "Shared port · ");
    }
    if p.pid == 0 {
        summary.insert_str(0, &format!("{} · ", l.owner_status));
    }
    if l.warning.is_some() {
        summary.push_str(" · Non-loopback");
    }
    let mut fields = vec![("Binding", summary)];
    ownership(p, g, &mut fields);
    if let Some(w) = &l.warning {
        fields.push(("Exposure", w.clone()));
    }
    if let Some(n) = l.active_clients {
        let idle = l
            .idle_ms
            .map(|ms| format!(" · idle {}", format_idle_ms(ms)))
            .unwrap_or_default();
        fields.push(("Clients", format!("{n}{idle}")));
    }
    Row {
        key: port_key(p, l),
        group: g.label.clone(),
        cells: [
            binding,
            owner,
            pid,
            place(g),
            activity(l, p),
            p.launcher.clone().unwrap_or_else(|| "—".into()),
        ],
        warning: shared || l.warning.is_some(),
        fields,
        folded: false,
        listener: (p.pid > 0 && !shared && p.start_ticks != 0 && l.inode != 0).then(|| {
            ListenerId {
                port: l.port,
                protocol: l.protocol.clone(),
                local: l.local.clone(),
                inode: l.inode,
                pid: p.pid,
                start_ticks: p.start_ticks,
            }
        }),
    }
}

fn outbound(g: &ProjectNode, p: &ProcessNode, f: &FlowReport) -> Row {
    let (owner, pid) = process(p, f.uid);
    let mut fields = vec![(
        "Connection",
        format!(
            "{} {} → {} · {}",
            f.protocol.to_uppercase(),
            f.local,
            f.remote,
            f.state
        ),
    )];
    if p.pid == 0 {
        fields.push(("Owner", format!("Unknown · uid {}", f.uid)));
    }
    let stats = [
        f.bytes_received
            .map(|n| format!("recv {}", format_bytes(n))),
        f.bytes_sent.map(|n| format!("sent {}", format_bytes(n))),
        f.idle_ms.map(|n| format!("idle {}", format_idle_ms(n))),
        f.total_retrans.map(|n| format!("retrans {n}")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");
    if !stats.is_empty() {
        fields.push(("TCP", stats));
    }
    ownership(p, g, &mut fields);
    Row {
        key: flow_key(p, f),
        group: g.label.clone(),
        cells: [
            f.remote.clone(),
            owner,
            pid,
            place(g),
            f.state.clone(),
            f.rtt_ms
                .map(|n| format!("{n:.1} ms"))
                .unwrap_or_else(|| "—".into()),
        ],
        warning: f.state == "CLOSE_WAIT",
        fields,
        listener: None,
        folded: false,
    }
}

fn session(s: &SessionListEntry) -> Row {
    let status = if s.ended_at.is_none() {
        "running".into()
    } else if s.leftover_port_count > 0 {
        format!("{} left", s.leftover_port_count)
    } else {
        s.exit_code
            .map(|n| format!("exit {n}"))
            .unwrap_or_else(|| "ended".into())
    };
    let command = s.command.join(" ");
    let started = s
        .started_at
        .chars()
        .take(16)
        .collect::<String>()
        .replace('T', " ");
    Row {
        key: format!("session/{}", s.id),
        group: String::new(),
        cells: [
            command.clone(),
            started,
            s.process_count.to_string(),
            s.port_count.to_string(),
            s.remote_count.to_string(),
            status,
        ],
        warning: s.leftover_port_count > 0 || s.exit_code.is_some_and(|n| n != 0),
        fields: vec![
            ("Session", s.id.clone()),
            ("Command", command),
            ("Started", s.started_at.clone()),
            (
                "Ended",
                s.ended_at.clone().unwrap_or_else(|| "Running".into()),
            ),
            (
                "Exit code",
                s.exit_code
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "—".into()),
            ),
            (
                "At exit",
                format!("{} leftover ports", s.leftover_port_count),
            ),
            (
                "Proxy",
                if s.proxy_enabled { "Enabled" } else { "Off" }.into(),
            ),
        ],
        listener: None,
        folded: false,
    }
}

// A bare query remains a substring search. Qualified filters can be combined.
pub fn matches(row: &Row, query: &str, tab: Tab) -> bool {
    let has = |s: &str, value: &str| s.to_lowercase().contains(value);
    let c = &row.cells;
    query.split_whitespace().all(|term| {
        if tab == Tab::Ports && term.starts_with(':') && term[1..].parse::<u16>().is_ok() {
            return c[0].split_whitespace().next() == Some(term);
        }
        if let Some((field, value)) = term.split_once(':') {
            match (tab, field) {
                (Tab::Sessions, "status") => return has(&c[5], value),
                (Tab::Sessions, _) => {}
                (Tab::Ports, "port") => {
                    return c[0]
                        .split_whitespace()
                        .next()
                        .is_some_and(|n| n.trim_start_matches(':') == value)
                }
                (Tab::Ports, "launcher") => return has(&c[5], value),
                (Tab::Outbound, "state") => return has(&c[4], value),
                (_, "pid") => return c[2] == value,
                (_, "repo") => return has(&c[3], value),
                (_, "proc") => return has(&c[1], value),
                _ => {}
            }
        }
        c.iter().any(|s| has(s, term)) || row.fields.iter().any(|(_, s)| has(s, term))
    })
}

pub(super) fn rows_of(app: &App) -> Vec<Row> {
    build_rows(
        &app.data,
        &app.sessions,
        app.tab,
        &app.filter,
        app.scope.as_deref(),
        &app.collapsed,
    )
}

/// Unfiltered dashboard rows, including shared binding checks across all worktrees.
pub fn dashboard_rows(
    data: &crate::model::Topology,
    sessions: &[SessionListEntry],
    tab: Tab,
) -> Vec<Row> {
    build_rows(data, sessions, tab, "", None, &Default::default())
}

fn build_rows(
    data: &crate::model::Topology,
    sessions: &[SessionListEntry],
    tab: Tab,
    filter: &str,
    scope: Option<&str>,
    collapsed: &std::collections::HashSet<String>,
) -> Vec<Row> {
    let needle = filter.trim().to_lowercase();
    if tab == Tab::Sessions {
        return sessions
            .iter()
            .map(session)
            .filter(|r| matches(r, &needle, tab))
            .collect();
    }
    // Count before filtering, scoping or folding can hide another owner.
    let mut bindings = HashMap::new();
    if tab == Tab::Ports {
        for l in data
            .projects
            .iter()
            .flat_map(|g| &g.processes)
            .flat_map(|p| &p.listens)
        {
            *bindings.entry(l.port).or_insert(0) += 1;
        }
    }
    let mut rows = Vec::new();
    for g in &data.projects {
        if scope.is_some_and(|s| s != g.label) {
            continue;
        }
        if needle.is_empty() && collapsed.contains(&g.label) {
            let n = count(g, tab);
            if n > 0 {
                rows.push(Row {
                    key: format!("fold/{}", g.label),
                    group: g.label.clone(),
                    cells: [
                        format!("+{n}"),
                        place(g),
                        String::new(),
                        String::new(),
                        "folded".into(),
                        String::new(),
                    ],
                    warning: false,
                    fields: vec![("Worktree", format!("Space to expand · {}", g.label))],
                    listener: None,
                    folded: true,
                });
            }
            continue;
        }
        for p in &g.processes {
            if tab == Tab::Outbound {
                rows.extend(p.outbound.iter().map(|f| outbound(g, p, f)));
            } else {
                rows.extend(
                    p.listens
                        .iter()
                        .map(|l| listener(g, p, l, bindings[&l.port] > 1)),
                );
            }
        }
    }
    if !needle.is_empty() {
        rows.retain(|r| matches(r, &needle, tab));
    }
    rows
}
