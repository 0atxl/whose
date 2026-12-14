use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{current_identity, free_checked, skipped};
use crate::engine::{self, ListenerId};
use crate::error::Result;
use crate::model::{
    format_idle_ms, Ancestor, FreeReport, Identity, KillOpts, PortSpec, ProjectGroup, QueryOpts,
    SweepCandidate, SweepOpts, SweepReport,
};
use crate::session;

/// Known live interactive launchers (shells, terminals, multiplexers, IDEs, coding agents).
/// A listener whose ancestor chain still contains one of these is NOT considered orphaned.
const LIVE_LAUNCHERS: &[&str] = &[
    // Shells
    "bash",
    "zsh",
    "fish",
    "sh",
    "dash",
    "ash",
    "ksh",
    "tcsh",
    "csh",
    "nu",
    "nushell",
    "elvish",
    "pwsh",
    // Multiplexers & remote shells
    "tmux",
    "tmux: server",
    "screen",
    "zellij",
    "dtach",
    "abduco",
    "mosh-server",
    "sshd",
    // Terminals
    "alacritty",
    "kitty",
    "foot",
    "ghostty",
    "wezterm-gui",
    "wezterm",
    "gnome-terminal-",
    "konsole",
    "xterm",
    "urxvt",
    "st",
    "tilix",
    "terminator",
    "rio",
    "warp-terminal",
    // Editors, IDEs & coding agents
    "code",
    "cursor",
    "cursor-agent",
    "antigravity",
    "language_server",
    "claude",
    "codex",
    "aider",
    "windsurf",
    "zed",
    "nvim",
    "vim",
    "emacs",
    "hx",
    "helix",
];

pub fn sweep_leftovers(opts: &SweepOpts) -> Result<SweepReport> {
    let listen = engine::list_listening(&QueryOpts {
        show_secrets: opts.show_secrets,
    })?;
    sweep_listeners(opts, listen.groups)
}

pub(crate) fn sweep_listeners(opts: &SweepOpts, groups: Vec<ProjectGroup>) -> Result<SweepReport> {
    let me = current_identity();
    let mut bindings = HashMap::new();
    for port in groups.iter().flat_map(|g| &g.ports) {
        *bindings.entry(port.port).or_insert(0) += port.owners.len().max(1);
    }

    // Tier 1 lookup: (pid, start_ticks) -> session_id from ended `whose run` sessions.
    let mut ended_session_procs: HashMap<(u32, u64), String> = HashMap::new();
    for sess in session::list_ended_sessions()? {
        for proc_rec in sess.leftover_processes {
            ended_session_procs
                .entry((proc_rec.pid, proc_rec.start_ticks))
                .or_insert_with(|| sess.id.clone());
        }
        for proc_rec in sess.processes {
            ended_session_procs
                .entry((proc_rec.pid, proc_rec.start_ticks))
                .or_insert_with(|| sess.id.clone());
        }
    }
    let min_ms = opts.idle_min.as_millis() as u64;
    let idle_threshold = humantime::format_duration(opts.idle_min).to_string();

    let mut seen: BTreeSet<(u16, u32)> = BTreeSet::new();
    let mut candidates: Vec<SweepCandidate> = Vec::new();

    for group in groups {
        for port in group.ports {
            for owner in &port.owners {
                if owner.uid != me.uid {
                    continue;
                }
                if is_self_or_protected(owner.pid, &me) {
                    continue;
                }
                if !seen.insert((port.port, owner.pid)) {
                    continue;
                }
                let live_ticks = owner.start_ticks;
                let session_match = if live_ticks != 0 {
                    ended_session_procs.get(&(owner.pid, live_ticks)).cloned()
                } else {
                    None
                };

                if let Some(session_id) = session_match {
                    candidates.push(SweepCandidate {
                        start_ticks: live_ticks,
                        inode: port.inode,
                        shared: bindings[&port.port] != 1,
                        tier: "session".to_string(),
                        reason: format!("descendant of ended session {session_id}"),
                        session_id: Some(session_id),
                        protocol: port.protocol.clone(),
                        local: port.local.clone(),
                        port: port.port,
                        pid: owner.pid,
                        comm: owner.comm.clone(),
                        cmdline: owner.cmdline.clone(),
                        idle_ms: port.idle_ms,
                        idle_status: port.idle_status.clone(),
                        uptime_secs: owner.uptime_secs,
                        kill_command: format!("whose kill :{} --dry-run", port.port),
                        result: None,
                    });
                    continue;
                }

                // Tier 2: orphaned non-supervised user listener exceeding idle threshold.
                let supervised_blocking =
                    owner.supervisor.as_ref().is_some_and(|sup| sup.blocks_kill);
                if supervised_blocking {
                    continue;
                }
                if has_live_launcher(&owner.ancestry, owner.pid) {
                    continue;
                }
                let idle_reason = if let Some(ms) = port.idle_ms {
                    if ms >= min_ms {
                        Some(format!("orphaned listener, idle {}", format_idle_ms(ms)))
                    } else {
                        None
                    }
                } else if port.idle_status.as_deref() == Some("no_clients")
                    && owner.uptime_secs.saturating_mul(1000) >= min_ms
                {
                    Some(format!(
                        "orphaned listener, no clients (up {})",
                        owner.uptime
                    ))
                } else {
                    None
                };

                if let Some(reason) = idle_reason {
                    candidates.push(SweepCandidate {
                        start_ticks: live_ticks,
                        inode: port.inode,
                        shared: bindings[&port.port] != 1,
                        tier: "orphaned_idle".to_string(),
                        reason,
                        session_id: None,
                        protocol: port.protocol.clone(),
                        local: port.local.clone(),
                        port: port.port,
                        pid: owner.pid,
                        comm: owner.comm.clone(),
                        cmdline: owner.cmdline.clone(),
                        idle_ms: port.idle_ms,
                        idle_status: port.idle_status.clone(),
                        uptime_secs: owner.uptime_secs,
                        kill_command: format!("whose kill :{} --dry-run", port.port),
                        result: None,
                    });
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        let tier_rank = |t: &str| if t == "session" { 0u8 } else { 1u8 };
        tier_rank(&a.tier)
            .cmp(&tier_rank(&b.tier))
            .then(a.port.cmp(&b.port))
            .then(a.pid.cmp(&b.pid))
    });

    let mut freed_ports = Vec::new();
    let mut skipped_ports = Vec::new();

    if opts.apply && !candidates.is_empty() {
        let mut results_by_port: BTreeMap<u16, FreeReport> = BTreeMap::new();
        for candidate in &candidates {
            let port = candidate.port;
            if results_by_port.contains_key(&port) {
                continue;
            }
            let listener = ListenerId {
                port,
                protocol: candidate.protocol.clone(),
                local: candidate.local.clone(),
                inode: candidate.inode,
                pid: candidate.pid,
                start_ticks: candidate.start_ticks,
            };
            let report = if candidate.shared {
                skipped(port, "multiple listeners or owners share this port")
            } else {
                free_checked(
                    PortSpec::single(port),
                    KillOpts {
                        yes: opts.yes,
                        force: opts.force,
                        grace_ms: opts.grace_ms,
                        interactive: opts.interactive,
                        dry_run: false,
                        require_yes: false,
                        tree: true,
                        show_secrets: opts.show_secrets,
                    },
                    Some(&listener),
                    None,
                )?
            };
            if report.freed && report.executed {
                freed_ports.push(port);
            } else {
                skipped_ports.push(port);
            }
            results_by_port.insert(port, report);
        }
        for candidate in &mut candidates {
            candidate.result = results_by_port.get(&candidate.port).cloned();
        }
    }

    let message = if candidates.is_empty() {
        format!("no leftover listeners found (idle threshold {idle_threshold})")
    } else if !opts.apply {
        format!(
            "dry-run: {} candidate(s), {} shared. Use --apply to attempt eligible listeners",
            candidates.len(),
            candidates.iter().filter(|c| c.shared).count()
        )
    } else if skipped_ports.is_empty() {
        format!(
            "swept {} port(s): {}",
            freed_ports.len(),
            format_port_list(&freed_ports)
        )
    } else {
        format!(
            "swept {} port(s), skipped {} ({})",
            freed_ports.len(),
            skipped_ports.len(),
            format_port_list(&skipped_ports)
        )
    };

    Ok(SweepReport {
        applied: opts.apply,
        idle_threshold,
        candidates,
        freed_ports,
        skipped_ports,
        message,
    })
}

fn is_self_or_protected(pid: u32, me: &Identity) -> bool {
    pid <= 1 || pid == me.pid || me.ancestors.contains(&pid) || (me.sid != 0 && pid == me.sid)
}

pub(crate) fn has_live_launcher(ancestry: &[Ancestor], self_pid: u32) -> bool {
    ancestry
        .iter()
        .filter(|anc| anc.pid != self_pid)
        .any(|anc| is_launcher_comm(&anc.comm))
}

fn is_launcher_comm(comm: &str) -> bool {
    let lower = comm.trim().to_ascii_lowercase();
    LIVE_LAUNCHERS.iter().any(|name| lower == *name)
}

fn format_port_list(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| format!(":{p}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anc(pid: u32, comm: &str) -> Ancestor {
        Ancestor {
            pid,
            comm: comm.to_string(),
        }
    }

    #[test]
    fn detects_orphaned_vs_attached_ancestry() {
        // Reparented to PID 1 / user systemd: no live launcher.
        let orphaned = vec![anc(1, "systemd"), anc(1000, "systemd"), anc(4242, "node")];
        assert!(!has_live_launcher(&orphaned, 4242));

        // Detached wrapper reparented to user systemd: still orphaned.
        let orphaned_wrapper = vec![
            anc(1, "systemd"),
            anc(1000, "systemd"),
            anc(4000, "npm"),
            anc(4242, "node"),
        ];
        assert!(!has_live_launcher(&orphaned_wrapper, 4242));

        // Running inside an interactive shell or terminal: attached.
        let in_shell = vec![
            anc(1, "systemd"),
            anc(2000, "ghostty"),
            anc(2010, "zsh"),
            anc(4242, "node"),
        ];
        assert!(has_live_launcher(&in_shell, 4242));

        // Running inside tmux or a coding agent: attached.
        let in_tmux = vec![
            anc(1, "systemd"),
            anc(3000, "tmux: server"),
            anc(4242, "node"),
        ];
        assert!(has_live_launcher(&in_tmux, 4242));
        let in_agent = vec![anc(1, "systemd"), anc(3100, "claude"), anc(4242, "python3")];
        assert!(has_live_launcher(&in_agent, 4242));
    }
}
