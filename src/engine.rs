use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::SystemTime;

use crate::context::{
    ancestry, classify, filter_env, find_git, query_systemd_unit, redact_cmdline,
    systemd_service_unit, SupervisorFacts, SystemdUnitState,
};
use crate::error::Result;
use crate::model::{
    exposure_of, exposure_warning, format_addr, format_uptime, is_listener, is_outbound_state,
    is_wildcard_ip, normalize_ip, FlowReport, InspectReport, KillTarget, ListFilter, ListenReport,
    OutboundFilter, OutboundReport, OwnerReport, PortBrief, PortReport, ProcessNode, ProjectGroup,
    ProjectNode, Proto, QueryOpts, SockState, SocketRec, TcpInfoOut, Topology, UnmappedListen,
    UNKNOWN_OWNER,
};
use crate::netlink;
use crate::outbound;
use crate::proc::{self, ProcessRec};

struct World {
    sockets: Vec<SocketRec>,
    procs: HashMap<u32, ProcessRec>,
    uptime_secs: u64,
    ticks: u64,
    page_size: u64,
    boot: SystemTime,
    self_cgroup: String,
    self_unit_state: Option<SystemdUnitState>,
    self_uid: u32,
    source: String,
}

pub struct ListenerSnapshot {
    pub targets: Vec<KillTarget>,
    pub unmapped: Vec<UnmappedListen>,
    pub proc_rows: Vec<(u32, u32, u32)>,
}

fn load(want_details: impl Fn(&SocketRec) -> bool) -> Result<World> {
    let (mut sockets, source) = netlink::list_sockets()?;
    let snap = proc::scan_basic()?;
    for sock in &mut sockets {
        if sock.inode == 0 {
            continue;
        }
        if let Some(pids) = snap.inodes.get(&sock.inode) {
            for pid in pids {
                if !sock.pids.contains(pid) {
                    sock.pids.push(*pid);
                }
            }
        }
    }
    let mut procs = snap.procs;
    let mut need = HashSet::new();
    for sock in &sockets {
        if want_details(sock) {
            need.extend(sock.pids.iter().copied());
        }
    }
    for pid in need {
        if let Some(proc) = procs.get_mut(&pid) {
            proc::fill_details(proc);
        }
    }
    // Only query systemd unit properties if `whose` itself runs inside a `.service`
    // AND at least one detailed process shares that exact unit.
    let self_unit = systemd_service_unit(&snap.self_cgroup);
    let self_unit_state = self_unit.and_then(|(unit, user)| {
        let shared = procs.values().any(|p| {
            p.details && systemd_service_unit(&p.cgroup).is_some_and(|(other, _)| other == unit)
        });
        if shared {
            query_systemd_unit(&unit, user)
        } else {
            None
        }
    });
    Ok(World {
        sockets,
        procs,
        uptime_secs: snap.uptime_secs,
        ticks: snap.ticks,
        page_size: snap.page_size,
        boot: snap.boot,
        self_cgroup: snap.self_cgroup,
        self_unit_state,
        self_uid: nix::unistd::geteuid().as_raw(),
        source,
    })
}

pub fn inspect_ports(spec: crate::model::PortSpec, opts: &QueryOpts) -> Result<InspectReport> {
    let world = load(|sock| spec.contains(sock.local_port))?;
    let listeners: Vec<&SocketRec> = world
        .sockets
        .iter()
        .filter(|sock| spec.contains(sock.local_port) && is_listener(sock))
        .collect();
    let chosen: Vec<&SocketRec> = if listeners.is_empty() {
        world
            .sockets
            .iter()
            .filter(|sock| spec.contains(sock.local_port))
            .collect()
    } else {
        listeners
    };
    let mut ports = chosen
        .into_iter()
        .map(|sock| port_report(&world, sock, opts))
        .collect::<Vec<_>>();
    ports.sort_by(|a, b| a.port.cmp(&b.port).then(a.protocol.cmp(&b.protocol)));
    Ok(InspectReport {
        socket_source: world.source,
        ports,
    })
}

pub fn list_listening(opts: &QueryOpts) -> Result<ListenReport> {
    list_listening_filtered(&ListFilter::default(), opts)
}

pub fn list_listening_filtered(filter: &ListFilter, opts: &QueryOpts) -> Result<ListenReport> {
    let world = load(is_listener)?;
    let mut groups = group_listeners(&world, opts);
    if let Some(min_idle) = filter.idle_min {
        let min_ms = min_idle.as_millis() as u64;
        for group in &mut groups {
            group
                .ports
                .retain(|port| port_matches_idle_filter(port, min_ms));
        }
        groups.retain(|group| !group.ports.is_empty());
    }
    Ok(ListenReport {
        socket_source: world.source,
        groups,
    })
}

fn port_matches_idle_filter(port: &PortReport, min_ms: u64) -> bool {
    if let Some(idle_ms) = port.idle_ms {
        return idle_ms >= min_ms;
    }
    if port.idle_status.as_deref() == Some("no_clients") {
        if let Some(uptime_secs) = port.owners.iter().map(|owner| owner.uptime_secs).max() {
            return uptime_secs.saturating_mul(1000) >= min_ms;
        }
    }
    false
}

pub fn outbound_report(filter: &OutboundFilter, opts: &QueryOpts) -> Result<OutboundReport> {
    let world = load(|sock| is_outbound_state(sock.state) || is_listener(sock))?;
    let owners = owners_for(&world, opts);
    let assembled = outbound::assemble(&world.sockets, &owners, filter, &listen_index(&world));
    Ok(OutboundReport {
        socket_source: world.source,
        groups: assembled.groups,
        warnings: assembled.warnings,
    })
}

pub fn topology(opts: &QueryOpts) -> Result<Topology> {
    let world = load(|sock| is_listener(sock) || is_outbound_state(sock.state))?;
    let owners = owners_for(&world, opts);
    let listens = listen_index(&world);
    let mut projects: BTreeMap<String, ProjectAccum> = BTreeMap::new();
    for sock in &world.sockets {
        if !is_listener(sock) {
            continue;
        }
        push_listen(&world, &mut projects, &owners, sock);
    }
    for sock in &world.sockets {
        if !is_outbound_state(sock.state) || outbound::is_inbound(sock, &listens) {
            continue;
        }
        push_outbound(&mut projects, &owners, sock);
    }
    let assembled = outbound::assemble(
        &world.sockets,
        &owners,
        &OutboundFilter::default(),
        &listens,
    );
    let mut project_nodes = Vec::new();
    for (_label, acc) in projects {
        let mut processes: Vec<_> = acc.processes.into_values().collect();
        processes.sort_by_key(|proc| proc.pid);
        project_nodes.push(ProjectNode {
            label: acc.label,
            repo: acc.repo,
            worktree: acc.worktree,
            branch: acc.branch,
            processes,
        });
    }
    Ok(Topology {
        socket_source: world.source,
        projects: project_nodes,
        warnings: assembled.warnings,
    })
}

pub fn listener_targets(
    spec: crate::model::PortSpec,
    show_secrets: bool,
) -> Result<ListenerSnapshot> {
    let world = load(|sock| spec.contains(sock.local_port) && is_listener(sock))?;
    let mut targets: BTreeMap<u32, KillTarget> = BTreeMap::new();
    let mut unmapped = Vec::new();
    for sock in &world.sockets {
        if !(spec.contains(sock.local_port) && is_listener(sock)) {
            continue;
        }
        if sock.pids.is_empty() {
            unmapped.push(UnmappedListen {
                port: sock.local_port,
                protocol: sock.protocol,
                uid: sock.uid,
                local: format_addr(sock.local_addr, sock.local_port),
            });
            continue;
        }
        for pid in &sock.pids {
            let Some(proc) = world.procs.get(pid) else {
                unmapped.push(UnmappedListen {
                    port: sock.local_port,
                    protocol: sock.protocol,
                    uid: sock.uid,
                    local: format_addr(sock.local_addr, sock.local_port),
                });
                continue;
            };
            let target = targets
                .entry(*pid)
                .or_insert_with(|| kill_target(&world, proc, show_secrets));
            if !target.ports.contains(&sock.local_port) {
                target.ports.push(sock.local_port);
            }
        }
    }
    for target in targets.values_mut() {
        target.ports.sort_unstable();
    }
    let proc_rows = world
        .procs
        .values()
        .map(|proc| (proc.pid, proc.ppid, proc.pgid))
        .collect();
    Ok(ListenerSnapshot {
        targets: targets.into_values().collect(),
        unmapped,
        proc_rows,
    })
}

pub fn listening_ports(ports: &[u16]) -> Result<HashSet<u16>> {
    if ports.is_empty() {
        return Ok(HashSet::new());
    }
    let (sockets, _) = netlink::list_sockets()?;
    let wanted: HashSet<u16> = ports.iter().copied().collect();
    Ok(sockets
        .iter()
        .filter(|sock| is_listener(sock) && wanted.contains(&sock.local_port))
        .map(|sock| sock.local_port)
        .collect())
}

pub fn any_port_listening(ports: &[u16]) -> Result<bool> {
    Ok(!listening_ports(ports)?.is_empty())
}

#[allow(dead_code)]
pub fn port_is_listening(port: u16) -> Result<bool> {
    any_port_listening(&[port])
}

fn group_listeners(world: &World, opts: &QueryOpts) -> Vec<ProjectGroup> {
    #[derive(Default)]
    struct Bucket {
        repo: Option<String>,
        worktree: Option<String>,
        branch: Option<String>,
        ports: Vec<PortReport>,
    }
    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();
    for sock in &world.sockets {
        if !is_listener(sock) {
            continue;
        }
        let owners = resolve_owners(world, sock, opts);
        if owners.is_empty() {
            let report = port_report_with(world, sock, owners);
            buckets
                .entry(crate::model::unknown_owner_group(sock.uid))
                .or_default()
                .ports
                .push(report);
            continue;
        }
        let mut by_key: BTreeMap<String, Vec<OwnerReport>> = BTreeMap::new();
        for owner in owners {
            let (label, _, _, _) = project_key(&owner);
            by_key.entry(label).or_default().push(owner);
        }
        for (label, group_owners) in by_key {
            let (repo, worktree, branch) = group_owners
                .first()
                .map(|owner| {
                    let (_, repo, worktree, branch) = project_key(owner);
                    (repo, worktree, branch)
                })
                .unwrap_or((None, None, None));
            let report = port_report_with(world, sock, group_owners);
            let bucket = buckets.entry(label).or_default();
            bucket.repo = repo;
            bucket.worktree = worktree;
            bucket.branch = branch;
            bucket.ports.push(report);
        }
    }
    buckets
        .into_iter()
        .map(|(project, bucket)| {
            let mut ports = bucket.ports;
            ports.sort_by(|a, b| a.port.cmp(&b.port).then(a.protocol.cmp(&b.protocol)));
            ProjectGroup {
                project,
                repo: bucket.repo,
                worktree: bucket.worktree,
                branch: bucket.branch,
                ports,
            }
        })
        .collect()
}

fn project_key(owner: &OwnerReport) -> (String, Option<String>, Option<String>, Option<String>) {
    if let Some(git) = &owner.git {
        let label = format!("{} @ {} ({})", git.repo_name, git.worktree, git.branch);
        return (
            label,
            Some(git.repo_name.clone()),
            Some(git.worktree.clone()),
            Some(git.branch.clone()),
        );
    }
    if let Some(supervisor) = &owner.supervisor {
        return (
            format!("{}:{}", supervisor.kind, supervisor.name),
            None,
            None,
            None,
        );
    }
    ("(no project)".to_string(), None, None, None)
}

#[derive(Debug, Default)]
struct ListenerActivity {
    idle_ms: Option<u64>,
    idle_status: Option<String>,
    active_clients: Option<usize>,
    bytes_sent: Option<u64>,
    bytes_received: Option<u64>,
}

fn listener_activity(sockets: &[SocketRec], listener: &SocketRec) -> ListenerActivity {
    if listener.protocol != Proto::Tcp || listener.state != SockState::Listen {
        return ListenerActivity::default();
    }
    let listener_ip = normalize_ip(listener.local_addr);
    let listener_wild = is_wildcard_ip(listener.local_addr);
    let mut clients = 0usize;
    let mut min_idle: Option<u64> = None;
    let mut sent_sum: u64 = 0;
    let mut saw_sent = false;
    let mut recv_sum: u64 = 0;
    let mut saw_recv = false;

    for sock in sockets {
        if sock.protocol != Proto::Tcp
            || !matches!(sock.state, SockState::Established | SockState::CloseWait)
            || sock.local_port != listener.local_port
        {
            continue;
        }
        if !listener_wild && normalize_ip(sock.local_addr) != listener_ip {
            continue;
        }
        let owner_match = if !listener.pids.is_empty() && !sock.pids.is_empty() {
            sock.pids.iter().any(|pid| listener.pids.contains(pid))
        } else {
            sock.uid == listener.uid
        };
        if !owner_match {
            continue;
        }
        clients += 1;
        if let Some(tcp) = &sock.tcp {
            let idle = tcp.idle_ms();
            min_idle = Some(min_idle.map_or(idle, |cur| cur.min(idle)));
            recv_sum = recv_sum.saturating_add(tcp.bytes_received);
            saw_recv = true;
            if let Some(sent) = tcp.bytes_sent {
                sent_sum = sent_sum.saturating_add(sent);
                saw_sent = true;
            }
        }
    }

    if clients == 0 {
        ListenerActivity {
            idle_ms: None,
            idle_status: Some("no_clients".to_string()),
            active_clients: Some(0),
            bytes_sent: None,
            bytes_received: None,
        }
    } else {
        ListenerActivity {
            idle_ms: min_idle,
            idle_status: Some("active".to_string()),
            active_clients: Some(clients),
            bytes_sent: saw_sent.then_some(sent_sum),
            bytes_received: saw_recv.then_some(recv_sum),
        }
    }
}

fn port_report(world: &World, sock: &SocketRec, opts: &QueryOpts) -> PortReport {
    let owners = resolve_owners(world, sock, opts);
    port_report_with(world, sock, owners)
}

fn port_report_with(world: &World, sock: &SocketRec, owners: Vec<OwnerReport>) -> PortReport {
    let local = format_addr(sock.local_addr, sock.local_port);
    let exposure = exposure_of(sock);
    let owner_status = if !owners.is_empty() {
        "known"
    } else if sock.uid != world.self_uid {
        "other-uid"
    } else {
        UNKNOWN_OWNER
    };
    let activity = listener_activity(&world.sockets, sock);
    // LISTEN sockets carry zeroed kernel tcp_info; omit it instead of showing fake zeros.
    let tcp = if sock.state == SockState::Listen {
        None
    } else {
        sock.tcp.as_ref().map(TcpInfoOut::from)
    };
    PortReport {
        protocol: sock.protocol.as_str().to_string(),
        state: sock.state.as_str().to_string(),
        local: local.clone(),
        remote: format_addr(sock.remote_addr, sock.remote_port),
        port: sock.local_port,
        exposure: exposure.as_str().to_string(),
        warning: exposure_warning(exposure, &local),
        uid: sock.uid,
        inode: sock.inode,
        v6only: sock.v6only,
        owner_status: owner_status.to_string(),
        tcp,
        idle_ms: activity.idle_ms,
        idle_status: activity.idle_status,
        active_clients: activity.active_clients,
        bytes_sent: activity.bytes_sent,
        bytes_received: activity.bytes_received,
        owners,
    }
}

fn resolve_owners(world: &World, sock: &SocketRec, opts: &QueryOpts) -> Vec<OwnerReport> {
    let mut owners = Vec::new();
    for pid in &sock.pids {
        if let Some(owner) = owner_report(world, *pid, opts) {
            owners.push(owner);
        }
    }
    owners.sort_by_key(|owner| owner.pid);
    owners
}

fn owners_for(world: &World, opts: &QueryOpts) -> BTreeMap<u32, OwnerReport> {
    let mut ids = HashSet::new();
    for sock in &world.sockets {
        if is_listener(sock) || is_outbound_state(sock.state) {
            ids.extend(sock.pids.iter().copied());
        }
    }
    let mut map = BTreeMap::new();
    for pid in ids {
        if let Some(owner) = owner_report(world, pid, opts) {
            map.insert(pid, owner);
        }
    }
    map
}

fn owner_report(world: &World, pid: u32, opts: &QueryOpts) -> Option<OwnerReport> {
    let proc = world.procs.get(&pid)?;
    let raw_cmdline = cmdline_of(proc);
    let args0 = proc.args.first().cloned().unwrap_or_default();
    let exe = proc.exe.clone().unwrap_or_default();
    let chain = ancestry(&world.procs, pid);
    let ancestry_comms: Vec<String> = chain.iter().map(|item| item.comm.clone()).collect();
    let supervisor = classify(&SupervisorFacts {
        pid,
        comm: &proc.comm,
        args0: &args0,
        exe: &exe,
        cmdline: &raw_cmdline,
        cgroup: &proc.cgroup,
        environ: &proc.environ,
        ancestry_comms: &ancestry_comms,
        self_cgroup: &world.self_cgroup,
        same_unit_state: world.self_unit_state.as_ref(),
    });
    let git = proc.cwd.as_deref().and_then(|cwd| find_git(Path::new(cwd)));
    let uptime_secs = uptime_of(proc, world);
    let (cmdline, args) = if opts.show_secrets || proc.args.is_empty() {
        (raw_cmdline, proc.args.clone())
    } else {
        let args = redact_cmdline(&proc.args);
        (args.join(" "), args)
    };
    let uid = proc.uid.unwrap_or(0);
    Some(OwnerReport {
        pid,
        uid,
        pgid: proc.pgid,
        sid: proc.sid,
        comm: proc.comm.clone(),
        cmdline,
        args,
        exe: proc.exe.clone(),
        cwd: proc.cwd.clone(),
        uptime: format_uptime(uptime_secs),
        uptime_secs,
        rss_bytes: proc.rss_pages.saturating_mul(world.page_size.max(1)),
        started_at: started_at(world, proc),
        ancestry: chain,
        git,
        supervisor,
        env: filter_env(&proc.environ, opts.show_secrets),
    })
}

fn kill_target(world: &World, proc: &ProcessRec, show_secrets: bool) -> KillTarget {
    let opts = QueryOpts { show_secrets };
    let owner = owner_report(world, proc.pid, &opts);
    let args0 = proc.args.first().cloned().unwrap_or_default();
    let cmdline = owner
        .as_ref()
        .map(|item| item.cmdline.clone())
        .unwrap_or_else(|| {
            if show_secrets || proc.args.is_empty() {
                cmdline_of(proc)
            } else {
                redact_cmdline(&proc.args).join(" ")
            }
        });
    KillTarget {
        ports: Vec::new(),
        pid: proc.pid,
        pgid: proc.pgid,
        uid: proc.uid.unwrap_or(0),
        comm: proc.comm.clone(),
        args0,
        exe: proc.exe.clone().unwrap_or_default(),
        cmdline,
        supervisor: owner.and_then(|owner| owner.supervisor),
    }
}

fn cmdline_of(proc: &ProcessRec) -> String {
    if proc.args.is_empty() {
        format!("[{}]", proc.comm)
    } else {
        proc.args.join(" ")
    }
}

fn uptime_of(proc: &ProcessRec, world: &World) -> u64 {
    let ticks = world.ticks.max(1);
    let start = proc.start_ticks / ticks;
    world.uptime_secs.saturating_sub(start)
}

fn started_at(world: &World, proc: &ProcessRec) -> Option<String> {
    let ticks = world.ticks.max(1);
    let started = world
        .boot
        .checked_add(std::time::Duration::from_secs(proc.start_ticks / ticks))?;
    let stamp: chrono::DateTime<chrono::Utc> = started.into();
    Some(stamp.to_rfc3339())
}

struct ProjectAccum {
    label: String,
    repo: Option<String>,
    worktree: Option<String>,
    branch: Option<String>,
    processes: BTreeMap<u32, ProcessNode>,
}

fn push_listen(
    world: &World,
    projects: &mut BTreeMap<String, ProjectAccum>,
    owners: &BTreeMap<u32, OwnerReport>,
    sock: &SocketRec,
) {
    let activity = listener_activity(&world.sockets, sock);
    let tcp = if sock.state == SockState::Listen {
        None
    } else {
        sock.tcp.as_ref().map(TcpInfoOut::from)
    };
    let brief = PortBrief {
        protocol: sock.protocol.as_str().to_string(),
        state: sock.state.as_str().to_string(),
        local: format_addr(sock.local_addr, sock.local_port),
        port: sock.local_port,
        exposure: exposure_of(sock).as_str().to_string(),
        warning: exposure_warning(
            exposure_of(sock),
            &format_addr(sock.local_addr, sock.local_port),
        ),
        tcp,
        idle_ms: activity.idle_ms,
        idle_status: activity.idle_status,
        active_clients: activity.active_clients,
        bytes_sent: activity.bytes_sent,
        bytes_received: activity.bytes_received,
    };
    if sock.pids.is_empty() {
        let label = crate::model::unknown_owner_group(sock.uid);
        let acc = projects
            .entry(label.clone())
            .or_insert_with(|| ProjectAccum {
                label,
                repo: None,
                worktree: None,
                branch: None,
                processes: BTreeMap::new(),
            });
        let node = acc
            .processes
            .entry(sock.uid)
            .or_insert_with(|| ProcessNode {
                pid: 0,
                cmdline: crate::model::unknown_owner_group(sock.uid),
                ancestry: Vec::new(),
                uptime: String::new(),
                rss_bytes: 0,
                supervisor: None,
                stop: None,
                env: Vec::new(),
                listens: Vec::new(),
                outbound: Vec::new(),
            });
        node.listens.push(brief);
        return;
    }
    for pid in &sock.pids {
        let Some(owner) = owners.get(pid) else {
            continue;
        };
        let node = process_slot(projects, owner);
        node.listens.push(brief.clone());
    }
}

fn push_outbound(
    projects: &mut BTreeMap<String, ProjectAccum>,
    owners: &BTreeMap<u32, OwnerReport>,
    sock: &SocketRec,
) {
    let flow = flow_of(sock);
    for pid in &sock.pids {
        let Some(owner) = owners.get(pid) else {
            continue;
        };
        let node = process_slot(projects, owner);
        node.outbound.push(flow.clone());
    }
}

fn process_slot<'a>(
    projects: &'a mut BTreeMap<String, ProjectAccum>,
    owner: &OwnerReport,
) -> &'a mut ProcessNode {
    let (label, repo, worktree, branch) = project_key(owner);
    let acc = projects
        .entry(label.clone())
        .or_insert_with(|| ProjectAccum {
            label,
            repo,
            worktree,
            branch,
            processes: BTreeMap::new(),
        });
    acc.processes
        .entry(owner.pid)
        .or_insert_with(|| process_node(owner))
}

fn process_node(owner: &OwnerReport) -> ProcessNode {
    ProcessNode {
        pid: owner.pid,
        cmdline: owner.cmdline.clone(),
        ancestry: owner
            .ancestry
            .iter()
            .map(|item| item.comm.clone())
            .collect(),
        uptime: owner.uptime.clone(),
        rss_bytes: owner.rss_bytes,
        supervisor: owner
            .supervisor
            .as_ref()
            .map(|s| format!("{}:{}", s.kind, s.name)),
        stop: owner.supervisor.as_ref().map(|s| s.stop.clone()),
        env: owner.env.clone(),
        listens: Vec::new(),
        outbound: Vec::new(),
    }
}

fn listen_index(world: &World) -> outbound::ListenIndex {
    outbound::ListenIndex::from_sockets(&world.sockets)
}

fn flow_of(sock: &SocketRec) -> FlowReport {
    let tcp = sock.tcp.as_ref().map(TcpInfoOut::from);
    let idle_ms = sock.tcp.as_ref().map(|info| info.idle_ms());
    FlowReport {
        protocol: sock.protocol.as_str().to_string(),
        state: sock.state.as_str().to_string(),
        direction: "outbound".to_string(),
        local: format_addr(sock.local_addr, sock.local_port),
        remote: format_addr(sock.remote_addr, sock.remote_port),
        uid: sock.uid,
        inode: sock.inode,
        rtt_us: tcp.as_ref().map(|info| info.rtt_us),
        rtt_ms: tcp.as_ref().map(|info| info.rtt_ms),
        total_retrans: tcp.as_ref().map(|info| info.total_retrans),
        bytes_acked: tcp.as_ref().map(|info| info.bytes_acked),
        bytes_received: tcp.as_ref().map(|info| info.bytes_received),
        bytes_sent: tcp.as_ref().and_then(|info| info.bytes_sent),
        idle_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Family, TcpStats};
    use std::net::{IpAddr, Ipv4Addr};

    fn tcp_sock(port: u16, state: SockState, pid: u32, tcp: Option<TcpStats>) -> SocketRec {
        let mut s = SocketRec::new(
            Proto::Tcp,
            Family::V4,
            state,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            port,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            if state == SockState::Listen { 0 } else { 54321 },
        );
        s.uid = 1000;
        s.pids = vec![pid];
        s.tcp = tcp;
        s
    }

    #[test]
    fn listener_activity_takes_min_idle_across_accepted_sockets() {
        let listen = tcp_sock(3000, SockState::Listen, 100, None);
        let client_old = tcp_sock(
            3000,
            SockState::Established,
            100,
            Some(TcpStats {
                rtt_us: 100,
                total_retrans: 0,
                bytes_acked: 10,
                bytes_received: 200,
                bytes_sent: Some(300),
                last_data_sent_ms: 90_000,
                last_data_recv_ms: 60_000,
                last_ack_recv_ms: 60_000,
            }),
        );
        let client_recent = tcp_sock(
            3000,
            SockState::CloseWait,
            100,
            Some(TcpStats {
                rtt_us: 80,
                total_retrans: 0,
                bytes_acked: 50,
                bytes_received: 500,
                bytes_sent: Some(700),
                last_data_sent_ms: 5_000,
                last_data_recv_ms: 12_000,
                last_ack_recv_ms: 5_000,
            }),
        );
        let other_pid = tcp_sock(
            3000,
            SockState::Established,
            999,
            Some(TcpStats {
                rtt_us: 50,
                total_retrans: 0,
                bytes_acked: 1,
                bytes_received: 1,
                bytes_sent: Some(1),
                last_data_sent_ms: 10,
                last_data_recv_ms: 10,
                last_ack_recv_ms: 10,
            }),
        );
        let sockets = vec![listen.clone(), client_old, client_recent, other_pid];
        let act = listener_activity(&sockets, &listen);
        assert_eq!(act.idle_status.as_deref(), Some("active"));
        assert_eq!(act.active_clients, Some(2));
        assert_eq!(act.idle_ms, Some(5_000));
        assert_eq!(act.bytes_sent, Some(1_000));
        assert_eq!(act.bytes_received, Some(700));

        let empty = listener_activity(std::slice::from_ref(&listen), &listen);
        assert_eq!(empty.idle_status.as_deref(), Some("no_clients"));
        assert_eq!(empty.active_clients, Some(0));
        assert_eq!(empty.idle_ms, None);
    }
}
