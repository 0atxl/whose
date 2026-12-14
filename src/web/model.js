// All strings from processes and sessions are untrusted, including labels and paths.
export function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[c]);
}

export const icon = name => `<svg class="icon" aria-hidden="true"><use href="#ico-${esc(name)}"/></svg>`;
export const dot = (tone = "") => `<i class="dot ${tone}"></i>`;
export const launcherName = name => name === "Claude" ? "Claude Code" : name;
export const plural = (n, unit) => `${n} ${unit}${n === 1 ? "" : "s"}`;

export function duration(ms) {
  if (ms == null) return "—";
  if (ms < 1000) return "<1s";
  if (ms < 60000) return `${Math.floor(ms / 1000)}s`;
  if (ms < 3600000) return `${Math.floor(ms / 60000)}m`;
  return `${Math.floor(ms / 3600000)}h ${Math.floor(ms / 60000) % 60}m`;
}

export function bytes(n) {
  if (n == null) return "—";
  const unit = Math.min(4, Math.floor(Math.log2(Math.max(1, n)) / 10));
  return `${+(n / (1024 ** unit)).toFixed(1)} ${["B","KiB","MiB","GiB","TiB"][unit]}`;
}

function processLabel(proc, uid) {
  if (!proc.pid) return `Unknown · uid ${uid}`;
  const name = proc.display_name || proc.comm;
  if (name === "vite") return "Vite";
  return name || `PID ${proc.pid}`;
}

// Only these fixed catalog values reach an image URL. Never use a command,
// display name, or desktop file path as a URL. Names also remain visible text.
const apps = new Map();
function register(id, ...aliases) {
  for (const name of [id, ...aliases]) apps.set(name, id);
}

register("claude", "claude-code", "claude code");
register("codex");
register("cursor", "cursor-agent");
register("gemini", "gemini-cli");
register("windsurf");
register("opencode", "opencode-desktop");
register("antigravity");
register("aider");
register("chrome", "google-chrome", "google-chrome-stable");
register("chromium", "chromium-browser");
register("brave", "brave-browser");
register("firefox", "firefox-esr");
register("vscode", "code", "code-insiders");
register("telegram", "telegram-deskto", "telegram-desktop");
register("zed", "zed-editor");
register("node", "nodejs");
register("python", "python3", "uvicorn", "gunicorn");
register("next", "next-server", "next.js");
register("postgres", "postgresql", "postmaster");
register("redis", "redis-server");
register("mysql", "mysqld");
register("mariadb", "mariadbd");
register("mongodb", "mongod");
register("rabbitmq", "rabbitmq-server");
register("valkey", "valkey-server");
register("clickhouse", "clickhouse-server");
register("nats", "nats-server");
register("docker", "docker-proxy", "dockerd");
register("rust", "rustc", "cargo", "rust-analyzer");
for (const id of ["discord", "slack", "obsidian", "electron", "vite", "astro", "bun", "deno",
  "npm", "pnpm", "yarn", "go", "fastapi", "memcached", "nginx", "podman", "kubernetes"]) register(id);

const fallbackIcons = new Map([
  ["browser", "globe"], ["db", "database"], ["container", "box"], ["service", "terminal"]
]);

function appIcon(id, fallback = "terminal") {
  return id ? `<img class="icon app" src="/icons/${id}" alt="" aria-hidden="true" draggable="false">` : icon(fallback);
}
export const agentIcon = name => appIcon(apps.get(name.toLowerCase()));
export function sessionIcon(session) {
  const executable = session.command[0]?.split("/").pop()?.toLowerCase();
  return appIcon(apps.get(executable));
}

export function processIcon({proc, name}) {
  if (!proc?.pid) return icon("lock");
  const comm = (proc.comm || "").toLowerCase();
  const label = name.toLowerCase();
  // These classifications already account for wrappers such as node or pnpm.
  if (proc.runtime === "vite" || proc.runtime === "next") return appIcon(proc.runtime);
  if (proc.runtime === "db") return appIcon(apps.get(comm) === "mariadb" ? "mariadb" : apps.get(label), "database");
  if (proc.runtime === "node" && (label === "astro" || comm === "astro")) return appIcon("astro");
  if (comm === "whose") return icon("whose");
  let app = apps.get(comm);
  if (!app && proc.runtime === "container") {
    const kind = proc.supervisor?.split(":")[0];
    if (kind === "docker" || kind === "compose") app = "docker";
    if (kind === "kubernetes" || kind === "podman") app = kind;
  }
  return appIcon(app || apps.get(proc.runtime), fallbackIcons.get(proc.runtime));
}

export const views = {
  ports: {
    title: "Ports", placeholder: "Search ports, projects or processes",
    columns: ["Port", "Process", "Launcher", "Activity"],
    order: {group: "Worktree", port: "Port number", idle: "Longest idle", rss: "Most memory"},
    scope: {all: "All listeners", project: "Worktrees", system: "Outside worktrees", unknown: "Unknown owners",
            exposed: "Non-loopback", shared: "Shared port number", leftover: "Cleanup candidates", udp: "UDP"}
  },
  outbound: {
    title: "Outbound", placeholder: "Search endpoints, processes or states",
    columns: ["Remote", "Process", "State", "Latency"],
    order: {state: "Socket state", rtt: "Highest latency", bytes: "Most received"},
    scope: {all: "All states", ESTABLISHED: "Established", CLOSE_WAIT: "Close wait", SYN_SENT: "SYN sent"}
  },
  sessions: {
    title: "Sessions", placeholder: "Search sessions or commands",
    columns: ["Command", "Ports", "Remotes", "Status"],
    order: {recent: "Most recent", leftovers: "Most leftovers"},
    scope: {all: "All sessions", live: "Running", ended: "Ended", leftover: "Leftovers at exit"}
  },
  sweep: {
    title: "Sweep", placeholder: "Search ports, sessions or processes",
    columns: ["Port", "Process", "Source", "Activity"],
    order: {tier: "Session first", idle: "Longest idle", port: "Port number"},
    scope: {all: "All candidates", session: "Ended sessions", orphaned_idle: "Orphaned and idle"}
  }
};

// Use process lifetime and binding together. A port number alone is never a row ID.
function binding(pid, start, bind) {
  return JSON.stringify([pid, start, bind.protocol, bind.local, bind.inode]);
}

export function snapshot(data) {
  const ports = [], outbound = [], launchers = new Map(), counts = new Map();
  const sessions = (data.sessions || []).map(s => ({
    ...s, key: `session/${s.id}`, name: s.command.join(" ") || s.id,
    search: [s.id, ...s.command].join(" ").toLowerCase()
  }));
  const candidates = new Map((data.sweep || []).map(c =>
    [binding(c.pid, c.start_ticks, c), c]));
  for (const project of data.projects) {
    for (const proc of project.processes) {
      const launcher = launcherName(proc.launcher);
      const fields = [project.label, project.repo, project.worktree, project.branch,
        proc.pid, proc.comm, proc.cmdline, proc.cwd, launcher, proc.supervisor];
      for (const listen of proc.listens) {
        const id = binding(proc.pid, proc.start_ticks, listen);
        const candidate = candidates.get(id);
        const name = processLabel(proc, listen.uid);
        const kind = !proc.pid ? "unknown" : project.repo || project.worktree ? "project" : "system";
        ports.push({
          key: `port/${id}`, kind, project, proc, name, listen, launcher, candidate,
          search: [...fields, name, listen.local, listen.protocol, listen.exposure, candidate?.session_id,
            candidate?.reason, candidate ? "leftover" : ""].join(" ").toLowerCase()
        });
        if (launcher) launchers.set(launcher, (launchers.get(launcher) || 0) + 1);
        counts.set(listen.port, (counts.get(listen.port) || 0) + 1);
      }
      for (const flow of proc.outbound) {
        const name = processLabel(proc, flow.uid);
        outbound.push({
          key: JSON.stringify(["flow", proc.pid, proc.start_ticks, flow.uid, flow.protocol, flow.inode, flow.local, flow.remote]),
          name, project, proc, launcher, flow,
          search: [...fields, name, flow.state, flow.local, flow.remote].join(" ").toLowerCase()
        });
      }
    }
  }
  const sweep = [];
  for (const row of ports) {
    row.shared = counts.get(row.listen.port) > 1 || row.candidate?.shared;
    if (row.candidate) {
      row.session = sessions.find(s => s.id === row.candidate.session_id && s.ended_at);
      sweep.push(row);
    }
  }
  return {ports, outbound, sessions, sweep, launchers, triage: data.triage || [],
    warnings: data.warnings || [], source: data.socket_source};
}

const stateRank = { CLOSE_WAIT: 0, ESTABLISHED: 1, SYN_SENT: 2, TIME_WAIT: 3 };
const sorters = {
  port: (a,b) => a.listen.port - b.listen.port,
  idle: (a,b) => (b.listen.idle_ms ?? -1) - (a.listen.idle_ms ?? -1),
  rss: (a,b) => b.proc.rss_bytes - a.proc.rss_bytes,
  state: (a,b) => stateRank[a.flow.state] - stateRank[b.flow.state],
  rtt: (a,b) => (b.flow.rtt_ms ?? -1) - (a.flow.rtt_ms ?? -1),
  bytes: (a,b) => (b.flow.bytes_received ?? -1) - (a.flow.bytes_received ?? -1),
  tier: (a,b) => b.candidate.tier.localeCompare(a.candidate.tier),
  leftovers: (a,b) => b.leftover_port_count - a.leftover_port_count
};

export function filtered(rows, view, {order, scope, launcher, timewait, query, alertPorts}) {
  const q = query.trim().toLowerCase();
  const result = rows.filter(row => {
    if (row.flow?.state === "TIME_WAIT" && !timewait) return false;
    if (launcher && launcher !== row.launcher) return false;
    if (q) {
      if (row.listen && /^:\d+$/.test(q)) {
        if (row.listen.port !== Number(q.slice(1))) return false;
      } else if (!row.search.includes(q)) return false;
    }
    if (scope === "all") return true;
    switch (view) {
      case "ports":
        if (alertPorts) return alertPorts.includes(row.listen.port) && ["wildcard","dual-stack"].includes(row.listen.exposure);
        if (scope === "exposed") return row.listen.exposure !== "loopback";
        if (scope === "leftover") return row.candidate;
        if (scope === "shared") return row.shared;
        if (scope === "udp") return row.listen.protocol === "udp";
        return row.kind === scope;
      case "sessions":
        if (scope === "leftover") return row.leftover_port_count > 0;
        return scope === "live" ? !row.ended_at : !!row.ended_at;
      case "outbound": return row.flow.state === scope;
      case "sweep": return row.candidate.tier === scope;
    }
  });
  return sorters[order] ? result.sort(sorters[order]) : result;
}

// TCP counters span currently connected clients. Resets and missing samples
// create a gap instead of simulated zero traffic.
export function recordRates(history, rows, now, interrupted = false) {
  const present = new Set();
  for (const {key, listen} of rows) {
    if (listen.protocol !== "tcp" || listen.active_clients === 0) continue;
    present.add(key);
    const points = history.get(key) || [];
    const prev = points.at(-1);
    if (prev && now <= prev.t) points.length = 0;
    const dt = !interrupted && prev && (now - prev.t) / 1000;
    const rate = (n, last) => dt > 0 && dt < 4 && n != null && last != null && n >= last
      ? (n - last) / dt : null;
    const recv = listen.bytes_received, sent = listen.bytes_sent;
    points.push({t: now, recv, sent, rx: rate(recv, prev?.recv), tx: rate(sent, prev?.sent)});
    while (points[0].t < now - 60000 || points.length > 75) points.shift();
    history.set(key, points);
  }
  for (const key of history.keys()) if (!present.has(key)) history.delete(key);
}
