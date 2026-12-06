use super::{EnvPair, SupervisorInfo};

/// Properties of a systemd unit queried only when a listener shares `whose`'s
/// own `.service` cgroup, to distinguish a sibling dev server from a restarting MainPID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitState {
    pub main_pid: u32,
    pub restart: String,
}

/// Facts used to attribute a process to systemd, compose, pm2, or a container.
pub struct SupervisorFacts<'a> {
    pub pid: u32,
    pub comm: &'a str,
    pub args0: &'a str,
    pub exe: &'a str,
    /// Full command line, used to recognize `docker-proxy` flags.
    pub cmdline: &'a str,
    pub cgroup: &'a str,
    pub environ: &'a [(String, String)],
    pub ancestry_comms: &'a [String],
    pub self_cgroup: &'a str,
    pub same_unit_state: Option<&'a SystemdUnitState>,
}

pub fn parse_systemctl_show(text: &str) -> Option<SystemdUnitState> {
    let mut main_pid: Option<u32> = None;
    let mut restart: Option<String> = None;
    for line in text.lines() {
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "MainPID" => main_pid = val.trim().parse().ok(),
            "Restart" => restart = Some(val.trim().to_string()),
            _ => {}
        }
    }
    Some(SystemdUnitState {
        main_pid: main_pid?,
        restart: restart.unwrap_or_else(|| "no".to_string()),
    })
}

pub fn systemd_service_unit(cgroup: &str) -> Option<(String, bool)> {
    let unit = specific_service(cgroup)?;
    let user = cgroup.contains("/user.slice/") || cgroup.contains("user@");
    Some((unit, user))
}

#[cfg(target_os = "linux")]
pub fn query_systemd_unit(unit: &str, user: bool) -> Option<SystemdUnitState> {
    let mut cmd = std::process::Command::new("systemctl");
    if user {
        cmd.arg("--user");
    }
    let output = cmd
        .args(["show", "-p", "MainPID,Restart", unit])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_systemctl_show(&text)
}

#[cfg(not(target_os = "linux"))]
pub fn query_systemd_unit(_unit: &str, _user: bool) -> Option<SystemdUnitState> {
    None
}

pub fn filter_env(env: &[(String, String)], show_secrets: bool) -> Vec<EnvPair> {
    let mut out = Vec::new();
    for (key, value) in env {
        if !is_allowlisted(key) {
            continue;
        }
        if show_secrets {
            out.push(EnvPair {
                key: key.clone(),
                value: value.clone(),
                redacted: false,
            });
            continue;
        }
        if is_secret_key(key) {
            out.push(EnvPair {
                key: key.clone(),
                value: "<redacted>".to_string(),
                redacted: true,
            });
            continue;
        }
        let shown = redact_value(value);
        out.push(EnvPair {
            key: key.clone(),
            value: shown.clone(),
            redacted: shown != *value,
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));
    out
}

/// Redact argv the way it is shown in CLI, JSON, MCP, and the dashboard.
pub fn redact_cmdline(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if let Some((key, value)) = split_env_assign(arg) {
            if assignment_is_secret(key) {
                out.push(format!("{key}=<redacted>"));
            } else {
                out.push(format!("{key}={}", redact_value(value)));
            }
            index += 1;
            continue;
        }
        if let Some((flag, value)) = split_flag_value(arg) {
            if flag_is_secret(flag) {
                out.push(format!("{flag}=<redacted>"));
            } else {
                out.push(format!("{flag}={}", redact_value(value)));
            }
            index += 1;
            continue;
        }
        if arg.starts_with('-') && flag_is_secret(arg) {
            out.push(arg.clone());
            if let Some(next) = args.get(index + 1) {
                if !next.starts_with("--") {
                    out.push("<redacted>".to_string());
                    index += 2;
                    continue;
                }
            }
            index += 1;
            continue;
        }
        out.push(redact_value(arg));
        index += 1;
    }
    out
}

fn assignment_is_secret(key: &str) -> bool {
    is_secret_key(key) || flag_is_secret(key)
}

fn split_env_assign(arg: &str) -> Option<(&str, &str)> {
    if arg.starts_with('-') {
        return None;
    }
    let (key, value) = arg.split_once('=')?;
    let first = key.chars().next()?;
    if !first.is_ascii_alphabetic() && first != '_' {
        return None;
    }
    if !key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    {
        return None;
    }
    Some((key, value))
}

fn split_flag_value(arg: &str) -> Option<(&str, &str)> {
    if !arg.starts_with('-') {
        return None;
    }
    let (flag, value) = arg.split_once('=')?;
    if flag == "-" {
        return None;
    }
    Some((flag, value))
}

fn flag_is_secret(flag: &str) -> bool {
    let name = flag.trim_start_matches('-').to_ascii_lowercase();
    if name.is_empty() || name == "p" || name == "port" {
        return false;
    }
    const MARKERS: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api-key",
        "apikey",
        "api_key",
        "access-key",
        "access_key",
        "private-key",
        "private_key",
        "credential",
        "auth",
        "bearer",
        "dsn",
        "jwt",
        "cookie",
    ];
    MARKERS
        .iter()
        .any(|marker| name == *marker || name.ends_with(marker) || name.contains(marker))
}

fn redact_value(text: &str) -> String {
    if looks_like_secret_token(text) {
        return "<redacted>".to_string();
    }
    let urls = redact_url_credentials(text);
    redact_auth_scheme(&urls)
}

fn looks_like_secret_token(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.len() < 8 || trimmed.contains(char::is_whitespace) || trimmed.contains('/') {
        return false;
    }
    const PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxs-",
        "AKIA",
        "ASIA",
        "glpat-",
        "npm_",
        "pypi-",
        "AIza",
        "hf_",
    ];
    if PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix)) {
        return true;
    }
    looks_like_jwt(trimmed)
}

fn looks_like_jwt(text: &str) -> bool {
    if text.len() < 20 || !text.starts_with("eyJ") {
        return false;
    }
    let mut parts = text.split('.');
    let Some(header) = parts.next() else {
        return false;
    };
    let Some(payload) = parts.next() else {
        return false;
    };
    let Some(sig) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [header, payload, sig].iter().all(|part| {
        part.len() >= 4
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn redact_auth_scheme(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    for scheme in ["bearer ", "basic "] {
        if let Some(pos) = lower.find(scheme) {
            let before = &lower[..pos];
            let allowed_prefix = before.is_empty()
                || before.trim_end().ends_with("authorization:")
                || before.trim_end().ends_with("proxy-authorization:");
            if !allowed_prefix {
                continue;
            }
            let val_start = pos + scheme.len();
            let rest = &text[val_start..];
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                continue;
            }
            let lead_ws = rest.len() - trimmed.len();
            let token_len = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
            if token_len == 0 {
                continue;
            }
            let mut out = String::with_capacity(text.len());
            out.push_str(&text[..val_start + lead_ws]);
            out.push_str("<redacted>");
            out.push_str(&trimmed[token_len..]);
            return out;
        }
    }
    text.to_string()
}

pub fn redact_url_credentials(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(scheme) = rest.find("://") {
        let auth_at = scheme + 3;
        out.push_str(&rest[..auth_at]);
        let after = &rest[auth_at..];
        if let Some(at) = after.find('@') {
            let userinfo = &after[..at];
            if !userinfo.contains('/') && userinfo.contains(':') {
                let (user, _) = userinfo.split_once(':').unwrap_or(("", ""));
                if user.is_empty() {
                    out.push_str(":<redacted>@");
                } else {
                    out.push_str(user);
                    out.push_str(":<redacted>@");
                }
                rest = &after[at + 1..];
                continue;
            }
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn is_allowlisted(key: &str) -> bool {
    matches!(
        key,
        "PORT" | "HOST" | "NODE_ENV" | "VIRTUAL_ENV" | "DATABASE_URL"
    ) || key.starts_with("VITE_")
        || key.starts_with("NEXT_")
}

fn is_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    const SUFFIXES: &[&str] = &[
        "_KEY",
        "_SECRET",
        "_TOKEN",
        "_PASSWORD",
        "_PASSWD",
        "_PWD",
        "_CREDENTIALS",
        "_CREDENTIAL",
        "_AUTH",
        "_DSN",
        "_BEARER",
        "_JWT",
        "_COOKIE",
    ];
    upper == "DATABASE_URL" || SUFFIXES.iter().any(|suffix| upper.ends_with(suffix))
}

pub fn classify(facts: &SupervisorFacts<'_>) -> Option<SupervisorInfo> {
    if let Some(info) = docker_proxy(facts) {
        return Some(info);
    }
    if let Some(info) = compose(facts) {
        return Some(info);
    }
    if let Some(info) = pm2(facts) {
        return Some(info);
    }
    if let Some(info) = systemd(facts) {
        return Some(info);
    }
    container(facts)
}

fn docker_proxy(facts: &SupervisorFacts<'_>) -> Option<SupervisorInfo> {
    let base_comm = base_name(facts.comm);
    let base_arg = base_name(facts.args0);
    let base_exe = base_name(facts.exe);
    if base_comm != "docker-proxy" && base_arg != "docker-proxy" && base_exe != "docker-proxy" {
        return None;
    }
    let ip = extract_flag(facts.cmdline, "-container-ip");
    let port = extract_flag(facts.cmdline, "-container-port");
    let detail = match (ip.as_deref(), port.as_deref()) {
        (Some(ip), Some(port)) => format!("container {ip}:{port}"),
        (Some(ip), None) => format!("container {ip}"),
        _ => "docker userland proxy".to_string(),
    };
    Some(SupervisorInfo {
        kind: "docker-proxy".to_string(),
        name: ip.unwrap_or_else(|| "docker-proxy".to_string()),
        stop: "docker ps --format '{{.ID}} {{.Ports}}' && docker stop <id>".to_string(),
        detail,
        blocks_kill: true,
    })
}

fn extract_flag(cmdline: &str, flag: &str) -> Option<String> {
    let mut parts = cmdline.split_whitespace();
    while let Some(part) = parts.next() {
        if part == flag {
            return parts.next().map(|s| s.to_string());
        }
        if let Some(value) = part.strip_prefix(&format!("{flag}=")) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn compose(facts: &SupervisorFacts<'_>) -> Option<SupervisorInfo> {
    let project = env_get(facts.environ, "COMPOSE_PROJECT_NAME")?;
    let service = env_get(facts.environ, "COMPOSE_SERVICE");
    let remote = !same_cgroup(facts.cgroup, facts.self_cgroup);
    let stop = match &service {
        Some(service) => format!("docker compose -p {project} stop {service}"),
        None => format!("docker compose -p {project} stop"),
    };
    let detail = match &service {
        Some(service) => format!("compose project {project} service {service}"),
        None => format!("compose project {project}"),
    };
    Some(SupervisorInfo {
        kind: "compose".to_string(),
        name: service.unwrap_or(project.clone()),
        stop,
        detail,
        blocks_kill: remote,
    })
}

fn pm2(facts: &SupervisorFacts<'_>) -> Option<SupervisorInfo> {
    let home = env_get(facts.environ, "PM2_HOME");
    let named = is_pm2_name(facts.comm)
        || is_pm2_name(facts.args0)
        || is_pm2_name(facts.exe)
        || facts.ancestry_comms.iter().any(|c| is_pm2_name(c));
    if home.is_none() && !named {
        return None;
    }
    let name = base_name(facts.comm).to_string();
    Some(SupervisorInfo {
        kind: "pm2".to_string(),
        name: name.clone(),
        stop: format!("pm2 stop {name}"),
        detail: match home {
            Some(home) => format!("PM2_HOME={home}"),
            None => "pm2 process ancestry".to_string(),
        },
        blocks_kill: true,
    })
}

fn systemd(facts: &SupervisorFacts<'_>) -> Option<SupervisorInfo> {
    let unit = specific_service(facts.cgroup)?;
    // A unit that also contains this whose process is the ambient runner or
    // session (for example GitHub's hosted-compute-agent.service). Stopping
    // that unit would kill the agent, and systemd will not respawn a sibling
    // dev server inside it — UNLESS the listener is that unit's MainPID with
    // Restart= enabled, in which case systemd would respawn it.
    let same_unit = specific_service(facts.self_cgroup).as_deref() == Some(unit.as_str());
    let user = facts.cgroup.contains("/user.slice/") || facts.cgroup.contains("user@");
    let stop = if user {
        format!("systemctl --user stop {unit}")
    } else {
        format!("systemctl stop {unit}")
    };
    let same_unit_restarting_main = same_unit
        && facts.same_unit_state.is_some_and(|state| {
            state.main_pid != 0
                && state.main_pid == facts.pid
                && !state.restart.eq_ignore_ascii_case("no")
        });
    let blocks_kill = !same_unit || same_unit_restarting_main;
    let detail = if same_unit_restarting_main {
        let restart = facts
            .same_unit_state
            .map(|s| s.restart.as_str())
            .unwrap_or("always");
        format!("{unit} MainPID with Restart={restart}; signaling would restart the unit")
    } else if same_unit {
        format!("{unit} also contains whose; signaling a sibling does not restart the unit")
    } else {
        format!("cgroup unit {unit}")
    };
    Some(SupervisorInfo {
        kind: "systemd".to_string(),
        name: unit,
        stop,
        detail,
        blocks_kill,
    })
}

fn container(facts: &SupervisorFacts<'_>) -> Option<SupervisorInfo> {
    let lower = facts.cgroup.to_ascii_lowercase();
    let (kind, tool) = if lower.contains("libpod") || lower.contains("/podman") {
        ("podman", "podman")
    } else if lower.contains("containerd") {
        ("containerd", "docker")
    } else if lower.contains("docker") {
        ("docker", "docker")
    } else if lower.contains("kubepods") {
        ("kubernetes", "kubectl")
    } else {
        return None;
    };
    let remote = !same_cgroup(facts.cgroup, facts.self_cgroup);
    // Same cgroup as us means we are inside that container too. Show the
    // attribution, but do not block a kill of a sibling dev server.
    if !remote && kind != "kubernetes" {
        let id = hex_run(&lower).unwrap_or_default();
        let name = short_id(&id);
        return Some(SupervisorInfo {
            kind: kind.to_string(),
            name: name.clone(),
            stop: format!("{tool} stop {name}"),
            detail: "same cgroup as whose; kill is a local process signal".to_string(),
            blocks_kill: false,
        });
    }
    let id = hex_run(&lower).unwrap_or_default();
    let name = if id.is_empty() {
        kind.to_string()
    } else {
        short_id(&id)
    };
    let stop = match kind {
        "kubernetes" => format!("kubectl delete pod {name}"),
        "podman" => format!("podman stop {name}"),
        _ => format!("docker stop {name}"),
    };
    Some(SupervisorInfo {
        kind: kind.to_string(),
        name,
        stop,
        detail: "process cgroup is a different container than whose".to_string(),
        blocks_kill: true,
    })
}

fn specific_service(cgroup: &str) -> Option<String> {
    let mut units = Vec::new();
    for part in cgroup.split(['/', '\n', ':']) {
        if part.ends_with(".service") && !part.starts_with("user@") {
            units.push(part.to_string());
        }
    }
    units.pop()
}

fn same_cgroup(target: &str, ours: &str) -> bool {
    normalize_cgroup(target) == normalize_cgroup(ours)
}

fn normalize_cgroup(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn env_get(env: &[(String, String)], key: &str) -> Option<String> {
    env.iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty())
}

fn is_pm2_name(value: &str) -> bool {
    base_name(value).eq_ignore_ascii_case("pm2")
}

fn base_name(value: &str) -> &str {
    value.rsplit(['/', '\\']).next().unwrap_or(value).trim()
}

fn hex_run(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut best: Option<(usize, usize)> = None;
    while index < bytes.len() {
        if bytes[index].is_ascii_hexdigit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_hexdigit() {
                index += 1;
            }
            if index - start >= 12 && best.map(|(s, e)| e - s < index - start).unwrap_or(true) {
                best = Some((start, index));
            }
        } else {
            index += 1;
        }
    }
    best.map(|(start, end)| text[start..end].to_string())
}

fn short_id(id: &str) -> String {
    if id.len() > 12 {
        id[..12].to_string()
    } else {
        id.to_string()
    }
}

/// Names that should not be signaled without an explicit `--yes`.
pub fn is_sensitive_daemon(comm: &str, args0: &str, exe: &str) -> bool {
    const NAMES: &[&str] = &[
        "postgres",
        "postmaster",
        "mysqld",
        "mariadbd",
        "mongod",
        "redis-server",
        "valkey-server",
        "memcached",
        "clickhouse-server",
        "influxd",
        "cockroach",
        "rabbitmq-server",
        "dockerd",
        "containerd",
        "containerd-shim",
        "kubelet",
        "sshd",
    ];
    [comm, args0, exe].into_iter().any(|value| {
        let base = base_name(value);
        NAMES.iter().any(|name| base.eq_ignore_ascii_case(name))
    })
}

/// Human-friendly runtime category and display title derived from redacted argv
/// and process metadata (never allocates extra `/proc` reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeMeta {
    pub runtime: String,
    pub display_name: String,
}

/// Identify the closest coding-agent launcher from process ancestry or marker env vars.
/// Never reads or returns secret environment values.
pub fn detect_launcher(ancestry_comms: &[String], environ: &[(String, String)]) -> Option<String> {
    for comm in ancestry_comms.iter().rev() {
        if let Some(label) = agent_label_from_comm(comm) {
            return Some(label.to_string());
        }
    }
    for (key, val) in environ {
        if val.is_empty() {
            continue;
        }
        let upper = key.to_ascii_uppercase();
        if upper == "CLAUDECODE" || upper == "CLAUDE_CODE" || upper.starts_with("CLAUDE_CODE_") {
            return Some("Claude".to_string());
        }
        if upper == "CODEX_SANDBOX" || upper == "CODEX_CI" || upper == "CODEX_THREAD_ID" {
            return Some("Codex".to_string());
        }
        if upper == "CURSOR_AGENT" || upper == "CURSOR_TRACE_ID" {
            return Some("Cursor".to_string());
        }
        if upper == "AIDER_MODEL" || upper == "AIDER_CHAT_HISTORY_FILE" {
            return Some("Aider".to_string());
        }
        if upper == "ANTIGRAVITY_SESSION" || upper == "AGY_CONVERSATION_ID" {
            return Some("Antigravity".to_string());
        }
    }
    None
}

fn agent_label_from_comm(comm: &str) -> Option<&'static str> {
    let base = base_name(comm).to_ascii_lowercase();
    match base.as_str() {
        "claude" | "claude-code" => Some("Claude"),
        "codex" => Some("Codex"),
        "cursor" | "cursor-agent" => Some("Cursor"),
        "antigravity" => Some("Antigravity"),
        "aider" => Some("Aider"),
        "windsurf" => Some("Windsurf"),
        "opencode" => Some("OpenCode"),
        "gemini" | "gemini-cli" => Some("Gemini"),
        _ => None,
    }
}

/// Classify a process's runtime icon bucket (`next`, `vite`, `node`, `rust`,
/// `python`, `go`, `db`, `container`, `agent`, `browser`, `service`) and clean
/// display label. Callers must pass already-redacted `args` when secrets are hidden.
pub fn classify_runtime(
    comm: &str,
    args: &[String],
    supervisor: Option<&SupervisorInfo>,
) -> RuntimeMeta {
    let base = base_name(comm);
    let lower = base.to_ascii_lowercase();

    // Databases & local infrastructure stores
    if let Some(db_name) = database_display_name(&lower) {
        return RuntimeMeta {
            runtime: "db".to_string(),
            display_name: db_name.to_string(),
        };
    }

    // Explicit Next.js / Vite detection (either direct binary or via node/bun/pnpm)
    if lower.starts_with("next-server") || lower == "next" || args_has_tool(args, "next") {
        let is_dev = args.iter().any(|a| a == "dev");
        return RuntimeMeta {
            runtime: "next".to_string(),
            display_name: if is_dev { "next dev" } else { "next-server" }.to_string(),
        };
    }
    if lower == "vite" || args_has_tool(args, "vite") {
        return RuntimeMeta {
            runtime: "vite".to_string(),
            display_name: "vite".to_string(),
        };
    }

    // JavaScript / TypeScript runtimes
    if matches!(
        lower.as_str(),
        "node" | "nodejs" | "bun" | "deno" | "tsx" | "ts-node" | "npm" | "pnpm" | "yarn"
    ) {
        let display = js_script_label(args).unwrap_or_else(|| base.to_string());
        return RuntimeMeta {
            runtime: "node".to_string(),
            display_name: display,
        };
    }

    // Python runtimes & servers
    if lower.starts_with("python")
        || matches!(
            lower.as_str(),
            "uvicorn" | "gunicorn" | "flask" | "fastapi" | "uv" | "pytest"
        )
    {
        let display = if lower.starts_with("python") {
            python_script_label(args).unwrap_or_else(|| base.to_string())
        } else {
            base.to_string()
        };
        return RuntimeMeta {
            runtime: "python".to_string(),
            display_name: display,
        };
    }

    // Rust & Go toolchains
    if matches!(
        lower.as_str(),
        "cargo" | "cargo-watch" | "bacon" | "rustc" | "rust-analyzer" | "whose"
    ) {
        return RuntimeMeta {
            runtime: "rust".to_string(),
            display_name: base.to_string(),
        };
    }
    if matches!(lower.as_str(), "go" | "air" | "gopls" | "dlv") {
        return RuntimeMeta {
            runtime: "go".to_string(),
            display_name: base.to_string(),
        };
    }

    // Container runtimes & proxies
    if matches!(
        lower.as_str(),
        "docker-proxy" | "rootlessport" | "pasta" | "podman" | "containerd"
    ) || supervisor.is_some_and(|sup| {
        matches!(
            sup.kind.as_str(),
            "docker" | "compose" | "podman" | "containerd" | "kubernetes"
        )
    }) {
        let display = supervisor
            .filter(|sup| sup.kind == "compose" && !sup.name.is_empty())
            .map(|sup| sup.name.clone())
            .unwrap_or_else(|| base.to_string());
        return RuntimeMeta {
            runtime: "container".to_string(),
            display_name: display,
        };
    }

    // Coding agents & IDE language servers
    if agent_label_from_comm(&lower).is_some() || lower == "language_server" {
        return RuntimeMeta {
            runtime: "agent".to_string(),
            display_name: base.to_string(),
        };
    }

    // Browsers
    if matches!(
        lower.as_str(),
        "chromium" | "chrome" | "google-chrome" | "brave" | "firefox" | "webkit"
    ) {
        return RuntimeMeta {
            runtime: "browser".to_string(),
            display_name: base.to_string(),
        };
    }

    RuntimeMeta {
        runtime: "service".to_string(),
        display_name: if base.is_empty() {
            "unknown".to_string()
        } else {
            base.to_string()
        },
    }
}

fn database_display_name(lower: &str) -> Option<&'static str> {
    match lower {
        "postgres" | "postmaster" => Some("postgres"),
        "mysqld" | "mariadbd" => Some("mysql"),
        "redis-server" => Some("redis"),
        "valkey-server" => Some("valkey"),
        "mongod" => Some("mongodb"),
        "memcached" => Some("memcached"),
        "clickhouse-server" => Some("clickhouse"),
        "cockroach" => Some("cockroachdb"),
        "rabbitmq-server" => Some("rabbitmq"),
        "nats-server" => Some("nats"),
        "minio" => Some("minio"),
        "mailpit" => Some("mailpit"),
        _ => None,
    }
}

fn args_has_tool(args: &[String], tool: &str) -> bool {
    args.iter().skip(1).take(4).any(|arg| {
        let b = base_name(arg).to_ascii_lowercase();
        b == tool || b == format!("{tool}.js") || b == format!("{tool}.mjs")
    })
}

fn safe_display_token(raw: &str) -> Option<String> {
    let base = base_name(raw);
    if base.is_empty()
        || base.len() > 36
        || base.starts_with('-')
        || base.contains("<redacted>")
        || base.contains("://")
        || base.contains('=')
        || looks_like_secret_token(base)
    {
        return None;
    }
    Some(base.to_string())
}

fn js_script_label(args: &[String]) -> Option<String> {
    for arg in args.iter().skip(1).take(6) {
        if arg.starts_with('-') {
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if lower.ends_with(".js")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
            || lower.ends_with(".ts")
            || lower.ends_with(".mts")
        {
            if let Some(name) = safe_display_token(arg) {
                return Some(name);
            }
        }
    }
    None
}

fn python_script_label(args: &[String]) -> Option<String> {
    let mut iter = args.iter().skip(1).take(8);
    while let Some(arg) = iter.next() {
        if arg == "-m" {
            if let Some(module) = iter.next() {
                return safe_display_token(module);
            }
        }
        if arg == "-c" {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        if arg.ends_with(".py") {
            return safe_display_token(arg);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts<'a>(
        comm: &'a str,
        args0: &'a str,
        cgroup: &'a str,
        env: &'a [(String, String)],
        ancestry: &'a [String],
        self_cgroup: &'a str,
    ) -> SupervisorFacts<'a> {
        SupervisorFacts {
            pid: 4242,
            comm,
            args0,
            exe: args0,
            cmdline: comm,
            cgroup,
            environ: env,
            ancestry_comms: ancestry,
            self_cgroup,
            same_unit_state: None,
        }
    }

    #[test]
    fn redacts_allowlisted_secrets_and_database_url() {
        let env = vec![
            ("PORT".into(), "3000".into()),
            ("NODE_ENV".into(), "test".into()),
            ("VITE_API_KEY".into(), "super-secret-value".into()),
            ("NEXT_PUBLIC_URL".into(), "http://localhost".into()),
            (
                "DATABASE_URL".into(),
                "postgres://user:super-secret-value@localhost/db".into(),
            ),
            ("UNRELATED".into(), "super-secret-value".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "super-secret-value".into()),
            ("HOST".into(), "127.0.0.1".into()),
        ];
        let filtered = filter_env(&env, false);
        let blob = serde_json::to_string(&filtered).unwrap();
        assert!(!blob.contains("super-secret-value"));
        assert!(blob.contains("3000"));
        assert!(blob.contains("http://localhost"));
        assert!(blob.contains("<redacted>"));
        assert!(filtered
            .iter()
            .any(|e| e.key == "VITE_API_KEY" && e.redacted));
        assert!(filtered
            .iter()
            .any(|e| e.key == "DATABASE_URL" && e.redacted));
        assert!(!filtered.iter().any(|e| e.key == "UNRELATED"));
        assert!(!filtered.iter().any(|e| e.key == "AWS_SECRET_ACCESS_KEY"));

        let shown = filter_env(&env, true);
        let raw = serde_json::to_string(&shown).unwrap();
        assert!(raw.contains("super-secret-value"));
        assert!(shown.iter().any(|e| e.key == "DATABASE_URL" && !e.redacted));
    }

    #[test]
    fn redacts_url_passwords_and_cmdline_secrets() {
        let env = vec![
            (
                "VITE_REDIS_URL".into(),
                "redis://:super-secret-value@localhost:6379/0".into(),
            ),
            (
                "NEXT_PUBLIC_CACHE_URL".into(),
                "https://app:super-secret-value@example.com/db".into(),
            ),
            ("VITE_DB_PWD".into(), "super-secret-value".into()),
            ("VITE_API_AUTH".into(), "super-secret-value".into()),
            ("NEXT_PUBLIC_DSN".into(), "super-secret-value".into()),
            ("VITE_CLOUD_CREDENTIALS".into(), "super-secret-value".into()),
            ("VITE_TOKEN_VAL".into(), "sk-live-super-secret-999".into()),
            (
                "INTERNAL_ADMIN_URL".into(),
                "https://admin:super-secret-value@internal.corp/db".into(),
            ),
        ];
        let filtered = filter_env(&env, false);
        let blob = serde_json::to_string(&filtered).unwrap();
        assert!(!blob.contains("super-secret-value"), "{blob}");
        assert!(!blob.contains("sk-live-super-secret-999"), "{blob}");
        assert!(
            !blob.contains("INTERNAL_ADMIN_URL") && !blob.contains("internal.corp"),
            "non-allowlisted URL env var must not bypass the allowlist: {blob}"
        );
        assert!(blob.contains("VITE_REDIS_URL"), "{blob}");
        assert!(
            blob.contains("redis://:<redacted>@localhost:6379/0"),
            "{blob}"
        );
        assert!(
            blob.contains("https://app:<redacted>@example.com/db"),
            "{blob}"
        );
        assert!(filtered
            .iter()
            .any(|e| e.key == "VITE_DB_PWD" && e.redacted));
        assert!(filtered
            .iter()
            .any(|e| e.key == "VITE_API_AUTH" && e.redacted));
        assert!(filtered
            .iter()
            .any(|e| e.key == "NEXT_PUBLIC_DSN" && e.redacted));
        assert!(filtered
            .iter()
            .any(|e| e.key == "VITE_CLOUD_CREDENTIALS" && e.redacted));
        assert!(filtered
            .iter()
            .any(|e| e.key == "VITE_TOKEN_VAL" && e.redacted));

        // Even with show_secrets=true, non-allowlisted vars stay excluded.
        let shown = filter_env(&env, true);
        assert!(!shown.iter().any(|e| e.key == "INTERNAL_ADMIN_URL"));

        let args = redact_cmdline(&[
            "node".into(),
            "server.js".into(),
            "--api-token=sk-live-secret".into(),
            "--password".into(),
            "hunter2".into(),
            "--pwd".into(),
            "-leadingdashpass".into(),
            "--port".into(),
            "3000".into(),
            "TOKEN=sekret".into(),
            "CUSTOM=ghp_1234567890abcdef".into(),
            "sk-ant-standalone123".into(),
            "xoxb-123456-slacktoken".into(),
            "AKIAIOSFODNN7EXAMPLE".into(),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U".into(),
            "Authorization: Bearer topsecretbearer".into(),
            "https://user:hunter2@example.com/x".into(),
        ]);
        let joined = args.join(" ");
        for leaked in [
            "sk-live-secret",
            "hunter2",
            "leadingdashpass",
            "sekret",
            "ghp_1234567890abcdef",
            "sk-ant-standalone123",
            "xoxb-123456-slacktoken",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9",
            "topsecretbearer",
        ] {
            assert!(!joined.contains(leaked), "leaked {leaked} in {joined}");
        }
        assert!(joined.contains("--api-token=<redacted>"), "{joined}");
        assert!(joined.contains("--password <redacted>"), "{joined}");
        assert!(joined.contains("--pwd <redacted>"), "{joined}");
        assert!(joined.contains("--port 3000"), "{joined}");
        assert!(joined.contains("TOKEN=<redacted>"), "{joined}");
        assert!(joined.contains("CUSTOM=<redacted>"), "{joined}");
        assert!(
            joined.contains("Authorization: Bearer <redacted>"),
            "{joined}"
        );
        assert!(
            joined.contains("https://user:<redacted>@example.com/x"),
            "{joined}"
        );
    }

    #[test]
    fn docker_proxy_and_systemd_block_pm2_blocks_compose_same_cgroup_does_not() {
        let proxy = classify(&facts(
            "docker-proxy -proto tcp -host-port 3000 -container-ip 172.17.0.2 -container-port 3000",
            "docker-proxy",
            "0::/system.slice/docker.service",
            &[],
            &[],
            "0::/user.slice/session.scope",
        ))
        .unwrap();
        assert_eq!(proxy.kind, "docker-proxy");
        assert!(proxy.blocks_kill);
        assert!(proxy.detail.contains("172.17.0.2"));

        let unit = classify(&facts(
            "nginx",
            "nginx",
            "0::/system.slice/nginx.service",
            &[],
            &[],
            "0::/user.slice/user-1000.slice/session-3.scope",
        ))
        .unwrap();
        assert_eq!(unit.kind, "systemd");
        assert_eq!(unit.name, "nginx.service");
        assert!(unit.blocks_kill);
        assert!(unit.stop.contains("systemctl stop nginx.service"));

        let hosted = "0::/system.slice/hosted-compute-agent.service/runner";
        let sibling = classify(&facts("python3", "python3", hosted, &[], &[], hosted)).unwrap();
        assert_eq!(sibling.kind, "systemd");
        assert_eq!(sibling.name, "hosted-compute-agent.service");
        assert!(
            !sibling.blocks_kill,
            "a service that also contains whose is not a respawn supervisor"
        );

        let parsed_state = parse_systemctl_show("Restart=always\nMainPID=4242\n").unwrap();
        assert_eq!(parsed_state.main_pid, 4242);
        assert_eq!(parsed_state.restart, "always");
        let mut main_facts = facts("agent", "agent", hosted, &[], &[], hosted);
        main_facts.same_unit_state = Some(&parsed_state);
        let restarting_main = classify(&main_facts).unwrap();
        assert!(
            restarting_main.blocks_kill,
            "same-unit MainPID with Restart=always must block without --force"
        );
        let no_restart = parse_systemctl_show("Restart=no\nMainPID=4242\n").unwrap();
        main_facts.same_unit_state = Some(&no_restart);
        assert!(
            !classify(&main_facts).unwrap().blocks_kill,
            "same-unit MainPID with Restart=no should not block"
        );

        let session = classify(&facts(
            "node",
            "node",
            "0::/user.slice/user-1000.slice/user@1000.service/session-3.scope",
            &[],
            &[],
            "0::/user.slice/user-1000.slice/user@1000.service/session-3.scope",
        ));
        assert!(session.is_none());

        let env = vec![
            ("COMPOSE_PROJECT_NAME".into(), "app".into()),
            ("COMPOSE_SERVICE".into(), "web".into()),
        ];
        let inside = classify(&facts(
            "node",
            "node",
            "0::/system.slice/docker-abc.scope",
            &env,
            &[],
            "0::/system.slice/docker-abc.scope",
        ))
        .unwrap();
        assert_eq!(inside.kind, "compose");
        assert!(!inside.blocks_kill);
        assert!(inside.stop.contains("docker compose -p app stop web"));

        let outside = classify(&facts(
            "node",
            "node",
            "0::/docker/0123456789abcdef0123456789abcdef",
            &env,
            &[],
            "0::/user.slice/session.scope",
        ))
        .unwrap();
        assert_eq!(outside.kind, "compose");
        assert!(outside.blocks_kill);

        let pm2_env = vec![("PM2_HOME".into(), "/home/dev/.pm2".into())];
        let pm2 = classify(&facts(
            "node",
            "node",
            "0::/user.slice/session.scope",
            &pm2_env,
            &[],
            "0::/user.slice/session.scope",
        ))
        .unwrap();
        assert_eq!(pm2.kind, "pm2");
        assert!(pm2.blocks_kill);
    }

    #[test]
    fn sensitive_daemons_match_exe_basename() {
        assert!(is_sensitive_daemon("postgres", "postgres", ""));
        assert!(is_sensitive_daemon(
            "postgres",
            "/usr/lib/postgresql/16/bin/postgres",
            ""
        ));
        assert!(!is_sensitive_daemon("node", "node", "/usr/bin/node"));
    }

    #[test]
    fn detects_coding_agent_launcher_from_ancestry_or_env() {
        let chain = vec![
            "systemd".to_string(),
            "tmux".to_string(),
            "claude".to_string(),
            "zsh".to_string(),
            "node".to_string(),
        ];
        assert_eq!(detect_launcher(&chain, &[]).as_deref(), Some("Claude"));

        let nested = vec![
            "antigravity".to_string(),
            "zsh".to_string(),
            "codex".to_string(),
            "python3".to_string(),
        ];
        assert_eq!(detect_launcher(&nested, &[]).as_deref(), Some("Codex"));

        let env = vec![("CLAUDECODE".to_string(), "1".to_string())];
        assert_eq!(
            detect_launcher(&["zsh".to_string(), "node".to_string()], &env).as_deref(),
            Some("Claude")
        );
        assert_eq!(
            detect_launcher(&["systemd".to_string(), "zsh".to_string()], &[]),
            None
        );
    }

    #[test]
    fn classifies_runtimes_and_never_leaks_redacted_secrets_in_display_name() {
        let next = classify_runtime(
            "node",
            &[
                "node".into(),
                "./node_modules/.bin/next".into(),
                "dev".into(),
                "--turbo".into(),
            ],
            None,
        );
        assert_eq!(next.runtime, "next");
        assert_eq!(next.display_name, "next dev");

        let vite = classify_runtime(
            "node",
            &["node".into(), "/app/node_modules/.bin/vite".into()],
            None,
        );
        assert_eq!(vite.runtime, "vite");
        assert_eq!(vite.display_name, "vite");

        let ts = classify_runtime(
            "node",
            &["node".into(), "--watch".into(), "src/server.ts".into()],
            None,
        );
        assert_eq!(ts.runtime, "node");
        assert_eq!(ts.display_name, "server.ts");

        let py = classify_runtime(
            "python3",
            &[
                "python3".into(),
                "-m".into(),
                "http.server".into(),
                "3000".into(),
            ],
            None,
        );
        assert_eq!(py.runtime, "python");
        assert_eq!(py.display_name, "http.server");

        let pg = classify_runtime("postgres", &["postgres".into()], None);
        assert_eq!(pg.runtime, "db");
        assert_eq!(pg.display_name, "postgres");

        let rust = classify_runtime("cargo-watch", &["cargo-watch".into()], None);
        assert_eq!(rust.runtime, "rust");

        // Passing redacted argv with secret-like tokens never leaks them into display_name.
        let redacted = redact_cmdline(&[
            "python3".into(),
            "-m".into(),
            "sk-live-SECRET-TOKEN-9999".into(),
            "--token=sk-live-SECRET-TOKEN-9999".into(),
        ]);
        let safe = classify_runtime("python3", &redacted, None);
        assert_eq!(safe.display_name, "python3");
        assert!(!safe.display_name.contains("SECRET"));
    }
}
