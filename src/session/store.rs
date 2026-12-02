use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::model::{
    SessionLeftoverPort, SessionLeftoverProcess, SessionListEntry, SessionListReport, SessionPort,
    SessionProcess, SessionRemote, SessionReport,
};

const MAX_SESSIONS: usize = 100;
const MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SessionRecord {
    Meta {
        id: String,
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        started_at: String,
        proxy_enabled: bool,
    },
    Process(SessionProcess),
    Port(SessionPort),
    Remote(SessionRemote),
    Summary {
        ended_at: String,
        exit_code: i32,
        leftover_processes: Vec<SessionLeftoverProcess>,
        leftover_ports: Vec<SessionLeftoverPort>,
    },
}

pub fn sessions_dir() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("WHOSE_STATE_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("sessions"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed).join("whose").join("sessions"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed)
                .join(".local")
                .join("state")
                .join("whose")
                .join("sessions"));
        }
    }
    Err(Error::new(
        "cannot determine session state directory (set XDG_STATE_HOME or HOME)",
    ))
}

pub fn ensure_sessions_dir() -> Result<PathBuf> {
    let dir = sessions_dir()?;
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

pub fn generate_session_id() -> String {
    let now = Utc::now();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mix = (nanos ^ (std::process::id().wrapping_mul(2654435761))) & 0xffff;
    format!("{}-{mix:04x}", now.format("%Y%m%d-%H%M%S"))
}

pub fn validate_session_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(Error::new(format!("invalid session id: {id}")));
    }
    Ok(())
}

pub fn init_session_file(report: &SessionReport) -> Result<PathBuf> {
    validate_session_id(&report.id)?;
    let dir = ensure_sessions_dir()?;
    let path = dir.join(format!("{}.jsonl", report.id));
    let meta = SessionRecord::Meta {
        id: report.id.clone(),
        command: report.command.clone(),
        cwd: report.cwd.clone(),
        started_at: report.started_at.clone(),
        proxy_enabled: report.proxy_enabled,
    };
    write_jsonl_atomic(&path, &[meta])?;
    Ok(path)
}

pub fn write_session(report: &SessionReport) -> Result<PathBuf> {
    validate_session_id(&report.id)?;
    let dir = ensure_sessions_dir()?;
    let path = dir.join(format!("{}.jsonl", report.id));
    let mut records = Vec::new();
    records.push(SessionRecord::Meta {
        id: report.id.clone(),
        command: report.command.clone(),
        cwd: report.cwd.clone(),
        started_at: report.started_at.clone(),
        proxy_enabled: report.proxy_enabled,
    });
    for proc in &report.processes {
        records.push(SessionRecord::Process(proc.clone()));
    }
    for port in &report.ports {
        records.push(SessionRecord::Port(port.clone()));
    }
    for remote in &report.remotes {
        records.push(SessionRecord::Remote(remote.clone()));
    }
    if let (Some(ended_at), Some(exit_code)) = (&report.ended_at, report.exit_code) {
        records.push(SessionRecord::Summary {
            ended_at: ended_at.clone(),
            exit_code,
            leftover_processes: report.leftover_processes.clone(),
            leftover_ports: report.leftover_ports.clone(),
        });
    }
    write_jsonl_atomic(&path, &records)?;
    let _ = prune_sessions(&dir, MAX_SESSIONS, Duration::from_secs(MAX_AGE_SECS));
    Ok(path)
}

pub fn load_session(id_or_latest: &str) -> Result<SessionReport> {
    let dir = sessions_dir()?;
    let target_id = if id_or_latest.eq_ignore_ascii_case("latest") {
        let listed = list_sessions()?;
        listed
            .sessions
            .first()
            .map(|entry| entry.id.clone())
            .ok_or_else(|| Error::new("no recorded sessions found"))?
    } else {
        validate_session_id(id_or_latest)?;
        id_or_latest.to_string()
    };
    let path = dir.join(format!("{target_id}.jsonl"));
    if !path.is_file() {
        return Err(Error::new(format!("session not found: {target_id}")));
    }
    parse_session_file(&path)
}

pub fn list_ended_sessions() -> Result<Vec<SessionReport>> {
    let dir = sessions_dir()?;
    let mut reports = Vec::new();
    if dir.is_dir() {
        for entry in fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("jsonl") {
                continue;
            }
            let Ok(report) = parse_session_file(&path) else {
                continue;
            };
            if report.ended_at.is_some() {
                reports.push(report);
            }
        }
    }
    reports.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(b.id.cmp(&a.id)));
    Ok(reports)
}

pub fn list_sessions() -> Result<SessionListReport> {
    let dir = sessions_dir()?;
    let mut sessions = Vec::new();
    if dir.is_dir() {
        for entry in fs::read_dir(&dir)?.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("jsonl") {
                continue;
            }
            let Ok(report) = parse_session_file(&path) else {
                continue;
            };
            sessions.push(SessionListEntry {
                id: report.id,
                command: report.command,
                started_at: report.started_at,
                ended_at: report.ended_at,
                exit_code: report.exit_code,
                proxy_enabled: report.proxy_enabled,
                process_count: report.processes.len(),
                port_count: report.ports.len(),
                remote_count: report.remotes.len(),
                leftover_port_count: report.leftover_ports.len(),
            });
        }
    }
    sessions.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(b.id.cmp(&a.id)));
    Ok(SessionListReport {
        state_dir: dir.to_string_lossy().into_owned(),
        sessions,
    })
}

fn parse_session_file(path: &Path) -> Result<SessionReport> {
    let text = fs::read_to_string(path)?;
    let fallback_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let mut report = SessionReport {
        id: fallback_id,
        command: Vec::new(),
        cwd: None,
        started_at: String::new(),
        ended_at: None,
        exit_code: None,
        proxy_enabled: false,
        processes: Vec::new(),
        ports: Vec::new(),
        remotes: Vec::new(),
        leftover_processes: Vec::new(),
        leftover_ports: Vec::new(),
    };
    let mut saw_meta = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<SessionRecord>(trimmed) else {
            continue;
        };
        match record {
            SessionRecord::Meta {
                id,
                command,
                cwd,
                started_at,
                proxy_enabled,
            } => {
                saw_meta = true;
                report.id = id;
                report.command = command;
                report.cwd = cwd;
                report.started_at = started_at;
                report.proxy_enabled = proxy_enabled;
            }
            SessionRecord::Process(proc) => report.processes.push(proc),
            SessionRecord::Port(port) => report.ports.push(port),
            SessionRecord::Remote(remote) => report.remotes.push(remote),
            SessionRecord::Summary {
                ended_at,
                exit_code,
                leftover_processes,
                leftover_ports,
            } => {
                report.ended_at = Some(ended_at);
                report.exit_code = Some(exit_code);
                report.leftover_processes = leftover_processes;
                report.leftover_ports = leftover_ports;
            }
        }
    }
    if !saw_meta {
        return Err(Error::new(format!(
            "session file {} missing meta header",
            path.display()
        )));
    }
    Ok(report)
}

fn write_jsonl_atomic(path: &Path, records: &[SessionRecord]) -> Result<()> {
    let tmp = path.with_extension(format!("jsonl.tmp.{}", std::process::id()));
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    for record in records {
        let line = serde_json::to_string(record)?;
        writeln!(file, "{line}")?;
    }
    file.flush()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn prune_sessions(dir: &Path, max_count: usize, max_age: Duration) -> Result<()> {
    let now = SystemTime::now();
    let mut files: Vec<(PathBuf, SystemTime)> = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("jsonl") {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .unwrap_or(UNIX_EPOCH);
        if now.duration_since(mtime).unwrap_or_default() > max_age {
            let _ = fs::remove_file(&path);
            continue;
        }
        files.push((path, mtime));
    }
    if files.len() > max_count {
        files.sort_by(|a, b| b.1.cmp(&a.1).then(b.0.cmp(&a.0)));
        for (old, _) in files.into_iter().skip(max_count) {
            let _ = fs::remove_file(old);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn validates_session_ids_against_path_traversal() {
        assert!(validate_session_id("20261201-030512-a1b2").is_ok());
        assert!(validate_session_id("abc_123").is_ok());
        assert!(validate_session_id("").is_err());
        assert!(validate_session_id("../etc/passwd").is_err());
        assert!(validate_session_id("a/b").is_err());
        assert!(validate_session_id("a.jsonl").is_err());
    }

    #[test]
    fn writes_reads_and_prunes_jsonl_sessions() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = Tmp(std::env::temp_dir().join(format!("whose-store-{nonce}")));
        fs::create_dir_all(&dir.0).unwrap();

        let report = SessionReport {
            id: "20261201-030000-0001".to_string(),
            command: vec!["node".to_string(), "server.js".to_string()],
            cwd: Some("/tmp".to_string()),
            started_at: "2026-12-01T03:00:00Z".to_string(),
            ended_at: Some("2026-12-01T03:01:00Z".to_string()),
            exit_code: Some(0),
            proxy_enabled: true,
            processes: vec![SessionProcess {
                pid: 42,
                ppid: 1,
                start_ticks: 100,
                comm: "node".to_string(),
                cmdline: "node server.js".to_string(),
                first_seen: "2026-12-01T03:00:00Z".to_string(),
                last_seen: "2026-12-01T03:01:00Z".to_string(),
            }],
            ports: Vec::new(),
            remotes: Vec::new(),
            leftover_processes: Vec::new(),
            leftover_ports: Vec::new(),
        };
        let path = dir.0.join(format!("{}.jsonl", report.id));
        let records = vec![
            SessionRecord::Meta {
                id: report.id.clone(),
                command: report.command.clone(),
                cwd: report.cwd.clone(),
                started_at: report.started_at.clone(),
                proxy_enabled: report.proxy_enabled,
            },
            SessionRecord::Process(report.processes[0].clone()),
            SessionRecord::Summary {
                ended_at: "2026-12-01T03:01:00Z".to_string(),
                exit_code: 0,
                leftover_processes: Vec::new(),
                leftover_ports: Vec::new(),
            },
        ];
        write_jsonl_atomic(&path, &records).unwrap();
        #[cfg(unix)]
        {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let parsed = parse_session_file(&path).unwrap();
        assert_eq!(parsed.id, report.id);
        assert_eq!(parsed.exit_code, Some(0));
        assert_eq!(parsed.processes.len(), 1);
        assert!(parsed.proxy_enabled);

        // Create 4 more files and prune to max_count=2.
        for i in 2..=5 {
            let extra = dir.0.join(format!("20261201-03000{i}-000{i}.jsonl"));
            write_jsonl_atomic(&extra, &records).unwrap();
        }
        prune_sessions(&dir.0, 2, Duration::from_secs(3600)).unwrap();
        let remaining: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jsonl"))
            .collect();
        assert_eq!(remaining.len(), 2);
    }
}
