use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Terminal;

use crate::engine::topology;
use crate::error::{Error, Result};
use crate::kill::free_port;
use crate::model::{
    format_bytes, format_idle_ms, parse_port_spec, KillOpts, ProcessNode, QueryOpts, Topology,
};

struct Row {
    label: String,
    detail: String,
    port: Option<u16>,
}

struct ConfirmKill {
    port: u16,
    prompt: String,
}

struct App {
    data: Topology,
    outbound: bool,
    filter: String,
    filtering: bool,
    selected: usize,
    detail: bool,
    confirm: Option<ConfirmKill>,
    status: String,
    fetched: Instant,
}

pub fn run() -> Result<i32> {
    if !io::stdout().is_terminal() {
        return Err(Error::new("whose watch needs a terminal"));
    }
    enable_raw_mode().map_err(|err| Error::new(err.to_string()))?;
    let guard = RawGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|err| Error::new(err.to_string()))?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|err| Error::new(err.to_string()))?;
    let mut app = App {
        data: fetch().unwrap_or_else(|err| empty_topology(err.to_string())),
        outbound: false,
        filter: String::new(),
        filtering: false,
        selected: 0,
        detail: false,
        confirm: None,
        status: "j/down move  / filter  enter detail  o outbound  k kill  q quit".to_string(),
        fetched: Instant::now(),
    };
    let code = loop {
        if app.fetched.elapsed() >= Duration::from_secs(1) && app.confirm.is_none() {
            match fetch() {
                Ok(data) => {
                    app.data = data;
                    app.fetched = Instant::now();
                }
                Err(err) => app.status = err.to_string(),
            }
        }
        let rows = rows_of(&app);
        if app.selected >= rows.len() && !rows.is_empty() {
            app.selected = rows.len() - 1;
        }
        terminal
            .draw(|frame| draw(frame, &app, &rows))
            .map_err(|err| Error::new(err.to_string()))?;
        if !event::poll(Duration::from_millis(200)).map_err(|err| Error::new(err.to_string()))? {
            continue;
        }
        let event = event::read().map_err(|err| Error::new(err.to_string()))?;
        let Event::Key(key) = event else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            break 0;
        }
        if let Some(pending) = app.confirm.as_ref() {
            let port = pending.port;
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    app.confirm = None;
                    app.status = kill_port(port);
                    app.fetched = Instant::now() - Duration::from_secs(2);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    app.confirm = None;
                    app.status = "kill cancelled".to_string();
                }
                _ => {}
            }
            continue;
        }
        if app.filtering {
            match key.code {
                KeyCode::Esc => {
                    app.filtering = false;
                    app.filter.clear();
                }
                KeyCode::Enter => app.filtering = false,
                KeyCode::Backspace => {
                    app.filter.pop();
                }
                KeyCode::Char(ch) => app.filter.push(ch),
                _ => {}
            }
            app.selected = 0;
            continue;
        }
        match key.code {
            KeyCode::Char('q') => break 0,
            KeyCode::Char('/') => app.filtering = true,
            KeyCode::Enter => app.detail = !app.detail,
            KeyCode::Char('o') => {
                app.outbound = !app.outbound;
                app.selected = 0;
                app.detail = false;
            }
            KeyCode::Char('k') => {
                if app.outbound {
                    app.status = "kill applies to listeners; press o to leave outbound".to_string();
                } else if let Some(port) = rows.get(app.selected).and_then(|row| row.port) {
                    match preview_kill(port) {
                        Ok(confirm) => app.confirm = Some(confirm),
                        Err(reason) => app.status = reason,
                    }
                }
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if app.selected + 1 < rows.len() {
                    app.selected += 1;
                }
            }
            KeyCode::Up | KeyCode::Char('u') => {
                app.selected = app.selected.saturating_sub(1);
            }
            KeyCode::Char('r') => app.fetched = Instant::now() - Duration::from_secs(2),
            _ => {}
        }
    };
    drop(terminal);
    drop(guard);
    Ok(code)
}

fn fetch() -> Result<Topology> {
    topology(&QueryOpts {
        show_secrets: false,
    })
}

fn empty_topology(warning: String) -> Topology {
    Topology {
        socket_source: "unavailable".to_string(),
        projects: Vec::new(),
        warnings: vec![warning],
    }
}

fn preview_kill(port: u16) -> std::result::Result<ConfirmKill, String> {
    let spec = parse_port_spec(&port.to_string()).map_err(|err| err.to_string())?;
    let report = free_port(
        spec,
        KillOpts {
            yes: false,
            force: false,
            grace_ms: 2000,
            interactive: false,
            dry_run: true,
            require_yes: false,
            tree: true,
            show_secrets: false,
        },
    )
    .map_err(|err| err.to_string())?;
    if let Some(blocked) = report
        .actions
        .iter()
        .find(|a| matches!(a.result.as_str(), "refused" | "needs-force" | "unmapped"))
    {
        return Err(format!("cannot kill :{port}: {}", blocked.detail));
    }
    if let Some(warn) = report.actions.iter().find(|a| a.result == "needs-confirm") {
        return Ok(ConfirmKill {
            port,
            prompt: format!(
                "WARNING: {}. Kill listener subtree on :{port}? y / n",
                warn.detail
            ),
        });
    }
    if report.pids.is_empty() {
        return Err(report.message);
    }
    let pids = report
        .pids
        .iter()
        .map(|pid| pid.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    Ok(ConfirmKill {
        port,
        prompt: format!("kill listener subtree on :{port} (pids {pids})? y / n"),
    })
}

fn kill_port(port: u16) -> String {
    let spec = match parse_port_spec(&port.to_string()) {
        Ok(spec) => spec,
        Err(err) => return err.to_string(),
    };
    match free_port(
        spec,
        KillOpts {
            yes: true,
            force: false,
            grace_ms: 2000,
            interactive: false,
            dry_run: false,
            require_yes: false,
            tree: true,
            show_secrets: false,
        },
    ) {
        Ok(report) => report.message,
        Err(err) => err.to_string(),
    }
}

fn rows_of(app: &App) -> Vec<Row> {
    let mut rows = Vec::new();
    for project in &app.data.projects {
        for process in &project.processes {
            if app.outbound {
                for flow in &process.outbound {
                    rows.push(Row {
                        label: format!(
                            "{}  {} {} {} -> {}",
                            project.label, flow.protocol, flow.state, flow.local, flow.remote
                        ),
                        detail: process_detail(process, &project.label),
                        port: None,
                    });
                }
            } else {
                for listen in &process.listens {
                    let warning = listen.warning.as_deref().unwrap_or("");
                    let idle = if let Some(ms) = listen.idle_ms {
                        format!("  idle {}", format_idle_ms(ms))
                    } else if listen.idle_status.as_deref() == Some("no_clients") {
                        if process.uptime.is_empty() {
                            "  no clients".to_string()
                        } else {
                            format!("  no clients (up {})", process.uptime)
                        }
                    } else {
                        String::new()
                    };
                    rows.push(Row {
                        label: format!(
                            "{}  :{} {} {} {} pid {}{idle}",
                            project.label,
                            listen.port,
                            listen.protocol,
                            listen.state,
                            listen.local,
                            process.pid
                        ),
                        detail: format!("{}\n{warning}", process_detail(process, &project.label)),
                        port: Some(listen.port),
                    });
                }
            }
        }
    }
    if app.filter.is_empty() {
        return rows;
    }
    let needle = app.filter.to_ascii_lowercase();
    rows.into_iter()
        .filter(|row| {
            row.label.to_ascii_lowercase().contains(&needle)
                || row.detail.to_ascii_lowercase().contains(&needle)
        })
        .collect()
}

fn process_detail(process: &ProcessNode, project: &str) -> String {
    let chain = process.ancestry.join(" → ");
    let supervisor = process
        .supervisor
        .as_deref()
        .map(|name| {
            let stop = process.stop.as_deref().unwrap_or("");
            format!("supervisor {name} {stop}")
        })
        .unwrap_or_default();
    let env = process
        .env
        .iter()
        .map(|item| format!("{}={}", item.key, item.value))
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "{project}\n{}  up {}  rss {}\n{chain}\n{supervisor}\n{env}",
        process.cmdline,
        process.uptime,
        format_bytes(process.rss_bytes)
    )
}

fn draw(frame: &mut ratatui::Frame, app: &App, rows: &[Row]) {
    let detail_len = if app.detail { 12 } else { 3 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(detail_len),
            Constraint::Length(1),
        ])
        .split(frame.area());
    let title = if app.filtering {
        format!("filter /{}", app.filter)
    } else if app.outbound {
        format!("whose outbound  {}", app.data.socket_source)
    } else {
        format!("whose  {}", app.data.socket_source)
    };
    frame.render_widget(Paragraph::new(title), chunks[0]);
    let items: Vec<ListItem> = rows
        .iter()
        .map(|row| ListItem::new(Line::from(Span::raw(row.label.clone()))))
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(if app.outbound {
                    "outbound"
                } else {
                    "listeners"
                }),
        )
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    let mut state = ListState::default();
    if !rows.is_empty() {
        state.select(Some(app.selected));
    }
    frame.render_stateful_widget(list, chunks[1], &mut state);
    let detail = if let Some(pending) = &app.confirm {
        pending.prompt.clone()
    } else {
        rows.get(app.selected)
            .map(|row| row.detail.clone())
            .unwrap_or_else(|| "no sockets".to_string())
    };
    let detail_style = if app.confirm.is_some() {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default()
    };
    frame.render_widget(
        Paragraph::new(detail)
            .style(detail_style)
            .block(Block::default().borders(Borders::ALL).title("detail"))
            .wrap(Wrap { trim: false }),
        chunks[2],
    );
    let footer = if app.data.warnings.is_empty() {
        app.status.clone()
    } else {
        format!("{}  {}", app.status, app.data.warnings[0])
    };
    frame.render_widget(
        Paragraph::new(footer).style(Style::default().fg(Color::DarkGray)),
        chunks[3],
    );
}

struct RawGuard;

impl Drop for RawGuard {
    fn drop(&mut self) {
        let mut out = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen, crossterm::cursor::Show);
        let _ = disable_raw_mode();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{FlowReport, PortBrief, ProjectNode};
    use ratatui::backend::TestBackend;

    fn sample_topology() -> Topology {
        Topology {
            socket_source: "sock_diag".to_string(),
            projects: vec![ProjectNode {
                label: "app @ /work/app (main)".to_string(),
                repo: Some("app".to_string()),
                worktree: Some("/work/app".to_string()),
                branch: Some("main".to_string()),
                processes: vec![
                    ProcessNode {
                        pid: 1001,
                        comm: "node".to_string(),
                        cmdline: "node server.js".to_string(),
                        cwd: Some("/work/app".to_string()),
                        ancestry: vec![
                            "systemd".to_string(),
                            "zsh".to_string(),
                            "node".to_string(),
                        ],
                        uptime: "2h".to_string(),
                        uptime_secs: 7200,
                        rss_bytes: 16 * 1024 * 1024,
                        supervisor: None,
                        stop: None,
                        launcher: Some("Claude".to_string()),
                        runtime: Some("node".to_string()),
                        display_name: Some("server.js".to_string()),
                        env: Vec::new(),
                        listens: vec![PortBrief {
                            protocol: "tcp".to_string(),
                            state: "LISTEN".to_string(),
                            local: "127.0.0.1:3000".to_string(),
                            port: 3000,
                            exposure: "loopback".to_string(),
                            warning: None,
                            uid: 1000,
                            owner_status: "known".to_string(),
                            tcp: None,
                            idle_ms: Some(14 * 60 * 1000),
                            idle_status: Some("active".to_string()),
                            active_clients: Some(1),
                            bytes_sent: Some(2048),
                            bytes_received: Some(1024),
                        }],
                        outbound: vec![FlowReport {
                            protocol: "tcp".to_string(),
                            state: "ESTABLISHED".to_string(),
                            direction: "outbound".to_string(),
                            local: "127.0.0.1:50000".to_string(),
                            remote: "93.184.216.34:443".to_string(),
                            uid: 1000,
                            inode: 42,
                            rtt_us: Some(15_000),
                            rtt_ms: Some(15.0),
                            total_retrans: Some(0),
                            bytes_acked: Some(1024),
                            bytes_received: Some(4096),
                            bytes_sent: Some(1024),
                            idle_ms: Some(2000),
                        }],
                    },
                    ProcessNode {
                        pid: 2002,
                        comm: "python3".to_string(),
                        cmdline: "python3 -m http.server 8000".to_string(),
                        cwd: Some("/work/app".to_string()),
                        ancestry: vec!["systemd".to_string(), "python3".to_string()],
                        uptime: "1h".to_string(),
                        uptime_secs: 3600,
                        rss_bytes: 8 * 1024 * 1024,
                        supervisor: None,
                        stop: None,
                        launcher: Some("Claude".to_string()),
                        runtime: Some("node".to_string()),
                        display_name: Some("server.js".to_string()),
                        env: Vec::new(),
                        listens: vec![PortBrief {
                            protocol: "tcp".to_string(),
                            state: "LISTEN".to_string(),
                            local: "127.0.0.1:8000".to_string(),
                            port: 8000,
                            exposure: "loopback".to_string(),
                            warning: None,
                            uid: 1000,
                            owner_status: "known".to_string(),
                            tcp: None,
                            idle_ms: None,
                            idle_status: Some("no_clients".to_string()),
                            active_clients: Some(0),
                            bytes_sent: None,
                            bytes_received: None,
                        }],
                        outbound: Vec::new(),
                    },
                ],
            }],
            warnings: Vec::new(),
        }
    }

    fn render_screen(app: &App) -> String {
        let backend = TestBackend::new(100, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        let rows = rows_of(app);
        terminal.draw(|frame| draw(frame, app, &rows)).unwrap();
        let buf = terminal.backend().buffer();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn tui_renders_list_filter_detail_outbound_and_confirm_prompt() {
        let mut app = App {
            data: sample_topology(),
            outbound: false,
            filter: String::new(),
            filtering: false,
            selected: 0,
            detail: false,
            confirm: None,
            status: "j/down move  / filter  enter detail  o outbound  k kill  q quit".to_string(),
            fetched: Instant::now(),
        };

        // 1. Listener list renders both rows with kernel idle & no clients badges.
        let screen = render_screen(&app);
        assert!(screen.contains("listeners"), "{screen}");
        assert!(screen.contains(":3000"), "{screen}");
        assert!(screen.contains("idle 14m"), "{screen}");
        assert!(screen.contains(":8000"), "{screen}");
        assert!(screen.contains("no clients (up 1h)"), "{screen}");

        // 2. Filter narrows rows cleanly.
        app.filtering = true;
        app.filter = "8000".to_string();
        let filtered = render_screen(&app);
        assert!(filtered.contains("filter /8000"), "{filtered}");
        assert!(filtered.contains(":8000"), "{filtered}");
        assert!(!filtered.contains(":3000"), "{filtered}");

        // 3. Detail pane displays ancestry and memory.
        app.filtering = false;
        app.filter.clear();
        app.detail = true;
        let detailed = render_screen(&app);
        assert!(detailed.contains("node server.js"), "{detailed}");
        assert!(detailed.contains("16.0 MiB"), "{detailed}");

        // 4. Confirm prompt shows subtree wording and pinned port/pids.
        app.confirm = Some(ConfirmKill {
            port: 3000,
            prompt: "kill listener subtree on :3000 (pids 1001)? y / n".to_string(),
        });
        let confirming = render_screen(&app);
        assert!(
            confirming.contains("kill listener subtree on :3000 (pids 1001)? y / n"),
            "{confirming}"
        );
        assert!(!confirming.contains("process group"), "{confirming}");

        // 5. Outbound view switches title and shows remote flow.
        app.confirm = None;
        app.outbound = true;
        let outbound = render_screen(&app);
        assert!(outbound.contains("whose outbound"), "{outbound}");
        assert!(outbound.contains("93.184.216.34:443"), "{outbound}");
    }
}
