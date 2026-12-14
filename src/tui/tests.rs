use super::*;
use crate::model::{FlowReport, PortBrief, ProcessNode, ProjectNode};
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
                    start_ticks: 1,
                    pid: 1001,
                    comm: "node".to_string(),
                    cmdline: "node server.js".to_string(),
                    cwd: Some("/work/app".to_string()),
                    ancestry: vec!["systemd".to_string(), "zsh".to_string(), "node".to_string()],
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
                        inode: 1,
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
                    start_ticks: 1,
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
                    runtime: Some("python".to_string()),
                    display_name: Some("http.server".to_string()),
                    env: Vec::new(),
                    listens: vec![PortBrief {
                        inode: 2,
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
    render_at(app, 100, 20)
}

fn render_at(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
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

fn fixture() -> App {
    App::new(sample_topology(), true)
}

#[test]
fn layout_keeps_identity_filter_and_selection_visible() {
    let mut app = fixture();
    app.data.projects[0].label = "/a/long/path/".repeat(20);
    app.color = false;
    let mut reordered = app.data.clone();
    reordered.projects[0].processes.reverse();
    let mut rows = rows_of(&app);
    app.update(reordered, Instant::now(), &mut rows);
    assert_eq!(app.selected, 1);
    for (w, h) in [(80, 24), (120, 36)] {
        let screen = render_at(&app, w, h);
        let line = screen.lines().find(|line| line.contains(":3000")).unwrap();
        for text in ["›", "server.js", "1001", "app/main", "idle 14m"] {
            assert!(line.contains(text), "{line}");
        }
        assert!(screen.contains("q quit"));
    }
    app.selected = 0;
    app.collapsed.insert(app.data.projects[0].label.clone());
    let folded = rows_of(&app);
    assert_eq!(folded.len(), 1);
    assert!(folded[0].listener.is_none());
    app.filter = ":8000".into();
    let filtered = render_at(&app, 80, 24);
    assert!(filtered.contains("/ :8000") && filtered.contains("http.server"));
    assert!(!filtered.contains(":3000"));
    let p = &mut app.data.projects[0].processes[0];
    p.pid = 0;
    p.listens[0].owner_status = "other-uid".into();
    assert!(rows_of(&app)[0].listener.is_none());
    let screen = render_at(&app, 80, 24);
    assert!(screen.contains("other-uid") && screen.contains("uid 1000"));
}

#[test]
fn filtering_out_a_second_owner_does_not_enable_cleanup() {
    let mut app = fixture();
    let processes = &mut app.data.projects[0].processes;
    processes[1].listens = processes[0].listens.clone();
    app.data.warnings.push("Test warning".into());
    for (w, h) in [(80, 24), (120, 36)] {
        let screen = render_at(&app, w, h);
        assert!(screen.contains("1001") && screen.contains("2002"));
        assert!(screen.contains("Shared port") && screen.contains("Test warning"));
        assert!(screen.contains("q quit"));
    }
    app.filter = "server.js".into();
    let rows = rows_of(&app);
    assert_eq!(rows.len(), 1);
    assert!(rows[0].listener.is_none());
}

#[test]
fn confirmation_keeps_the_last_pid_reachable() {
    let mut app = fixture();
    let listener = rows_of(&app)[0].listener.clone().unwrap();
    app.confirm = Some(ConfirmKill {
        review: Review {
            listener,
            members: vec![(1001, 1)],
            warning: None,
        },
        scroll: u16::MAX,
        prompt: format!(
            "kill listener subtree on :3000 (pids {}9876543)? y / n",
            "1234567, ".repeat(200)
        ),
    });
    assert!(render_at(&app, 80, 24).contains("9876543"));
}

#[test]
fn cleanup_ignores_paste_repeats_and_input_when_the_prompt_is_hidden() {
    let mut app = fixture();
    let rows = rows_of(&app);
    app.confirm = Some(ConfirmKill {
        review: Review {
            listener: rows[0].listener.clone().unwrap(),
            members: vec![(1001, 1)],
            warning: None,
        },
        scroll: 0,
        prompt: "Confirm cleanup?".into(),
    });
    let yes = KeyEvent::from(KeyCode::Char('y'));
    app.paste("y\n");
    assert!(app.confirm.is_some());
    app.key(yes, &rows, Rect::new(0, 0, 40, 10));
    assert!(app.confirm.is_some());
    let repeat = KeyEvent {
        kind: KeyEventKind::Repeat,
        ..yes
    };
    app.key(repeat, &rows, Rect::new(0, 0, 80, 24));
    assert!(app.confirm.is_some());
    press(&mut app, KeyCode::Esc);
    assert!(app.confirm.is_none());
    assert!(app.status.contains("cancelled"));
}

#[test]
fn tui_renders_list_filter_detail_outbound_and_confirm_prompt() {
    let mut app = fixture();
    // 1. Listener list renders both rows with kernel idle & no clients badges.
    let screen = render_screen(&app);
    assert!(screen.contains("Ports 2"), "{screen}");
    assert!(screen.contains(":3000"), "{screen}");
    assert!(screen.contains("idle 14m"), "{screen}");
    assert!(screen.contains(":8000"), "{screen}");
    assert!(screen.contains("no clients (up 1h)"), "{screen}");

    // 2. Filter narrows rows cleanly.
    app.filtering = true;
    app.filter = "8000".to_string();
    let filtered = render_screen(&app);
    assert!(filtered.contains("/ 8000"), "{filtered}");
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
        review: Review {
            listener: rows_of(&app)[0].listener.clone().unwrap(),
            members: vec![(1001, 1)],
            warning: None,
        },
        scroll: 0,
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
    app.tab = Tab::Outbound;
    let outbound = render_screen(&app);
    assert!(outbound.contains("Outbound 1"), "{outbound}");
    assert!(outbound.contains("93.184.216.34:443"), "{outbound}");
    assert!(outbound.contains("recv 4.0 KiB") && outbound.contains("sent 1.0 KiB"));
}

fn press(app: &mut App, code: KeyCode) {
    assert!(!app.key(KeyEvent::from(code), &rows_of(app), Rect::new(0, 0, 80, 24)));
}

fn session(id: &str) -> SessionListEntry {
    SessionListEntry {
        id: id.into(),
        command: vec!["codex".into(), "--token".into(), "hidden_value".into()],
        started_at: "2026-12-12T08:21:01Z".into(),
        ended_at: None,
        exit_code: None,
        proxy_enabled: false,
        process_count: 4,
        port_count: 2,
        remote_count: 6,
        leftover_port_count: 0,
    }
}

#[test]
fn search_and_palette_have_independent_focus_and_never_confirm_by_paste() {
    let mut app = fixture();
    press(&mut app, KeyCode::Char('/'));
    app.paste("repo:app pid:1001\nlauncher:Claude :3000");
    press(&mut app, KeyCode::Enter);
    let screen = render_at(&app, 80, 24);
    assert!(
        screen.contains("1 / 2") && !screen.contains(":8000"),
        "{screen}"
    );
    app.filter = ":300".into();
    assert!(rows_of(&app).is_empty());
    press(&mut app, KeyCode::Esc);
    app.key(
        KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL),
        &rows_of(&app),
        Rect::new(0, 0, 80, 24),
    );
    assert!(render_at(&app, 80, 24).contains("Actions"));
    app.paste("outbound");
    press(&mut app, KeyCode::Enter);
    assert_eq!(app.tab, Tab::Outbound);
    assert!(app.palette.is_none());
    press(&mut app, KeyCode::Char('/'));
    app.paste("state:established");
    press(&mut app, KeyCode::Enter);
    assert_eq!(rows_of(&app).len(), 1);
    press(&mut app, KeyCode::Char('o'));
    press(&mut app, KeyCode::Char('p'));
    press(&mut app, KeyCode::Char('k'));
    assert!(app.confirm.is_none() && app.status.contains("Resume"));
    press(&mut app, KeyCode::Char('?'));
    app.paste("cleanup");
    assert!(render_at(&app, 80, 24).contains("No matches"));
    press(&mut app, KeyCode::Esc);
    app.paste("ky");
    assert!(app.confirm.is_none());
}

#[test]
fn worktrees_can_be_selected_and_shared_ports_stay_protected() {
    let mut app = fixture();
    let mut second = app.data.projects[0].clone();
    second.label = "app @ /work/preview (preview)".into();
    second.branch = Some("preview".into());
    second.processes.truncate(1);
    second.processes[0].pid = 4001;
    app.data.projects.push(second);
    assert!(render_at(&app, 120, 36).contains("WORKTREES"));
    press(&mut app, KeyCode::Char('w'));
    app.paste("preview");
    press(&mut app, KeyCode::Enter);
    let rows = rows_of(&app);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cells[2], "4001");
    assert!(rows[0].listener.is_none());
    assert!(render_at(&app, 80, 24).contains("Shared port"));
    press(&mut app, KeyCode::Right);
    assert!(app.scope.is_none());
    press(&mut app, KeyCode::Left);
    assert_eq!(app.scope.as_deref(), Some("app @ /work/preview (preview)"));
    press(&mut app, KeyCode::Char(' '));
    assert!(rows_of(&app)[0].folded);
    press(&mut app, KeyCode::Enter);
    assert!(!rows_of(&app)[0].folded);
}

#[test]
fn session_commands_are_redacted_before_display_and_filtering() {
    let mut app = fixture();
    app.paused = true;
    app.set_sessions(Ok(vec![session("run-first")]));
    press(&mut app, KeyCode::Char('3'));
    let mut rows = rows_of(&app);
    let screen = render_at(&app, 120, 36);
    assert!(
        screen.contains("run-first") && screen.contains("<redacted>"),
        "{screen}"
    );
    assert!(!screen.contains("hidden_value"));
    app.set_sessions(Ok(vec![session("run-new"), session("run-first")]));
    app.update(sample_topology(), Instant::now(), &mut rows);
    assert_eq!(rows[app.selected].key, "session/run-first");
    app.filter = "hidden_value".into();
    assert!(rows_of(&app).is_empty());
    press(&mut app, KeyCode::Esc);
    app.set_sessions(Err(Error::new("unreadable")));
    assert!(render_at(&app, 80, 24).contains("Session data unavailable"));
    press(&mut app, KeyCode::Tab);
    assert_eq!(app.tab, Tab::Ports);
}

#[test]
fn chart_history_follows_the_binding_and_never_a_reused_number() {
    let mut app = fixture();
    let mut rows = rows_of(&app);
    let key = rows[0].key.clone();
    let mut data = sample_topology();
    let start = Instant::now();
    data.projects[0].processes[0].listens[0].bytes_received = Some(2048);
    app.update(data.clone(), start + Duration::from_secs(1), &mut rows);
    let screen = render_at(&app, 120, 36);
    assert!(
        screen.contains("1.0 KiB/s") && screen.contains("█"),
        "{screen}"
    );
    data.projects[0].processes[0].listens[0].inode += 1;
    app.update(data, start + Duration::from_secs(2), &mut rows);
    assert!(app.history.get(&key).is_none());
    assert_eq!(app.history.get(&rows[0].key).unwrap().latest(0), None);
    assert!(app.status.contains("Selection closed"));
}

#[test]
fn long_details_scroll_and_keyboard_selection_reaches_the_last_flow() {
    let mut app = fixture();
    app.data.projects[0].processes[0].cmdline = format!("{}end_marker", "路径".repeat(400));
    press(&mut app, KeyCode::Enter);
    for _ in 0..30 {
        press(&mut app, KeyCode::PageDown);
    }
    assert!(render_at(&app, 80, 24).contains("end_marker"));
    let flows = &mut app.data.projects[0].processes[0].outbound;
    let first = flows[0].clone();
    for i in 1..=135 {
        flows.push(FlowReport {
            remote: format!("192.0.2.{i}:443"),
            inode: 100 + i,
            ..first.clone()
        });
    }
    press(&mut app, KeyCode::Tab);
    press(&mut app, KeyCode::End);
    assert!(render_at(&app, 80, 24).contains("192.0.2.135:443"));
    for (w, h) in [(10, 4), (46, 14), (78, 18), (112, 26), (150, 50)] {
        let screen = render_at(&app, w, h);
        assert!(screen.contains("Whose"));
    }
}
