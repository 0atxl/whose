pub(crate) mod history;
pub(crate) mod rows;
#[cfg(test)]
mod tests;
mod view;

use std::collections::HashSet;
use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::Terminal;

use crate::context::redact_cmdline;
use crate::engine::{topology, ListenerId};
use crate::error::{Error, Result};
use crate::kill::{confirm_listener, review_listener, Review};
use crate::model::{QueryOpts, SessionListEntry, Topology};

use history::History;
use rows::{rows_of, worktrees, Row};
use view::draw;

struct ConfirmKill {
    review: Review,
    prompt: String,
    scroll: u16,
}

impl ConfirmKill {
    // Wrap between PIDs and leave the entire list accessible on small terminals.
    fn lines(&self, width: u16) -> Vec<String> {
        let mut lines = Vec::new();
        for line in self.prompt.lines() {
            let mut current = String::new();
            for word in line.split_whitespace() {
                if !current.is_empty() && current.len() + 1 + word.len() > usize::from(width) {
                    lines.push(std::mem::take(&mut current));
                }
                if !current.is_empty() {
                    current.push(' ');
                }
                current.push_str(word);
            }
            lines.push(current);
        }
        lines
    }

    fn max_scroll(&self, area: ratatui::layout::Rect) -> u16 {
        let height = area.height.saturating_sub(2);
        let count = self.lines(area.width.saturating_sub(2)).len();
        u16::try_from(count)
            .unwrap_or(u16::MAX)
            .saturating_sub(height)
    }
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

fn preview_kill(listener: ListenerId) -> std::result::Result<ConfirmKill, String> {
    let port = listener.port;
    let review = review_listener(listener).map_err(|err| err.to_string())?;
    let pids = review
        .members
        .iter()
        .map(|(pid, _)| pid.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let warning = review
        .warning
        .as_ref()
        .map(|s| format!("WARNING: {s}\n"))
        .unwrap_or_default();
    let prompt = format!("{warning}kill listener subtree on :{port} (pids {pids})? y / n");
    Ok(ConfirmKill {
        review,
        prompt,
        scroll: 0,
    })
}

struct RawGuard;

impl Drop for RawGuard {
    fn drop(&mut self) {
        let mut out = io::stdout();
        let _ = execute!(
            out,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            crossterm::cursor::Show
        );
        let _ = disable_raw_mode();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Ports,
    Outbound,
    Sessions,
}

impl Tab {
    pub const ALL: [Self; 3] = [Self::Ports, Self::Outbound, Self::Sessions];

    pub fn title(self) -> &'static str {
        match self {
            Self::Ports => "Ports",
            Self::Outbound => "Outbound",
            Self::Sessions => "Sessions",
        }
    }
}

struct App {
    data: Topology,
    sessions: Vec<SessionListEntry>,
    session_error: bool,
    history: History,
    tab: Tab,
    scope: Option<String>,
    collapsed: HashSet<String>,
    selected: usize,
    filter: String,
    filtering: bool,
    detail: bool,
    scroll: u16,
    color: bool,
    paused: bool,
    refresh: bool,
    palette: Option<Palette>,
    confirm: Option<ConfirmKill>,
    status: String,
}

#[derive(Default)]
struct Palette {
    query: String,
    selected: usize,
    groups: bool,
}

enum Action {
    Switch(Tab),
    Worktrees,
    Scope(Option<String>),
    Search,
    Reset,
    Inspect,
    Fold,
    Refresh,
    Pause,
    Preview,
    Quit,
}

struct Command {
    title: String,
    shortcut: &'static str,
    action: Action,
}

impl Palette {
    fn commands(&self, app: &App, row: Option<&Row>) -> Vec<Command> {
        let mut result = Vec::new();
        let query = self.query.to_lowercase();
        let mut add = |title: &str, shortcut, action| {
            if query
                .split_whitespace()
                .all(|s| title.to_lowercase().contains(s))
            {
                result.push(Command {
                    title: title.into(),
                    shortcut,
                    action,
                });
            }
        };
        if self.groups {
            add("All worktrees", "", Action::Scope(None));
            for group in worktrees(app) {
                add(
                    &format!("{}  ·  {}", group.name, group.id),
                    "",
                    Action::Scope(Some(group.id.into())),
                );
            }
            return result;
        }
        add("Search this view", "/", Action::Search);
        if row.is_some() {
            add(
                if app.detail {
                    "Close inspector"
                } else {
                    "Expand inspector"
                },
                "Enter",
                Action::Inspect,
            );
        }
        if app.tab != Tab::Sessions {
            add("Choose a worktree", "w", Action::Worktrees);
            if row.is_some() && app.filter.is_empty() {
                add("Fold or expand worktree", "Space", Action::Fold);
            }
        }
        if !app.filter.is_empty() || app.scope.is_some() {
            add("Clear filters and worktree", "Esc", Action::Reset);
        }
        add("Show ports", "1", Action::Switch(Tab::Ports));
        add(
            "Show outbound connections",
            "2",
            Action::Switch(Tab::Outbound),
        );
        add("Show sessions", "3", Action::Switch(Tab::Sessions));
        add(
            if app.paused {
                "Resume live updates"
            } else {
                "Pause live updates"
            },
            "p",
            Action::Pause,
        );
        add("Refresh now", "r", Action::Refresh);
        if !app.paused {
            if let Some(l) = row.and_then(|r| r.listener.as_ref()) {
                add(
                    &format!("Preview cleanup of :{} · PID {}", l.port, l.pid),
                    "k",
                    Action::Preview,
                );
            }
        }
        add("Quit Whose", "q", Action::Quit);
        result
    }
}

impl App {
    fn new(data: Topology, color: bool) -> Self {
        let mut history = History::default();
        history.sample(&data, Instant::now());
        Self {
            data,
            sessions: Vec::new(),
            session_error: false,
            history,
            tab: Tab::Ports,
            scope: None,
            collapsed: HashSet::new(),
            selected: 0,
            filter: String::new(),
            filtering: false,
            detail: false,
            scroll: 0,
            color,
            paused: false,
            refresh: false,
            palette: None,
            confirm: None,
            status: String::new(),
        }
    }

    fn load_sessions(&mut self) {
        let result = crate::session::list_sessions();
        self.set_sessions(result.map(|list| list.sessions));
    }

    fn set_sessions(&mut self, result: Result<Vec<SessionListEntry>>) {
        self.session_error = result.is_err();
        self.sessions = result.unwrap_or_default();
        for entry in &mut self.sessions {
            entry.command = redact_cmdline(&entry.command);
        }
    }

    fn update(&mut self, data: Topology, now: Instant, rows: &mut Vec<Row>) {
        let key = rows.get(self.selected).map(|r| r.key.clone());
        self.history.sample(&data, now);
        self.data = data;
        *rows = rows_of(self);
        if let Some(key) = key {
            if let Some(i) = rows.iter().position(|row| row.key == key) {
                self.selected = i;
            } else {
                self.scroll = 0;
                self.selected = self.selected.min(rows.len().saturating_sub(1));
                if self.status.is_empty() {
                    self.status = "Selection closed. Check the new row before acting.".into();
                }
            }
        }
    }

    fn reset_position(&mut self) {
        self.selected = 0;
        self.scroll = 0;
    }

    fn set_scope(&mut self, scope: Option<String>) {
        if let Some(id) = &scope {
            self.collapsed.remove(id);
        }
        self.scope = scope;
        self.reset_position();
    }

    fn cycle_scope(&mut self, forward: bool) {
        let groups = worktrees(self);
        let n = groups.len() + 1;
        let index = groups
            .iter()
            .position(|g| Some(g.id) == self.scope.as_deref())
            .map_or(0, |i| i + 1);
        let next = if forward {
            (index + 1) % n
        } else {
            (index + n - 1) % n
        };
        self.set_scope(next.checked_sub(1).map(|i| groups[i].id.to_owned()));
    }

    fn action(&mut self, action: Action, rows: &[Row]) -> bool {
        let row = rows.get(self.selected);
        match action {
            Action::Switch(tab) => {
                if self.tab != tab {
                    self.tab = tab;
                    self.set_scope(None);
                    self.filter.clear();
                    self.detail = false;
                    if tab == Tab::Sessions && !self.paused {
                        self.load_sessions();
                    }
                }
            }
            Action::Worktrees => {
                self.palette = Some(Palette {
                    groups: true,
                    ..Default::default()
                })
            }
            Action::Scope(scope) => self.set_scope(scope),
            Action::Search => self.filtering = true,
            Action::Reset => {
                self.filter.clear();
                self.set_scope(None);
            }
            Action::Inspect => {
                self.detail = !self.detail;
                self.scroll = 0;
            }
            Action::Fold => {
                if let Some(r) = row {
                    if !self.collapsed.remove(&r.group) {
                        self.collapsed.insert(r.group.clone());
                    }
                    self.selected = rows
                        .iter()
                        .position(|item| item.group == r.group)
                        .unwrap_or(0);
                    self.scroll = 0;
                }
            }
            Action::Refresh => self.refresh = true,
            Action::Pause => {
                self.paused = !self.paused;
                self.refresh = !self.paused;
            }
            Action::Preview => {
                if self.paused {
                    self.status = "Resume live updates before previewing cleanup.".into();
                } else if self.tab != Tab::Ports {
                    self.status = "Cleanup is available on Ports only.".into();
                } else if let Some(id) = row.and_then(|r| r.listener.clone()) {
                    match preview_kill(id) {
                        Ok(preview) => self.confirm = Some(preview),
                        Err(reason) => self.status = reason,
                    }
                } else {
                    self.status = "Preview requires a single binding with a known owner.".into();
                }
            }
            Action::Quit => return true,
        }
        false
    }

    // A pasted command must never be interpreted as a sequence of shortcuts.
    fn paste(&mut self, text: &str) {
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some(menu) = self.palette.as_mut() {
            menu.query.push_str(&text);
            menu.selected = 0;
        } else if self.filtering {
            self.filter.push_str(&text);
            self.reset_position();
        }
    }

    fn key(&mut self, key: KeyEvent, rows: &[Row], area: Rect) -> bool {
        if key.kind == KeyEventKind::Release {
            return false;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            return true;
        }
        if view::too_small(area) {
            return key.code == KeyCode::Char('q');
        }
        if let Some(pending) = self.confirm.as_mut() {
            let max = pending.max_scroll(view::confirmation_area(area));
            match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    pending.scroll = pending.scroll.saturating_add(1).min(max)
                }
                KeyCode::Up | KeyCode::Char('u') => {
                    pending.scroll = pending.scroll.min(max).saturating_sub(1)
                }
                KeyCode::End => pending.scroll = max,
                KeyCode::Home => pending.scroll = 0,
                KeyCode::Char('y' | 'Y')
                    if key.modifiers.difference(KeyModifiers::SHIFT).is_empty()
                        && key.kind == KeyEventKind::Press =>
                {
                    self.status = confirm_listener(&pending.review)
                        .map(|r| r.message)
                        .unwrap_or_else(|e| e.to_string());
                    self.confirm = None;
                    self.refresh = true;
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N') => {
                    self.status = "Cleanup cancelled.".into();
                    self.confirm = None;
                }
                _ => {}
            }
            return false;
        }
        self.status.clear();
        if (control && key.code == KeyCode::Char('p'))
            || (!self.filtering && self.palette.is_none() && key.code == KeyCode::Char('?'))
        {
            self.filtering = false;
            self.palette = if self.palette.is_some() {
                None
            } else {
                Some(Palette::default())
            };
            return false;
        }
        if let Some(mut palette) = self.palette.take() {
            let actions = palette.commands(self, rows.get(self.selected));
            match key.code {
                KeyCode::Esc => return false,
                KeyCode::Up => palette.selected = palette.selected.saturating_sub(1),
                KeyCode::Down => {
                    palette.selected = (palette.selected + 1).min(actions.len().saturating_sub(1))
                }
                KeyCode::Enter => {
                    if let Some(cmd) = actions.into_iter().nth(palette.selected) {
                        return self.action(cmd.action, rows);
                    }
                }
                KeyCode::Backspace => {
                    palette.query.pop();
                    palette.selected = 0;
                }
                KeyCode::Char(c) if !control => {
                    palette.query.push(c);
                    palette.selected = 0;
                }
                _ => {}
            }
            self.palette = Some(palette);
            return false;
        }
        if self.filtering {
            match key.code {
                KeyCode::Esc => {
                    self.filtering = false;
                    self.filter.clear();
                }
                KeyCode::Enter => {
                    self.filtering = false;
                    return false;
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char('u') if control => self.filter.clear(),
                KeyCode::Char(c) if !control => self.filter.push(c),
                _ => return false,
            }
            self.reset_position();
            return false;
        }
        if control || key.modifiers.contains(KeyModifiers::ALT) {
            return false;
        }
        let sockets = self.tab != Tab::Sessions;
        let action = match key.code {
            KeyCode::Tab => Action::Switch(Tab::ALL[(self.tab as usize + 1) % 3]),
            KeyCode::BackTab => Action::Switch(Tab::ALL[(self.tab as usize + 2) % 3]),
            KeyCode::Char(c @ '1'..='3') => Action::Switch(Tab::ALL[(c as u8 - b'1') as usize]),
            KeyCode::Char('o') => Action::Switch(if self.tab == Tab::Ports {
                Tab::Outbound
            } else {
                Tab::Ports
            }),
            KeyCode::Char('w') if sockets => Action::Worktrees,
            KeyCode::Left | KeyCode::Right if sockets => {
                self.cycle_scope(key.code == KeyCode::Right);
                return false;
            }
            KeyCode::Char('/') => Action::Search,
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.reset_position();
                return false;
            }
            KeyCode::Esc if self.scope.is_some() => Action::Scope(None),
            KeyCode::Esc if self.detail => Action::Inspect,
            KeyCode::Enter if rows.get(self.selected).is_some_and(|r| r.folded) => Action::Fold,
            KeyCode::Enter => Action::Inspect,
            KeyCode::Char(' ') if sockets && self.filter.is_empty() => Action::Fold,
            KeyCode::Char('k') => Action::Preview,
            KeyCode::Char('p') => Action::Pause,
            KeyCode::Char('r') => Action::Refresh,
            KeyCode::Char('q') => Action::Quit,
            KeyCode::PageDown | KeyCode::PageUp if self.detail => {
                let max = view::max_detail_scroll(area, self, rows.get(self.selected));
                self.scroll = if key.code == KeyCode::PageDown {
                    self.scroll.saturating_add(3).min(max)
                } else {
                    self.scroll.min(max).saturating_sub(3)
                };
                return false;
            }
            key => {
                self.selected = match key {
                    KeyCode::Char('j') | KeyCode::Down => self
                        .selected
                        .saturating_add(1)
                        .min(rows.len().saturating_sub(1)),
                    KeyCode::Char('u') | KeyCode::Up => self.selected.saturating_sub(1),
                    KeyCode::Home => 0,
                    KeyCode::End => rows.len().saturating_sub(1),
                    _ => return false,
                };
                self.scroll = 0;
                return false;
            }
        };
        self.action(action, rows)
    }
}

pub fn run(color: bool) -> Result<i32> {
    if !io::stdout().is_terminal() {
        return Err(Error::new("whose watch needs a terminal"));
    }
    enable_raw_mode()?;
    let _guard = RawGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut app = App::new(
        fetch().unwrap_or_else(|err| empty_topology(err.to_string())),
        color,
    );
    app.load_sessions();
    let mut rows = rows_of(&app);
    let mut last_ledger = Instant::now();
    let mut next = Instant::now() + Duration::from_secs(1);
    loop {
        let frozen = app.confirm.is_some() || app.palette.is_some() || app.paused;
        if app.refresh || (!frozen && Instant::now() >= next) {
            let data = fetch().unwrap_or_else(|err| empty_topology(err.to_string()));
            let now = Instant::now();
            if app.refresh || last_ledger.elapsed() >= Duration::from_secs(5) {
                app.load_sessions();
                last_ledger = now;
            }
            app.update(data, now, &mut rows);
            next = now + Duration::from_secs(1);
            app.refresh = false;
        }
        app.selected = app.selected.min(rows.len().saturating_sub(1));
        let area = terminal.draw(|frame| draw(frame, &app, &rows))?.area;
        if !frozen && !event::poll(next.saturating_duration_since(Instant::now()))? {
            continue;
        }
        match event::read()? {
            Event::Key(key) => {
                if app.key(key, &rows, area) {
                    break;
                }
            }
            Event::Paste(text) => app.paste(&text),
            _ => continue,
        }
        rows = rows_of(&app);
    }
    Ok(0)
}
