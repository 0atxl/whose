use super::{rows::total, worktrees, App, ConfirmKill, Palette, Row, Tab};
use crate::model::format_bytes;
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListState, Paragraph, Row as TableRow, Table, TableState,
    Wrap,
};
use ratatui::Frame;

const PAPER: Color = Color::Rgb(23, 23, 22);
const RAIL: Color = Color::Rgb(20, 20, 19);
const PANEL: Color = Color::Rgb(32, 32, 30);
const INK: Color = Color::Rgb(234, 233, 228);
const MUTED: Color = Color::Rgb(166, 165, 159);
const RULE: Color = Color::Rgb(68, 68, 64);
const COPPER: Color = Color::Rgb(238, 149, 108);
const GREEN: Color = Color::Rgb(143, 181, 155);
const AMBER: Color = Color::Rgb(229, 184, 105);

#[derive(Clone, Copy)]
struct Theme(bool);

impl Theme {
    fn fg(self, color: Color) -> Style {
        if self.0 {
            Style::default().fg(color)
        } else {
            Style::default()
        }
    }
    fn bg(self, color: Color) -> Style {
        if self.0 {
            self.fg(INK).bg(color)
        } else {
            Style::default()
        }
    }
    fn selected(self) -> Style {
        if self.0 {
            Style::default().bg(Color::Rgb(48, 46, 43))
        } else {
            Style::default().add_modifier(Modifier::REVERSED)
        }
    }
    fn accent(self) -> Style {
        self.fg(COPPER).add_modifier(Modifier::BOLD)
    }
}

fn inset(area: Rect) -> Rect {
    area.inner(Margin::new(2, 0))
}
fn band(area: Rect, y: u16) -> Rect {
    Rect::new(area.x, area.y + y, area.width, 1)
}
fn fill(f: &mut Frame, area: Rect, style: Style) {
    f.render_widget(Block::default().style(style), area);
}

// Terminal data may contain literal escapes, line breaks and tabs. Keep each cell on its row.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn query_line(
    f: &mut Frame,
    area: Rect,
    prefix: &str,
    query: &str,
    hint: &str,
    typing: bool,
    t: Theme,
) {
    let mut text = clean(query);
    let width = area.width.saturating_sub(3) as usize;
    if typing && Span::raw(&text).width() > width {
        let mut used = 0;
        let mut start = text.len();
        for (index, c) in text.char_indices().rev() {
            used += Span::raw(c.to_string()).width();
            if used > width {
                break;
            }
            start = index;
        }
        text = text[start..].to_string();
    }
    let mut spans = vec![Span::styled(format!("{prefix} "), t.accent())];
    if text.is_empty() && !typing {
        spans.push(Span::styled(hint, t.fg(MUTED)));
    } else {
        spans.push(Span::raw(text));
        if typing {
            spans.push(Span::styled("▏", t.accent()));
        }
    }
    f.render_widget(Line::from(spans), area);
}

fn header(f: &mut Frame, area: Rect, app: &App, rows: &[Row], t: Theme) {
    let narrow = area.width < 75;
    let busy = app.confirm.is_some() || app.palette.is_some();
    let (state, color) = if app.paused {
        ("Paused", AMBER)
    } else if busy {
        ("Review", MUTED)
    } else if app.data.socket_source == "unavailable" {
        ("Offline", AMBER)
    } else {
        ("Live", GREEN)
    };
    let top = inset(band(area, 0));
    let [tabs, status] =
        Layout::horizontal([Constraint::Fill(1), Constraint::Length(10)]).areas(top);
    let mut line = vec![Span::styled(
        "Whose  ",
        t.fg(INK).add_modifier(Modifier::BOLD),
    )];
    if !narrow {
        for (i, tab) in Tab::ALL.into_iter().enumerate() {
            let count = if tab == Tab::Sessions && app.session_error {
                "—".into()
            } else {
                total(app, tab).to_string()
            };
            let active = app.tab == tab;
            let style = if active {
                t.accent().add_modifier(Modifier::UNDERLINED)
            } else {
                t.fg(MUTED)
            };
            line.push(Span::styled(format!("  {} ", i + 1), t.fg(MUTED)));
            line.push(Span::styled(format!("{} {count}", tab.title()), style));
            line.push(Span::raw("  "));
        }
    } else {
        line.push(Span::styled(
            format!("{} {}", app.tab.title(), total(app, app.tab)),
            t.accent(),
        ));
    }
    f.render_widget(Line::from(line), tabs);
    f.render_widget(
        Line::styled(format!("● {state}"), t.fg(color)).right_aligned(),
        status,
    );
    let bar = band(area, 2);
    fill(f, bar, t.bg(PANEL));
    let count = format!(
        "{} / {}",
        rows.iter().filter(|r| !r.folded).count(),
        total(app, app.tab)
    );
    let [input, count_area] = Layout::horizontal([
        Constraint::Fill(1),
        Constraint::Length(count.len() as u16 + 1),
    ])
    .areas(inset(bar));
    let hint = match app.tab {
        Tab::Ports => "Search ports, processes or worktrees",
        Tab::Outbound => "Search endpoints, processes or states",
        Tab::Sessions => "Search session IDs or commands",
    };
    query_line(f, input, "/", &app.filter, hint, app.filtering, t);
    f.render_widget(Line::styled(count, t.fg(MUTED)).right_aligned(), count_area);
}

fn rail(f: &mut Frame, area: Rect, app: &App, t: Theme) {
    fill(f, area, t.bg(RAIL));
    f.render_widget(
        Block::default()
            .borders(Borders::RIGHT)
            .border_style(t.fg(RULE)),
        area,
    );
    let inner = inset(area);
    f.render_widget(Line::styled("WORKTREES", t.fg(MUTED)), band(inner, 0));
    f.render_widget(
        Line::from(Span::styled("w", t.accent())).right_aligned(),
        band(inner, 0),
    );
    let groups = worktrees(app);
    let mut index = app.scope.is_none().then_some(0);
    let line = |name: &str, count: usize| {
        let space = usize::from(inner.width).saturating_sub(count.to_string().len() + 2);
        let label = clean(name);
        let name = abbreviate(&label, space);
        let pad = space.saturating_sub(Span::raw(&name).width());
        Line::from(vec![
            Span::raw(name),
            Span::styled(format!("{} {count}", " ".repeat(pad)), t.fg(MUTED)),
        ])
    };
    let mut items = vec![line("All worktrees", total(app, app.tab))];
    let mut previous = None;
    for group in &groups {
        let label = if let Some((repo, branch)) = group.git {
            if previous != Some(repo) {
                items.push(Line::styled(clean(repo), t.fg(MUTED)));
                previous = Some(repo);
            }
            format!("  {branch}")
        } else {
            previous = None;
            group.name.clone()
        };
        if app.scope.as_deref() == Some(group.id) {
            index = Some(items.len());
        }
        items.push(line(&label, group.count));
    }
    let list = List::new(items).highlight_style(t.selected().patch(t.accent()));
    let body = Rect::new(
        inner.x,
        inner.y + 2,
        inner.width,
        inner.height.saturating_sub(2),
    );
    f.render_stateful_widget(list, body, &mut ListState::default().with_selected(index));
}

fn abbreviate(text: &str, width: usize) -> String {
    if Span::raw(text).width() <= width {
        return text.into();
    }
    let mut result = String::new();
    let mut used = 1;
    for c in text.chars() {
        used += Span::raw(c.to_string()).width();
        if used > width {
            break;
        }
        result.push(c);
    }
    result.push('…');
    result
}

fn highlighted(text: String, query: &str, style: Style, t: Theme) -> Line<'static> {
    let key = query
        .split_whitespace()
        .filter_map(|s| {
            let term = match s.split_once(':') {
                Some((
                    "repo" | "proc" | "launcher" | "pid" | "state" | "status" | "port",
                    value,
                )) => value,
                _ => s,
            };
            if term.is_empty() || !term.is_ascii() {
                return None;
            }
            text.to_ascii_lowercase()
                .find(&term.to_ascii_lowercase())
                .map(|i| (i, term.len()))
        })
        .next();
    if let Some((at, n)) = key {
        Line::from(vec![
            Span::styled(text[..at].to_owned(), style),
            Span::styled(
                text[at..at + n].to_owned(),
                t.accent().add_modifier(Modifier::UNDERLINED),
            ),
            Span::styled(text[at + n..].to_owned(), style),
        ])
    } else {
        Line::styled(text, style)
    }
}

fn table(f: &mut Frame, area: Rect, app: &App, rows: &[Row], t: Theme) {
    let area = inset(area);
    if rows.is_empty() {
        let message = if app.tab == Tab::Sessions && app.session_error {
            "Session data unavailable."
        } else if !app.filter.is_empty() || app.scope.is_some() {
            "No matches. Esc clears the filter."
        } else if app.tab == Tab::Sessions {
            "No sessions recorded. Try whose run -- <command>."
        } else if app.data.socket_source == "unavailable" {
            "Socket data unavailable. Press r to retry."
        } else if app.tab == Tab::Outbound {
            "No outbound connections."
        } else {
            "No listening sockets."
        };
        f.render_widget(
            Line::styled(message, t.fg(MUTED)).centered(),
            band(area, area.height / 2),
        );
        return;
    }
    // Preserve the address, name and PID as the terminal narrows.
    let w = area.width;
    let wide = w >= 90;
    let compact = w < 69;
    let (labels, order, widths) = match app.tab {
        Tab::Ports => (
            ["PORT", "PROCESS", "PID", "WORKTREE", "ACTIVITY", "LAUNCHER"],
            if wide {
                vec![0, 1, 2, 3, 5, 4]
            } else if compact {
                vec![0, 1, 2, 4]
            } else {
                vec![0, 1, 2, 3, 4]
            },
            [
                11,
                if compact { 0 } else { 16 },
                7,
                0,
                if wide { 22 } else { 13 },
                11,
            ],
        ),
        Tab::Outbound => (
            ["REMOTE", "PROCESS", "PID", "WORKTREE", "STATE", "RTT"],
            if wide {
                vec![0, 1, 2, 3, 4, 5]
            } else if compact {
                vec![0, 1, 2, 4]
            } else {
                vec![0, 1, 2, 4, 5]
            },
            [
                if wide { 25 } else { 0 },
                if compact { 12 } else { 15 },
                7,
                0,
                12,
                10,
            ],
        ),
        Tab::Sessions => (
            ["COMMAND", "STARTED", "PROCS", "PORTS", "REMOTES", "STATUS"],
            if compact {
                vec![0, 3, 5]
            } else {
                vec![0, 1, 2, 3, 4, 5]
            },
            [0, 17, 6, 6, 8, 11],
        ),
    };
    let constraints = order.iter().map(|&i| {
        if widths[i] == 0 {
            Constraint::Fill(1)
        } else {
            Constraint::Length(widths[i])
        }
    });
    let header = TableRow::new(order.iter().map(|&i| labels[i]))
        .style(t.fg(MUTED))
        .bottom_margin(1);
    // Render only the viewport. Keep several rows of context below the cursor.
    let height = usize::from(area.height.saturating_sub(2)).max(1);
    let first = app
        .selected
        .saturating_sub(height * 2 / 3)
        .min(rows.len().saturating_sub(height));
    let items = rows
        .iter()
        .enumerate()
        .skip(first)
        .take(height)
        .map(|(index, row)| {
            let cells = order.iter().map(|&i| {
                let mut text = clean(&row.cells[i]);
                let mut style = if i == 0 && index == app.selected {
                    t.accent()
                } else if i == 0 || i == 1 {
                    t.fg(INK)
                } else {
                    t.fg(MUTED)
                };
                if i == 0 && row.warning {
                    text.insert(0, '!');
                    style = t.fg(AMBER);
                }
                if i == 4
                    && app.tab == Tab::Ports
                    && text.starts_with("no clients")
                    && Span::raw(&text).width() > widths[i] as usize
                {
                    text = "no clients".into();
                }
                if i == 4 && text.starts_with('●') {
                    style = t.fg(GREEN);
                }
                if i == 5 && row.warning && app.tab == Tab::Sessions {
                    style = t.fg(AMBER);
                }
                Cell::from(highlighted(text, &app.filter, style, t))
            });
            TableRow::new(cells)
        });
    let table = Table::new(items, constraints)
        .header(header)
        .column_spacing(1)
        .highlight_symbol("› ")
        .row_highlight_style(t.selected());
    let mut state = TableState::default().with_selected(Some(app.selected.saturating_sub(first)));
    f.render_stateful_widget(table, area, &mut state);
}
fn inspector_height(area: Rect, app: &App) -> u16 {
    if app.detail {
        (area.height / 2).max(6)
    } else if area.height < 19 {
        3
    } else if area.height < 26 {
        5
    } else {
        7
    }
}

fn split_inspector(area: Rect, app: &App) -> (Rect, Option<Rect>) {
    let inner = inset(area);
    let body = Rect::new(
        inner.x,
        inner.y + 2,
        inner.width,
        inner.height.saturating_sub(2),
    );
    if app.tab != Tab::Sessions && body.width >= 75 && body.height >= 3 {
        let [info, chart] = Layout::horizontal([
            Constraint::Fill(1),
            Constraint::Length((body.width / 3).clamp(29, 58)),
        ])
        .spacing(2)
        .areas(body);
        (info, Some(chart))
    } else {
        (body, None)
    }
}

fn field_lines(row: &Row, width: u16, expand: bool, t: Theme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let available = width.saturating_sub(13).max(1) as usize;
    for (name, value) in &row.fields {
        let value = clean(value);
        let mut label = format!("{name:12} ");
        let mut add = |s: &str| {
            lines.push(Line::from(vec![
                Span::styled(label.clone(), t.fg(MUTED)),
                Span::raw(s.to_owned()),
            ]));
            label = " ".repeat(13);
        };
        if !expand {
            add(&abbreviate(&value, available));
            continue;
        }
        let mut start = 0;
        let mut used = 0;
        for (i, ch) in value.char_indices() {
            let n = Span::raw(ch.to_string()).width();
            if used + n > available && i > start {
                add(&value[start..i]);
                start = i;
                used = 0;
            }
            used += n;
        }
        add(&value[start..]);
    }
    lines
}

pub(super) fn max_detail_scroll(area: Rect, app: &App, row: Option<&Row>) -> u16 {
    let Some(row) = row else { return 0 };
    let (info, _) = split_inspector(
        Rect::new(0, 0, area.width, inspector_height(area, app)),
        app,
    );
    field_lines(row, info.width, true, Theme(app.color))
        .len()
        .saturating_sub(info.height as usize)
        .min(u16::MAX as usize) as u16
}

fn inspector(f: &mut Frame, area: Rect, app: &App, row: Option<&Row>, t: Theme) {
    let Some(row) = row else {
        return;
    };
    fill(f, area, t.bg(RAIL));
    let (info, chart) = split_inspector(area, app);
    let heading = band(inset(area), 0);
    let label = if app.detail {
        "INSPECTOR  ·  PgUp/PgDn scroll"
    } else {
        "INSPECTOR"
    };
    f.render_widget(Line::styled(label, t.fg(MUTED)), heading);
    let lines = field_lines(row, info.width, app.detail, t);
    let max = lines
        .len()
        .saturating_sub(info.height as usize)
        .min(u16::MAX as usize) as u16;
    let scroll = if app.detail { app.scroll.min(max) } else { 0 };
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), info);
    if app.detail && max > 0 && heading.width > 48 {
        f.render_widget(
            Line::styled(format!("{} / {}", scroll + 1, max + 1), t.fg(MUTED)).right_aligned(),
            heading,
        );
    }
    let Some(chart) = chart.filter(|_| !row.folded) else {
        return;
    };
    f.render_widget(
        Line::styled("TRAFFIC  ·  60s", t.fg(MUTED)),
        Rect::new(chart.x, heading.y, chart.width, 1),
    );
    let Some(trail) = app.history.get(&row.key) else {
        let msg = if row.cells[4].starts_with("no clients") {
            "No connected clients"
        } else {
            "Counters unavailable"
        };
        f.render_widget(Line::styled(msg, t.fg(MUTED)), band(chart, 0));
        return;
    };
    let columns = usize::from(chart.width.saturating_sub(18));
    for (i, name) in ["RX ", "TX ", "RTT"].iter().enumerate() {
        if i == 2 && app.tab != Tab::Outbound {
            break;
        }
        let value = match trail.latest(i) {
            Some(n) if i == 2 => format!("{:.1} ms", n as f64 / 1000.0),
            Some(n) => format!("{}/s", format_bytes(n)),
            None => "—".into(),
        };
        let line = Line::from(vec![
            Span::styled(format!("{name}  "), t.fg(MUTED)),
            Span::styled(trail.chart(i, columns), t.fg([INK, COPPER, GREEN][i])),
            Span::raw(format!("{value:>13}")),
        ]);
        let stride = if chart.height >= 5 { 2 } else { 1 };
        f.render_widget(line, band(chart, i as u16 * stride));
    }
}

fn center(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width.saturating_sub(4));
    let h = height.min(area.height.saturating_sub(2));
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

pub(super) fn confirmation_area(area: Rect) -> Rect {
    center(area, 86, area.height.saturating_sub(6).max(6))
}

fn overlay(f: &mut Frame, rect: Rect, title: &str, t: Theme, border: Color) {
    f.render_widget(Clear, rect);
    f.render_widget(
        Block::default()
            .borders(Borders::ALL)
            .border_style(t.fg(border))
            .style(t.bg(PANEL))
            .title(title),
        rect,
    );
}

fn confirmation(f: &mut Frame, area: Rect, pending: &ConfirmKill, t: Theme) {
    let rect = confirmation_area(area);
    overlay(f, rect, " Confirm listener subtree ", t, AMBER);
    let inner = rect.inner(Margin::new(1, 1));
    let lines = pending
        .lines(inner.width)
        .iter()
        .map(|s| Line::raw(clean(s)))
        .collect::<Vec<_>>();
    let scroll = pending.scroll.min(pending.max_scroll(rect));
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), inner);
}

fn palette(f: &mut Frame, area: Rect, app: &App, row: Option<&Row>, menu: &Palette, t: Theme) {
    let rect = center(area, 62, 16);
    let title = if menu.groups {
        " Worktrees "
    } else {
        " Actions "
    };
    overlay(f, rect, title, t, COPPER);
    let inner = rect.inner(Margin::new(2, 1));
    query_line(f, band(inner, 0), ">", &menu.query, "", true, t);
    let list_area = Rect::new(
        inner.x,
        inner.y + 2,
        inner.width,
        inner.height.saturating_sub(2),
    );
    let commands = menu.commands(app, row);
    if commands.is_empty() {
        f.render_widget(Line::styled("No matches", t.fg(MUTED)), list_area);
        return;
    }
    let items = commands.iter().map(|cmd| {
        let available = usize::from(inner.width).saturating_sub(4 + cmd.shortcut.len());
        let title = abbreviate(&clean(&cmd.title), available);
        let space = available.saturating_sub(Span::raw(&title).width());
        Line::from(vec![
            Span::raw(title),
            Span::styled(
                format!("{}  {}", " ".repeat(space), cmd.shortcut),
                t.fg(MUTED),
            ),
        ])
    });
    f.render_stateful_widget(
        List::new(items)
            .highlight_symbol("› ")
            .highlight_style(t.selected().patch(t.accent())),
        list_area,
        &mut ListState::default().with_selected(Some(menu.selected)),
    );
}

fn footer(app: &App, width: u16) -> String {
    if app.confirm.is_some() {
        return "↑↓ review   y confirm   n/Esc cancel".into();
    }
    if app.palette.is_some() {
        return "↑↓ move   Enter choose   Esc cancel".into();
    }
    if app.filtering {
        return match app.tab {
            Tab::Ports => "Enter apply   Esc clear   port:  pid:  proc:  repo:  launcher:",
            Tab::Outbound => "Enter apply   Esc clear   pid:  proc:  repo:  state:",
            Tab::Sessions => "Enter apply   Esc clear   status:running",
        }
        .into();
    }
    if !app.status.is_empty() {
        return clean(&app.status);
    }
    if width < 79 {
        return "↑↓ move  / search  ? actions  q quit".into();
    }
    let mut parts = vec!["↑↓ move", "Tab view", "/ search", "Enter inspect"];
    if width >= 105 && app.tab != Tab::Sessions {
        parts.extend([
            "←→ worktree",
            if app.filter.is_empty() {
                "Space fold"
            } else {
                "Esc clear"
            },
        ]);
    }
    if app.tab == Tab::Ports && !app.paused {
        parts.push("k preview");
    }
    parts.extend(["^P actions", "q quit"]);
    parts.join("  ")
}

pub(super) fn too_small(area: Rect) -> bool {
    area.width < 46 || area.height < 14
}

pub(super) fn draw(f: &mut Frame, app: &App, rows: &[Row]) {
    let area = f.area();
    let t = Theme(app.color);
    fill(f, area, t.bg(PAPER));
    if too_small(area) {
        f.render_widget(
            Paragraph::new("Whose needs 46 × 14. Resize the window or press Ctrl+C to exit.")
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let show_rail = area.width >= 112 && app.tab != Tab::Sessions;
    let notice = if app.tab == Tab::Sessions {
        None
    } else {
        app.data.warnings.first()
    };
    let [top, body, panel, warning, keys] = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(3),
        Constraint::Length(if rows.is_empty() {
            0
        } else {
            inspector_height(area, app)
        }),
        Constraint::Length(u16::from(notice.is_some())),
        Constraint::Length(1),
    ])
    .areas(area);
    header(f, top, app, rows, t);
    if show_rail {
        let [left, right] = Layout::horizontal([
            Constraint::Length((area.width / 5).clamp(22, 32)),
            Constraint::Fill(1),
        ])
        .areas(body);
        rail(f, left, app, t);
        table(f, right, app, rows, t);
    } else {
        table(f, body, app, rows, t);
    }
    if let Some(id) = app.scope.as_deref() {
        let scope = worktrees(app)
            .into_iter()
            .find(|g| g.id == id)
            .map(|g| g.name)
            .unwrap_or_else(|| clean(id));
        f.render_widget(
            Line::styled(
                format!("Worktree  {}   Esc to clear", clean(&scope)),
                t.fg(COPPER),
            ),
            inset(band(top, 3)),
        );
    }
    let selected = rows.get(app.selected);
    inspector(f, panel, app, selected, t);
    if let Some(msg) = notice {
        f.render_widget(Line::styled(clean(msg), t.fg(AMBER)), inset(warning));
    }
    f.render_widget(
        Line::styled(footer(app, area.width), t.fg(MUTED)),
        inset(keys),
    );
    if let Some(menu) = &app.palette {
        palette(f, area, app, selected, menu, t);
    }
    if let Some(pending) = &app.confirm {
        confirmation(f, area, pending, t);
    }
}
