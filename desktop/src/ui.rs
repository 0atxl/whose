use super::{
    data::{Info, Item},
    Dashboard,
};
use gpui::{prelude::*, *};
use std::sync::Arc;
use whose::dashboard::{format_bytes, Tab};
include!(concat!(env!("OUT_DIR"), "/assets.rs"));
const MONO: &str = "JetBrainsMono Nerd Font";
fn line() -> Div {
    div().flex().items_center()
}
fn col() -> Div {
    div().flex().flex_col()
}
fn bold() -> Div {
    div().font_weight(FontWeight::SEMIBOLD)
}
fn dot(c: u32) -> Div {
    div().rounded_full().size(px(8.)).bg(rgb(c)).flex_shrink_0()
}
fn launcher(s: &str) -> String {
    if s == "Claude" { "Claude Code" } else { s }.to_owned()
}
fn icon(name: &str, c: u32, size: f32) -> Svg {
    let html = include_str!("../../src/web/index.html");
    let symbol = html
        .split_once(&format!("id=\"ico-{name}\" "))
        .expect("dashboard symbol")
        .1
        .split_once("</symbol>")
        .unwrap()
        .0;
    let data = format!("<svg xmlns=\"http://www.w3.org/2000/svg\" {symbol}</svg>")
        .replace("currentColor", "black")
        .replace("var(--accent)", "black");
    svg()
        .data(data.as_bytes())
        .size(px(size))
        .flex_shrink_0()
        .text_color(rgb(c))
}
fn app_icon(names: &[&str], size: f32, t: Theme) -> AnyElement {
    for name in names {
        let lower = name.to_lowercase();
        let id = match lower.as_str() {
            "claude code" => "claude",
            "node.js" => "node",
            "next.js" => "next",
            "redis-server" => "redis",
            "postgresql" => "postgres",
            "code" => "vscode",
            "docker-proxy" => "docker",
            s if s.starts_with("python") => "python",
            s => s,
        };
        if let Some((format, bytes)) = artwork(id) {
            return img(Arc::new(Image::from_bytes(format, bytes.to_vec())))
                .size(px(size))
                .flex_shrink_0()
                .into_any_element();
        }
    }
    icon("terminal", t.muted, size).into_any_element()
}
type Button = Stateful<Div>;
impl Theme {
    fn label(self, s: impl Into<SharedString>) -> Div {
        div()
            .text_size(px(12.))
            .text_color(rgb(self.muted))
            .child(s.into())
    }
    fn caption(self, s: &str) -> Div {
        bold()
            .text_size(px(11.))
            .text_color(rgb(self.muted))
            .child(s.to_uppercase())
    }
    fn btn(
        self,
        id: impl Into<ElementId>,
        cx: &Context<Dashboard>,
        action: impl Fn(&mut Dashboard, &mut Context<Dashboard>) + 'static,
    ) -> Button {
        line()
            .id(id)
            .gap_2()
            .rounded_md()
            .cursor_pointer()
            .hover(move |el| el.bg(rgb(self.hover)).text_color(rgb(self.ink)))
            .on_click(cx.listener(move |app, _, _, cx| {
                action(app, cx);
                cx.notify()
            }))
    }
    fn control(
        self,
        id: &'static str,
        cx: &Context<Dashboard>,
        action: impl Fn(&mut Dashboard, &mut Context<Dashboard>) + 'static,
    ) -> Button {
        self.btn(id, cx, action)
            .border_1()
            .border_color(rgb(self.edge))
            .h(px(36.))
            .justify_center()
            .px_3()
            .text_size(px(13.))
            .font_weight(FontWeight::MEDIUM)
    }
    fn copy(self, id: &'static str, value: String, cx: &Context<Dashboard>) -> Button {
        self.btn(id, cx, move |_, cx| {
            cx.write_to_clipboard(ClipboardItem::new_string(value.clone()))
        })
        .child(icon("copy", self.muted, 15.))
    }
    fn section(self) -> Div {
        col()
            .flex_shrink_0()
            .border_t_1()
            .border_color(rgb(self.line))
            .pt(px(12.))
            .gap_2()
    }
}
impl Dashboard {
    fn title(&self) -> &'static str {
        if self.view.filters.sweep {
            "Sweep"
        } else {
            self.view.tab.title()
        }
    }
    fn rail(&self, t: Theme, w: f32, cx: &Context<Self>) -> Div {
        let mut rail = col()
            .w(px(w))
            .flex_shrink_0()
            .bg(rgb(t.rail))
            .border_r_1()
            .border_color(rgb(t.line))
            .px_3()
            .child(
                line()
                    .h(px(70.))
                    .px_2()
                    .gap_2()
                    .child(
                        div()
                            .relative()
                            .child(icon("whose", t.ink, 38.))
                            .child(dot(t.accent).absolute().top(px(5.)).right_0()),
                    )
                    .child(bold().text_size(px(25.)).child("Whose")),
            )
            .child(t.caption("Workspace").mx_2().mt_4().mb_3());
        for (i, name) in ["Ports", "Outbound", "Sessions", "Sweep"]
            .into_iter()
            .enumerate()
        {
            let count = match i {
                0 => self.data.tables[0].len(),
                3 => self.data.candidates,
                _ => 0,
            };
            rail = rail.child(
                t.btn(("nav", i), cx, move |a, _| {
                    if i == 3 {
                        a.sweep()
                    } else {
                        a.switch(Tab::ALL[i])
                    }
                })
                .h(px(41.))
                .mb(px(3.))
                .px(px(10.))
                .gap_3()
                .when(self.title() == name, |e| {
                    e.bg(rgb(t.selection)).font_weight(FontWeight::SEMIBOLD)
                })
                .child(icon(&name.to_lowercase(), t.ink, 18.))
                .child(name)
                .child(div().flex_1())
                .when(count > 0, |e| {
                    e.child(
                        bold()
                            .text_size(px(12.))
                            .px_1()
                            .rounded_md()
                            .bg(rgb(if i == 3 { 0xf4dca9 } else { t.line }))
                            .when(i == 3, |e| e.text_color(rgb(0x2b2215)))
                            .child(count.to_string()),
                    )
                }),
            );
        }
        let mut agents = col().id("agents").flex_1().overflow_y_scroll().mt_4();
        if !self.data.agents.is_empty() {
            agents = agents
                .border_t_1()
                .border_color(rgb(t.line))
                .pt_5()
                .child(t.caption("Launchers").mx_2().mb_2());
            for (i, (name, count)) in self.data.agents.iter().enumerate() {
                let active = *name == self.view.filters.launcher;
                let key = name.clone();
                agents = agents.child(
                    t.btn(("agent", i), cx, move |a, _| {
                        a.switch(Tab::Ports);
                        if !active {
                            a.view.filters.launcher = key.clone();
                            a.filter()
                        }
                    })
                    .px_2()
                    .h(px(44.))
                    .flex_shrink_0()
                    .when(active, |e| e.bg(rgb(t.selection)))
                    .child(app_icon(&[name], 19., t))
                    .child(div().flex_1().truncate().child(launcher(name)))
                    .child(t.label(count.to_string())),
                );
            }
        }
        rail = rail.child(agents);
        rail.child(
            line()
                .border_t_1()
                .border_color(rgb(t.line))
                .px_1()
                .h(px(56.))
                .gap_2()
                .child(dot(if self.error.is_some() {
                    t.amber
                } else {
                    t.green
                }))
                .child(div().text_size(px(12.)).flex_1().child("Local machine"))
                .child(
                    t.btn("theme", cx, move |a, _| a.dark = Some(t.paper != 0x171716))
                        .p_2()
                        .child(icon(
                            if t.paper == 0x171716 { "sun" } else { "moon" },
                            t.ink,
                            18.,
                        )),
                ),
        )
    }
    fn columns(&self) -> [(usize, &'static str, f32); 4] {
        match self.view.tab {
            Tab::Ports => [
                (0, "Port", 0.20),
                (1, "Process", 0.30),
                (
                    5,
                    if self.view.filters.sweep {
                        "Source"
                    } else {
                        "Launcher"
                    },
                    0.29,
                ),
                (4, "Activity", 0.21),
            ],
            Tab::Outbound => [
                (0, "Remote", 0.36),
                (1, "Process", 0.25),
                (4, "State", 0.23),
                (5, "Latency", 0.16),
            ],
            Tab::Sessions => [
                (0, "Command", 0.43),
                (3, "Ports", 0.14),
                (4, "Remotes", 0.17),
                (5, "Status", 0.26),
            ],
        }
    }
    fn row(&self, i: usize, t: Theme, g: f32, cx: &Context<Self>) -> Button {
        let base = line()
            .id(("result", i))
            .w_full()
            .h(px(51.))
            .cursor_pointer()
            .hover(move |el| el.bg(rgb(t.hover)));
        let content = line()
            .mx(px(g))
            .px(px(6.))
            .flex_1()
            .min_w_0()
            .h_full()
            .border_b_1()
            .border_color(rgb(t.line));
        match &self.view.items[i] {
            Item::Group(id, name, branch, count, open) => {
                let key = id.clone();
                base.child(
                    content
                        .gap_3()
                        .child(icon(
                            if *open {
                                "chevron-down"
                            } else {
                                "chevron-right"
                            },
                            t.ink,
                            15.,
                        ))
                        .child(icon("folder", t.ink, 17.))
                        .child(bold().truncate().child(name.clone()))
                        .child(if branch.is_empty() {
                            line()
                                .rounded_md()
                                .bg(rgb(t.selection))
                                .px_1()
                                .child(t.label(count.to_string()))
                        } else {
                            line()
                                .gap_1()
                                .min_w_0()
                                .child(icon("git-branch", t.muted, 14.))
                                .child(t.label(branch.clone()).font_family(MONO).truncate())
                        }),
                )
                .on_click(cx.listener(move |a, _, _, cx| {
                    let set = &mut a.view.filters.toggled;
                    if !set.remove(&key) {
                        set.insert(key.clone());
                    }
                    a.filter();
                    cx.notify()
                }))
            }
            Item::Socket(index) => {
                let index = *index;
                let r = &self.view.rows(&self.data)[index];
                let fallback = Info::default();
                let m = self.data.info.get(&r.key).unwrap_or(&fallback);
                let active = self.view.visible.get(self.view.selected) == Some(&index);
                let cells = self.columns().map(|(j, _, w)| {
                    let mut value = r.cells[j].clone();
                    if j == 1 && r.cells[2] == "—" {
                        value = format!("Unknown · {value}");
                    }
                    let mut cell = line()
                        .w(relative(w))
                        .flex_shrink_0()
                        .pr_1()
                        .gap_2()
                        .overflow_hidden();
                    match (self.view.tab, j) {
                        (Tab::Ports, 0) => {
                            value = value.split_whitespace().next().unwrap_or("").into();
                            cell = cell
                                .font_family(MONO)
                                .text_size(px(15.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .when(active, |e| e.text_color(rgb(t.accent)));
                        }
                        (Tab::Sessions, 0) | (_, 1) => {
                            let app = if self.view.tab == Tab::Sessions {
                                value
                                    .split_whitespace()
                                    .next()
                                    .unwrap_or("")
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or("")
                            } else {
                                &value
                            };
                            cell = cell.child(app_icon(&[app, &m.comm, &m.runtime], 18., t));
                            if value == "vite" {
                                value = "Vite".into()
                            }
                        }
                        (Tab::Ports, 5) if self.view.filters.sweep => {
                            value = if m.tier == "session" {
                                "Session"
                            } else {
                                "Orphan"
                            }
                            .into()
                        }
                        (Tab::Ports, 5) if !m.launcher.is_empty() => {
                            value = launcher(&m.launcher);
                            cell = cell.child(app_icon(&[&m.launcher], 18., t))
                        }
                        (Tab::Ports, 4) => {
                            let alert = r
                                .fields
                                .first()
                                .is_some_and(|(_, v)| v.starts_with("Shared"));
                            if alert || (!self.view.filters.sweep && !m.tier.is_empty()) {
                                cell = cell.child(dot(t.amber));
                                value = if alert {
                                    "Shared"
                                } else if m.tier == "session" {
                                    "Leftover"
                                } else {
                                    "Idle candidate"
                                }
                                .into()
                            } else if value.starts_with("no clients") {
                                value = "No clients".into()
                            } else if value.starts_with('●') {
                                cell = cell.child(dot(t.green));
                                value = value.trim_start_matches("● ").into()
                            } else if value.starts_with("idle ") {
                                value = value.replacen("idle", "Idle", 1)
                            }
                        }
                        (Tab::Outbound, 0) => cell = cell.font_family(MONO),
                        (_, _) if value == "CLOSE_WAIT" || value.ends_with(" left") => {
                            cell = cell.child(dot(t.amber))
                        }
                        (_, _) if value == "running" => cell = cell.child(dot(t.green)),
                        _ => {}
                    }
                    cell.child(div().truncate().child(value))
                        .when(j == 0 && m.exposed, |e| {
                            e.child(icon("shield-alert", t.amber, 14.))
                        })
                });
                base.when(active, |e| {
                    e.bg(rgb(t.selection)).child(
                        div()
                            .absolute()
                            .left_0()
                            .h_full()
                            .w(px(3.))
                            .bg(rgb(t.accent)),
                    )
                })
                .child(content.children(cells))
                .on_click(cx.listener(move |a, _, _, cx| {
                    if let Some(n) = a.view.visible.iter().position(|x| *x == index) {
                        a.view.selected = n;
                        a.inspector = true;
                        a.searching = false;
                        a.expanded = false;
                        cx.notify()
                    }
                }))
            }
        }
    }
    fn details(&self, t: Theme, w: f32, g: f32, cx: &Context<Self>) -> Div {
        let mut pane = col()
            .w(px(w))
            .flex_shrink_0()
            .bg(rgb(t.panel))
            .border_l_1()
            .border_color(rgb(t.line))
            .px(px(g))
            .child(
                line()
                    .h(px(68.))
                    .justify_between()
                    .child(bold().text_size(px(22.)).child("Inspector"))
                    .child(
                        t.btn("close", cx, |a, _| a.inspector = false)
                            .p_2()
                            .child(icon("x", t.muted, 16.)),
                    ),
            );
        let Some(r) = self.view.current(&self.data) else {
            return pane.child(t.label("Select a visible row to inspect it."));
        };
        let fallback = Info::default();
        let m = self.data.info.get(&r.key).unwrap_or(&fallback);
        let ports = self.view.tab == Tab::Ports;
        let sessions = self.view.tab == Tab::Sessions;
        let name = if sessions { &r.cells[0] } else { &r.cells[1] };
        let live = self.live() && self.error.is_none();
        let mut body =
            col()
                .id(SharedString::from(r.key.clone()))
                .flex_1()
                .overflow_y_scroll()
                .gap(px(14.))
                .pb_5()
                .child(
                    line()
                        .gap_3()
                        .child(app_icon(&[name, &m.comm, &m.runtime], 28., t))
                        .child(bold().flex_1().truncate().text_size(px(23.)).child(
                            if name == "vite" {
                                "Vite".to_owned()
                            } else {
                                name.clone()
                            },
                        ))
                        .when(ports, |el| {
                            el.child(
                                bold()
                                    .font_family(MONO)
                                    .text_size(px(20.))
                                    .text_color(rgb(t.accent))
                                    .child(r.cells[0].clone()),
                            )
                        }),
                );
        if ports {
            body = body.child(
                line()
                    .font_family(MONO)
                    .gap_2()
                    .child(m.address.clone())
                    .child(t.copy("address", m.address.clone(), cx)),
            );
            if live && r.cells[2] != "—" {
                let mut actions = line().gap_2();
                if let Some(url) = m.url.clone() {
                    actions = actions.child(
                        t.control("open", cx, move |_, cx| cx.open_url(&url))
                            .flex_1()
                            .bg(rgb(t.solid))
                            .text_color(rgb(t.on_solid))
                            .child("Open localhost")
                            .child(icon("arrow-up-right", t.on_solid, 15.)),
                    );
                }
                body = body.child(
                    actions.child(
                        t.copy("pid", r.cells[2].clone(), cx)
                            .flex_1()
                            .justify_center()
                            .h(px(36.))
                            .border_1()
                            .border_color(rgb(t.edge))
                            .child("Copy PID"),
                    ),
                );
            }
            if let Some((_, warning)) = r.fields.iter().find(|(n, _)| *n == "Exposure") {
                body = body.child(t.label(warning.clone()).text_color(rgb(t.amber)))
            }
            if !m.tier.is_empty() {
                body = body.child(
                    t.label(if m.tier == "session" {
                        "Session ended · Still listening"
                    } else {
                        "Idle candidate"
                    })
                    .text_color(rgb(t.amber)),
                )
            }
        }
        if !sessions {
            if !ports {
                body = body.child(
                    t.section()
                        .child(bold().text_size(px(16.)).child("Connection"))
                        .child(field(t, "Remote", &r.cells[0]))
                        .child(field(t, "State", &r.cells[4]))
                        .child(field(t, "Latency", &r.cells[5])),
                )
            }
            let mut own = t
                .section()
                .child(bold().text_size(px(16.)).child("Ownership"));
            for (label, value) in [
                ("Project", m.repo.clone()),
                ("Branch", m.branch.clone()),
                ("Launcher", launcher(&m.launcher)),
                ("PID", r.cells[2].clone()),
                ("Uptime", m.uptime.clone()),
            ] {
                if !value.is_empty() && value != "—" {
                    own = own.child(field(t, label, &value))
                }
            }
            if r.cells[2] == "—" {
                own = own.child(field(t, "Owner", name))
            }
            body = body.child(own);
            if m.rates
                .iter()
                .any(|(_, v)| v[0].is_some() || v[1].is_some())
            {
                body = body.child(traffic(t, m))
            }
        }
        if let Some((_, cmd)) = r.fields.iter().find(|(n, _)| *n == "Command") {
            body = body.child(
                t.section()
                    .child(
                        line()
                            .justify_between()
                            .child(bold().text_size(px(16.)).child("Command"))
                            .child(t.copy("cmd", cmd.clone(), cx).child(t.label("Copy"))),
                    )
                    .child(
                        div()
                            .p_3()
                            .bg(rgb(t.hover))
                            .rounded_md()
                            .border_1()
                            .border_color(rgb(t.line))
                            .font_family(MONO)
                            .text_size(px(12.))
                            .child(cmd.clone()),
                    ),
            );
        }
        if ports && live && r.cells[2] != "—" {
            let port = r.cells[0].split_whitespace().next().unwrap_or("");
            body = body.child(
                t.section()
                    .child(
                        t.copy("dry", format!("whose kill {port} --dry-run"), cx)
                            .border_1()
                            .border_color(rgb(t.edge))
                            .h(px(36.))
                            .justify_center()
                            .child("Copy dry-run command"),
                    )
                    .child(t.label(format!(
                        "Preview all listeners on {port} and their descendants."
                    ))),
            );
        }
        let mut extra = t.section();
        if !sessions {
            extra = extra.child(
                t.btn("extra", cx, |a, _| a.expanded = !a.expanded)
                    .child(icon(
                        if self.expanded {
                            "chevron-down"
                        } else {
                            "chevron-right"
                        },
                        t.muted,
                        16.,
                    ))
                    .child("Process details"),
            )
        }
        if sessions || self.expanded {
            for (k, v) in &r.fields {
                if *k != "Command" {
                    extra = extra.child(field(t, k, v))
                }
            }
        }
        body = body.child(extra);
        if let Some(id) = r.listener.clone().filter(|_| live) {
            body = body.child(
                t.control("stop", cx, move |a, cx| a.preview(id.clone(), cx))
                    .flex_shrink_0()
                    .text_color(rgb(t.accent))
                    .child("Review stop…"),
            )
        }
        pane = pane.child(body);
        pane
    }
}
fn field(t: Theme, k: &'static str, v: &str) -> Div {
    line()
        .gap_1()
        .child(
            div()
                .w(relative(0.41))
                .text_size(px(13.))
                .text_color(rgb(t.muted))
                .child(k),
        )
        .child(
            line()
                .flex_1()
                .min_w_0()
                .gap_2()
                .when(k == "Launcher", |e| e.child(app_icon(&[v], 17., t)))
                .child(
                    div()
                        .flex_1()
                        .font_family(MONO)
                        .text_size(px(12.))
                        .child(v.to_owned()),
                ),
        )
}
fn traffic(t: Theme, m: &Info) -> Div {
    let samples = m.rates.clone();
    let peak = samples
        .iter()
        .flat_map(|(_, v)| v[..2].iter().flatten())
        .copied()
        .max()
        .unwrap_or(0);
    let rx = if t.paper == 0x171716 {
        0x80c3b7
    } else {
        0x206e66
    };
    let colors = [rx, t.accent];
    let rate = |j: usize| {
        samples
            .last()
            .and_then(|(_, v)| v[j])
            .map(|n| format!("{}/s", format_bytes(n)))
            .unwrap_or("—".into())
    };
    let span = samples
        .first()
        .zip(samples.last())
        .map(|(a, b)| b.0.duration_since(a.0).as_secs_f32())
        .unwrap_or(0.)
        .max(5.);
    let legend = line()
        .justify_between()
        .font_family(MONO)
        .text_size(px(11.))
        .child(
            line()
                .gap_2()
                .child(dot(rx))
                .child(format!("RX {}", rate(0))),
        )
        .child(
            line()
                .gap_2()
                .child(dot(t.accent))
                .child(format!("TX {}", rate(1))),
        );
    let plot = canvas(
        |_, _, _| (),
        move |bounds, _, window, _| {
            let Some((now, _)) = samples.last() else {
                return;
            };
            for h in [0., 0.5, 1.] {
                let mut b = PathBuilder::stroke(px(1.));
                let y = bounds.origin.y + bounds.size.height * h;
                b.move_to(point(bounds.origin.x, y));
                b.line_to(point(bounds.right(), y));
                if let Ok(p) = b.build() {
                    window.paint_path(p, rgb(t.line));
                }
            }
            for (j, color) in colors.into_iter().enumerate() {
                let mut b = PathBuilder::stroke(px(2.));
                let mut start = true;
                for (at, v) in &samples {
                    let Some(n) = v[j] else {
                        start = true;
                        continue;
                    };
                    let pt = point(
                        bounds.right()
                            - bounds.size.width * (now.duration_since(*at).as_secs_f32() / span),
                        bounds.bottom() - bounds.size.height * (n as f32 / peak.max(1) as f32),
                    );
                    if start {
                        b.move_to(pt);
                        start = false
                    } else {
                        b.line_to(pt)
                    }
                    if at == now {
                        window.paint_quad(
                            fill(
                                Bounds::new(pt - point(px(3.), px(3.)), size(px(6.), px(6.))),
                                rgb(color),
                            )
                            .corner_radii(px(3.)),
                        )
                    }
                }
                if let Ok(p) = b.build() {
                    window.paint_path(p, rgb(color))
                }
            }
        },
    )
    .w_full()
    .h(px(84.))
    .my_1();
    t.section()
        .child(
            line()
                .justify_between()
                .child(bold().text_size(px(16.)).child("Traffic"))
                .child(t.label(format!("Peak {}/s", format_bytes(peak)))),
        )
        .child(legend)
        .child(plot)
        .child(
            line()
                .justify_between()
                .child(t.label(format!("-{span:.0}s")))
                .child(t.label("Latest")),
        )
}
impl Render for Dashboard {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme(self.dark.unwrap_or(matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        )));
        let root = div()
            .flex()
            .size_full()
            .bg(rgb(t.paper))
            .text_color(rgb(t.ink))
            .font_family("Liberation Sans")
            .text_size(px(14.))
            .line_height(px(19.))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::key));
        if let Some(review) = &self.review {
            let pids = review
                .pids()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let controls = line()
                .justify_end()
                .gap_2()
                .child(
                    t.control("cancel", cx, |app, _| app.review = None)
                        .child("Cancel   Esc"),
                )
                .child(
                    t.control("confirm", cx, |app, cx| app.confirm(cx))
                        .child("Stop processes")
                        .bg(rgb(t.solid))
                        .text_color(rgb(t.on_solid)),
                );
            let heading = format!(
                "Stop the listener on {} and its descendants?",
                review.listener().local
            );
            let dialog = col().id("review").overflow_y_scroll().max_h_full()
                .w(px(470.)).max_w_full().bg(rgb(t.panel)).rounded_lg().p_6().gap_4()
                .child(div().text_lg().child(heading))
                .child(format!("PIDs   {pids}"))
                .child("Whose sends SIGTERM first. If the port is still listening after 2 seconds, it may send SIGKILL.")
                .when_some(review.warning(), |el, msg| el.child(div().text_color(rgb(t.amber)).child(msg.to_owned())))
                .child(controls);
            return root.items_center().justify_center().child(dialog);
        }
        let width = f32::from(window.viewport_size().width);
        let g = (width * 0.016).clamp(16., 30.);
        let compact = width <= 1000.;
        let rail = width > 760. && !(compact && self.inspector);
        let mut main = col().flex_1().min_w_0();
        let mut header = col().px(px(g)).pt(px(g));
        let (status, color) = if self.error.is_some() {
            ("Offline", t.amber)
        } else if self.paused {
            ("Paused", t.amber)
        } else if self.data.source.is_empty() {
            ("Connecting…", t.muted)
        } else {
            ("Live", t.green)
        };
        let title = line()
            .h(px(34.))
            .gap_3()
            .child(
                bold()
                    .text_size(px((width * 0.023).clamp(26., 38.)))
                    .line_height(px(36.))
                    .flex_1()
                    .child(self.title()),
            )
            .child(line().gap_2().child(dot(color)).child(status))
            .child(
                t.control("pause", cx, |a, _| a.paused = !a.paused)
                    .size(px(30.))
                    .px_0()
                    .child(icon(if self.paused { "play" } else { "pause" }, t.ink, 16.)),
            )
            .when(!self.inspector, |e| {
                e.child(
                    t.control("inspect", cx, |a, _| a.inspector = true)
                        .size(px(30.))
                        .px_0()
                        .child(icon("panel-right", t.ink, 16.)),
                )
            });
        if !rail {
            header = header.child(
                line().gap_3().mb_2().children(
                    ["Ports", "Outbound", "Sessions", "Sweep"]
                        .into_iter()
                        .enumerate()
                        .map(|(i, title)| {
                            t.btn(("mobile", i), cx, move |a, _| {
                                if i == 3 {
                                    a.sweep()
                                } else {
                                    a.switch(Tab::ALL[i])
                                }
                            })
                            .child(title)
                        }),
                ),
            )
        }
        let placeholder = match self.title() {
            "Ports" => "Search ports, projects or processes",
            "Outbound" => "Search endpoints, processes or states",
            "Sessions" => "Search sessions or commands",
            _ => "Search ports, sessions or processes",
        };
        let search = if self.searching {
            format!("{}│", self.view.query)
        } else if self.view.query.is_empty() {
            placeholder.into()
        } else {
            self.view.query.clone()
        };
        let tools = line()
            .gap_2()
            .mt(px(18.))
            .mb(px(11.))
            .child(
                t.btn("search", cx, |a, _| {
                    a.searching = true;
                    a.menu = false
                })
                .flex_1()
                .min_w_0()
                .h(px(37.))
                .border_1()
                .border_color(rgb(t.ink))
                .bg(rgb(t.panel))
                .px(px(10.))
                .child(icon("search", t.muted, 16.))
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .text_color(rgb(if self.searching || !self.view.query.is_empty() {
                            t.ink
                        } else {
                            t.muted
                        }))
                        .child(search),
                )
                .child(kbd(t, "/")),
            )
            .child(
                t.control("filter", cx, |a, _| {
                    a.menu = !a.menu;
                    a.searching = false
                })
                .h(px(37.))
                .child(icon("filter", t.ink, 17.))
                .child("Filter"),
            );
        header = header.child(title).child(tools);
        if self.menu {
            let mut menu = col()
                .border_1()
                .border_color(rgb(t.line))
                .rounded_md()
                .p_2()
                .gap_2()
                .mb_2();
            menu = menu.child(line().gap_2().child(t.label("Order")).children(
                self.columns().into_iter().map(|(j, label, _)| {
                    t.btn(("order", j), cx, move |a, _| a.sort(j))
                        .px_2()
                        .child(label)
                }),
            ));
            if self.view.tab == Tab::Ports && !self.view.filters.sweep {
                menu = menu.child(
                    line()
                        .gap_2()
                        .child(
                            t.btn("groups", cx, |a, _| {
                                a.view.filters.grouped = !a.view.filters.grouped;
                                a.filter()
                            })
                            .px_2()
                            .when(self.view.filters.grouped, |e| e.bg(rgb(t.selection)))
                            .child("Worktree"),
                        )
                        .child(
                            t.btn("expose", cx, |a, _| {
                                a.view.filters.exposed = !a.view.filters.exposed;
                                a.filter()
                            })
                            .px_2()
                            .when(self.view.filters.exposed, |e| e.bg(rgb(t.selection)))
                            .child("Non-loopback"),
                        ),
                );
            }
            menu = menu.child(
                line()
                    .justify_between()
                    .child(t.btn("reset", cx, |a, _| a.reset()).child("Reset filters"))
                    .child(t.control("done", cx, |a, _| a.menu = false).child("Done")),
            );
            header = header.child(menu);
        }
        if self.view.filters.exposed
            || !self.view.query.is_empty()
            || !self.view.filters.launcher.is_empty()
        {
            header = header.child(
                line()
                    .justify_between()
                    .mb_2()
                    .child(t.label(format!(
                        "{} result{}",
                        self.view.visible.len(),
                        if self.view.visible.len() == 1 {
                            ""
                        } else {
                            "s"
                        }
                    )))
                    .child(t.btn("clear", cx, |a, _| a.reset()).child("Clear filters")),
            )
        }
        if let Some(msg) = self
            .error
            .as_ref()
            .or_else(|| (!self.notice.is_empty()).then_some(&self.notice))
        {
            header = header.child(t.label(msg.clone()).text_color(rgb(t.amber)))
        }
        for msg in &self.data.warnings {
            header = header.child(t.label(msg.clone()))
        }
        for (i, (kind, title)) in self.data.alerts.iter().enumerate() {
            let exposed = kind == "exposed";
            header = header.child(
                t.btn(("alert", i), cx, move |a, _| {
                    if exposed {
                        a.switch(Tab::Ports);
                        a.view.filters.exposed = true
                    } else {
                        a.switch(Tab::Outbound);
                        a.view.query = "state:CLOSE_WAIT".into()
                    }
                    a.filter()
                })
                .h(px(30.))
                .child(icon("alert-triangle", t.amber, 15.))
                .child(t.label(title.clone()))
                .child(icon("chevron-right", t.muted, 13.)),
            );
        }
        let columns = line()
            .px(px(6.))
            .h(px(39.))
            .border_b_1()
            .border_color(rgb(t.line))
            .children(self.columns().into_iter().map(|(i, name, w)| {
                t.btn(("column", i), cx, move |a, _| a.sort(i))
                    .w(relative(w))
                    .child(t.caption(name))
            }));
        main = main.child(header.child(columns));
        if self.view.items.is_empty() {
            main = main.child(
                div()
                    .flex_1()
                    .p_5()
                    .child(t.label(if self.data.source.is_empty() {
                        "Waiting for socket data…"
                    } else {
                        "No results"
                    })),
            )
        } else {
            main = main.child(
                uniform_list(
                    "rows",
                    self.view.items.len(),
                    cx.processor(move |a, range: std::ops::Range<usize>, _, cx| {
                        range.map(|i| a.row(i, t, g, cx)).collect()
                    }),
                )
                .track_scroll(&self.scroll)
                .flex_1(),
            );
        }
        main = main.child(
            line()
                .h(px(56.))
                .border_t_1()
                .border_color(rgb(t.line))
                .mx(px(g))
                .gap_1()
                .child(kbd(t, "↑"))
                .child(kbd(t, "↓"))
                .child(t.label("Navigate").mr_4())
                .child(kbd(t, "↵"))
                .child(t.label("Inspect").mr_4())
                .child(kbd(t, "/"))
                .child(t.label("Search")),
        );
        root.when(rail, |e| {
            e.child(self.rail(t, (width * 0.168).clamp(190., 265.), cx))
        })
        .when(!compact || !self.inspector, |e| e.child(main))
        .when(self.inspector, |e| {
            e.child(self.details(
                t,
                if compact {
                    width
                } else {
                    (width * 0.305).clamp(344., 510.)
                },
                g,
                cx,
            ))
        })
    }
}
fn kbd(t: Theme, s: &'static str) -> Div {
    line()
        .px_1()
        .rounded_sm()
        .border_1()
        .border_color(rgb(t.line))
        .bg(rgb(t.hover))
        .text_size(px(12.))
        .child(s)
}
impl Dashboard {
    fn sort(&mut self, i: usize) {
        self.view.filters.grouped = false;
        self.view.sort = Some((i, self.view.sort == Some((i, false))));
        self.filter()
    }
    fn reset(&mut self) {
        if self.view.filters.sweep {
            self.sweep()
        } else {
            self.switch(self.view.tab)
        }
    }
}
