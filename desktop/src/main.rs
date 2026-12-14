mod data;
mod ui;

use data::{Snapshot, View};
use gpui::{prelude::*, *};
use std::time::Duration;
use whose::dashboard::{confirm_listener, review_listener, History, ListenerId, Review, Tab};

struct Dashboard {
    data: Snapshot,
    view: View,
    focus: FocusHandle,
    scroll: UniformListScrollHandle,
    searching: bool,
    inspector: bool,
    paused: bool,
    menu: bool,
    dark: Option<bool>,
    expanded: bool,
    error: Option<String>,
    notice: String,
    busy: bool,
    review: Option<Review>,
}

impl Dashboard {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        cx.spawn(async move |this, cx| {
            let mut history = History::default();
            loop {
                let Ok(live) = this.read_with(cx, |app, _| app.live()) else {
                    break;
                };
                if live {
                    let (next, result) = cx
                        .background_spawn(async move {
                            let result = Snapshot::load(&mut history);
                            (history, result)
                        })
                        .await;
                    history = next;
                    if this
                        .update(cx, |app, cx| {
                            if !app.live() {
                                return;
                            }
                            match result {
                                Ok(data) => {
                                    let key = app.view.current(&app.data).map(|r| r.key.clone());
                                    app.data = data;
                                    app.view.rebuild(&app.data, key.as_deref());
                                    app.error = None;
                                }
                                Err(e) => app.error = Some(e.to_string()),
                            }
                            cx.notify();
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                cx.background_executor().timer(Duration::from_secs(2)).await;
            }
        })
        .detach();
        Self {
            data: Snapshot::default(),
            view: View::default(),
            focus,
            scroll: UniformListScrollHandle::new(),
            searching: false,
            inspector: window.viewport_size().width > px(1000.),
            paused: false,
            menu: false,
            dark: None,
            expanded: false,
            error: None,
            notice: String::new(),
            busy: false,
            review: None,
        }
    }

    fn live(&self) -> bool {
        !self.paused && !self.busy && self.review.is_none()
    }

    fn filter(&mut self) {
        self.view.rebuild(&self.data, None);
        self.scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    fn sweep(&mut self) {
        self.switch(Tab::Ports);
        self.view.filters.sweep = true;
        self.filter();
    }
    fn switch(&mut self, tab: Tab) {
        self.menu = false;
        self.view = View {
            tab,
            sort: (tab == Tab::Ports).then_some((0, false)),
            ..View::default()
        };
        self.searching = false;
        self.filter();
    }

    fn preview(&mut self, id: ListenerId, cx: &mut Context<Self>) {
        if self.busy || self.review.is_some() || self.error.is_some() {
            return;
        }
        self.busy = true;
        self.notice = "Checking owner and process tree…".into();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { review_listener(id) })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                app.notice.clear();
                match result {
                    Ok(review) => app.review = Some(review),
                    Err(e) => app.notice = e.to_string(),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn confirm(&mut self, cx: &mut Context<Self>) {
        let Some(review) = self.review.take() else {
            return;
        };
        self.busy = true;
        self.notice = "Stopping reviewed processes…".into();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { confirm_listener(&review) })
                .await;
            let _ = this.update(cx, |app, cx| {
                app.busy = false;
                app.paused = false;
                app.notice = result.map(|r| r.message).unwrap_or_else(|e| e.to_string());
                cx.notify();
            });
        })
        .detach();
    }

    fn key(&mut self, event: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let k = &event.keystroke;
        let key = k.key.as_str();
        if self.review.is_some() {
            if key == "escape" {
                self.review = None;
            }
        } else if self.searching {
            match key {
                "escape" => {
                    self.view.query.clear();
                    self.searching = false;
                }
                "enter" => self.searching = false,
                "backspace" => {
                    self.view.query.pop();
                }
                "space" => self.view.query.push(' '),
                _ => {
                    if let Some(s) = &k.key_char {
                        self.view.query.push_str(s)
                    }
                }
            }
            self.filter();
        } else {
            match key {
                "1" => self.switch(Tab::Ports),
                "2" => self.switch(Tab::Outbound),
                "3" => self.switch(Tab::Sessions),
                "4" => self.sweep(),
                "escape" if self.menu => self.menu = false,
                "escape" if self.inspector => self.inspector = false,
                "/" => self.searching = true,
                "escape" => {
                    self.notice.clear();
                    self.view.query.clear();
                    self.view.scope = None;
                    self.filter();
                }
                "space" => self.paused = !self.paused,
                "enter" | "i" => self.inspector = !self.inspector,
                "up" | "down" | "j" | "k" => {
                    let step = if matches!(key, "up" | "k") { -1 } else { 1 };
                    self.view.selected = self
                        .view
                        .selected
                        .saturating_add_signed(step)
                        .min(self.view.visible.len().saturating_sub(1));
                    self.scroll
                        .scroll_to_item(self.view.items.iter().position(|item|matches!(item,data::Item::Socket(i) if Some(i)==self.view.visible.get(self.view.selected))).unwrap_or(0), ScrollStrategy::Nearest);
                }
                _ => return,
            }
        }
        cx.notify();
    }
}

fn main() {
    gpui_platform::application().run(|cx| {
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(1240.), px(760.)), cx);
        let opening = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("Whose".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| cx.new(|cx| Dashboard::new(window, cx)),
        );
        cx.spawn(async move |cx| {
            if let Err(e) = opening.await {
                eprintln!("Cannot open Whose window: {e:#}");
                cx.update(|cx| cx.quit());
            }
        })
        .detach();
        cx.activate(true);
    });
}
