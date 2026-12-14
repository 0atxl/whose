use std::{
    collections::{BTreeMap, HashMap, HashSet},
    time::Instant,
};
use whose::dashboard::{dashboard_rows, flow_key, matches, port_key, History, Row, Tab, Topology};

#[derive(Default)]
pub struct Info {
    pub repo: String,
    pub branch: String,
    pub launcher: String,
    pub runtime: String,
    pub comm: String,
    pub uptime: String,
    pub address: String,
    pub url: Option<String>,
    pub exposed: bool,
    pub tier: String,
    pub rates: Vec<(Instant, [Option<u64>; 3])>,
}
#[derive(Default)]
pub struct Snapshot {
    pub tables: [Vec<Row>; 3],
    pub source: String,
    pub warnings: Vec<String>,
    pub info: HashMap<String, Info>,
    pub agents: BTreeMap<String, usize>,
    pub alerts: Vec<(String, String)>,
    pub candidates: usize,
}
impl Snapshot {
    pub fn load(history: &mut History) -> whose::Result<Self> {
        let report = whose::overview(&Default::default())?;
        let data = Topology {
            socket_source: report.socket_source,
            projects: report.projects,
            warnings: report.warnings,
        };
        history.sample(&data, Instant::now());
        let tables = Tab::ALL.map(|tab| dashboard_rows(&data, &report.sessions, tab));
        let mut info = HashMap::new();
        let mut agents = BTreeMap::new();
        for g in &data.projects {
            for p in &g.processes {
                let entry = |key: &str| Info {
                    repo: g.repo.clone().unwrap_or_default(),
                    branch: g.branch.clone().unwrap_or_default(),
                    launcher: p.launcher.clone().unwrap_or_default(),
                    runtime: p.runtime.clone().unwrap_or_default(),
                    comm: p.comm.clone(),
                    uptime: p.uptime.clone(),
                    rates: history
                        .get(key)
                        .map(|t| t.samples().collect())
                        .unwrap_or_default(),
                    ..Default::default()
                };
                for l in &p.listens {
                    let key = port_key(p, l);
                    let mut m = entry(&key);
                    m.address = l.local.clone();
                    m.exposed = l.exposure != "loopback";
                    if p.pid != 0
                        && l.protocol == "tcp"
                        && matches!(l.exposure.as_str(), "loopback" | "wildcard" | "dual-stack")
                        && !matches!(m.runtime.as_str(), "db" | "service")
                    {
                        let host = l
                            .local
                            .rsplit_once(':')
                            .map(|(h, _)| h)
                            .filter(|h| *h == "[::1]" || h.starts_with("127."))
                            .unwrap_or("localhost");
                        m.url = Some(format!("http://{host}:{}", l.port));
                    }
                    if let Some(c) = report.sweep.iter().find(|c| {
                        c.pid == p.pid
                            && c.start_ticks == p.start_ticks
                            && c.inode == l.inode
                            && c.local == l.local
                            && c.protocol == l.protocol
                    }) {
                        m.tier = c.tier.clone();
                    }
                    if !m.launcher.is_empty() {
                        *agents.entry(m.launcher.clone()).or_default() += 1;
                    }
                    info.insert(key, m);
                }
                for f in &p.outbound {
                    let key = flow_key(p, f);
                    let m = entry(&key);
                    info.insert(key, m);
                }
            }
        }
        let candidates = info.values().filter(|m| !m.tier.is_empty()).count();
        let alerts = report
            .triage
            .into_iter()
            .filter(|a| matches!(a.kind.as_str(), "exposed" | "close_wait"))
            .map(|a| (a.kind, a.title))
            .collect();
        Ok(Self {
            tables,
            info,
            agents,
            alerts,
            candidates,
            source: data.socket_source,
            warnings: data
                .warnings
                .into_iter()
                .filter(|s| s.ends_with("data unavailable"))
                .collect(),
        })
    }
}

pub enum Item {
    Group(String, String, String, usize, bool),
    Socket(usize),
}
#[derive(Default)]
pub struct Filters {
    pub launcher: String,
    pub sweep: bool,
    pub exposed: bool,
    pub grouped: bool,
    pub toggled: HashSet<String>,
}
pub struct View {
    pub tab: Tab,
    pub query: String,
    pub scope: Option<String>,
    pub sort: Option<(usize, bool)>,
    pub filters: Filters,
    pub items: Vec<Item>,
    pub visible: Vec<usize>,
    pub selected: usize,
}

impl Default for View {
    fn default() -> Self {
        Self {
            tab: Tab::Ports,
            query: String::new(),
            scope: None,
            sort: Some((0, false)),
            filters: Filters {
                grouped: true,
                ..Default::default()
            },
            items: vec![],
            visible: vec![],
            selected: 0,
        }
    }
}

impl View {
    pub fn rows<'a>(&self, data: &'a Snapshot) -> &'a [Row] {
        &data.tables[self.tab as usize]
    }

    pub fn current<'a>(&self, data: &'a Snapshot) -> Option<&'a Row> {
        self.visible
            .get(self.selected)
            .map(|i| &self.rows(data)[*i])
    }

    pub fn rebuild(&mut self, data: &Snapshot, key: Option<&str>) {
        self.items.clear();
        self.visible.clear();
        let query = self.query.to_lowercase();
        let rows = self.rows(data);
        for (i, row) in rows.iter().enumerate() {
            let meta = data.info.get(&row.key);
            let f = &self.filters;
            if (f.sweep && !meta.is_some_and(|m| !m.tier.is_empty()))
                || (f.exposed && !meta.is_some_and(|m| m.exposed))
                || (!f.launcher.is_empty() && !meta.is_some_and(|m| m.launcher == f.launcher))
            {
                continue;
            }
            if self.scope.as_ref().is_none_or(|s| *s == row.group) && matches(row, &query, self.tab)
            {
                self.visible.push(i);
            }
        }
        if let Some((col, descending)) = self.sort {
            self.visible.sort_by(|&a, &b| {
                let value = |i: usize| rows[i].cells[col].as_str();
                let numeric = |s: &str| {
                    s.trim_start_matches(':')
                        .split_whitespace()
                        .next()?
                        .parse::<f64>()
                        .ok()
                };
                let order = match (numeric(value(a)), numeric(value(b))) {
                    (Some(x), Some(y)) => x.total_cmp(&y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    _ => value(a).cmp(value(b)),
                };
                if descending {
                    order.reverse()
                } else {
                    order
                }
            });
        }
        let f = &self.filters;
        if self.tab == Tab::Ports && f.grouped && !f.sweep {
            let mut sections = BTreeMap::new();
            for i in self.visible.drain(..) {
                let row = &rows[i];
                let Some(m) = data.info.get(&row.key) else {
                    self.items.push(Item::Socket(i));
                    continue;
                };
                let group = if !m.repo.is_empty() {
                    (0, row.group.clone())
                } else if row.cells[2] == "—" {
                    (2, "Unknown owners".into())
                } else {
                    (1, "System services".into())
                };
                sections.entry(group).or_insert_with(Vec::new).push(i);
            }
            let projects = sections.keys().any(|k| k.0 == 0);
            for ((kind, id), indices) in sections {
                let m = &data.info[&rows[indices[0]].key];
                let open = !query.is_empty()
                    || !f.launcher.is_empty()
                    || f.exposed
                    || ((kind == 0 || !projects) ^ f.toggled.contains(&id));
                let title = if kind == 0 {
                    m.repo.clone()
                } else {
                    id.clone()
                };
                self.items.push(Item::Group(
                    id,
                    title,
                    m.branch.clone(),
                    indices.len(),
                    open,
                ));
                if open {
                    self.items.extend(indices.into_iter().map(Item::Socket));
                }
            }
            self.visible = self
                .items
                .iter()
                .filter_map(|item| {
                    if let Item::Socket(i) = item {
                        Some(*i)
                    } else {
                        None
                    }
                })
                .collect();
        } else {
            self.items
                .extend(self.visible.iter().copied().map(Item::Socket));
        }
        self.selected = self
            .visible
            .iter()
            .position(|&i| Some(rows[i].key.as_str()) == key)
            .unwrap_or(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Snapshot {
        let mut data = Snapshot::default();
        for (port, group) in [(":1000", "a"), (":80", "b"), (":8080", "a")] {
            data.tables[0].push(Row {
                key: port.into(),
                group: group.into(),
                cells: [
                    port.into(),
                    "node".into(),
                    "42".into(),
                    group.into(),
                    String::new(),
                    String::new(),
                ],
                fields: vec![],
                listener: None,
                warning: false,
                folded: false,
            });
        }
        data
    }

    #[test]
    fn project_groups_hide_services_until_expanded_or_filtered() {
        let mut data = fixture();
        for r in &data.tables[0] {
            data.info.insert(
                r.key.clone(),
                Info {
                    repo: if r.group == "a" {
                        "shop".into()
                    } else {
                        String::new()
                    },
                    launcher: if r.group == "a" {
                        "Codex".into()
                    } else {
                        String::new()
                    },
                    tier: if r.key == ":8080" {
                        "session".into()
                    } else {
                        String::new()
                    },
                    ..Default::default()
                },
            );
        }
        let mut view = View::default();
        view.rebuild(&data, None);
        assert_eq!(view.visible, [0, 2]);
        assert!(matches!(&view.items[0],Item::Group(_,name,_,2,true) if name=="shop"));
        view.filters.toggled.insert("System services".into());
        view.rebuild(&data, None);
        assert_eq!(view.visible, [0, 2, 1]);
        view.filters.launcher = "Codex".into();
        view.rebuild(&data, None);
        assert_eq!(view.visible, [0, 2]);
        view.filters.sweep = true;
        view.rebuild(&data, None);
        assert_eq!(view.visible, [2]);
        assert!(matches!(view.items.as_slice(), [Item::Socket(2)]));
    }

    #[test]
    fn selection_tracks_socket_through_sort_refresh_and_filter() {
        let mut data = fixture();
        let mut view = View::default();
        view.rebuild(&data, Some(":1000"));
        assert_eq!(view.visible, [1, 0, 2]);
        assert_eq!(view.selected, 1);
        data.tables[0].reverse();
        view.sort = Some((0, true));
        view.rebuild(&data, Some(":1000"));
        assert_eq!(view.current(&data).unwrap().key, ":1000");
        view.scope = Some("a".into());
        view.query = ":80".into();
        view.rebuild(&data, None);
        assert!(view.current(&data).is_none());
        view.query = "proc:NODE pid:42".into();
        view.rebuild(&data, None);
        assert_eq!(view.visible, [0, 2]);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    #[test]
    fn listener_secret_is_absent_from_inspector_and_search() {
        let mut child = Command::new("python3")
            .args(["-c", "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); print(s.getsockname()[1],flush=True); import sys; sys.stdin.read()", "--token=desktop-test-credential"])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut port = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let result = Snapshot::load(&mut History::default());
        drop(child.stdin.take());
        child.wait().unwrap();
        let snapshot = result.unwrap();
        let row = snapshot.tables[0]
            .iter()
            .find(|r| {
                r.cells[0] == format!(":{}", port.trim()) && r.cells[2] == child.id().to_string()
            })
            .unwrap();
        assert!(row
            .fields
            .iter()
            .any(|(label, s)| *label == "Command" && s.contains("<redacted>")));
        assert!(!matches(row, "desktop-test-credential", Tab::Ports));
    }
}
