//! whose — who owns this localhost port?
//!
//! Linux collects sockets with `NETLINK_SOCK_DIAG` and joins them to processes
//! through `/proc/<pid>/fd` socket inodes. Other platforms parse `lsof` or `netstat`.

mod cli;
mod context;
mod engine;
mod error;
mod kill;
mod mcp;
mod model;
mod netlink;
mod outbound;
mod proc;
mod render;
mod session;
mod tui;
mod web;

pub use context::{filter_env, find_git};
pub use engine::{
    inspect_ports, list_listening, list_listening_filtered, outbound_report, overview, topology,
};
pub use error::{Error, Result};
pub use kill::{free_port, sweep_leftovers};
pub use model::{
    parse_idle_duration, parse_port_spec, FlowReport, FreeReport, InspectReport, KillOpts,
    ListFilter, ListenReport, OutboundFilter, OutboundReport, OverviewReport, PortReport, PortSpec,
    QueryOpts, SessionListEntry, SessionListReport, SessionReport, SweepCandidate, SweepOpts,
    SweepReport, TriageItem,
};
pub use proc::load_process;
pub use session::{list_sessions, load_session, run_session, RunOpts};

pub fn run() -> Result<i32> {
    cli::run()
}

/// Shared presentation and reviewed listener actions for native dashboards.
pub mod dashboard {
    pub use crate::engine::ListenerId;
    pub use crate::kill::{confirm_listener, review_listener, Review};
    pub use crate::model::{format_bytes, Topology};
    pub use crate::tui::{
        history::{flow_key, port_key, History, Trail},
        rows::{dashboard_rows, matches, Row},
        Tab,
    };
}
