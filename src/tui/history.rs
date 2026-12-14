use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::model::{FlowReport, PortBrief, ProcessNode, Topology};

pub fn port_key(p: &ProcessNode, l: &PortBrief) -> String {
    format!(
        "p/{}/{}/{}/{}/{}/{}",
        p.pid, p.start_ticks, l.uid, l.inode, l.protocol, l.local
    )
}

pub fn flow_key(p: &ProcessNode, f: &FlowReport) -> String {
    format!(
        "f/{}/{}/{}/{}/{}/{}/{}",
        p.pid, p.start_ticks, f.uid, f.inode, f.protocol, f.local, f.remote
    )
}

#[derive(Default)]
pub struct History(HashMap<String, Trail>);

#[derive(Default)]
pub struct Trail {
    previous: Option<(Instant, [Option<u64>; 2])>,
    // RX and TX in bytes/sec and RTT in microseconds. None is a gap, never zero.
    samples: VecDeque<(Instant, [Option<u64>; 3])>,
}

const WINDOW: Duration = Duration::from_secs(60);

impl History {
    pub fn sample(&mut self, data: &Topology, now: Instant) {
        let mut record = |key, rx, tx, rtt| {
            self.0.entry(key).or_default().push(now, [rx, tx], rtt);
        };
        for p in data.projects.iter().flat_map(|g| &g.processes) {
            for l in &p.listens {
                if l.protocol == "tcp" && (l.bytes_received.is_some() || l.bytes_sent.is_some()) {
                    record(port_key(p, l), l.bytes_received, l.bytes_sent, None);
                }
            }
            for f in &p.outbound {
                if f.rtt_us.is_some() || f.bytes_received.is_some() || f.bytes_sent.is_some() {
                    record(
                        flow_key(p, f),
                        f.bytes_received,
                        f.bytes_sent,
                        f.rtt_us.map(u64::from),
                    );
                }
            }
        }
        // Drop closed sockets immediately, even when their port or PID is reused.
        self.0
            .retain(|_, t| t.previous.is_some_and(|(at, _)| at == now));
    }

    pub fn get(&self, key: &str) -> Option<&Trail> {
        self.0.get(key)
    }
}

impl Trail {
    fn push(&mut self, now: Instant, counters: [Option<u64>; 2], rtt: Option<u64>) {
        let mut point = [None, None, rtt];
        if let Some((then, old)) = self.previous.replace((now, counters)) {
            let dt = now.saturating_duration_since(then);
            if !dt.is_zero() && dt <= Duration::from_secs(3) {
                for i in 0..2 {
                    if let (Some(n), Some(last)) = (counters[i], old[i]) {
                        point[i] = n
                            .checked_sub(last)
                            .map(|v| (v as f64 / dt.as_secs_f64()).round() as u64);
                    }
                }
            }
        }
        self.samples.push_back((now, point));
        while self.samples.len() > 64
            || self
                .samples
                .front()
                .is_some_and(|(at, _)| now.saturating_duration_since(*at) >= WINDOW)
        {
            self.samples.pop_front();
        }
    }

    pub fn samples(&self) -> impl Iterator<Item = (Instant, [Option<u64>; 3])> + '_ {
        self.samples.iter().copied()
    }

    pub fn latest(&self, series: usize) -> Option<u64> {
        self.samples.back()?.1[series]
    }

    // Each cell represents a time bucket, with the newest value at the right.
    // Take the peak in each bucket so narrow terminals still show short spikes.
    pub fn chart(&self, series: usize, width: usize) -> String {
        let Some((now, _)) = self.samples.back() else {
            return String::new();
        };
        let mut bars = vec![None; width];
        for (at, point) in &self.samples {
            let age = now.saturating_duration_since(*at).as_millis();
            let index = (age * width as u128 / WINDOW.as_millis()) as usize;
            if let Some(bar) = bars.get_mut(index) {
                *bar = (*bar).max(point[series]);
            }
        }
        let max = bars.iter().flatten().copied().max().unwrap_or(0).max(1);
        let blocks = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
        bars.iter()
            .rev()
            .map(|bar| match bar {
                None => ' ',
                Some(0) => '·',
                Some(n) => blocks[(u128::from(*n) * 7 / u128::from(max)) as usize],
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_use_elapsed_time_and_break_on_resets_or_missing_samples() {
        let mut t = Trail::default();
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        t.push(start, [Some(8), Some(1)], None);
        assert_eq!(t.latest(0), None);
        t.push(at(2), [Some(12), Some(1)], Some(4200));
        assert_eq!(t.latest(0), Some(2));
        assert_eq!(t.latest(1), Some(0));
        assert_eq!(t.latest(2), Some(4200));
        assert!(t.chart(0, 20).ends_with('█'));
        t.push(at(3), [Some(2), None], None);
        assert_eq!(t.latest(0), None);
        assert_eq!(t.latest(1), None);
        t.push(at(10), [Some(11), Some(2)], None);
        assert_eq!(t.latest(0), None);
        assert!(t.chart(0, 30).ends_with(' '));
        t.push(at(80), [Some(40), Some(12)], None);
        assert!(t.chart(0, 20).trim().is_empty());
    }
}
