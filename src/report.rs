use crate::{Result, history, json::opt, sample::Sample};
use std::{collections::BTreeMap, path::Path};

pub fn percentile(sorted: &[f64], pct: usize) -> Option<f64> {
    sorted
        .get((sorted.len() * pct).div_ceil(100).checked_sub(1)?)
        .copied()
}
fn diff(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    b?.checked_sub(a?)
}
fn sum(total: &mut Option<u64>, v: Option<u64>) {
    if let Some(n) = v {
        *total = Some(total.unwrap_or(0).saturating_add(n))
    }
}
fn ratio(a: u64, b: u64) -> Option<f64> {
    (b > 0).then(|| a as f64 / b as f64)
}

#[derive(Default)]
struct Stats {
    samples: u64,
    full: u64,
    seconds: u64,
    edges: u64,
    requests: u64,
    errors: u64,
    gateway: u64,
    gateway_den: u64,
    registrations: Option<u64>,
    lost: Option<u64>,
    retrans: Option<u64>,
    rtts: Vec<f64>,
    jitter: Vec<f64>,
}

impl Stats {
    fn push(&mut self, s: &Sample, prev: Option<&Sample>, expected: u32) {
        self.samples += 1;
        if s.ready >= expected && s.edges.len() >= expected as usize {
            self.full += 1
        }
        self.edges += s.edges.len() as u64;
        self.rtts.extend(s.edges.iter().filter_map(|e| e.rtt_ms));
        // Never attribute global counters across a restart, scrape gap, protocol
        // transition or mixed-protocol window. Missing counters are not zeros.
        let Some(a) = prev.filter(|a| {
            a.observed
                && a.protocol() == s.protocol()
                && s.ts > a.ts
                && s.ts - a.ts <= 180
                && a.start.is_some()
                && a.start == s.start
        }) else {
            return;
        };
        self.seconds += s.ts - a.ts;
        if let Some(req) = diff(a.requests, s.requests) {
            if let Some(err) = diff(a.errors, s.errors) {
                self.requests += req;
                self.errors += err
            }
            if let Some(bad) = diff(a.bad_gateway, s.bad_gateway) {
                self.gateway_den += req;
                self.gateway += bad
            }
        }
        sum(
            &mut self.registrations,
            diff(a.registrations, s.registrations),
        );
        for edge in &s.edges {
            if let Some(old) = a
                .edges
                .iter()
                .find(|x| x.index == edge.index && x.ip == edge.ip && x.inode == edge.inode)
            {
                sum(&mut self.lost, diff(old.lost, edge.lost));
                sum(&mut self.retrans, diff(old.retrans, edge.retrans));
                if let (Some(x), Some(y)) = (old.rtt_ms, edge.rtt_ms) {
                    self.jitter.push((x - y).abs())
                }
            }
        }
    }
    fn finish(&mut self, shadow: bool) -> (String, Option<f64>) {
        self.rtts.sort_unstable_by(f64::total_cmp);
        self.jitter.sort_unstable_by(f64::total_cmp);
        let p95 = percentile(&self.rtts, 95);
        let coverage = ratio(self.rtts.len() as u64, self.edges);
        let full = ratio(self.full, self.samples);
        let errors = ratio(self.errors, self.requests);
        let gateway = ratio(self.gateway, self.gateway_den);
        let reconnect = self
            .registrations
            .and_then(|n| ratio(n, self.seconds))
            .map(|r| r * 3600.);
        let eligible = self.samples >= 30
            && self.seconds >= 900
            && (shadow || self.requests >= 30)
            && coverage.unwrap_or_default() >= 0.8;
        let score = if eligible {
            // A link-only comparison can measure jitter without business traffic.
            let penalty = if shadow {
                percentile(&self.jitter, 95).map(|j| (j / 2.).min(40.))
            } else {
                errors.map(|e| (e * 500.).min(40.))
            };
            match (full, p95, penalty, reconnect) {
                (Some(a), Some(p), Some(e), Some(r)) => Some(
                    (100. * a - (p / 10.).min(40.) - e - (r * 2.).min(20.))
                        .max(0.)
                        .round(),
                ),
                _ => None,
            }
        } else {
            None
        };
        (
            format!(
                r#"{{"samples":{},"seconds":{},"requests":{},"full_ratio":{},"rtt_coverage":{},"p50_ms":{},"p95_ms":{},"max_ms":{},"jitter_p95_ms":{},"error_ratio":{},"gateway_ratio":{},"registrations_per_hour":{},"lost_delta":{},"retrans_delta":{},"score":{}}}"#,
                self.samples,
                self.seconds,
                self.requests,
                opt(full),
                opt(coverage),
                opt(percentile(&self.rtts, 50)),
                opt(p95),
                opt(self.rtts.last()),
                opt(percentile(&self.jitter, 95)),
                opt(errors),
                opt(gateway),
                opt(reconnect),
                opt(self.lost),
                opt(self.retrans),
                opt(score)
            ),
            score,
        )
    }
}

pub fn build(dir: &Path, hours: u64, expected: u32, filter: &str, shadow: bool) -> Result<String> {
    let dir = if shadow {
        dir.join("shadow")
    } else {
        dir.to_path_buf()
    };
    let mut warmup = 0u64;
    let (mut quic, mut h2) = (Stats::default(), Stats::default());
    let mut prev = None;
    let (mut unavailable, mut unattributed) = (0u64, 0u64);
    let mut trend = BTreeMap::new();
    let mut ips = BTreeMap::new();
    let width = (hours * 3600 / 240).max(1);
    let corrupt = history::visit(&dir, hours, |s| {
        if s.shadow != shadow {
            unattributed += 1;
            prev = None;
            return;
        }
        if shadow && s.warmup {
            warmup += 1;
            prev = None;
            return;
        }
        if !s.observed {
            unavailable += 1;
            prev = None;
            return;
        }
        let protocol = s.protocol();
        match protocol {
            "quic" => quic.push(&s, prev.as_ref(), expected),
            "http2" => h2.push(&s, prev.as_ref(), expected),
            _ => unattributed += 1,
        }
        for e in &s.edges {
            if !matches!(e.protocol, "quic" | "http2") || (filter != "both" && filter != e.protocol)
            {
                continue;
            }
            if let Some(rtt) = e.rtt_ms {
                let bucket = trend
                    .entry((s.ts / width * width, e.protocol))
                    .or_insert((0., 0u64));
                bucket.0 += rtt;
                bucket.1 += 1;
                ips.entry((e.protocol, e.ip))
                    .or_insert_with(Vec::new)
                    .push(rtt);
            }
        }
        prev = Some(s);
    })?;
    let (q, qs) = quic.finish(shadow);
    let (h, hs) = h2.finish(shadow);
    let scoring = if shadow { "link" } else { "traffic" };
    let recommendation = match (qs, hs) {
        _ if filter != "both" || corrupt > 0 || unavailable > 0 || unattributed > 0 => {
            "insufficient_data"
        }
        (Some(x), Some(y)) if x >= y + 5. => "quic",
        (Some(x), Some(y)) if y >= x + 5. => "http2",
        (Some(_), Some(_)) => "no_clear_winner",
        _ => "insufficient_data",
    };
    let trend = trend
        .into_iter()
        .map(|((ts, p), (total, n))| format!(r#"[{ts},"{p}",{:.2}]"#, total / n as f64))
        .collect::<Vec<_>>()
        .join(",");
    let ips = ips
        .into_iter()
        .map(|((p, ip), mut times)| {
            times.sort_unstable_by(f64::total_cmp);
            format!(
                r#"{{"ip":"{ip}","protocol":"{p}","samples":{},"p95_ms":{}}}"#,
                times.len(),
                opt(percentile(&times, 95))
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let q = if filter == "http2" { "null" } else { &q };
    let h = if filter == "quic" { "null" } else { &h };
    Ok(format!(
        r#"{{"scoring":"{scoring}","warmup":{warmup},"hours":{hours},"quic":{q},"http2":{h},"unavailable":{unavailable},"unattributed":{unattributed},"corrupt":{corrupt},"recommendation":"{recommendation}","trend":[{trend}],"edges":[{ips}]}}"#
    ))
}

#[test]
fn no_rates_on_counter_reset_or_transport_change() {
    use crate::sample::Edge;
    let make = |ts, req, proto| Sample {
        ts,
        observed: true,
        start: Some(1.),
        requests: Some(req),
        errors: Some(0),
        edges: vec![Edge::new(0, "192.0.2.1".parse().unwrap(), proto)],
        ..Sample::default()
    };
    let mut stats = Stats::default();
    let a = make(1, 50, "quic");
    stats.push(&make(31, 4, "quic"), Some(&a), 4);
    stats.push(&make(31, 100, "http2"), Some(&a), 4);
    stats.push(&make(301, 200, "quic"), Some(&a), 4);
    assert_eq!(stats.requests, 0);
    assert_eq!(stats.finish(false).1, None);
    assert_eq!(percentile(&[1., 2., 3., 99.], 95), Some(99.));
}
