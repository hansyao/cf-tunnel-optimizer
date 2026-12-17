//! Compare a full live group with a balanced group from one fresh probe batch.
use crate::{ENDPOINTS, Sample, json, validate_hosts};
use std::collections::BTreeMap;

struct Probe<'a> {
    ip: &'a str,
    protocol: &'a str,
    attempts: u64,
    ok: u64,
    score: Option<u64>,
    alpn: u64,
}

impl Probe<'_> {
    fn json(&self) -> String {
        format!(
            r#"{{"ip":"{}","protocol":"{}","attempts":{},"ok":{},"score":{}}}"#,
            self.ip,
            self.protocol,
            self.attempts,
            self.ok,
            json::opt(self.score)
        )
    }
}

fn probes<'a>(root: &json::Value<'a>) -> Option<Vec<Probe<'a>>> {
    let mut seen = BTreeMap::new();
    for row in root.field("candidates")?.array().ok()? {
        let ip = row.string("ip")?;
        let protocol = row.string("protocol")?;
        let attempts = row.num::<u64>("attempts")?;
        let ok = row.num::<u64>("ok")?;
        let alpn = row.num::<u64>("alpn_ok")?;
        if !ENDPOINTS.split_whitespace().any(|x| x == ip)
            || !matches!(protocol, "http2" | "quic")
            || !(1..=5).contains(&attempts)
            || ok > attempts
            || alpn > ok
        {
            return None;
        }
        let score = if attempts >= 3 && ok >= 2 {
            let mut times = Vec::new();
            for v in row.field("total_ms")?.array().ok()? {
                let json::Value::Number(v) = v else {
                    return None;
                };
                times.push(v.parse::<u64>().ok()?);
            }
            if times.len() != ok as usize {
                return None;
            }
            times.sort_unstable();
            let p95 = *times.last()?;
            let p50 = times[(times.len() - 1) / 2];
            Some(
                (100 * ok / attempts)
                    .saturating_sub((p95 / 20).min(40) + ((p95 - p50) / 10).min(10)),
            )
        } else {
            None
        };
        if seen
            .insert(
                (protocol, ip),
                Probe {
                    ip,
                    protocol,
                    attempts,
                    ok,
                    score,
                    alpn,
                },
            )
            .is_some()
        {
            return None;
        }
    }
    let mut rows: Vec<_> = seen.into_values().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.score));
    Some(rows)
}

fn choose(rows: &[Probe], current: &str, ts: u64, now: u64) -> Option<(String, bool)> {
    let s = Sample::read(current).ok()?;
    let protocol = s.protocol();
    if !s.observed
        || s.warmup
        || s.ready != 4
        || s.edges.len() != 4
        || now.checked_sub(s.ts)? > 120
        || now.checked_sub(ts)? > 2700
        || !matches!(protocol, "quic" | "http2")
    {
        return None;
    }
    let mut before = Vec::new();
    let mut baseline = 0;
    for e in &s.edges {
        let ip = e.ip.to_string();
        let active = rows.iter().find(|x| x.ip == ip && x.protocol == protocol)?;
        baseline += active.score?;
        before.push(ip);
    }
    validate_hosts(&before.join(",")).ok()?;
    let mut ips = Vec::new();
    let mut samples = 5;
    let mut total = 0;
    for region in ENDPOINTS.lines() {
        for p in rows
            .iter()
            .filter(|x| {
                x.protocol == protocol
                    && x.score.is_some()
                    && x.ok == x.attempts
                    && (protocol != "quic" || x.alpn == x.ok)
                    && region.split_whitespace().any(|ip| ip == x.ip)
            })
            .take(2)
        {
            ips.push(p.ip);
            samples = samples.min(p.attempts);
            total += p.score?;
        }
    }
    if ips.len() != 4 {
        return None;
    }
    let gain = (total as f64 - baseline as f64) / 4.;
    Some((
        format!(
            r#"{{"ips":{ips:?},"previous_ips":{before:?},"protocol":"{protocol}","score":{},"gain":{gain},"samples":{samples},"ts":{ts}}}"#,
            total as f64 / 4.
        ),
        gain >= 5.,
    ))
}

pub fn build(raw: &str, current: &str, now: u64) -> String {
    let root = json::parse(raw).ok();
    let rows = root.as_ref().and_then(probes).unwrap_or_default();
    let ts = root.as_ref().and_then(|r| r.num("ts")).unwrap_or_default();
    let best = choose(&rows, current, ts, now);
    let preview = best.as_ref().map(|(b, _)| b.as_str()).unwrap_or("null");
    let recommended = if matches!(best, Some((_, true))) {
        preview
    } else {
        "null"
    };
    let list = rows.iter().map(Probe::json).collect::<Vec<_>>().join(",");
    format!(
        r#"{{"available":true,"version":"{}","ts":{ts},"candidates":[{list}],"recommended":{recommended},"preview":{preview},"current":{current}}}"#,
        env!("CARGO_PKG_VERSION")
    )
}
