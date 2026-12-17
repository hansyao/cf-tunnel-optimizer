//! Aggregate individual successful handshake timings, not daily percentiles.
use crate::{
    Result,
    json::{self, Value, opt},
    now,
};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

#[derive(Default)]
struct Stats {
    attempts: usize,
    alpn: usize,
    times: Vec<u64>,
    failures: usize,
}

impl Stats {
    fn add(&mut self, row: &Value) -> Result<()> {
        let n = row
            .num::<usize>("attempts")
            .filter(|x| (1..=5).contains(x))
            .ok_or("attempts")?;
        let ok = row.num::<usize>("ok").filter(|x| *x <= n).ok_or("ok")?;
        let alpn = row
            .num::<usize>("alpn_ok")
            .filter(|x| *x <= ok)
            .ok_or("alpn")?;
        let mut times = Vec::new();
        if let Some(values) = row.field("total_ms") {
            for v in values.array()? {
                let Value::Number(t) = v else {
                    return Err("timing".into());
                };
                times.push(t.parse::<u64>()?);
            }
        }
        if times.len() != ok {
            return Err("missing timings".into());
        }
        self.attempts += n;
        self.alpn += alpn;
        self.times.extend(times);
        self.failures = if ok == 0 { self.failures + 1 } else { 0 };
        Ok(())
    }

    fn finish(mut self, ip: &str, p: &str) -> String {
        self.times.sort_unstable();
        let ok = self.times.len();
        let rank = |k: usize| {
            self.times
                .get((ok * k).div_ceil(100).checked_sub(1)?)
                .copied()
        };
        let (median, tail) = (rank(50), rank(95));
        let score = match (median, tail) {
            (Some(m), Some(t)) if self.attempts >= 3 && ok >= 2 => Some(
                (100 * ok as u64 / self.attempts as u64)
                    .saturating_sub((t / 20).min(40) + ((t - m) / 10).min(10)),
            ),
            _ => None,
        };
        format!(
            r#"{{"ip":"{ip}","protocol":"{p}","attempts":{},"ok":{ok},"alpn_ok":{},"p50_ms":{},"p95_ms":{},"max_ms":{},"score":{},"failed_batches":{}}}"#,
            self.attempts,
            self.alpn,
            opt(median),
            opt(tail),
            opt(self.times.last()),
            opt(score),
            self.failures
        )
    }
}

pub fn report(dir: &Path, hours: u64) -> Result<String> {
    let end = now();
    let start = end.saturating_sub(hours * 3600);
    let mut stats = BTreeMap::<_, Stats>::new();
    let mut trend = Vec::new();
    for day in start / 86400..=end / 86400 {
        let path = dir.join(format!("benchmarks/probes-{day}.jsonl"));
        if !path.exists() {
            continue;
        }
        for line in BufReader::new(File::open(path)?).lines() {
            let line = line?;
            let Ok(batch) = json::parse(&line) else {
                continue;
            };
            let Some(ts) = batch
                .num::<u64>("ts")
                .filter(|ts| (start..=end).contains(ts))
            else {
                continue;
            };
            let Some(Value::Array(rows)) = batch.field("candidates") else {
                continue;
            };
            let mut counts = [[0usize; 3]; 2];
            for row in rows {
                let Some(ip) = row
                    .string("ip")
                    .and_then(|ip| crate::ENDPOINTS.split_whitespace().find(|v| *v == ip))
                else {
                    continue;
                };
                let (i, p) = match row.string("protocol") {
                    Some("quic") => (0, "quic"),
                    Some("http2") => (1, "http2"),
                    _ => continue,
                };
                let s = stats.entry((ip, p)).or_default();
                let old = [s.attempts, s.times.len(), s.alpn];
                if s.add(row).is_ok() {
                    for (k, x) in [s.attempts, s.times.len(), s.alpn].iter().enumerate() {
                        counts[i][k] += x - old[k];
                    }
                }
            }
            trend.push(format!("[{ts},{counts:?}]"));
        }
    }
    let rows = stats
        .into_iter()
        .filter(|(_, s)| s.attempts > 0)
        .map(|((ip, p), s)| s.finish(ip, p))
        .collect::<Vec<_>>();
    Ok(format!(
        r#"{{"batches":{},"candidates":[{}],"recent":[{}]}}"#,
        trend.len(),
        rows.join(","),
        trend[trend.len().saturating_sub(96)..].join(",")
    ))
}
