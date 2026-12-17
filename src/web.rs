use crate::{Config, Duration, Result, Sample, fs, history, json, now, report, sample, thread};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

fn response(stream: &mut TcpStream, code: &str, kind: &str, body: &str) -> Result<()> {
    write!(
        stream,
        "HTTP/1.1 {code}\r\nContent-Length: {}\r\nContent-Type: {kind}; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    Ok(())
}

fn handle(
    mut s: TcpStream,
    cfg: &Config,
    latest: &[Mutex<String>; 2],
    cache: &mut HashMap<u64, (u64, String)>,
) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut input = BufReader::new((&s).take(8192));
    let mut request = String::new();
    input.read_line(&mut request)?;
    let mut parts = request.split_whitespace();
    if parts.next() != Some("GET") {
        return response(&mut s, "405 Method Not Allowed", "text/plain", "GET only");
    }
    let path = parts.next().unwrap_or("");
    let mut valid_host = false;
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, v)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            let host = v.trim().split(':').next().unwrap_or("");
            if valid_host || !matches!(host, "127.0.0.1" | "localhost") {
                return response(&mut s, "403 Forbidden", "text/plain", "loopback only");
            }
            valid_host = true;
        }
    }
    if !valid_host {
        return response(&mut s, "403 Forbidden", "text/plain", "loopback only");
    }
    let json = "application/json";
    let data = match path {
        "/" => return response(&mut s, "200 OK", "text/html", include_str!("index.html")),
        "/app.js" => return response(&mut s, "200 OK", "text/javascript", include_str!("app.js")),
        "/api/status" => latest[0].lock().unwrap().clone(),
        "/api/shadow" => latest[1].lock().unwrap().clone(),
        "/api/capabilities" => capabilities(cfg),
        "/api/candidates" | "/api/shadow/candidates" => {
            let sample = latest[usize::from(path.starts_with("/api/shadow/"))]
                .lock()
                .unwrap()
                .clone();
            let raw = fs::read_to_string(cfg.state.join("benchmark.json")).unwrap_or_default();
            crate::candidates::build(&raw, &sample, now())
        }
        "/api/automation" => automation(),
        "/api/doctor" => crate::doctor(),
        "/api/benchmark" => fs::read_to_string(cfg.state.join("benchmark.json"))
            .ok()
            .filter(|v| json::parse(v).is_ok())
            .unwrap_or_else(|| "null".into()),
        "/api/experiments" => {
            let events = fs::read_to_string("/var/log/cf-tunnel-optimizer/experiments.jsonl")
                .unwrap_or_default();
            let lines = events
                .lines()
                .rev()
                .take(50)
                .filter(|line| json::parse(line).is_ok())
                .collect::<Vec<_>>();
            format!("[{}]", lines.join(","))
        }
        p if p.starts_with("/api/report?hours=")
            || p.starts_with("/api/shadow/report?hours=")
            || p.starts_with("/api/probes?hours=") =>
        {
            let shadow = p.starts_with("/api/shadow/");
            let probes = p.starts_with("/api/probes?");
            let Some(hours) = p
                .split_once('=')
                .unwrap()
                .1
                .parse::<u64>()
                .ok()
                .filter(|n| matches!(n, 1 | 6 | 24 | 168 | 720))
            else {
                return response(&mut s, "400 Bad Request", "text/plain", "invalid range");
            };
            let key = hours
                + if shadow {
                    1000
                } else if probes {
                    2000
                } else {
                    0
                };
            if let Some((ts, body)) = cache.get(&key)
                && now().saturating_sub(*ts) < cfg.interval
            {
                return response(&mut s, "200 OK", json, body);
            }
            let body = if probes {
                crate::benchmark::report(&cfg.state, hours)?
            } else {
                report::build(&cfg.state, hours, cfg.expected, "both", shadow)?
            };
            cache.insert(key, (now(), body.clone()));
            body
        }
        _ => return response(&mut s, "404 Not Found", "text/plain", "not found"),
    };
    response(&mut s, "200 OK", json, &data)
}

fn capabilities(cfg: &Config) -> String {
    format!(
        r#"{{"available":true,"version":"{}","api_version":2,"target_unit":{},"roles":["observe","candidate_scoring","service_scoped_switch"],"switching":"external-root-guard","public_dns_untouched":true,"global_hosts_untouched":true}}"#,
        env!("CARGO_PKG_VERSION"),
        json::quote(&cfg.unit)
    )
}

fn automation() -> String {
    // Dynamic users without system bus access can still report enablement.
    // Don't conflate being enabled at boot with an active timer.
    let enabled = |unit: &str| {
        std::path::Path::new("/etc/systemd/system/timers.target.wants")
            .join(unit)
            .exists()
    };
    let events = fs::read_to_string("/var/log/cf-tunnel-optimizer/rotation.json")
        .ok()
        .filter(|v| json::parse(v).is_ok())
        .unwrap_or_else(|| "null".into());
    format!(
        r#"{{"rotate":{},"watch":{},"probe":{},"rotation":{events}}}"#,
        enabled("cf-tunnel-rotate.timer"),
        enabled("cf-tunnel-watch.timer"),
        enabled("cf-tunnel-probe.timer")
    )
}

fn collector(ctx: Config, out: Arc<[Mutex<String>; 2]>, shadow: bool) -> Result<()> {
    let lock = history::writer(&ctx.state)?;
    thread::spawn(move || {
        let _lock = lock;
        let mut ready_since = None;
        loop {
            let mut s = sample::collect(&ctx).unwrap_or_else(|err| {
                eprintln!("sample unavailable: {err}");
                Sample {
                    ts: now(),
                    policy: ctx.policy(),
                    ..Sample::default()
                }
            });
            if shadow {
                s.shadow = true;
                s.policy = "http2".into();
                let rotating =
                    fs::read_to_string("/run/cf-tunnel-rotation/protocol.env").unwrap_or_default();
                if rotating.trim() == "TUNNEL_TRANSPORT_PROTOCOL=quic" {
                    s.policy = "quic".into();
                }
                if s.start != ready_since.map(|(start, _)| start) {
                    ready_since = None;
                }
                if s.ready >= ctx.expected && ready_since.is_none() {
                    ready_since = s.start.map(|t| (t, s.ts));
                }
                s.warmup = ready_since.is_some_and(|(_, ts)| s.ts.saturating_sub(ts) < 60)
                    || std::path::Path::new("/run/cf-tunnel-rotation/switching").exists();
            }
            if let Err(e) = history::append(&ctx.state, &s) {
                eprintln!("history write failed: {e}")
            }
            *out[usize::from(shadow)].lock().unwrap() = s.json();
            thread::sleep(Duration::from_secs(ctx.interval));
        }
    });
    Ok(())
}

pub fn serve(cfg: Config) -> Result<String> {
    let listener = TcpListener::bind(("127.0.0.1", cfg.port))?;
    let latest = Arc::new(std::array::from_fn(|_| Mutex::new("null".to_string())));
    if let Some(metrics) = cfg.shadow_metrics {
        let mut test = cfg.clone();
        test.metrics = metrics;
        test.unit = "cf-tunnel-shadow.service".into();
        test.state.push("shadow");
        collector(test, latest.clone(), true)?;
    }
    collector(cfg.clone(), latest.clone(), false)?;
    let mut cache = HashMap::new();
    for stream in listener.incoming() {
        if let Err(e) = handle(stream?, &cfg, &latest, &mut cache) {
            eprintln!("dashboard: {e}")
        }
    }
    Ok(String::new())
}
