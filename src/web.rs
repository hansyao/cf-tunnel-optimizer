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
    latest: &Mutex<String>,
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
        "/api/status" => latest.lock().unwrap().clone(),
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
        p if p.starts_with("/api/report?hours=") => {
            let Some(hours) = p
                .trim_start_matches("/api/report?hours=")
                .parse::<u64>()
                .ok()
                .filter(|n| matches!(n, 1 | 6 | 24 | 168 | 720))
            else {
                return response(&mut s, "400 Bad Request", "text/plain", "invalid range");
            };
            if let Some((ts, body)) = cache.get(&hours)
                && now().saturating_sub(*ts) < cfg.interval
            {
                return response(&mut s, "200 OK", json, body);
            }
            let body = report::build(&cfg.state, hours, cfg.expected, "both")?;
            cache.insert(hours, (now(), body.clone()));
            body
        }
        _ => return response(&mut s, "404 Not Found", "text/plain", "not found"),
    };
    response(&mut s, "200 OK", json, &data)
}

pub fn serve(cfg: Config) -> Result<String> {
    let _lock = history::writer(&cfg.state)?;
    let listener = TcpListener::bind(("127.0.0.1", cfg.port))?;
    let cfg = Arc::new(cfg);
    let latest = Arc::new(Mutex::new("null".to_string()));
    let (ctx, out) = (cfg.clone(), latest.clone());
    thread::spawn(move || {
        loop {
            let s = sample::collect(&ctx).unwrap_or_else(|err| {
                eprintln!("sample unavailable: {err}");
                Sample {
                    ts: now(),
                    policy: ctx.policy(),
                    ..Sample::default()
                }
            });
            if let Err(e) = history::append(&ctx.state, &s) {
                eprintln!("history write failed: {e}")
            }
            *out.lock().unwrap() = s.json();
            thread::sleep(Duration::from_secs(ctx.interval));
        }
    });
    let mut cache = HashMap::new();
    for stream in listener.incoming() {
        if let Err(e) = handle(stream?, &cfg, &latest, &mut cache) {
            eprintln!("dashboard: {e}")
        }
    }
    Ok(String::new())
}
