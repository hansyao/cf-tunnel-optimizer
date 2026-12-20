use crate::{
    Config, Result,
    json::{self, Value, opt, quote},
    now, tcp,
};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    time::Duration,
};

#[derive(Debug)]
pub struct Edge {
    pub index: u8,
    pub ip: IpAddr,
    pub protocol: &'static str,
    pub pop: Option<String>,
    pub rtt_ms: Option<f64>,
    pub min_ms: Option<f64>,
    pub latest_ms: Option<f64>,
    pub lost: Option<u64>,
    pub cwnd_bytes: Option<u64>,
    pub retrans: Option<u64>,
    pub rtt_var_ms: Option<f64>,
    pub cwnd_segments: Option<u32>,
    pub inode: Option<u32>,
}

impl Edge {
    pub fn new(index: u8, ip: IpAddr, protocol: &'static str) -> Self {
        Self {
            index,
            ip,
            protocol,
            pop: None,
            rtt_ms: None,
            min_ms: None,
            latest_ms: None,
            lost: None,
            cwnd_bytes: None,
            retrans: None,
            rtt_var_ms: None,
            cwnd_segments: None,
            inode: None,
        }
    }
    fn json(&self) -> String {
        format!(
            r#"{{"index":{},"ip":"{}","protocol":"{}","pop":{},"rtt_ms":{},"min_ms":{},"latest_ms":{},"lost":{},"cwnd_bytes":{},"retrans":{},"rtt_var_ms":{},"cwnd_segments":{},"inode":{}}}"#,
            self.index,
            self.ip,
            self.protocol,
            opt(self.pop.as_deref().map(quote)),
            opt(self.rtt_ms),
            opt(self.min_ms),
            opt(self.latest_ms),
            opt(self.lost),
            opt(self.cwnd_bytes),
            opt(self.retrans),
            opt(self.rtt_var_ms),
            opt(self.cwnd_segments),
            opt(self.inode)
        )
    }
    fn read(v: &Value) -> Result<Self> {
        let protocol = match v.string("protocol") {
            Some("quic") => "quic",
            Some("http2") => "http2",
            _ => "unknown",
        };
        let mut e = Self::new(
            v.num("index").ok_or("missing index")?,
            v.string("ip").ok_or("missing ip")?.parse()?,
            protocol,
        );
        e.pop = v.string("pop").map(String::from);
        e.rtt_ms = v.num("rtt_ms");
        e.min_ms = v.num("min_ms");
        e.latest_ms = v.num("latest_ms");
        e.lost = v.num("lost");
        e.cwnd_bytes = v.num("cwnd_bytes");
        e.retrans = v.num("retrans");
        e.rtt_var_ms = v.num("rtt_var_ms");
        e.cwnd_segments = v.num("cwnd_segments");
        e.inode = v.num("inode");
        Ok(e)
    }
}

#[derive(Debug, Default)]
pub struct Sample {
    pub shadow: bool,
    pub warmup: bool,
    pub ts: u64,
    pub observed: bool,
    pub ready: u32,
    pub policy: String,
    pub start: Option<f64>,
    pub inflight: Option<u64>,
    pub requests: Option<u64>,
    pub errors: Option<u64>,
    pub bad_gateway: Option<u64>,
    pub registrations: Option<u64>,
    pub edges: Vec<Edge>,
}

impl Sample {
    pub fn protocol(&self) -> &'static str {
        let Some(e) = self.edges.first() else {
            return "unknown";
        };
        if self.edges.iter().all(|x| x.protocol == e.protocol) {
            e.protocol
        } else {
            "mixed"
        }
    }
    pub fn json(&self) -> String {
        let rows = self
            .edges
            .iter()
            .map(Edge::json)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"role":"{}","warmup":{},"ts":{},"observed":{},"ready":{},"policy":{},"protocol":"{}","start":{},"inflight":{},"requests":{},"errors":{},"bad_gateway":{},"registrations":{},"edges":[{}]}}"#,
            if self.shadow { "test" } else { "production" },
            self.warmup,
            self.ts,
            self.observed,
            self.ready,
            quote(&self.policy),
            self.protocol(),
            opt(self.start),
            opt(self.inflight),
            opt(self.requests),
            opt(self.errors),
            opt(self.bad_gateway),
            opt(self.registrations),
            rows
        )
    }
    pub fn read(line: &str) -> Result<Self> {
        let v = json::parse(line)?;
        Ok(Self {
            shadow: match (v.field("role"), v.string("role")) {
                (None, _) | (_, Some("production")) => false,
                (_, Some("test")) => true,
                _ => return Err("unknown sample role".into()),
            },
            warmup: v.boolean("warmup").unwrap_or(false),
            ts: v.num("ts").ok_or("missing timestamp")?,
            observed: v.boolean("observed").ok_or("missing observed")?,
            ready: v.num("ready").ok_or("missing ready count")?,
            policy: v.string("policy").unwrap_or("unknown").into(),
            start: v.num("start"),
            inflight: v.num("inflight"),
            requests: v.num("requests"),
            errors: v.num("errors"),
            bad_gateway: v.num("bad_gateway"),
            registrations: v.num("registrations"),
            edges: v
                .field("edges")
                .ok_or("missing edges")?
                .array()?
                .iter()
                .map(Edge::read)
                .collect::<Result<_>>()?,
        })
    }
}

fn get(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let timeout = Duration::from_secs(3);
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    write!(
        s,
        "GET {path} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    if s.take(2 << 20).read_to_string(&mut raw)? >= 2 << 20 {
        return Err("response too large".into());
    }
    let (headers, body) = raw.split_once("\r\n\r\n").ok_or("invalid HTTP response")?;
    let code = headers
        .split_whitespace()
        .nth(1)
        .ok_or("missing status")?
        .parse()?;
    if code != 200 && !(path == "/ready" && code == 503) {
        return Err(format!("{path}: HTTP {code}").into());
    }
    Ok((code, body.into()))
}

fn label<'a>(labels: &'a str, key: &str) -> Option<&'a str> {
    labels.trim_end_matches('}').split(',').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k.trim() == key {
            v.strip_prefix('"')?.strip_suffix('"')
        } else {
            None
        }
    })
}
fn add(to: &mut Option<u64>, v: u64) {
    *to = Some(to.unwrap_or(0).saturating_add(v))
}

fn metrics(sample: &mut Sample, input: &str) {
    let mut invalid_inflight = false;
    for line in input.lines().filter(|s| {
        s.starts_with("cloudflared_tunnel_")
            || s.starts_with("quic_client_")
            || s.starts_with("process_start_time_seconds ")
    }) {
        let (key, num) = line.split_once(' ').unwrap_or((line, ""));
        let (k, l) = key.split_once('{').unwrap_or((key, ""));
        let gauge = k == "cloudflared_tunnel_concurrent_requests_per_tunnel";
        let Some(n) = num
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|n| n.is_finite() && *n >= 0.)
        else {
            invalid_inflight |= gauge;
            continue;
        };
        // A partial sum or a fractional sample truncated to zero is not
        // evidence that it is safe to restart a live tunnel.
        if gauge && (n.fract() != 0. || n >= u64::MAX as f64) {
            invalid_inflight = true;
            continue;
        }
        let count = n as u64;
        match k.strip_prefix("cloudflared_tunnel_").unwrap_or(k) {
            "process_start_time_seconds" => sample.start = Some(n),
            "total_requests" => sample.requests = Some(count),
            "request_errors" => sample.errors = Some(count),
            "concurrent_requests_per_tunnel" => add(&mut sample.inflight, count),
            "tunnel_register_success" => add(&mut sample.registrations, count),
            "response_by_code" => add(
                &mut sample.bad_gateway,
                if matches!(label(l, "status_code"), Some("502" | "504")) {
                    count
                } else {
                    0
                },
            ),
            "server_locations" if n == 1. => {
                if let Some(index) = label(l, "connection_id").and_then(|x| x.parse::<u8>().ok())
                    && let Some(edge) = sample.edges.iter_mut().find(|e| e.index == index)
                {
                    edge.pop = label(l, "edge_location")
                        .filter(|s| {
                            s.len() <= 32
                                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        })
                        .map(String::from);
                }
            }
            name if name.starts_with("quic_client_") => {
                let Some(index) = label(l, "conn_index").and_then(|x| x.parse::<u8>().ok()) else {
                    continue;
                };
                let Some(e) = sample
                    .edges
                    .iter_mut()
                    .find(|e| e.index == index && e.protocol == "quic")
                else {
                    continue;
                };
                match name {
                    "quic_client_smoothed_rtt" if n > 0. => e.rtt_ms = Some(n),
                    "quic_client_latest_rtt" if n > 0. => e.latest_ms = Some(n),
                    "quic_client_min_rtt" if n > 0. => e.min_ms = Some(n),
                    "quic_client_congestion_window" => e.cwnd_bytes = Some(count),
                    "quic_client_lost_packets" => add(&mut e.lost, count),
                    _ => (),
                }
            }
            _ => (),
        }
    }
    if invalid_inflight {
        sample.inflight = None;
    }
}

fn decode(ready: u32, diag: &str, text: &str) -> Result<Sample> {
    let mut s = Sample {
        ts: now(),
        observed: true,
        ready,
        ..Sample::default()
    };
    let v = json::parse(diag)?;
    if let Some(conns) = v.field("connections") {
        for c in conns.array()? {
            if c.boolean("isConnected") != Some(true) {
                continue;
            }
            // cloudflared's Go structs have omitempty on BOTH zero fields.
            let index = if c.field("index").is_none() {
                0
            } else {
                c.num("index").ok_or("invalid index")?
            };
            let protocol = match (
                c.field("protocol"),
                c.num::<u8>("protocol"),
                c.string("protocol"),
            ) {
                (None, ..) | (_, Some(0), _) | (_, _, Some("http2")) => "http2",
                (_, Some(1), _) | (_, _, Some("quic")) => "quic",
                _ => "unknown",
            };
            let addr = c.string("edgeAddress").ok_or("missing edge address")?;
            let ip = addr
                .parse()
                .or_else(|_| addr.parse::<SocketAddr>().map(|a| a.ip()))?;
            s.edges.push(Edge::new(index, ip, protocol));
        }
    }
    s.edges.sort_by_key(|e| e.index);
    if s.edges
        .windows(2)
        .any(|pair| pair[0].index == pair[1].index)
    {
        return Err("duplicate connection index".into());
    }
    if ready > 0 && s.edges.is_empty() {
        return Err("missing diagnostic connections".into());
    }
    metrics(&mut s, text);
    Ok(s)
}

pub fn collect(cfg: &Config) -> Result<Sample> {
    let (code, r) = get(cfg.metrics, "/ready")?;
    let ready = if code == 503 {
        0
    } else {
        json::parse(&r)?
            .num("readyConnections")
            .ok_or("missing readyConnections")?
    };
    let mut s = decode(
        ready,
        &get(cfg.metrics, "/diag/tunnel")?.1,
        &get(cfg.metrics, "/metrics")?.1,
    )?;
    s.policy = cfg.policy();
    let _ = tcp::enrich(&cfg.unit, &mut s.edges);
    Ok(s)
}

#[test]
fn inflight_requires_a_complete_integer_gauge() {
    let name = "cloudflared_tunnel_concurrent_requests_per_tunnel";
    let read = |text: &str| decode(0, "{}", text).unwrap().inflight;
    assert_eq!(read(""), None);
    assert_eq!(read(&format!("{name} 0.0")), Some(0));
    assert_eq!(read(&format!("{name} 1\n{name} 2")), Some(3));
    for bad in ["-1", "NaN", "0.5", "unknown", ""] {
        assert_eq!(read(&format!("{name}{{id=\"1\"}} {bad}\n{name} 0")), None);
    }
}

#[test]
fn correlate_omitted_zero_and_stale_metrics() {
    let s=decode(2,r#"{"connections":[{"isConnected":true,"index":3,"protocol":1,"edgeAddress":"192.0.2.2"},{"edgeAddress":"192.0.2.1","isConnected":true}]}"#,r#"cloudflared_tunnel_server_locations{connection_id="3",edge_location="sjc01"} 1
cloudflared_tunnel_server_locations{connection_id="3",edge_location="lax01"} 0
quic_client_smoothed_rtt{conn_index="0"} 100
quic_client_smoothed_rtt{conn_index="3"} 20
quic_client_lost_packets{conn_index="3",reason="time"} 2
quic_client_lost_packets{conn_index="3",reason="order"} 3
cloudflared_tunnel_total_requests 1.3e+04"#).unwrap();
    let s = Sample::read(&s.json()).unwrap();
    assert_eq!(s.protocol(), "mixed");
    assert_eq!(s.requests, Some(13000));
    assert_eq!(s.edges[0].protocol, "http2");
    assert_eq!(s.edges[0].rtt_ms, None);
    assert_eq!(s.edges[1].pop.as_deref(), Some("sjc01"));
    assert_eq!(s.edges[1].lost, Some(5));
    assert_eq!(s.edges[1].rtt_ms, Some(20.));
}
