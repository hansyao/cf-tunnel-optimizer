mod benchmark;
mod candidates;
mod history;
mod json;
mod report;
mod sample;
mod tcp;
mod web;

use sample::Sample;
use std::{
    env, fs,
    net::SocketAddr,
    path::PathBuf,
    process::{Command, ExitCode},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HELP: &str = "cf-tunnel-optimizer 0.3.1 • Linux
  status                   current connections as JSON (default)
  doctor                   read-only TCP settings
  record                   append a single JSONL sample
  serve [--port 20900] [--interval 30] [--shadow-metrics 127.0.0.1:20889]
  report [--compare | --protocol quic|http2] [--hours 24] [--shadow]
  benchmark [--protocol both|quic|http2] [--rounds 3] [--save]
  plan --protocol auto|quic|http2 [--hosts IP,IP,IP,IP] [--minutes 30]
  apply-experimental (same options) --confirm-maintenance
  rollback | reset          restore only an active managed experiment
  The loopback dashboard also exposes /api/capabilities and /api/candidates.
Options: --state DIR (./state), --metrics 127.0.0.1:20888,
  --unit cloudflared.service, --baseline auto|quic|http2|unknown, --expected 4
Experiments require the separately installed root guard and its local policy.";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Clone)]
struct Config {
    metrics: SocketAddr,
    unit: String,
    baseline: String,
    expected: u32,
    state: PathBuf,
    port: u16,
    interval: u64,
    shadow_metrics: Option<SocketAddr>,
}
impl Config {
    fn policy(&self) -> String {
        let path = format!(
            "/run/systemd/system/{}.d/90-cf-tunnel-optimizer.conf",
            self.unit
        );
        if let Ok(s) = fs::read_to_string(path) {
            for line in s.lines() {
                if let Some(p @ ("auto" | "quic" | "http2")) =
                    line.strip_prefix("Environment=TUNNEL_TRANSPORT_PROTOCOL=")
                {
                    return p.into();
                }
            }
        }
        self.baseline.clone()
    }
}

fn doctor() -> String {
    let fields = [
        "ipv4/tcp_congestion_control",
        "ipv4/tcp_available_congestion_control",
        "ipv4/tcp_keepalive_time",
        "ipv4/tcp_keepalive_intvl",
        "ipv4/tcp_keepalive_probes",
        "core/default_qdisc",
        "ipv6/conf/all/disable_ipv6",
    ];
    let rows = fields
        .iter()
        .map(|path| {
            let v = fs::read_to_string(format!("/proc/sys/net/{path}")).ok();
            format!("\"{path}\":{}", json::opt(v.map(|s| json::quote(s.trim()))))
        })
        .collect::<Vec<_>>();
    format!("{{{}}}", rows.join(","))
}

fn benchmark(cfg: &Config, p: &str, n: u64, save: bool) -> Result<String> {
    if !matches!(p, "quic" | "http2" | "both") || !(1..=5).contains(&n) {
        return Err("invalid benchmark options".into());
    }
    let dir = cfg.state.join("benchmarks");
    let _lock = save.then(|| history::writer(&dir)).transpose()?;
    let exe = env::current_exe()?.with_file_name("cf-tunnel-probe");
    let result = Command::new(exe)
        .args([p, &n.to_string()])
        .output()
        .map_err(|_| "build cf-tunnel-probe next to the executable")?;
    if !result.status.success() {
        return Err("preflight failed".into());
    }
    let data = String::from_utf8(result.stdout)?;
    json::parse(&data)?.array()?;
    let ts = now();
    let data = format!(r#"{{"ts":{ts},"candidates":{}}}"#, data.trim());
    if save {
        history::append_row(&dir, "probes", ts, &data)?;
        let tmp = cfg.state.join(format!(".benchmark-{}", std::process::id()));
        let mut f = fs::File::create_new(&tmp)?;
        std::io::Write::write_all(&mut f, data.as_bytes())?;
        fs::rename(tmp, cfg.state.join("benchmark.json"))?;
    }
    Ok(data)
}

const ENDPOINTS: &str = include_str!("../probe/endpoints.txt");
fn validate_hosts(s: &str) -> Result<()> {
    if s.is_empty() {
        return Ok(());
    }
    let mut ips = s.split(',').collect::<Vec<_>>();
    ips.sort_unstable();
    ips.dedup();
    if ips.len() != 4
        || s.split(',').count() != 4
        || !ENDPOINTS.lines().all(|region| {
            region
                .split_whitespace()
                .filter(|ip| ips.contains(ip))
                .count()
                == 2
        })
    {
        return Err("hosts: use exactly two distinct official IPv4s per region".into());
    }
    Ok(())
}

fn guarded(
    action: &str,
    protocol: &str,
    minutes: u64,
    hosts: &str,
    confirmed: bool,
) -> Result<String> {
    if matches!(action, "plan" | "apply-experimental") {
        if !matches!(protocol, "auto" | "quic" | "http2")
            || !(5..=60).contains(&minutes)
            || (!hosts.is_empty() && protocol == "auto")
        {
            return Err("specify --protocol auto|quic|http2 and 5–60 minutes; hosts require a fixed protocol".into());
        }
        validate_hosts(hosts)?;
        if action == "plan" {
            return Ok(format!(
                r#"{{"dry_run":true,"auto_apply":false,"minutes":{minutes},"environment":"TUNNEL_TRANSPORT_PROTOCOL={protocol}","service_only_hosts":"{hosts}","restart_required":true,"rollback":"independent systemd timer or failed health check","risk":"in-flight streams may disconnect on both restarts"}}"#
            ));
        }
        if !confirmed {
            return Err(
                "requires --confirm-maintenance after draining traffic and billing reservations"
                    .into(),
            );
        }
    }
    let mut cmd = Command::new("/usr/bin/python3");
    cmd.env_clear().env("PATH", "/usr/bin:/bin").args([
        "-I",
        "/opt/cf-tunnel-optimizer/guard.py",
        action,
    ]);
    if action == "apply-experimental" {
        cmd.args([
            protocol,
            &minutes.to_string(),
            hosts,
            "--confirm-maintenance",
        ]);
    }
    if !cmd.status()?.success() {
        return Err("guard rejected or rolled back the operation".into());
    }
    Ok(String::new())
}

fn run() -> Result<String> {
    let mut args = env::args().skip(1);
    let action = args.next().unwrap_or_else(|| "status".into());
    if matches!(action.as_str(), "help" | "-h" | "--help") {
        return Ok(HELP.into());
    }
    if action == "--version" {
        return Ok(env!("CARGO_PKG_VERSION").into());
    }
    let mut cfg = Config {
        metrics: "127.0.0.1:20888".parse()?,
        unit: "cloudflared.service".into(),
        baseline: "unknown".into(),
        expected: 4,
        state: "state".into(),
        port: 20900,
        interval: 30,
        shadow_metrics: None,
    };
    let (mut protocol, mut rounds, mut minutes, mut hours, mut hosts) =
        ("both".to_owned(), 3, 30, 24, String::new());
    let (mut confirmed, mut save, mut compare) = (false, false, false);
    let mut seen = std::collections::HashSet::new();
    let cmd = action.as_str();
    while let Some(key) = args.next() {
        if !seen.insert(key.clone()) {
            return Err(format!("duplicate option {key}").into());
        }
        let mut value = || args.next().ok_or("option requires a value");
        let guard = matches!(cmd, "apply-experimental" | "plan");
        let read = matches!(cmd, "status" | "serve" | "record" | "report");
        match key.as_str() {
            "--metrics" if read => cfg.metrics = value()?.parse()?,
            "--shadow-metrics" if cmd == "serve" => cfg.shadow_metrics = Some(value()?.parse()?),
            "--shadow" if cmd == "report" => (),
            "--state" if read || cmd == "benchmark" => cfg.state = value()?.into(),
            "--unit" if read => cfg.unit = value()?,
            "--baseline" if read => cfg.baseline = value()?,
            "--expected" if read => cfg.expected = value()?.parse()?,
            "--interval" if cmd == "serve" => cfg.interval = value()?.parse()?,
            "--port" if cmd == "serve" => cfg.port = value()?.parse()?,
            "--compare" if cmd == "report" => compare = true,
            "--hours" if cmd == "report" => hours = value()?.parse()?,
            "--protocol" if guard || matches!(cmd, "benchmark" | "report") => protocol = value()?,
            "--rounds" if cmd == "benchmark" => rounds = value()?.parse()?,
            "--save" if cmd == "benchmark" => save = true,
            "--minutes" if guard => minutes = value()?.parse()?,
            "--hosts" if guard => hosts = value()?,
            "--confirm-maintenance" if cmd == "apply-experimental" => confirmed = true,
            _ => return Err(format!("unsupported option: {key}").into()),
        }
    }
    if cfg.shadow_metrics.is_some_and(|addr| {
        !addr.ip().is_loopback()
            || addr.port() == 0
            || addr == cfg.metrics
            || addr.port() == cfg.port
            || cfg.unit == "cf-tunnel-shadow.service"
    }) || !cfg.metrics.ip().is_loopback()
        || cfg.metrics.port() == 0
        || cfg.port == 0
        || !cfg.unit.ends_with(".service")
        || cfg.unit.starts_with('-')
        || !cfg
            .unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.@".contains(&b))
        || !matches!(cfg.baseline.as_str(), "auto" | "quic" | "http2" | "unknown")
        || !(1..=32).contains(&cfg.expected)
        || !(10..=120).contains(&cfg.interval)
        || !(1..=720).contains(&hours)
    {
        return Err(
            "invalid parameter: use loopback, a service name, interval 10–120s and hours 1–720"
                .into(),
        );
    }
    match cmd {
        "doctor" => Ok(doctor()),
        "status" => Ok(sample::collect(&cfg)?.json()),
        "record" => {
            let _lock = history::writer(&cfg.state)?;
            let s = sample::collect(&cfg)?;
            history::append(&cfg.state, &s)?;
            Ok(s.json())
        }
        "serve" => web::serve(cfg),
        "report"
            if matches!(protocol.as_str(), "http2" | "quic" | "both")
                && (!compare || protocol == "both") =>
        {
            report::build(
                &cfg.state,
                hours,
                cfg.expected,
                &protocol,
                seen.contains("--shadow"),
            )
        }
        "benchmark" => benchmark(&cfg, &protocol, rounds, save),
        "plan" | "apply-experimental" | "rollback" | "reset" => {
            guarded(cmd, &protocol, minutes, &hosts, confirmed)
        }
        _ => Err(HELP.into()),
    }
}
fn main() -> ExitCode {
    match run() {
        Ok(s) => {
            if !s.is_empty() {
                println!("{s}")
            };
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[test]
fn hosts_are_balanced_and_allowlisted() {
    assert!(validate_hosts("198.41.192.67,198.41.200.13,198.41.192.47,198.41.200.23").is_ok());
    assert!(validate_hosts("127.0.0.1,198.41.200.13,198.41.192.47,198.41.200.23").is_err());
}
