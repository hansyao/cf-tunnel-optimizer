//! Linux sock_diag: request only established TCP connections to port 7844.
//! Read the stable prefix of each UAPI structure, never cast unaligned buffers.
use crate::{Result, sample::Edge};
use std::{
    ffi::c_int,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    process::Command,
};

unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn send(fd: c_int, buf: *const u8, len: usize, flags: c_int) -> isize;
    fn recv(fd: c_int, buf: *mut u8, len: usize, flags: c_int) -> isize;
    fn poll(fds: *mut PollFd, nfds: usize, ms: c_int) -> c_int;
}
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

fn u32_at(buf: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        buf.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn info(payload: &[u8], uid: u32, edges: &[Edge]) -> Option<(IpAddr, u32, Vec<u8>)> {
    // linux/inet_diag.h: inet_diag_msg header and inet_diag_sockid.
    if payload.len() < 72
        || payload[1] != 1
        || payload[6..8] != 7844_u16.to_be_bytes()
        || u32_at(payload, 64)? != uid
    {
        return None;
    }
    let ip: IpAddr = match payload[0] {
        2 => Ipv4Addr::from(<[u8; 4]>::try_from(&payload[24..28]).ok()?).into(),
        10 => Ipv6Addr::from(<[u8; 16]>::try_from(&payload[24..40]).ok()?).into(),
        _ => return None,
    };
    if !edges.iter().any(|e| e.ip == ip && e.protocol == "http2") {
        return None;
    }
    let mut attrs = &payload[72..];
    while attrs.len() >= 4 {
        let n = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        if n < 4 || n > attrs.len() {
            return None;
        }
        if u16::from_ne_bytes([attrs[2], attrs[3]]) == 2 {
            return Some((ip, u32_at(payload, 68)?, attrs[4..n].to_vec()));
        }
        attrs = attrs.get(n.next_multiple_of(4)..)?;
    }
    None
}

fn collect(family: u8, uid: u32, edges: &[Edge]) -> Result<Vec<(IpAddr, u32, Vec<u8>)>> {
    // AF_NETLINK, SOCK_DGRAM|SOCK_CLOEXEC, NETLINK_SOCK_DIAG.
    // SAFETY: the returned descriptor is checked and owned exactly once.
    let fd = unsafe { socket(16, 2 | 0x80000, 4) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let fd = socket.as_raw_fd();
    let mut req = [0u8; 72]; // nlmsghdr + inet_diag_req_v2
    req[..4].copy_from_slice(&72u32.to_ne_bytes());
    req[4..6].copy_from_slice(&20u16.to_ne_bytes()); // SOCK_DIAG_BY_FAMILY
    req[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // REQUEST | DUMP
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16..19].copy_from_slice(&[family, 6, 2]); // IPPROTO_TCP, INET_DIAG_INFO
    req[20..24].copy_from_slice(&2u32.to_ne_bytes()); // 1 << TCP_ESTABLISHED
    req[26..28].copy_from_slice(&7844u16.to_be_bytes());
    // SAFETY: all syscall pointers are valid for the supplied lengths, no
    // buffer outlives the call. An unconnected netlink socket sends to kernel.
    if unsafe { send(fd, req.as_ptr(), req.len(), 0) } != 72 {
        return Err(io::Error::last_os_error().into());
    }
    let mut out = Vec::new();
    let mut buf = vec![0; 65536];
    let mut p = PollFd {
        fd,
        events: 1,
        revents: 0,
    };
    for _ in 0..32 {
        if unsafe { poll(&mut p, 1, 250) } != 1 {
            return Err("sock_diag timeout".into());
        }
        let len = unsafe { recv(fd, buf.as_mut_ptr(), buf.len(), 0x40) };
        if len <= 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut msgs = &buf[..len as usize];
        while msgs.len() >= 16 {
            let n = u32_at(msgs, 0).unwrap() as usize;
            if n < 16
                || n > msgs.len()
                || u32_at(msgs, 8) != Some(1)
                || u16::from_ne_bytes([msgs[6], msgs[7]]) & 16 != 0
            {
                return Err("incomplete netlink response".into());
            }
            match u16::from_ne_bytes([msgs[4], msgs[5]]) {
                3 => return Ok(out),
                20 => {
                    if let Some(entry) = info(&msgs[16..n], uid, edges) {
                        out.push(entry)
                    }
                }
                _ => return Err("sock_diag unavailable".into()),
            }
            msgs = msgs.get(n.next_multiple_of(4)..).ok_or("netlink padding")?;
        }
    }
    Err("socket limit".into())
}

fn populate(edge: &mut Edge, inode: u32, info: &[u8]) {
    // linux/tcp.h: microseconds -> milliseconds. cwnd counts segments.
    let ms = |i| {
        u32_at(info, i)
            .filter(|&n| n != 0 && n != u32::MAX)
            .map(|n| n as f64 / 1000.)
    };
    edge.rtt_ms = ms(68);
    edge.rtt_var_ms = ms(72);
    edge.min_ms = ms(148);
    edge.cwnd_segments = u32_at(info, 80);
    edge.retrans = u32_at(info, 100).map(u64::from);
    edge.inode = Some(inode);
}

// On systemd 247, D-Bus may reject DynamicUser clients without nss-systemd.
// Accept only an unambiguous single process in this exact cgroup and a
// bidirectional, live dynamic UID mapping owned by the service name.
fn cgroup_identity(unit: &str) -> Result<(u32, u32)> {
    let name = unit.strip_suffix(".service").ok_or("invalid unit")?;
    let pid = fs::read_to_string(format!("/sys/fs/cgroup/system.slice/{unit}/cgroup.procs"))?
        .trim()
        .parse::<u32>()?;
    let mapping = |key: &str| fs::read_link(format!("/run/systemd/dynamic-uid/direct:{key}"));
    let uid = mapping(name)?
        .to_str()
        .ok_or("invalid uid")?
        .parse::<u32>()?;
    let group = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    if group.trim() != format!("0::/system.slice/{unit}")
        || mapping(&uid.to_string())? != std::path::Path::new(name)
        || !status
            .lines()
            .any(|line| line == format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}"))
    {
        return Err("ambiguous dynamic identity".into());
    }
    Ok((pid, uid))
}

fn identity(unit: &str) -> Result<(u32, u32)> {
    let r = Command::new("/usr/bin/systemctl")
        .args([
            "show",
            unit,
            "-p",
            "UID",
            "-p",
            "DynamicUser",
            "-p",
            "MainPID",
        ])
        .output()?;
    if !r.status.success() {
        return cgroup_identity(unit);
    }
    let text = String::from_utf8(r.stdout)?;
    let field = |key: &str| text.lines().find_map(|s| s.strip_prefix(key));
    let pid: u32 = field("MainPID=").ok_or("no pid")?.parse()?;
    let uid: u32 = field("UID=").ok_or("no uid")?.parse()?;
    if field("DynamicUser=") != Some("yes") {
        return Err("requires DynamicUser".into());
    }
    Ok((pid, uid))
}

pub fn enrich(unit: &str, edges: &mut [Edge]) -> Result<()> {
    if !edges.iter().any(|e| e.protocol == "http2") {
        return Ok(());
    }
    let (pid, uid) = identity(unit)?;
    if pid == 0
        || uid == 0
        || uid == u32::MAX
        || fs::read_to_string(format!("/proc/{pid}/comm"))?.trim() != "cloudflared"
    {
        return Err("expected a dedicated dynamic cloudflared identity".into());
    }
    for family in [2, 10] {
        if !edges
            .iter()
            .any(|e| e.protocol == "http2" && e.ip.is_ipv4() == (family == 2))
        {
            continue;
        }
        let rows = collect(family, uid, edges)?;
        for (ip, inode, data) in &rows {
            if rows.iter().filter(|r| r.0 == *ip).count() != 1 {
                continue;
            }
            let mut matches = edges
                .iter_mut()
                .filter(|e| e.ip == *ip && e.protocol == "http2");
            if let Some(edge) = matches.next()
                && matches.next().is_none()
            {
                populate(edge, *inode, data)
            }
        }
    }
    Ok(())
}

#[test]
fn kernel_reports_rtt_for_our_loopback_connection() {
    use std::{
        net::{TcpListener, TcpStream},
        os::unix::fs::MetadataExt,
    };
    let listener = TcpListener::bind(("127.0.0.1", 7844)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let inode = fs::metadata(format!("/proc/self/fd/{}", client.as_raw_fd()))
        .unwrap()
        .ino();
    let uid = fs::metadata("/proc/self").unwrap().uid();
    let mut e = Edge::new(0, "127.0.0.1".parse().unwrap(), "http2");
    let rows = collect(2, uid, std::slice::from_ref(&e)).unwrap();
    let (_, ino, data) = rows
        .into_iter()
        .find(|r| u64::from(r.1) == inode)
        .expect("missing loopback TCP_INFO");
    populate(&mut e, ino, &data);
    assert!(e.rtt_ms.is_some_and(|n| n > 0.));
    assert!(e.cwnd_segments.is_some());
}

#[test]
fn tcp_info_checks_uid_and_optional_tail() {
    let mut row = vec![0; 180];
    row[0] = 2;
    row[1] = 1;
    row[6..8].copy_from_slice(&7844u16.to_be_bytes());
    row[24..28].copy_from_slice(&[192, 0, 2, 1]);
    row[64..68].copy_from_slice(&42u32.to_ne_bytes());
    row[72..74].copy_from_slice(&108u16.to_ne_bytes());
    row[74..76].copy_from_slice(&2u16.to_ne_bytes());
    row[144..148].copy_from_slice(&12500u32.to_ne_bytes());
    let mut e = Edge::new(0, "192.0.2.1".parse().unwrap(), "http2");
    assert!(info(&row, 43, std::slice::from_ref(&e)).is_none());
    let (_, ino, data) = info(&row, 42, std::slice::from_ref(&e)).unwrap();
    populate(&mut e, ino, &data);
    assert_eq!(e.rtt_ms, Some(12.5));
    assert_eq!(e.min_ms, None);
    assert_eq!(e.retrans, Some(0));
}
