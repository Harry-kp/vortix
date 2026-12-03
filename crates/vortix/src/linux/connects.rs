//! TCP connects as they start and UDP destinations as they are first sent to,
//! reported by an eBPF probe: connections too short for a snapshot to see.
//! TCP comes from the kernel's `sock:inet_sock_set_state` tracepoint, UDP from
//! the root cgroup's connect and sendmsg hooks, which only observe. The
//! probe's source is `crates/vortix-probe`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};

use aya::maps::{MapData, RingBuf};
use aya::programs::{CgroupAttachMode, CgroupSockAddr, ProgramError, TracePoint};
use aya::Ebpf;

use crate::platform::{SocketProtocol, SocketSnapshot};

struct Watch {
    /// Keeps the probe attached; the kernel detaches it when Vortix exits.
    _ebpf: Ebpf,
    events: RingBuf<MapData>,
}

static WATCH: Mutex<Option<Result<Watch, String>>> = Mutex::new(None);

const UDP_HOOKS: [&str; 4] = [
    "udp_connect4",
    "udp_connect6",
    "udp_sendmsg4",
    "udp_sendmsg6",
];

/// Every connect since the last call. The first call loads the probe; when it
/// cannot load (not root, kernel older than 5.8, eBPF locked down) this is
/// always empty and the snapshots alone are used.
pub fn recent_connects() -> Vec<SocketSnapshot> {
    let mut watch = WATCH.lock().unwrap_or_else(PoisonError::into_inner);
    let Ok(watch) = watch.get_or_insert_with(|| {
        start().inspect_err(|e| tracing::info!("connect probe not loaded, apps are sampled: {e}"))
    }) else {
        return Vec::new();
    };
    let mut connects: Vec<_> =
        std::iter::from_fn(|| watch.events.next().map(|event| parse(&event)))
            .flatten()
            .collect();
    let devices = interface_names();
    for (connect, ifindex) in &mut connects {
        // A program that started before the probe is named by its thread; while it
        // runs, its own name is in /proc.
        if let Ok(name) = std::fs::read_to_string(format!("/proc/{}/comm", connect.pid)) {
            connect.command = name.trim_end().to_string();
        }
        connect.interface = devices
            .iter()
            .find(|(index, _)| index == ifindex)
            .map(|(_, name)| name.clone());
    }
    connects.into_iter().map(|(connect, _)| connect).collect()
}

fn start() -> Result<Watch, String> {
    let error = |e: ProgramError| e.to_string();
    let mut ebpf =
        Ebpf::load(aya::include_bytes_aligned!("connects.bpf.o")).map_err(|e| e.to_string())?;
    let program: &mut TracePoint = ebpf
        .program_mut("connects")
        .ok_or("the probe has no program")?
        .try_into()
        .map_err(error)?;
    program.load().map_err(error)?;
    program
        .attach("sock", "inet_sock_set_state")
        .map_err(error)?;
    let program: &mut TracePoint = ebpf
        .program_mut("execs")
        .ok_or("the probe has no program")?
        .try_into()
        .map_err(error)?;
    program.load().map_err(error)?;
    program
        .attach("sched", "sched_process_exec")
        .map_err(error)?;
    // UDP is extra: without the cgroup hooks TCP is still caught as it starts.
    if let Err(e) = attach_udp(&mut ebpf) {
        tracing::info!("UDP hooks not attached, UDP apps are sampled: {e}");
    }
    let events = ebpf
        .take_map("EVENTS")
        .ok_or("the probe has no event buffer")?;
    let events = RingBuf::try_from(events).map_err(|e| e.to_string())?;
    Ok(Watch {
        _ebpf: ebpf,
        events,
    })
}

fn attach_udp(ebpf: &mut Ebpf) -> Result<(), String> {
    let cgroup = std::fs::File::open("/sys/fs/cgroup").map_err(|e| e.to_string())?;
    for name in UDP_HOOKS {
        let program: &mut CgroupSockAddr = ebpf
            .program_mut(name)
            .ok_or("the probe has no UDP hook")?
            .try_into()
            .map_err(|e: ProgramError| e.to_string())?;
        program.load().map_err(|e| e.to_string())?;
        // A cgroup link (Linux 5.7+, older than the ring buffer this needs) always
        // runs next to any other program there and refuses the multi flag.
        program
            .attach(&cgroup, CgroupAttachMode::Single)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// `(index, name)` of every network interface.
fn interface_names() -> Vec<(u32, String)> {
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let index = std::fs::read_to_string(entry.path().join("ifindex")).ok()?;
            Some((
                index.trim().parse().ok()?,
                entry.file_name().to_string_lossy().into_owned(),
            ))
        })
        .collect()
}

/// One event in the probe's `Connect` layout: pid, family, remote port, local
/// and remote address, program name, bound device index, protocol. Returns
/// the connection and its bound device index (0 when none).
fn parse(event: &[u8]) -> Option<(SocketSnapshot, u32)> {
    let event: &[u8; 64] = event.get(..64)?.try_into().ok()?;
    let u16_at = |at: usize| u16::from_ne_bytes([event[at], event[at + 1]]);
    let u32_at =
        |at: usize| u32::from_ne_bytes([event[at], event[at + 1], event[at + 2], event[at + 3]]);
    let v6 = |at: usize| -> [u8; 16] { event[at..at + 16].try_into().unwrap_or_default() };
    let udp = u32_at(60) == 17;
    let (local, remote, protocol) = if u16_at(4) == 2 {
        let v4 = |at: usize| {
            IpAddr::V4(Ipv4Addr::new(
                event[at],
                event[at + 1],
                event[at + 2],
                event[at + 3],
            ))
        };
        let protocol = if udp {
            SocketProtocol::Udp
        } else {
            SocketProtocol::Tcp
        };
        (v4(8), v4(24), protocol)
    } else {
        let protocol = if udp {
            SocketProtocol::Udp6
        } else {
            SocketProtocol::Tcp6
        };
        (
            IpAddr::V6(Ipv6Addr::from(v6(8))),
            IpAddr::V6(Ipv6Addr::from(v6(24))),
            protocol,
        )
    };
    let comm = &event[40..56];
    let name_end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    let connect = SocketSnapshot {
        pid: u32_at(0),
        command: String::from_utf8_lossy(&comm[..name_end]).into_owned(),
        // The kernel picks the local port after this event; an unbound UDP
        // socket has no local address yet either.
        local: SocketAddr::new(local, 0),
        remote: Some(SocketAddr::new(remote, u16_at(6))),
        protocol,
        interface: None,
        status: None,
    };
    Some((connect, u32_at(56)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_reads_as_the_connection_it_reports() {
        let mut event = [0u8; 64];
        event[..4].copy_from_slice(&4242u32.to_ne_bytes());
        event[4..6].copy_from_slice(&2u16.to_ne_bytes());
        event[6..8].copy_from_slice(&443u16.to_ne_bytes());
        event[8..12].copy_from_slice(&[192, 168, 1, 97]);
        event[24..28].copy_from_slice(&[1, 1, 1, 1]);
        event[40..44].copy_from_slice(b"curl");
        event[60..64].copy_from_slice(&6u32.to_ne_bytes());
        let (socket, ifindex) = parse(&event).unwrap();
        assert_eq!(socket.pid, 4242);
        assert_eq!(socket.command, "curl");
        assert_eq!(socket.local, "192.168.1.97:0".parse().unwrap());
        assert_eq!(socket.remote, Some("1.1.1.1:443".parse().unwrap()));
        assert_eq!(socket.protocol, SocketProtocol::Tcp);
        assert_eq!(ifindex, 0);

        event[4..6].copy_from_slice(&10u16.to_ne_bytes());
        event[8..24].copy_from_slice(&"2401:db8::5".parse::<Ipv6Addr>().unwrap().octets());
        event[24..40].copy_from_slice(&"2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        let (socket, _) = parse(&event).unwrap();
        assert_eq!(
            socket.remote,
            Some("[2606:4700::1111]:443".parse().unwrap())
        );
        assert_eq!(socket.protocol, SocketProtocol::Tcp6);
        assert!(parse(&event[..56]).is_none());
    }

    #[test]
    fn a_udp_event_keeps_its_protocol_and_bound_device() {
        let mut event = [0u8; 64];
        event[4..6].copy_from_slice(&2u16.to_ne_bytes());
        event[6..8].copy_from_slice(&53u16.to_ne_bytes());
        event[24..28].copy_from_slice(&[1, 1, 1, 1]);
        event[56..60].copy_from_slice(&3u32.to_ne_bytes());
        event[60..64].copy_from_slice(&17u32.to_ne_bytes());
        let (socket, ifindex) = parse(&event).unwrap();
        assert_eq!(socket.protocol, SocketProtocol::Udp);
        assert_eq!(socket.remote, Some("1.1.1.1:53".parse().unwrap()));
        assert!(socket.local.ip().is_unspecified());
        assert_eq!(ifindex, 3);
    }

    #[test]
    fn interfaces_are_named_by_their_index() {
        assert!(interface_names()
            .iter()
            .any(|(index, name)| *index == 1 && name == "lo"));
    }
}
