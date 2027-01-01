//! TCP connects as they start and UDP destinations as they are first sent to,
//! reported by an eBPF probe: connections too short for a snapshot to see.
//! TCP comes from the kernel's `sock:inet_sock_set_state` tracepoint, UDP from
//! the root cgroup's connect and sendmsg hooks, which only observe. The same
//! probe counts, per program, the packets the firewall drops as it sends. Its
//! source is `crates/vortix-probe`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};

use aya::maps::{HashMap, MapData, RingBuf};
use aya::programs::trace_point::TracePointLinkId;
use aya::programs::{CgroupAttachMode, CgroupSockAddr, ProgramError, TracePoint};
use aya::{Ebpf, EbpfLoader};

use crate::platform::{SocketProtocol, SocketSnapshot};

struct Watch {
    /// Keeps the probe attached; the kernel detaches it when Vortix exits.
    ebpf: Ebpf,
    events: RingBuf<MapData>,
    /// `None` when the kernel does not label firewall drops.
    /// Keyed by the probe's `Owner`: process id, then its starting name.
    drops: Option<HashMap<MapData, [u8; 20], u64>>,
    /// The drop counter runs on every freed packet, so it is attached only
    /// while the kill switch blocks.
    counting: Option<TracePointLinkId>,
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
        connect.command = command(connect.pid, &connect.command);
        connect.interface = devices
            .iter()
            .find(|(index, _)| index == ifindex)
            .map(|(_, name)| name.clone());
    }
    connects.into_iter().map(|(connect, _)| connect).collect()
}

/// Packets the firewall dropped per program while the kill switch is
/// `blocking`, most first; cleared whenever it is not. Another firewall's drops
/// in that time count too: the kernel labels them all the same.
pub fn kill_switch_stops(blocking: bool) -> Vec<(String, u64)> {
    let mut watch = WATCH.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(Ok(Watch {
        ebpf,
        drops: drops_map,
        counting,
        ..
    })) = watch.as_mut()
    else {
        return Vec::new();
    };
    if drops_map.is_some() && blocking != counting.is_some() {
        let switched = tracepoint(ebpf, "drops").and_then(|program| match counting.take() {
            None => program
                .attach("skb", "kfree_skb")
                .map(|link| *counting = Some(link))
                .map_err(|e| e.to_string()),
            Some(link) => program.detach(link).map_err(|e| e.to_string()),
        });
        if let Err(e) = switched {
            tracing::info!("kill switch stops not counted: {e}");
            if blocking {
                // Not retried: the counter would fail again on every check.
                *drops_map = None;
            } else {
                // Its link is gone but it still runs: unload the probe; the next check reloads it.
                *watch = None;
                return Vec::new();
            }
        }
    }
    let Some(drops) = drops_map else {
        return Vec::new();
    };
    let counts: Vec<([u8; 20], u64)> = drops.iter().flatten().collect();
    if !blocking {
        for (owner, _) in counts {
            let _ = drops.remove(&owner);
        }
        return Vec::new();
    }
    let mut by_name = std::collections::BTreeMap::new();
    for (owner, count) in counts {
        let pid = u32::from_ne_bytes([owner[0], owner[1], owner[2], owner[3]]);
        *by_name
            .entry(command(pid, &program_name(&owner[4..])))
            .or_default() += count;
    }
    let mut stops: Vec<(String, u64)> = by_name.into_iter().collect();
    stops.sort_by(|a, b| b.1.cmp(&a.1));
    stops
}

/// A program that started before the probe was recorded by its thread's name;
/// while it runs, its own name is in /proc.
fn command(pid: u32, recorded: &str) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map_or_else(|_| recorded.to_string(), |name| name.trim_end().to_string())
}

/// Unloads the probe, and so its counts; the next `recent_connects` loads it again.
pub fn stop_probe() {
    *WATCH.lock().unwrap_or_else(PoisonError::into_inner) = None;
}

fn start() -> Result<Watch, String> {
    let drop_reason = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .find_map(|root| {
            std::fs::read_to_string(format!("{root}/events/skb/kfree_skb/format")).ok()
        })
        .and_then(|format| drop_reason(&format));
    let (reason_at, netfilter_drop) = drop_reason.unwrap_or_default();
    let mut ebpf = EbpfLoader::new()
        .override_global("DROP_REASON_AT", &reason_at, true)
        .override_global("NETFILTER_DROP", &netfilter_drop, true)
        .load(aya::include_bytes_aligned!("connects.bpf.o"))
        .map_err(|e| e.to_string())?;
    // The loader parsed the kernel's type data (several MB); glibc keeps that freed memory.
    #[cfg(target_env = "gnu")]
    // SAFETY: malloc_trim only hands free heap pages back to the kernel.
    #[allow(unsafe_code)]
    unsafe {
        libc::malloc_trim(0);
    }
    attach_tracepoint(&mut ebpf, "connects", "sock", "inet_sock_set_state")?;
    attach_tracepoint(&mut ebpf, "execs", "sched", "sched_process_exec")?;
    // UDP and drop counts are extra: without them TCP is still caught as it starts.
    if let Err(e) = attach_udp(&mut ebpf) {
        tracing::info!("UDP hooks not attached, UDP apps are sampled: {e}");
    }
    let drops = drop_reason.and_then(|_| {
        tracepoint(&mut ebpf, "drops")
            .and_then(|program| program.load().map_err(|e| e.to_string()))
            .and_then(|()| {
                ebpf.take_map("DROPS")
                    .ok_or_else(|| "the probe has no drop counts".into())
            })
            .and_then(|map| HashMap::try_from(map).map_err(|e| e.to_string()))
            .inspect_err(|e| tracing::info!("kill switch stops not counted: {e}"))
            .ok()
    });
    let events = ebpf
        .take_map("EVENTS")
        .ok_or("the probe has no event buffer")?;
    let events = RingBuf::try_from(events).map_err(|e| e.to_string())?;
    Ok(Watch {
        ebpf,
        events,
        drops,
        counting: None,
    })
}

fn attach_tracepoint(
    ebpf: &mut Ebpf,
    program: &str,
    category: &str,
    name: &str,
) -> Result<(), String> {
    let error = |e: ProgramError| e.to_string();
    let program = tracepoint(ebpf, program)?;
    program.load().map_err(error)?;
    program.attach(category, name).map(|_| ()).map_err(error)
}

fn tracepoint<'a>(ebpf: &'a mut Ebpf, program: &str) -> Result<&'a mut TracePoint, String> {
    ebpf.program_mut(program)
        .ok_or("the probe has no program")?
        .try_into()
        .map_err(|e: ProgramError| e.to_string())
}

/// The `reason` field's offset in `skb:kfree_skb` and its value for a firewall
/// drop, from the tracepoint's `format`; `None` when the kernel names neither.
fn drop_reason(format: &str) -> Option<(u32, u32)> {
    let offset = format
        .lines()
        .find(|line| line.contains(" reason;"))?
        .split("offset:")
        .nth(1)?
        .split(';')
        .next()?
        .parse()
        .ok()?;
    let value = format
        .split_once(", \"NETFILTER_DROP\" }")?
        .0
        .rsplit('{')
        .next()?
        .trim()
        .parse()
        .ok()?;
    Some((offset, value))
}

/// A NUL-padded kernel program name.
fn program_name(name: &[u8]) -> String {
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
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
    let connect = SocketSnapshot {
        pid: u32_at(0),
        command: program_name(&event[40..56]),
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
    fn the_firewall_drop_reason_is_read_from_each_kernels_format() {
        let field = |name: &str, offset: u32| {
            format!("\tfield:{name};\toffset:{offset};\tsize:4;\tsigned:0;\n")
        };
        let symbols = "__print_symbolic(REC->reason, { 2, \"NOT_SPECIFIED\" }, { 12, \"NETFILTER_DROP\" }, { 13, \"OTHERHOST\" })";
        // 6.10+: an `rx_sk` field moved `reason` to 36.
        let new = field("void * rx_sk", 24) + &field("enum skb_drop_reason reason", 36) + symbols;
        assert_eq!(drop_reason(&new), Some((36, 12)));
        // 6.1.
        let old = field("unsigned short protocol", 24)
            + &field("enum skb_drop_reason reason", 28)
            + symbols;
        assert_eq!(drop_reason(&old), Some((28, 12)));
        // 5.17 labels drops, but not firewall drops yet.
        let early = field("enum skb_drop_reason reason", 28) + "{ 2, \"NO_SOCKET\" }";
        assert_eq!(drop_reason(&early), None);
        // 5.15 has no reason at all.
        assert_eq!(drop_reason(&field("unsigned short protocol", 24)), None);
    }

    #[test]
    fn interfaces_are_named_by_their_index() {
        assert!(interface_names()
            .iter()
            .any(|(index, name)| *index == 1 && name == "lo"));
    }
}
