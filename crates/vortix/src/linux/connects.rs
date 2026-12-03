//! TCP connects as they start, reported by an eBPF probe on the kernel's
//! `sock:inet_sock_set_state` tracepoint: connections too short for a
//! snapshot to see. The probe's source is `crates/vortix-probe`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};

use aya::maps::{MapData, RingBuf};
use aya::programs::TracePoint;
use aya::Ebpf;

use crate::platform::{SocketProtocol, SocketSnapshot};

struct Watch {
    /// Keeps the probe attached; the kernel detaches it when Vortix exits.
    _ebpf: Ebpf,
    events: RingBuf<MapData>,
}

static WATCH: Mutex<Option<Result<Watch, String>>> = Mutex::new(None);

/// Every TCP connect since the last call. The first call loads the probe; when
/// it cannot load (not root, kernel older than 5.8, eBPF locked down) this is
/// always empty and the snapshots alone are used.
pub fn recent_connects() -> Vec<SocketSnapshot> {
    let mut watch = WATCH.lock().unwrap_or_else(PoisonError::into_inner);
    let Ok(watch) = watch.get_or_insert_with(|| {
        start().inspect_err(|e| tracing::info!("connect probe not loaded, apps are sampled: {e}"))
    }) else {
        return Vec::new();
    };
    std::iter::from_fn(|| watch.events.next().and_then(|event| parse(&event))).collect()
}

fn start() -> Result<Watch, String> {
    let mut ebpf =
        Ebpf::load(aya::include_bytes_aligned!("connects.bpf.o")).map_err(|e| e.to_string())?;
    let program: &mut TracePoint = ebpf
        .program_mut("connects")
        .ok_or("the probe has no program")?
        .try_into()
        .map_err(|e: aya::programs::ProgramError| e.to_string())?;
    program.load().map_err(|e| e.to_string())?;
    program
        .attach("sock", "inet_sock_set_state")
        .map_err(|e| e.to_string())?;
    let events = ebpf
        .take_map("EVENTS")
        .ok_or("the probe has no event buffer")?;
    let events = RingBuf::try_from(events).map_err(|e| e.to_string())?;
    Ok(Watch {
        _ebpf: ebpf,
        events,
    })
}

/// One event in the probe's `Connect` layout: pid, family, remote port,
/// local and remote address, program name.
fn parse(event: &[u8]) -> Option<SocketSnapshot> {
    let event: &[u8; 56] = event.get(..56)?.try_into().ok()?;
    let u16_at = |at: usize| u16::from_ne_bytes([event[at], event[at + 1]]);
    let v6 = |at: usize| -> [u8; 16] { event[at..at + 16].try_into().unwrap_or_default() };
    let (local, remote, protocol) = if u16_at(4) == 2 {
        let v4 = |at: usize| {
            IpAddr::V4(Ipv4Addr::new(
                event[at],
                event[at + 1],
                event[at + 2],
                event[at + 3],
            ))
        };
        (v4(8), v4(24), SocketProtocol::Tcp)
    } else {
        (
            IpAddr::V6(Ipv6Addr::from(v6(8))),
            IpAddr::V6(Ipv6Addr::from(v6(24))),
            SocketProtocol::Tcp6,
        )
    };
    let comm = &event[40..56];
    let name_end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    Some(SocketSnapshot {
        pid: u32::from_ne_bytes(event[..4].try_into().ok()?),
        command: String::from_utf8_lossy(&comm[..name_end]).into_owned(),
        // The kernel picks the local port after this event.
        local: SocketAddr::new(local, 0),
        remote: Some(SocketAddr::new(remote, u16_at(6))),
        protocol,
        interface: None,
        status: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_reads_as_the_connection_it_reports() {
        let mut event = [0u8; 56];
        event[..4].copy_from_slice(&4242u32.to_ne_bytes());
        event[4..6].copy_from_slice(&2u16.to_ne_bytes());
        event[6..8].copy_from_slice(&443u16.to_ne_bytes());
        event[8..12].copy_from_slice(&[192, 168, 1, 97]);
        event[24..28].copy_from_slice(&[1, 1, 1, 1]);
        event[40..44].copy_from_slice(b"curl");
        let socket = parse(&event).unwrap();
        assert_eq!(socket.pid, 4242);
        assert_eq!(socket.command, "curl");
        assert_eq!(socket.local, "192.168.1.97:0".parse().unwrap());
        assert_eq!(socket.remote, Some("1.1.1.1:443".parse().unwrap()));
        assert_eq!(socket.protocol, SocketProtocol::Tcp);

        event[4..6].copy_from_slice(&10u16.to_ne_bytes());
        event[8..24].copy_from_slice(&"2401:db8::5".parse::<Ipv6Addr>().unwrap().octets());
        event[24..40].copy_from_slice(&"2606:4700::1111".parse::<Ipv6Addr>().unwrap().octets());
        let socket = parse(&event).unwrap();
        assert_eq!(
            socket.remote,
            Some("[2606:4700::1111]:443".parse().unwrap())
        );
        assert_eq!(socket.protocol, SocketProtocol::Tcp6);
        assert!(parse(&event[..40]).is_none());
    }
}
