//! Which tunnel each app's connections use, and which ones skip it.
//!
//! A connection goes out of the device it is bound to; on macOS, also of the
//! interface that owns its local address, whatever the routing table says now
//! (it keeps a connection opened before the tunnel on Wi-Fi); otherwise where
//! the route sends it. The route to the remote says where the traffic is meant
//! to go; the two disagreeing is a leak, unless the kill switch drops it. On
//! Linux the route is looked up by destination alone: source-based `ip rule`s
//! and other tools' per-app (fwmark, cgroup) routing are not seen. Programs in
//! Vortix's own split tunnel are known by their process.

use std::net::{IpAddr, SocketAddr};

use crate::config::profiles::VpnProfile;
use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
use crate::platform::{SocketProtocol, SocketSnapshot, SocketStatus};

/// A tunnel as the classification needs it.
#[derive(Debug)]
pub struct Tunnel {
    pub interface: String,
    pub pid: Option<u32>,
}

/// The host state the sockets are judged against.
#[derive(Debug)]
pub struct Host {
    pub tunnels: Vec<Tunnel>,
    /// Every tunnel could be seen; without root on Linux they cannot.
    pub tunnels_visible: bool,
    /// A tunnel carries the default route.
    pub full_tunnel: bool,
    /// The kill switch drops traffic outside the tunnels.
    pub blocking: bool,
    /// Processes `vortix split-tunnel` keeps outside the tunnels.
    pub split: Vec<u32>,
}

impl Host {
    #[must_use]
    pub fn observe(profiles: &[VpnProfile]) -> Self {
        let (sessions, tunnels_visible) = crate::control::scanner::scan_active_profiles(profiles);
        let tunnels: Vec<Tunnel> = sessions
            .into_iter()
            .map(|session| Tunnel {
                interface: session.details.interface,
                pid: session.details.pid,
            })
            .collect();
        let full_tunnel = !tunnels.is_empty()
            && crate::platform::Routes::default_route_observation()
                .interface()
                .is_some_and(|default| tunnels.iter().any(|t| t.interface == default));
        let (mode, state) = crate::control::killswitch::persisted();
        Self {
            tunnels,
            tunnels_visible,
            full_tunnel,
            blocking: blocking(mode, state),
            split: crate::platform::SplitTunnel::pids(),
        }
    }

    /// From the engine's view: the TUI's tunnels, default route and kill switch.
    #[must_use]
    pub fn from_snapshot(snapshot: &crate::control::Snapshot) -> Self {
        Self {
            tunnels: snapshot
                .tunnels
                .iter()
                .filter(|t| t.phase == crate::control::Phase::Up)
                .filter_map(|t| {
                    Some(Tunnel {
                        interface: t.interface.clone()?,
                        pid: t.details.pid,
                    })
                })
                .collect(),
            tunnels_visible: true,
            full_tunnel: snapshot.primary.is_some(),
            blocking: blocks(snapshot),
            split: crate::platform::SplitTunnel::pids(),
        }
    }

    fn is_tunnel(&self, interface: &str) -> bool {
        self.tunnels.iter().any(|t| t.interface == interface)
    }
}

/// Whether the engine's kill switch drops traffic outside the tunnels.
#[must_use]
pub fn blocks(snapshot: &crate::control::Snapshot) -> bool {
    blocking(snapshot.kill_switch, snapshot.kill_switch_state)
}

fn blocking(mode: KillSwitchMode, state: KillSwitchState) -> bool {
    mode == KillSwitchMode::AlwaysOn || state == KillSwitchState::Blocking
}

/// Fill `interface` and `status` of every socket with a remote.
pub fn classify(sockets: &mut [SocketSnapshot], host: &Host) {
    let remote_ip = |s: &SocketSnapshot| {
        s.remote
            .map(|r| r.ip().to_canonical())
            .filter(|ip| !ip.is_unspecified())
    };
    // One lookup per distinct address.
    let mut remotes: Vec<_> = sockets.iter().filter_map(remote_ip).collect();
    remotes.sort_unstable();
    remotes.dedup();
    let routes: std::collections::HashMap<IpAddr, Option<String>> = remotes
        .iter()
        .copied()
        .zip(
            crate::platform::Routes::route_interfaces_for(&remotes)
                .into_iter()
                .map(|observed| observed.interface().map(str::to_string)),
        )
        .collect();
    let addresses = if crate::platform::SOURCE_PICKS_INTERFACE {
        crate::platform::interface_addresses()
    } else {
        Vec::new()
    };
    let listeners: Vec<(SocketProtocol, SocketAddr)> = sockets
        .iter()
        .filter(|s| s.remote.is_none() && is_tcp(s.protocol))
        .map(|s| (s.protocol, s.local))
        .collect();
    let outside = sockets
        .iter()
        .any(|s| host.split.contains(&s.pid))
        .then(crate::platform::SplitTunnel::interface)
        .flatten();
    for s in sockets {
        let Some(remote) = remote_ip(s) else {
            continue;
        };
        let route = routes.get(&remote).cloned().flatten();
        let incoming = is_tcp(s.protocol)
            && listeners.iter().any(|(protocol, listener)| {
                *protocol == s.protocol
                    && listener.port() == s.local.port()
                    && (listener.ip().is_unspecified() || listener.ip() == s.local.ip())
            });
        classify_one(s, remote, route.as_deref(), incoming, host, &addresses);
        if s.status == Some(SocketStatus::SplitTunnel) {
            s.interface.clone_from(&outside);
        }
    }
}

/// One app check: the connections open now, those that closed since the last
/// check, and the packets the kill switch stopped per program.
#[derive(Debug, Clone, Default)]
pub struct Check {
    pub open: Vec<SocketSnapshot>,
    pub closed: Vec<SocketSnapshot>,
    pub stopped: Vec<(String, u64)>,
}

/// The `connects` no longer open, each once: connections too short for a
/// snapshot. A connect still open is already in `open`; one reported before its
/// local address was chosen matches on the remote alone. A UDP flow is reported
/// again each second it sends, with the same addresses.
#[must_use]
pub fn closed(open: &[SocketSnapshot], connects: Vec<SocketSnapshot>) -> Vec<SocketSnapshot> {
    let mut closed: Vec<SocketSnapshot> = Vec::new();
    for connect in connects {
        let still_open = open.iter().any(|s| {
            s.pid == connect.pid
                && s.remote == connect.remote
                && (connect.local.ip().is_unspecified()
                    || s.local.ip().to_canonical() == connect.local.ip().to_canonical())
        });
        if !still_open && !closed.contains(&connect) {
            closed.push(connect);
        }
    }
    closed
}

fn classify_one(
    socket: &mut SocketSnapshot,
    remote: IpAddr,
    route: Option<&str>,
    incoming: bool,
    host: &Host,
    addresses: &[(String, IpAddr)],
) {
    let local = socket.local.ip().to_canonical();
    // The address it sends from (macOS), else the device it is bound to, else the route.
    socket.interface = addresses
        .iter()
        .find(|(_, ip)| *ip == local)
        .map(|(name, _)| name.clone())
        .or_else(|| socket.interface.take())
        .or_else(|| route.map(str::to_string));
    if !host.tunnels_visible {
        return;
    }
    let vpn_process = socket.pid != 0 && host.tunnels.iter().any(|t| t.pid == Some(socket.pid));
    let meant_for_tunnel =
        route.is_some_and(|r| host.is_tunnel(r)) || (host.full_tunnel && !is_local(remote));
    socket.status = Some(if vpn_process {
        SocketStatus::VpnProcess
    } else if (meant_for_tunnel || (host.blocking && !is_local(remote)))
        && host.split.contains(&socket.pid)
    {
        SocketStatus::SplitTunnel
    } else if socket
        .interface
        .as_deref()
        .is_some_and(|i| host.is_tunnel(i))
    {
        SocketStatus::InTunnel
    } else if incoming {
        SocketStatus::Incoming
    } else if host.blocking && (meant_for_tunnel || !is_local(remote)) {
        SocketStatus::Blocked
    } else if meant_for_tunnel {
        SocketStatus::Leak
    } else {
        SocketStatus::Direct
    });
}

fn is_tcp(protocol: SocketProtocol) -> bool {
    matches!(protocol, SocketProtocol::Tcp | SocketProtocol::Tcp6)
}

/// Addresses the kill switch leaves reachable: this machine, the local network
/// (private IPv4 ranges), link-local and multicast.
fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(v4) => {
                v4.is_link_local()
                    || v4.is_broadcast()
                    || crate::cidr::rfc1918_ranges()
                        .iter()
                        .any(|range| range.intersects(&crate::cidr::Cidr::host(ip)))
            }
            IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIFI: &str = "192.168.1.5";
    const TUNNEL: &str = "10.8.0.2";

    fn host(full_tunnel: bool, blocking: bool) -> Host {
        Host {
            tunnels: vec![Tunnel {
                interface: "utun4".into(),
                pid: Some(77),
            }],
            tunnels_visible: true,
            full_tunnel,
            blocking,
            split: vec![88],
        }
    }

    fn addresses() -> Vec<(String, IpAddr)> {
        vec![
            ("en0".into(), WIFI.parse().unwrap()),
            ("en0".into(), "2401:db8::5".parse().unwrap()),
            ("utun4".into(), TUNNEL.parse().unwrap()),
        ]
    }

    /// `(interface, status)` of a TCP socket from `local` to `remote` whose
    /// route goes to `route`.
    fn judged(
        host: &Host,
        pid: u32,
        local: &str,
        remote: &str,
        route: &str,
        incoming: bool,
    ) -> (String, Option<SocketStatus>) {
        let mut socket = SocketSnapshot {
            pid,
            command: "app".into(),
            local: SocketAddr::new(local.parse().unwrap(), 5000),
            remote: None,
            protocol: SocketProtocol::Tcp,
            interface: None,
            status: None,
        };
        classify_one(
            &mut socket,
            remote.parse().unwrap(),
            Some(route),
            incoming,
            host,
            &addresses(),
        );
        (socket.interface.unwrap(), socket.status)
    }

    #[test]
    fn a_connection_is_judged_by_the_address_it_sends_from() {
        use SocketStatus::{Blocked, Direct, InTunnel, Leak};
        let full = host(true, false);
        let web = "1.1.1.1";
        assert_eq!(
            judged(&full, 1, TUNNEL, web, "utun4", false),
            ("utun4".into(), Some(InTunnel))
        );
        // Opened on Wi-Fi before the tunnel came up: still on Wi-Fi.
        assert_eq!(
            judged(&full, 1, WIFI, web, "utun4", false),
            ("en0".into(), Some(Leak))
        );
        assert_eq!(
            judged(&full, 1, "::ffff:192.168.1.5", web, "utun4", false),
            ("en0".into(), Some(Leak))
        );
        // A full IPv4 tunnel leaves IPv6 on Wi-Fi: that is a leak too.
        assert_eq!(
            judged(&full, 1, "2401:db8::5", "2606:4700::1111", "en0", false),
            ("en0".into(), Some(Leak))
        );
        // The printer on the local network is not meant for the tunnel.
        assert_eq!(
            judged(&full, 1, WIFI, "192.168.1.20", "en0", false),
            ("en0".into(), Some(Direct))
        );
        // The kill switch drops what would leak; the local network stays open.
        let vpn_only = host(true, true);
        assert_eq!(
            judged(&vpn_only, 1, WIFI, web, "utun4", false).1,
            Some(Blocked)
        );
        assert_eq!(
            judged(&vpn_only, 1, WIFI, "192.168.1.20", "en0", false).1,
            Some(Direct)
        );
    }

    /// Its route says tunnel, but its packets take the physical network, also
    /// past the kill switch; the local network is the same either way.
    #[test]
    fn a_split_program_is_neither_in_the_vpn_nor_a_leak() {
        for blocking in [false, true] {
            let full = host(true, blocking);
            let status = |local, remote, route| judged(&full, 88, local, remote, route, false).1;
            assert_eq!(
                status(TUNNEL, "1.1.1.1", "utun4"),
                Some(SocketStatus::SplitTunnel)
            );
            assert_eq!(
                status(WIFI, "192.168.1.20", "en0"),
                Some(SocketStatus::Direct)
            );
        }
    }

    /// The Linux rule (`classify` gives Linux no addresses): a connection from the
    /// Wi-Fi address, opened before the tunnel came up, is routed into the tunnel,
    /// where it fails. Only a socket bound to the Wi-Fi device leaves it.
    #[test]
    fn on_linux_the_route_or_the_bound_device_decides() {
        // `classify` gives Linux no addresses to go by.
        let linux = host(true, false);
        let mut from_wifi = SocketSnapshot {
            pid: 1,
            command: "app".into(),
            local: SocketAddr::new(WIFI.parse().unwrap(), 5000),
            remote: None,
            protocol: SocketProtocol::Tcp,
            interface: None,
            status: None,
        };
        classify_one(
            &mut from_wifi,
            "1.1.1.1".parse().unwrap(),
            Some("utun4"),
            false,
            &linux,
            &[],
        );
        assert_eq!(from_wifi.status, Some(SocketStatus::InTunnel));
        let mut bound = SocketSnapshot {
            pid: 1,
            command: "app".into(),
            local: SocketAddr::new(WIFI.parse().unwrap(), 5000),
            remote: None,
            protocol: SocketProtocol::Tcp,
            interface: Some("en0".into()),
            status: None,
        };
        classify_one(
            &mut bound,
            "1.1.1.1".parse().unwrap(),
            Some("utun4"),
            false,
            &linux,
            &[],
        );
        assert_eq!(bound.status, Some(SocketStatus::Leak));
    }

    #[test]
    fn split_tunnels_leak_only_what_they_route() {
        let split = host(false, false);
        assert_eq!(
            judged(&split, 1, WIFI, "10.20.0.9", "utun4", false).1,
            Some(SocketStatus::Leak)
        );
        assert_eq!(
            judged(&split, 1, WIFI, "1.1.1.1", "en0", false).1,
            Some(SocketStatus::Direct)
        );
    }

    #[test]
    fn ssh_into_this_machine_and_the_vpn_itself_are_not_leaks() {
        let full = host(true, false);
        assert_eq!(
            judged(&full, 1, WIFI, "203.0.113.7", "utun4", true).1,
            Some(SocketStatus::Incoming)
        );
        assert_eq!(
            judged(&full, 77, WIFI, "203.0.113.7", "utun4", false).1,
            Some(SocketStatus::VpnProcess)
        );
    }

    #[test]
    fn nothing_is_judged_when_the_tunnels_cannot_be_seen() {
        let mut unseen = host(true, false);
        unseen.tunnels_visible = false;
        assert_eq!(
            judged(&unseen, 1, WIFI, "1.1.1.1", "utun4", false),
            ("en0".into(), None)
        );
    }

    #[test]
    fn a_connect_counts_as_closed_only_once_it_is_gone() {
        let socket = |local: &str, remote: &str| SocketSnapshot {
            pid: 1,
            command: "curl".into(),
            local: local.parse().unwrap(),
            remote: Some(remote.parse().unwrap()),
            protocol: SocketProtocol::Tcp,
            interface: None,
            status: None,
        };
        let gone = closed(
            &[socket("192.168.1.5:40000", "1.1.1.1:443")],
            vec![
                socket("192.168.1.5:0", "1.1.1.1:443"),
                socket("0.0.0.0:0", "1.1.1.1:443"),
                socket("192.168.1.5:0", "8.8.8.8:443"),
                socket("192.168.1.5:0", "8.8.8.8:443"),
            ],
        );
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].remote, Some("8.8.8.8:443".parse().unwrap()));
    }

    #[test]
    fn udp_with_no_source_address_is_judged_by_its_device_then_its_route() {
        let full = host(true, false);
        let udp = |interface: Option<&str>, route: &str| {
            let mut socket = SocketSnapshot {
                pid: 1,
                command: "dig".into(),
                local: "0.0.0.0:0".parse().unwrap(),
                remote: Some("1.1.1.1:53".parse().unwrap()),
                protocol: SocketProtocol::Udp,
                interface: interface.map(str::to_string),
                status: None,
            };
            let remote = "1.1.1.1".parse().unwrap();
            classify_one(&mut socket, remote, Some(route), false, &full, &addresses());
            (socket.interface.unwrap(), socket.status.unwrap())
        };
        // Bound to Wi-Fi while the tunnel holds the route: a DNS leak.
        assert_eq!(
            udp(Some("en0"), "utun4"),
            ("en0".into(), SocketStatus::Leak)
        );
        assert_eq!(udp(None, "utun4"), ("utun4".into(), SocketStatus::InTunnel));
    }

    #[test]
    fn an_accepted_connection_is_found_by_its_listener() {
        let socket = |local: &str, remote: Option<&str>| SocketSnapshot {
            pid: 1,
            command: "sshd".into(),
            local: local.parse().unwrap(),
            remote: remote.map(|r| r.parse().unwrap()),
            protocol: SocketProtocol::Tcp,
            interface: None,
            status: None,
        };
        let mut sockets = [
            socket("0.0.0.0:22", None),
            socket("192.168.1.5:22", Some("203.0.113.7:50000")),
        ];
        classify(&mut sockets, &host(true, false));
        assert_eq!(sockets[1].status, Some(SocketStatus::Incoming));
    }
}
