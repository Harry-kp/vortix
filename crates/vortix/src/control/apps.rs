//! Which tunnel each app's connections use, and which ones skip it.
//!
//! An open connection keeps sending from its local address, so the interface
//! that owns that address carries it, whatever the routing table says now
//! (macOS keeps a connection opened before the tunnel on Wi-Fi). The route to
//! the remote says where the traffic is meant to go; the two disagreeing is a
//! leak, unless the kill switch drops it.

use std::net::{IpAddr, SocketAddr};

use crate::config::profiles::VpnProfile;
use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
use crate::platform::{SocketProtocol, SocketSnapshot, SocketStatus};

/// A tunnel as the classification needs it.
#[derive(Debug, Clone)]
pub struct Tunnel {
    pub interface: String,
    pub pid: Option<u32>,
}

/// The host state the sockets are judged against.
#[derive(Debug, Clone)]
pub struct Host {
    pub tunnels: Vec<Tunnel>,
    /// Every tunnel could be seen; without root on Linux they cannot.
    pub tunnels_visible: bool,
    /// A tunnel carries the default route.
    pub full_tunnel: bool,
    /// The kill switch drops traffic outside the tunnels.
    pub blocking: bool,
    /// `(interface, address)` for every interface address.
    pub addresses: Vec<(String, IpAddr)>,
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
            blocking: mode == KillSwitchMode::AlwaysOn || state == KillSwitchState::Blocking,
            addresses: crate::platform::interface_addresses(),
        }
    }

    fn is_tunnel(&self, interface: &str) -> bool {
        self.tunnels.iter().any(|t| t.interface == interface)
    }
}

/// Fill `interface` and `status` of every socket with a remote.
pub fn classify(sockets: &mut [SocketSnapshot], host: &Host) {
    let remote_ip = |s: &SocketSnapshot| {
        s.remote
            .map(|r| r.ip().to_canonical())
            .filter(|ip| !ip.is_unspecified())
    };
    let remotes: Vec<_> = sockets.iter().filter_map(remote_ip).collect();
    let mut routed = crate::platform::Routes::route_interfaces_for(&remotes).into_iter();
    let listeners: Vec<(SocketProtocol, SocketAddr)> = sockets
        .iter()
        .filter(|s| s.remote.is_none() && is_tcp(s.protocol))
        .map(|s| (s.protocol, s.local))
        .collect();
    for s in sockets {
        let Some(remote) = remote_ip(s) else {
            continue;
        };
        let route = routed
            .next()
            .and_then(|observed| observed.interface().map(str::to_string));
        let incoming = is_tcp(s.protocol)
            && listeners.iter().any(|(protocol, listener)| {
                *protocol == s.protocol
                    && listener.port() == s.local.port()
                    && (listener.ip().is_unspecified() || listener.ip() == s.local.ip())
            });
        classify_one(s, remote, route.as_deref(), incoming, host);
    }
}

fn classify_one(
    socket: &mut SocketSnapshot,
    remote: IpAddr,
    route: Option<&str>,
    incoming: bool,
    host: &Host,
) {
    let local = socket.local.ip().to_canonical();
    socket.interface = host
        .addresses
        .iter()
        .find(|(_, ip)| *ip == local)
        .map(|(name, _)| name.clone())
        .or_else(|| route.map(str::to_string));
    if !host.tunnels_visible {
        return;
    }
    let vpn_process = socket.pid != 0 && host.tunnels.iter().any(|t| t.pid == Some(socket.pid));
    let meant_for_tunnel =
        route.is_some_and(|r| host.is_tunnel(r)) || (host.full_tunnel && !is_local(remote));
    socket.status = Some(if vpn_process {
        SocketStatus::VpnProcess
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
            addresses: vec![
                ("en0".into(), WIFI.parse().unwrap()),
                ("utun4".into(), TUNNEL.parse().unwrap()),
            ],
        }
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
        let mut v6 = full.clone();
        v6.addresses
            .push(("en0".into(), "2401:db8::5".parse().unwrap()));
        assert_eq!(
            judged(&v6, 1, "2401:db8::5", "2606:4700::1111", "en0", false),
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
