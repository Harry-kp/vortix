//! System VPN connection scanner.
//!
//! This module provides functionality to detect active VPN connections
//! by scanning system interfaces and processes for `WireGuard` and `OpenVPN` sessions.

use crate::profile::ProtocolKind;

use crate::config::profiles::VpnProfile;
use crate::process::simple_output as cmd_output;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Information about an active VPN session detected on the system.
#[derive(Clone, Debug, Default)]
pub struct ActiveSession {
    /// Profile name associated with this session.
    pub name: String,
    /// Timestamp when the connection was established.
    pub started_at: Option<SystemTime>,
    /// Interface, addresses, counters and pid as the kernel reports them.
    /// `details.interface_authoritative` is false only when the macOS
    /// `OpenVPN` fallback guessed the utun by scanning `ifconfig`, which cannot
    /// tell several `OpenVPN` processes apart.
    pub details: crate::tunnel::DetailedConnectionInfo,
    /// Typed `WireGuard` peer facts. Empty for `OpenVPN`.
    pub wireguard_peers: Vec<crate::tunnel::TunnelPeerStatus>,
    /// A mesh network whose sign-in ended: it is running but reaches no one.
    pub needs_sign_in: bool,
    /// Its routed networks could not be read this time (not: it has none).
    pub networks_unread: bool,
}

impl ActiveSession {
    /// The servers its `WireGuard` peers actually talk to. A hostname in the
    /// profile can resolve elsewhere in a later process.
    pub fn peer_servers(&self) -> impl Iterator<Item = std::net::IpAddr> + '_ {
        self.wireguard_peers.iter().filter_map(|peer| {
            Some(
                peer.endpoint
                    .as_deref()?
                    .parse::<std::net::SocketAddr>()
                    .ok()?
                    .ip(),
            )
        })
    }
}

/// Combined result of a scanner sweep: active VPN sessions plus the
/// kernel default-route interface (probed in the same background
/// thread so the main thread doesn't pay the `route get default` cost).
#[derive(Default, Debug)]
pub struct ScannerResult {
    pub sessions: Vec<ActiveSession>,
    pub default_route: crate::platform::DefaultRouteObservation,
    /// `false` means at least one protocol-wide probe failed, so missing
    /// sessions are unknown rather than proof of absence.
    pub tunnel_observation_complete: bool,
}

/// Gather both active VPN sessions and the kernel default-route
/// interface in one shot. Designed to be called from the scanner's
/// per-tick background thread. The default-route probe runs through
/// the same subprocess machinery as the session probes, with the
/// platform-specific 1s timeout in place (see `route_table.rs`).
#[must_use]
pub fn gather_system_state(profiles: &[VpnProfile]) -> ScannerResult {
    let (sessions, tunnel_observation_complete) = scan_active_profiles(profiles);
    ScannerResult {
        sessions,
        default_route: crate::platform::Routes::default_route_observation(),
        tunnel_observation_complete,
    }
}

/// Scans the system for active VPN sessions matching known profiles.
///
/// Iterates through provided profiles and checks if corresponding VPN
/// interfaces or processes are active on the system.
///
/// # Arguments
///
/// * `profiles` - Slice of VPN profiles to check against system state
///
/// # Returns
///
/// A best-effort vector of [`ActiveSession`] structs for each detected active
/// connection. Authority paths must use [`gather_system_state`] and require
/// `tunnel_observation_complete` before treating a missing session as absent.
#[must_use]
pub fn get_active_profiles(profiles: &[VpnProfile]) -> Vec<ActiveSession> {
    scan_active_profiles(profiles).0
}

/// Active sessions, and whether the scan could see every tunnel. `false`
/// when a tool it needs failed (e.g. `wg show` without root), so an empty
/// list does not mean nothing is connected.
#[must_use]
pub fn scan_active_profiles(profiles: &[VpnProfile]) -> (Vec<ActiveSession>, bool) {
    let mut active = Vec::new();

    // One protocol-owned, bounded `wg show all dump` replaces one subprocess
    // per WireGuard profile. Interface resolution remains platform-owned; the
    // exact resolved interface selects its typed status from this snapshot.
    // A profile whose interface does not resolve cannot be detected, so with
    // none resolving there is nothing to ask `wg`. Without root the runtime
    // files may be unreadable, so `wg` still decides there.
    let (wireguard_statuses, wireguard_observation_complete) = if profiles.iter().any(|profile| {
        matches!(profile.protocol, ProtocolKind::WireGuard)
            && (!crate::platform::is_root()
                || crate::platform::Interface::resolve_wireguard_interface(&profile.name).is_some())
    }) {
        match crate::wireguard::WgTunnel::observe_all_interfaces() {
            Ok(statuses) => (statuses, true),
            // An absent `wg` is not an ambiguous observation. Vortix brings
            // WireGuard up through wg-quick, so without the userspace tools
            // it cannot have created a tunnel here — zero interfaces is the
            // complete and correct answer, and a missing dependency should
            // only bite when the user actually connects. Treating this as a
            // failed observation made the control service report an error on
            // every poll, which buried the one startup warning that named the
            // package to install.
            Err(_) if !crate::platform::binary_exists("wg") => {
                (std::collections::BTreeMap::new(), true)
            }
            // A `wg` that exists and failed leaves tunnel state genuinely
            // unknown, so that still fails closed.
            Err(_) => (std::collections::BTreeMap::new(), false),
        }
    } else {
        (std::collections::BTreeMap::new(), true)
    };

    // 1. Batch lookup for OpenVPN
    let (openvpn_processes, openvpn_observation_complete) = if profiles
        .iter()
        .any(|profile| matches!(profile.protocol, ProtocolKind::OpenVpn))
    {
        get_all_openvpn_processes().map_or_else(|| (Vec::new(), false), |found| (found, true))
    } else {
        (Vec::new(), true)
    };
    let tun_devices = std::cell::OnceCell::new();
    for profile in profiles {
        let session_info = match profile.protocol {
            ProtocolKind::WireGuard => check_wireguard_by_name(&profile.name, &wireguard_statuses),
            ProtocolKind::Mesh(driver) => crate::mesh::observe(driver, &profile.id),
            ProtocolKind::OpenVpn => {
                let path_str = profile.config_path.to_str().unwrap_or("");
                // Match either the exact source config argument or Vortix's
                // exact generation-bound private config name.
                openvpn_processes
                    .iter()
                    .find(|process| {
                        openvpn_config_matches_profile(
                            &process.config,
                            path_str,
                            profile.id.as_str(),
                        )
                    })
                    .and_then(|process| {
                        check_openvpn_process(
                            process,
                            &profile.config_path,
                            profile.id.as_str(),
                            &profile.name,
                            tun_devices.get_or_init(crate::platform::tun_addresses),
                        )
                    })
            }
        };

        if let Some(mut session) = session_info {
            session.name.clone_from(&profile.name);
            active.push(session);
        }
    }

    // A mesh daemon's supervision record is root's: without root a running
    // network looks absent, which must read as unknown, not disconnected.
    let mesh_observation_complete = crate::platform::is_root()
        || !profiles
            .iter()
            .any(|profile| matches!(profile.protocol, ProtocolKind::Mesh(_)));
    (
        active,
        wireguard_observation_complete && openvpn_observation_complete && mesh_observation_complete,
    )
}

fn openvpn_config_matches_profile(
    config: &Path,
    source_config_path: &str,
    profile_id: &str,
) -> bool {
    let source = Path::new(source_config_path);
    if config == source {
        return true;
    }
    let Some(source_parent) = source.parent() else {
        return false;
    };
    if config.parent() != Some(source_parent) {
        return false;
    }
    let Some(file_name) = config.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    let prefix = format!(".vortix-{profile_id}-");
    let Some(suffix) = file_name
        .strip_prefix(&prefix)
        .and_then(|name| name.strip_suffix(".ovpn"))
    else {
        return false;
    };
    let Some((generation, token)) = suffix.split_once('-') else {
        return false;
    };
    let valid = [generation, token]
        .into_iter()
        .all(|part| part.len() == 16 && part.bytes().all(|byte| byte.is_ascii_hexdigit()));
    valid
}

fn openvpn_config_argument(command: &str) -> Option<String> {
    let arguments = shell_words(command);
    arguments.iter().enumerate().find_map(|(index, argument)| {
        if argument == "--config" {
            arguments.get(index + 1).cloned()
        } else {
            argument.strip_prefix("--config=").map(str::to_owned)
        }
    })
}

fn shell_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in command.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match (quote, character) {
            (_, '\\') => escaped = true,
            (Some(active), value) if value == active => quote = None,
            (None, '\'' | '"') => quote = Some(character),
            (None, value) if value.is_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(character),
        }
    }
    if escaped {
        current.push('\\');
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

/// A running `openvpn` with a `--config`, as one `ps` listing shows it.
#[derive(Debug, PartialEq, Eq)]
struct OpenVpnProcess {
    config: PathBuf,
    pid: u32,
    started_at: Option<SystemTime>,
    command: String,
}

fn get_all_openvpn_processes() -> Option<Vec<OpenVpnProcess>> {
    let output = cmd_output("ps", &["-ax", "-o", "pid,etime,command"])?;
    if !output.success() {
        return None;
    }
    Some(parse_openvpn_processes(
        &String::from_utf8_lossy(&output.stdout),
        SystemTime::now(),
    ))
}

/// Every `openvpn` with a `--config` in `ps -ax -o pid,etime,command` output.
fn parse_openvpn_processes(stdout: &str, now: SystemTime) -> Vec<OpenVpnProcess> {
    let mut processes = Vec::new();
    for line in stdout.lines().skip(1) {
        // The command keeps its own spacing: it can hold a quoted path.
        let Some((pid, rest)) = line.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        let Some((etime, command)) = rest.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        let (Ok(pid), command) = (pid.parse::<u32>(), command.trim()) else {
            continue;
        };
        if !command.contains("openvpn") {
            continue;
        }
        if let Some(config) = openvpn_config_argument(command) {
            processes.push(OpenVpnProcess {
                config: PathBuf::from(config),
                pid,
                started_at: parse_ps_etime(etime).and_then(|elapsed| now.checked_sub(elapsed)),
                command: command.to_owned(),
            });
        }
    }
    processes
}

/// Checks if a `WireGuard` interface exists and returns session details.
///
/// Uses platform-specific interface detection:
/// - macOS: /var/run/wireguard/*.name + ifconfig
/// - Linux: kernel interface lookup + typed `WireGuard` protocol observation
fn check_wireguard_by_name(
    name: &str,
    statuses: &std::collections::BTreeMap<String, crate::wireguard::tunnel::WgStatus>,
) -> Option<ActiveSession> {
    // On macOS, `resolve_wireguard_interface` reads /var/run/wireguard/
    // <name>.name and returns Some(utunN). On Linux, the kernel device
    // is the config name. Protocol identity is established below by the
    // typed WireGuard observer.
    let interface_name = crate::platform::Interface::resolve_wireguard_interface(name)?;

    let mut session = ActiveSession {
        details: crate::tunnel::DetailedConnectionInfo {
            interface: interface_name.clone(),
            ..Default::default()
        },
        ..Default::default()
    };

    // The runtime file's age needs no subprocess; `ps` only where none exists.
    session.started_at = crate::platform::wireguard_started_at(name);
    if let Some(pid) = crate::platform::Interface::get_wireguard_pid(&interface_name) {
        session.details.pid = Some(pid);
        if session.started_at.is_none() {
            session.started_at = cmd_output("ps", &["-p", &pid.to_string(), "-o", "etime="])
                .and_then(|output| parse_ps_etime(&String::from_utf8_lossy(&output.stdout)))
                .and_then(|elapsed| SystemTime::now().checked_sub(elapsed));
        }
    }

    // Log if we couldn't determine start time
    if session.started_at.is_none() {
        crate::logger::log(
            crate::logger::LogLevel::Debug,
            "SCANNER",
            format!(
                "Could not determine start time for WireGuard interface '{interface_name}' (ps/metadata fallbacks failed)"
            ),
        );
    }

    // Protocol-owned machine-readable observation. The scanner projects
    // display metadata but cannot manufacture connection truth.
    let status = statuses.get(&interface_name)?;
    session
        .details
        .public_key
        .clone_from(&status.interface_public_key);
    session.details.listen_port = status
        .listen_port
        .map_or_else(String::new, |port| port.to_string());
    session.details.endpoint = status
        .peers
        .iter()
        .find_map(|peer| peer.endpoint.clone())
        .unwrap_or_default();
    session.details.transfer_rx = status
        .peers
        .iter()
        .map(|peer| peer.bytes_rx)
        .sum::<u64>()
        .to_string();
    session.details.transfer_tx = status
        .peers
        .iter()
        .map(|peer| peer.bytes_tx)
        .sum::<u64>()
        .to_string();
    session.details.latest_handshake = status
        .peers
        .iter()
        .filter_map(|peer| peer.latest_handshake)
        .max()
        .and_then(|handshake| SystemTime::now().duration_since(handshake).ok())
        .map_or_else(String::new, |age| format!("{}s ago", age.as_secs()));
    session.wireguard_peers.clone_from(&status.peers);

    // 4. Get IP and MTU using platform-specific interface info
    let (ip, mtu) = crate::platform::Interface::get_interface_info(&interface_name);
    if !ip.is_empty() {
        session.details.internal_ip = ip;
    }
    if !mtu.is_empty() {
        session.details.mtu = mtu;
    }

    Some(session)
}

/// Checks if an `OpenVPN` process is running AND has an active tunnel.
///
/// Returns `None` if the process is running but no tun/tap interface is
/// detected — this means `OpenVPN` is still negotiating or has failed silently.
///
/// Extracts detailed session information including:
/// - Process start time from `ps` command
/// - Internal IP from the tun/tap interface
/// - MTU from the interface
/// - Remote endpoint from process args or config file
fn check_openvpn_process(
    process: &OpenVpnProcess,
    config_path: &Path,
    profile_id: &str,
    display_name: &str,
    tun_devices: &[(String, String, String)],
) -> Option<ActiveSession> {
    let pid = process.pid;
    let mut session = ActiveSession {
        started_at: process.started_at,
        details: crate::tunnel::DetailedConnectionInfo {
            pid: Some(pid),
            ..Default::default()
        },
        ..Default::default()
    };

    // 2. Find OpenVPN tun/tap interface
    let mut detected_iface = String::new();
    // Tracks whether the interface name written into `session.interface`
    // came from a per-PID-reliable source.
    //
    // Resolution order:
    //   Method 0 -- read the authoritative iface from vortix's own
    //               openvpn log (`<run_dir>/<profile_id>.log`). Vortix
    //               writes this on every `OvpnTunnel::up` call (CLI or
    //               TUI) and `parse_kernel_interface` extracts the iface
    //               from openvpn's log output. If the file exists and
    //               parses, we know vortix spawned this tunnel and the
    //               iface is authoritatively attributable -- works
    //               across vortix process restarts (e.g. `vortix up`
    //               then opening the TUI).
    //   Method A -- macOS: `lsof -p <pid>` looking for `/dev/utun*`.
    //               Works for legacy openvpn that opens the tun device
    //               file directly; FAILS for modern openvpn that uses
    //               the utun socket API (PF_SYSTEM/com.apple.net.utun_-
    //               control). When it works, attributable to THIS pid.
    //   Method B -- ifconfig scan for "first utun with an inet that
    //               isn't WG". Cannot distinguish between multiple
    //               openvpn pids; marked unauthoritative.
    //
    // The flag flows into `session.interface_authoritative`; the engine
    // refuses to adopt a session whose interface it cannot trust.
    let mut iface_authoritative = false;

    // Method 0: vortix-spawned tunnel? If our run-dir holds an openvpn
    // log for this profile, parse the authoritative iface from it.
    // Works for both `vortix up` (CLI) and TUI-spawned tunnels -- and
    // crucially across process restarts, which is the path the user
    // hits when they connect via CLI and then open the TUI: the TUI's
    // scanner sees a live openvpn process, and instead of guessing the
    // iface via lsof (which fails on macOS for modern openvpn's utun
    // socket), we read the log vortix's own protocol layer wrote.
    if let Ok(config_dir) = crate::config::get_config_dir() {
        let run_dir = config_dir.join(crate::constants::OPENVPN_RUN_DIR);
        let log_path = crate::openvpn::runtime_log_path(&run_dir, profile_id, display_name);
        if let Some(iface) = crate::openvpn::tunnel::log_kernel_interface(&log_path) {
            detected_iface = iface;
            iface_authoritative = true;
        }
    }

    if !iface_authoritative {
        if let Some(iface) = crate::platform::process_tun_device(pid) {
            detected_iface = iface;
            iface_authoritative = true;
        }
    }
    if let Some((iface, mtu, internal_ip)) = tun_device(tun_devices, &detected_iface) {
        detected_iface.clone_from(iface);
        session.details.interface.clone_from(iface);
        session.details.mtu.clone_from(mtu);
        session.details.internal_ip.clone_from(internal_ip);
    }

    // Ensure interface is set if we detected one
    if session.details.interface.is_empty() && !detected_iface.is_empty() {
        session.details.interface = detected_iface;
    }

    // A guess from the device list cannot tell concurrent OpenVPN processes
    // apart, so it leaves this false and the engine refuses to adopt it.
    session.details.interface_authoritative = iface_authoritative;

    // No tun/tap interface means OpenVPN is running but NOT connected yet
    // (still negotiating TLS, authenticating, or has failed silently).
    // Don't report this as an active session — the scanner will re-check next tick.
    if session.details.interface.is_empty() {
        crate::logger::log(
            crate::logger::LogLevel::Debug,
            "SCANNER",
            format!("OpenVPN pid {pid} running but no tunnel interface detected yet"),
        );
        return None;
    }

    // Try to get remote server from process arguments first
    let args = &process.command;
    if let Some(remote_idx) = args.find("--remote") {
        let rest = args.get(remote_idx + "--remote ".len()..).unwrap_or("");
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if !parts.is_empty() {
            let host = parts[0];
            let port = parts.get(1).unwrap_or(&"1194");
            session.details.endpoint = format!("{host}:{port}");
        }
    }

    if let Ok(parsed) = crate::openvpn::parser::parse_ovpn_file(config_path) {
        if session.details.endpoint.is_empty() {
            if let Some(remote) = parsed.remotes.first() {
                session.details.endpoint = format!("{}:{}", remote.host, remote.port);
            }
        }
        if let Some(cipher) = parsed.cipher {
            session.details.latest_handshake = format!("Cipher: {cipher}");
        }
    }

    Some(session)
}

/// The device list covers every tun on the host, not this process's: it
/// fills in the known device's address, and otherwise is only a guess that
/// must skip `WireGuard` tunnels (one `wg` call each, so only while guessing).
fn tun_device<'a>(
    devices: &'a [(String, String, String)],
    detected: &str,
) -> Option<&'a (String, String, String)> {
    if detected.is_empty() {
        devices
            .iter()
            .find(|(iface, _, _)| crate::wireguard::WgTunnel::is_wireguard(iface) != Some(true))
    } else {
        devices.iter().find(|(iface, _, _)| iface == detected)
    }
}

/// Parse ps etime format: [[dd-]hh:]mm:ss or just ss for very short uptimes
///
/// Handles various formats:
/// - "5" → 5 seconds (new processes)
/// - "01:23" → 1 minute 23 seconds
/// - "12:34:56" → 12 hours 34 minutes 56 seconds
/// - "2-03:45:12" → 2 days 3 hours 45 minutes 12 seconds
fn parse_ps_etime(etime: &str) -> Option<std::time::Duration> {
    use std::time::Duration;

    let etime = etime.trim();

    // Handle edge case: empty or invalid input
    if etime.is_empty() || etime == "-" {
        return None;
    }

    // Handle edge case: just seconds (no colon) for newly started processes
    if !etime.contains(':') {
        return etime.parse::<u64>().ok().map(Duration::from_secs);
    }

    let parts: Vec<&str> = etime.split(':').collect();
    if parts.len() < 2 {
        return None;
    }

    let mut seconds = 0u64;

    // Handle minutes and seconds (always present in MM:SS format)
    let secs: u64 = parts.last()?.parse().ok()?;
    let mins: u64 = parts[parts.len() - 2].parse().ok()?;
    seconds += secs + (mins * 60);

    // Handle hours and days if present
    if parts.len() >= 3 {
        let hour_part = parts[parts.len() - 3];
        if let Some(dash_idx) = hour_part.find('-') {
            // Format: dd-hh:mm:ss
            let days: u64 = hour_part[..dash_idx].parse().ok()?;
            let hours: u64 = hour_part[dash_idx + 1..].parse().ok()?;
            seconds += (days * 86400) + (hours * 3600);
        } else {
            // Format: hh:mm:ss
            let hours: u64 = hour_part.parse().ok()?;
            seconds += hours * 3600;
        }
    }

    // Handle case where we have more than 3 parts (e.g., dd:hh:mm:ss which some ps might return)
    if parts.len() == 4 && !parts[0].contains('-') {
        let days: u64 = parts[0].parse().ok()?;
        seconds += days * 86400;
    }

    Some(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wireguard_session_names_the_servers_its_peers_use() {
        let peer = |endpoint: Option<&str>| crate::tunnel::TunnelPeerStatus {
            public_key: String::new(),
            endpoint: endpoint.map(str::to_owned),
            allowed_routes: Vec::new(),
            latest_handshake: None,
            evidence_observed_at: SystemTime::UNIX_EPOCH,
            evidence_generation: 0,
            persistent_keepalive: None,
            bytes_rx: 0,
            bytes_tx: 0,
        };
        let session = ActiveSession {
            wireguard_peers: vec![
                peer(Some("198.51.100.7:51820")),
                peer(None),
                peer(Some("[2001:db8::7]:51820")),
            ],
            ..ActiveSession::default()
        };
        assert_eq!(
            session.peer_servers().collect::<Vec<_>>(),
            [
                std::net::IpAddr::from([198, 51, 100, 7]),
                "2001:db8::7".parse().unwrap()
            ]
        );
    }

    /// Every scan of every up `OpenVPN` tunnel used to ask `wg` about each
    /// tun device on the host; a known device needs no `wg` call at all.
    #[test]
    fn a_known_openvpn_device_asks_wireguard_nothing() {
        let device = |name: &str| (name.to_string(), "1500".to_string(), "10.8.0.2".to_string());
        let devices = [device("utun4"), device("utun5"), device("utun6")];
        let runner = crate::process::MockRunner::new();
        runner.expect(
            crate::process::mock::SpecMatcher::ExactProgram("wg".into()),
            crate::process::mock::ScriptedOutcome::Failure("No such device".into()),
        );

        crate::process::with_runner(&runner, || {
            let known = tun_device(&devices, "utun6");
            assert_eq!(known.map(|found| found.0.as_str()), Some("utun6"));
            assert!(runner.invocations().is_empty());
            let guessed = tun_device(&devices, "");
            assert_eq!(guessed.map(|found| found.0.as_str()), Some("utun4"));
        });
        assert_eq!(runner.invocations().len(), 1);
    }

    /// An OpenVPN-only host has no `wg`; its live tun is not `WireGuard`.
    #[test]
    fn a_tun_device_is_still_guessed_without_wg_installed() {
        let Some(live) = crate::platform::available_network_interfaces()
            .into_iter()
            .find(|name| crate::platform::interface_exists(name))
        else {
            return;
        };
        let devices = [(live, "1500".to_string(), "10.8.0.2".to_string())];
        let runner = crate::process::MockRunner::new();
        runner.expect(
            crate::process::mock::SpecMatcher::ExactProgram("wg".into()),
            crate::process::mock::ScriptedOutcome::ProgramNotFound,
        );

        let guessed = crate::process::with_runner(&runner, || tun_device(&devices, ""));
        assert_eq!(guessed, devices.first());
    }

    /// Without root a running mesh network cannot be seen, so a scan that
    /// includes one is incomplete: unknown, never "disconnected".
    #[test]
    fn a_mesh_network_is_unknown_without_root() {
        if crate::platform::is_root() {
            return;
        }
        let profile = VpnProfile {
            id: crate::profile::ProfileId::new("e".repeat(64)),
            name: "office".into(),
            protocol: ProtocolKind::Mesh(crate::mesh::MeshDriver::NetBird),
            location: String::new(),
            config_path: PathBuf::from("/nonexistent/office.netbird"),
            last_used: None,
            group: None,
        };
        let (sessions, complete) = scan_active_profiles(&[profile]);
        assert!(sessions.is_empty());
        assert!(!complete);
        assert!(scan_active_profiles(&[]).1);
    }

    use std::time::Duration;

    #[test]
    fn test_parse_ps_etime_minutes_seconds() {
        assert_eq!(parse_ps_etime("01:23"), Some(Duration::from_secs(83)));
        assert_eq!(parse_ps_etime("00:05"), Some(Duration::from_secs(5)));
        assert_eq!(parse_ps_etime("59:59"), Some(Duration::from_secs(3599)));
    }

    #[test]
    fn test_parse_ps_etime_hours_minutes_seconds() {
        assert_eq!(parse_ps_etime("1:02:03"), Some(Duration::from_secs(3723)));
        assert_eq!(parse_ps_etime("12:34:56"), Some(Duration::from_secs(45296)));
    }

    #[test]
    fn test_parse_ps_etime_days_hours_minutes_seconds() {
        // Format: dd-hh:mm:ss
        assert_eq!(
            parse_ps_etime("2-03:04:05"),
            Some(Duration::from_secs(2 * 86400 + 3 * 3600 + 4 * 60 + 5))
        );
        assert_eq!(
            parse_ps_etime("1-00:00:00"),
            Some(Duration::from_secs(86400))
        );
    }

    #[test]
    fn test_parse_ps_etime_just_seconds() {
        assert_eq!(parse_ps_etime("5"), Some(Duration::from_secs(5)));
        assert_eq!(parse_ps_etime("0"), Some(Duration::from_secs(0)));
    }

    #[test]
    fn test_parse_ps_etime_empty_and_invalid() {
        assert_eq!(parse_ps_etime(""), None);
        assert_eq!(parse_ps_etime("-"), None);
        assert_eq!(parse_ps_etime("abc"), None);
    }

    #[test]
    fn test_parse_ps_etime_whitespace() {
        assert_eq!(parse_ps_etime("  01:23  "), Some(Duration::from_secs(83)));
        assert_eq!(parse_ps_etime("  5  "), Some(Duration::from_secs(5)));
    }

    /// `ScannerResult::default()` must produce a sentinel "nothing
    /// observed yet" value — empty session list AND `None` route
    /// interface. The engine snapshot's `feed_default_route_interface(None)`
    /// is a legitimate "kernel reports no default route" signal, so
    /// we need a way to distinguish "scanner ran and saw nothing"
    /// from the initial pre-scan state. Default supplies the latter.
    #[test]
    fn scanner_result_default_is_empty() {
        let result = ScannerResult::default();
        assert!(
            result.sessions.is_empty(),
            "default ScannerResult must have no sessions"
        );
        assert!(
            matches!(
                result.default_route,
                crate::platform::DefaultRouteObservation::ProbeFailed
            ),
            "default ScannerResult must have no route interface"
        );
    }

    #[test]
    fn openvpn_processes_carry_start_time_and_args_from_one_listing() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let listing = "  PID     ELAPSED COMMAND
    1  2-03:04:05 /sbin/launchd
  812       01:23 openvpn --config '/p/my  corp.ovpn' --remote vpn.example 443
  900       00:05 openvpn --version
  901 bogus
";
        assert_eq!(
            parse_openvpn_processes(listing, now),
            vec![OpenVpnProcess {
                config: PathBuf::from("/p/my  corp.ovpn"),
                pid: 812,
                started_at: Some(now - Duration::from_secs(83)),
                command: "openvpn --config '/p/my  corp.ovpn' --remote vpn.example 443".into(),
            }]
        );
    }

    #[test]
    fn managed_openvpn_config_matches_only_its_exact_stable_profile_id() {
        use crate::profile::ProfileId;

        let id = "a".repeat(ProfileId::HEX_LEN);
        let source = "/profiles/corp.ovpn";
        let managed = PathBuf::from(format!(
            "/profiles/.vortix-{id}-0000000000000007-bbbbbbbbbbbbbbbb.ovpn"
        ));
        assert!(openvpn_config_matches_profile(&managed, source, &id));

        let other = format!("{}b", "a".repeat(ProfileId::HEX_LEN - 1));
        let foreign = PathBuf::from(format!(
            "/profiles/.vortix-{other}-0000000000000007-bbbbbbbbbbbbbbbb.ovpn"
        ));
        assert!(!openvpn_config_matches_profile(&foreign, source, &id));

        assert!(!openvpn_config_matches_profile(
            Path::new("/profiles/corp.ovpn.backup"),
            source,
            &id,
        ));
    }
}
