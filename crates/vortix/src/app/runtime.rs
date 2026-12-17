//! The TUI's telemetry, profile list and worker channels.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::App;
use crate::app::state::ProfileSortOrder;
use crate::config::profiles::VpnProfile;
use crate::config::AppConfig;
use crate::constants;
use crate::message::Message;
use crate::profile::ProtocolKind;
use crate::telemetry::{self, TelemetryUpdate};

/// Telemetry, profiles and worker channels behind the TUI.
#[allow(clippy::struct_excessive_bools)]
pub struct VpnRuntime {
    // === VPN State ===
    pub profiles: Vec<VpnProfile>,

    // === Network Telemetry ===
    pub down_history: VecDeque<f64>,
    pub up_history: VecDeque<f64>,
    pub current_down: u64,
    pub current_up: u64,
    pub latency_ms: u64,
    pub packet_loss: f32,
    pub jitter_ms: u64,
    pub location: String,
    pub isp: String,
    pub dns_server: String,

    // === System Info ===
    pub public_ip: String,
    pub real_ip: Option<String>,
    pub public_ipv6: Option<String>,
    pub real_ipv6: Option<String>,
    /// True while `real_ip` is only the address the cache remembers, with no
    /// unprotected observation in this session to confirm it. The Security
    /// Guard must not present such a value as a current fact.
    pub real_ip_from_cache: bool,
    /// Same, for `real_ipv6`.
    pub real_ipv6_from_cache: bool,
    /// The last IPv6 lookup on the current routes reached the network outside
    /// the tunnels and found no IPv6.
    pub no_ipv6_last_check: bool,
    pub last_ipv6_check: Option<Instant>,
    /// When the public-address probe last landed — the observation behind
    /// `public_ip`, `isp` and `location`.
    pub last_egress_check: Option<Instant>,
    /// When the resolver read last landed — the observation behind
    /// `dns_server`.
    pub last_dns_check: Option<Instant>,
    /// Most recent of any telemetry observation. Useful as "something is
    /// alive"; never as the age of a particular field, because each field is
    /// refreshed by its own probe on its own schedule.
    pub last_security_check: Option<Instant>,
    pub ip_unchanged_warned: bool,

    /// Every connection with a remote, from the last app check, and those
    /// that closed in the last minute.
    pub apps: Vec<crate::platform::SocketSnapshot>,
    /// Connections that closed, with when they were seen; kept for a minute.
    pub(crate) apps_closed: Vec<(Instant, crate::platform::SocketSnapshot)>,
    /// Packets the kill switch stopped per program, while it blocks (Linux).
    pub apps_stopped: Vec<(String, u64)>,
    /// Why the last app check could not read the connections.
    pub apps_error: Option<String>,
    pub apps_checking: bool,
    pub last_apps_check: Option<Instant>,
    /// A full check landed since the last tunnel or kill switch change. The first check after
    /// one sets aside the connects made before it, so it sees only what is open right then.
    pub apps_known: bool,
    /// `(app, interface)` of the leaks already in the Event Log.
    pub(crate) leaks_logged: std::collections::HashSet<(String, String)>,

    /// True once the scanner has completed at least one
    /// `Message::SyncSystemState` tick. Until then we don't know
    /// whether the kernel has any active VPN interfaces, so the
    /// real-IP cache gate must withhold trust on the first
    /// telemetry sample. Without this flag, vortix opened while a
    /// VPN is already up races: telemetry returns the VPN's exit
    /// IP, the engine snapshot is briefly empty (adoption hasn't run
    /// yet), and the wrong IP gets cached as `real_ip`.
    pub scanner_first_tick_done: bool,

    // === Configuration ===
    pub config: AppConfig,
    pub config_dir: PathBuf,
    pub is_root: bool,

    // === Connection Management ===
    pub connection_drops: u32,
    pub sort_order: ProfileSortOrder,

    // === Async Communication ===
    pub(crate) telemetry_rx: Option<mpsc::Receiver<(u64, TelemetryUpdate)>>,
    pub telemetry_nudge: Option<mpsc::Sender<u64>>,
    /// Bumped whenever the tunnel set changes; telemetry started before the
    /// bump describes an egress path that may no longer exist.
    pub telemetry_epoch: u64,
    /// Bumped by `restart_apps`; an app check from before it is dropped.
    pub apps_epoch: u64,
    pub(crate) cmd_tx: mpsc::Sender<Message>,
    pub(crate) cmd_rx: mpsc::Receiver<Message>,
    pub(crate) last_bytes_in: u64,
    pub(crate) last_bytes_out: u64,
}

/// The real addresses Vortix remembers from an earlier unprotected session.
///
/// A record older than the cache ceiling describes a network the host may
/// have left days ago. Restoring it would put a stale address in the leak
/// indicator, so an expired record is not restored at all — the field reads
/// unknown until a live observation replaces it.
fn remembered_real_addresses(config_dir: &std::path::Path) -> (Option<String>, Option<String>) {
    let max_age = Duration::from_secs(constants::REAL_IP_CACHE_MAX_AGE_SECS);
    (
        crate::telemetry::ip_cache::load_recent(config_dir, max_age).map(|cached| cached.ip),
        crate::telemetry::ip_cache::load_recent_ipv6(config_dir, max_age).map(|cached| cached.ip),
    )
}
impl VpnRuntime {
    /// Every field, with nothing detected and no background work started.
    ///
    /// The three public constructors differ by a handful of fields and what
    /// they do afterwards, so they share this and apply their own deltas. A
    /// new field is added here once instead of in three literals that have to
    /// be kept in step.
    fn blank(config: AppConfig, config_dir: PathBuf) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<Message>();
        let history_size = constants::NETWORK_HISTORY_SIZE;
        Self {
            profiles: Vec::new(),

            down_history: VecDeque::from(vec![0.0; history_size]),
            up_history: VecDeque::from(vec![0.0; history_size]),
            current_down: 0,
            current_up: 0,
            latency_ms: 0,
            packet_loss: 0.0,
            jitter_ms: 0,
            location: String::new(),
            isp: String::new(),
            dns_server: String::new(),

            public_ip: String::new(),
            real_ip: None,
            public_ipv6: None,
            real_ipv6: None,
            real_ip_from_cache: false,
            real_ipv6_from_cache: false,
            no_ipv6_last_check: false,
            last_ipv6_check: None,
            last_egress_check: None,
            last_dns_check: None,
            last_security_check: None,
            ip_unchanged_warned: false,
            apps: Vec::new(),
            apps_closed: Vec::new(),
            apps_stopped: Vec::new(),
            apps_error: None,
            apps_checking: false,
            last_apps_check: None,
            apps_known: false,
            leaks_logged: std::collections::HashSet::new(),
            scanner_first_tick_done: false,

            config,
            config_dir,
            is_root: crate::platform::is_root(),

            connection_drops: 0,
            sort_order: ProfileSortOrder::default(),

            telemetry_rx: None,
            telemetry_nudge: None,
            telemetry_epoch: 0,
            apps_epoch: 0,
            cmd_tx,
            cmd_rx,
            last_bytes_in: 0,
            last_bytes_out: 0,
        }
    }

    /// Long-lived engine for the TUI: detects telemetry and runs background workers.
    #[must_use]
    pub fn new(config: AppConfig, config_dir: PathBuf) -> Self {
        let mut engine = Self::blank(config, config_dir);
        engine.location = constants::MSG_DETECTING.to_string();
        engine.isp = constants::MSG_DETECTING.to_string();
        engine.dns_server = constants::MSG_DETECTING.to_string();
        engine.public_ip = constants::MSG_DETECTING.to_string();

        // Remembered only until reconfirmed, so launch-with-VPN-up still shows a real IP.
        let (remembered_ipv4, remembered_ipv6) = remembered_real_addresses(&engine.config_dir);
        if let Some(ip) = remembered_ipv4 {
            engine.real_ip = Some(ip);
            engine.real_ip_from_cache = true;
        }
        if let Some(ip) = remembered_ipv6 {
            engine.real_ipv6 = Some(ip);
            engine.real_ipv6_from_cache = true;
        }

        engine.profiles = crate::config::profiles::load_profiles();
        engine.start_background_workers();
        engine
    }

    /// Lightweight constructor for testing — no background threads, no disk I/O.
    #[must_use]
    pub fn new_test() -> Self {
        let mut engine = Self::blank(
            AppConfig::default(),
            std::env::temp_dir().join("vortix_test"),
        );
        engine.is_root = false;
        engine
    }

    /// Start presentation-only telemetry workers.
    pub fn start_background_workers(&mut self) {
        let telemetry_config = telemetry::TelemetryConfig::from(&self.config);
        let (telem_rx, telem_nudge) = telemetry::spawn_telemetry_worker(telemetry_config);
        self.telemetry_rx = Some(telem_rx);
        self.telemetry_nudge = Some(telem_nudge);
    }

    /// Find a profile by name, returning its index.
    #[must_use]
    pub fn find_profile(&self, name: &str) -> Option<usize> {
        self.profiles.iter().position(|p| p.name == name)
    }

    /// Sort profiles according to the current `sort_order`.
    pub fn sort_profiles(&mut self) {
        self.sort_order.sort(&mut self.profiles);
    }
}

impl crate::app::state::ProfileSortOrder {
    /// Order `profiles` in place.
    pub fn sort(self, profiles: &mut [VpnProfile]) {
        match self {
            ProfileSortOrder::NameAsc => {
                profiles.sort_by(|a, b| a.name.cmp(&b.name));
            }
            ProfileSortOrder::NameDesc => {
                profiles.sort_by(|a, b| b.name.cmp(&a.name));
            }
            ProfileSortOrder::LastUsed => {
                profiles.sort_by(|a, b| {
                    b.last_used
                        .unwrap_or(std::time::UNIX_EPOCH)
                        .cmp(&a.last_used.unwrap_or(std::time::UNIX_EPOCH))
                });
            }
            ProfileSortOrder::Protocol => {
                fn proto_rank(p: ProtocolKind) -> u8 {
                    match p {
                        ProtocolKind::WireGuard => 0,
                        ProtocolKind::OpenVpn => 1,
                        ProtocolKind::Mesh(_) => 2,
                    }
                }
                profiles.sort_by(|a, b| {
                    proto_rank(a.protocol)
                        .cmp(&proto_rank(b.protocol))
                        .then_with(|| a.name.cmp(&b.name))
                });
            }
        }
    }
}

impl App {
    /// Processes pending telemetry updates from the background worker.
    /// Called frequently to ensure logs appear immediately.
    pub(crate) fn process_telemetry(&mut self) {
        let updates: Vec<_> = if let Some(rx) = &self.runtime.telemetry_rx {
            rx.try_iter().collect()
        } else {
            return;
        };

        for (epoch, update) in updates {
            if epoch == self.runtime.telemetry_epoch {
                self.handle_message(Message::Telemetry(update));
            }
        }
    }

    /// Wake the telemetry worker so it refreshes IP/ISP/latency immediately.
    pub(crate) fn refresh_telemetry(&mut self) {
        // The route changed, so the last exit is no longer the exit: show it
        // as pending rather than as a fresh reading of the old path.
        let detecting = crate::constants::MSG_DETECTING.to_string();
        self.runtime.public_ip.clone_from(&detecting);
        self.runtime.isp.clone_from(&detecting);
        self.runtime.location = detecting;
        self.runtime.public_ipv6 = None;
        self.runtime.no_ipv6_last_check = false;
        self.runtime.last_egress_check = None;
        self.runtime.telemetry_epoch += 1;
        self.restart_apps();
        if let Some(nudge) = &self.runtime.telemetry_nudge {
            let _ = nudge.send(self.runtime.telemetry_epoch);
        }
    }

    /// Judge the apps afresh: the routes or the kill switch changed, so the last verdicts
    /// and a check still running are out of date.
    pub(crate) fn restart_apps(&mut self) {
        self.runtime.apps_epoch += 1;
        self.runtime.last_apps_check = None;
        self.runtime.apps_known = false;
        self.runtime.apps.clear();
        self.runtime.apps_closed.clear();
    }
    /// Every few seconds while a tunnel is up, read which tunnel each app's
    /// connections use, off the UI thread.
    pub(crate) fn check_apps(&mut self) {
        if !self.has_active_connection() {
            self.runtime.apps.clear();
            self.runtime.apps_closed.clear();
            self.runtime.apps_stopped.clear();
            self.runtime.apps_error = None;
            self.runtime.leaks_logged.clear();
            // No system-wide hooks without a VPN, and no counts carried into the next one.
            crate::platform::stop_probe();
            return;
        }
        let due = self
            .runtime
            .last_apps_check
            .is_none_or(|at| at.elapsed() >= constants::APPS_CHECK_EVERY);
        if self.control.is_none() || self.runtime.apps_checking || !due {
            return;
        }
        let host = crate::control::apps::Host::from_snapshot(&self.control_snapshot);
        let epoch = self.runtime.apps_epoch;
        // Connects from before a tunnel change were made under other routes.
        let after_change = self.runtime.last_apps_check.is_none();
        let tx = self.runtime.cmd_tx.clone();
        let worker = std::thread::Builder::new()
            .name("vortix-apps".into())
            .spawn(move || {
                let connects = crate::platform::recent_connects();
                let judge = |sockets: &mut Vec<crate::platform::SocketSnapshot>| {
                    crate::control::apps::classify(sockets, &host);
                    // No owner: closed (TIME_WAIT) or the kernel's own, not an app. Vortix's
                    // own lookups (the real address, before a tunnel) are not the user's apps.
                    sockets.retain(|s| {
                        s.status.is_some() && s.pid != 0 && s.pid != std::process::id()
                    });
                };
                let stopped = crate::platform::kill_switch_stops(host.blocking);
                let check = crate::platform::SocketAudit::snapshot()
                    .map(|mut open| {
                        let mut closed = if after_change {
                            Vec::new()
                        } else {
                            crate::control::apps::closed(&open, connects)
                        };
                        judge(&mut open);
                        judge(&mut closed);
                        crate::control::apps::Check {
                            open,
                            closed,
                            stopped,
                        }
                    })
                    .map_err(|e| e.to_string());
                let _ = tx.send(Message::Apps { epoch, check });
            });
        self.runtime.apps_checking = worker.is_ok();
    }

    /// An app check landed: keep it unless the tunnels changed while it ran,
    /// and log each new leak once.
    pub(crate) fn handle_apps(
        &mut self,
        epoch: u64,
        check: Result<crate::control::apps::Check, String>,
    ) {
        self.runtime.apps_checking = false;
        if epoch != self.runtime.apps_epoch {
            return;
        }
        let first = self.runtime.last_apps_check.is_none();
        self.runtime.last_apps_check = Some(Instant::now());
        let check = match check {
            Ok(check) => check,
            Err(error) => {
                self.runtime.apps_error = Some(error);
                return;
            }
        };
        let now = Instant::now();
        let kept = &mut self.runtime.apps_closed;
        // The same connection, whatever it was judged at each check.
        let same = |a: &crate::platform::SocketSnapshot, b: &crate::platform::SocketSnapshot| {
            (a.pid, &a.protocol, a.local, a.remote) == (b.pid, &b.protocol, b.local, b.remote)
        };
        // Open at the last check and gone now: the probe will not report it again.
        // Not after a tunnel change: the last check judged other routes.
        let mut closed = check.closed;
        if !first {
            for s in &self.runtime.apps {
                let listed =
                    |list: &[crate::platform::SocketSnapshot]| list.iter().any(|o| same(o, s));
                if !listed(&check.open) && !listed(&closed) && !kept.iter().any(|(_, k)| same(k, s))
                {
                    closed.push(s.clone());
                }
            }
        }
        // A flow still sending is reported again at the next check: keep it once, as of now.
        kept.retain(|(seen, socket)| {
            now.duration_since(*seen) < constants::APPS_KEEP_CLOSED
                && !closed.iter().any(|c| same(c, socket))
        });
        kept.extend(closed.into_iter().map(|socket| (now, socket)));
        let mut sockets = check.open;
        sockets.extend(kept.iter().map(|(_, socket)| socket.clone()));
        self.runtime.apps_stopped = check.stopped;
        let mut leaks = std::collections::HashSet::new();
        for s in &sockets {
            if s.status != Some(crate::platform::SocketStatus::Leak) {
                continue;
            }
            let key = (
                s.command.clone(),
                s.interface.clone().unwrap_or_else(|| "-".into()),
            );
            if !self.runtime.leaks_logged.contains(&key) && !leaks.contains(&key) {
                self.log_as(
                    crate::logger::LogLevel::Warning,
                    "NET",
                    &format!(
                        "App leak detected — {} sends outside the VPN from {}",
                        key.0, key.1
                    ),
                );
            }
            leaks.insert(key);
        }
        self.runtime.leaks_logged = leaks;
        // An empty first check is not an answer; a leak it found is.
        self.runtime.apps_known = !first || !sockets.is_empty();
        self.runtime.apps = sockets;
        self.runtime.apps_error = None;
    }

    /// Bytes moved since the last tick, from the OS's interface counters.
    pub(crate) fn poll_network_stats(&mut self) {
        let (total_in, total_out) = crate::platform::NetworkStats::get_total_bytes();
        if self.runtime.last_bytes_in > 0 {
            self.runtime.current_down = total_in.saturating_sub(self.runtime.last_bytes_in);
            self.runtime.current_up = total_out.saturating_sub(self.runtime.last_bytes_out);
        }
        self.runtime.last_bytes_in = total_in;
        self.runtime.last_bytes_out = total_out;
    }
}

#[cfg(test)]
mod remembered_address_tests {
    use super::*;
    use crate::constants::{REAL_IPV6_CACHE_FILE, REAL_IP_CACHE_FILE};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vortix-remembered-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    fn seconds_ago(seconds: u64) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs()
            - seconds
    }

    /// Startup must go through the age-checked load. Reading the raw record
    /// would put an address the host has not seen for days into the leak
    /// indicator, presented as the real address it is being compared against.
    #[test]
    fn an_expired_cache_record_is_not_remembered_at_startup() {
        let dir = scratch("expired");
        let stale = seconds_ago(constants::REAL_IP_CACHE_MAX_AGE_SECS + 60 * 60);
        std::fs::write(
            dir.join(REAL_IP_CACHE_FILE),
            format!("203.0.113.5\n{stale}\n"),
        )
        .expect("write v4 record");
        std::fs::write(
            dir.join(REAL_IPV6_CACHE_FILE),
            format!("2001:db8::1\n{stale}\n"),
        )
        .expect("write v6 record");

        assert!(
            crate::telemetry::ip_cache::load(&dir).is_some(),
            "the record is on disk; the point is that startup declines it"
        );
        assert_eq!(
            remembered_real_addresses(&dir),
            (None, None),
            "an expired record must not be restored as a remembered address"
        );
    }

    #[test]
    fn a_recent_cache_record_is_remembered_at_startup() {
        let dir = scratch("recent");
        crate::telemetry::ip_cache::save(&dir, "203.0.113.5");
        crate::telemetry::ip_cache::save_ipv6(&dir, "2001:db8::1");

        assert_eq!(
            remembered_real_addresses(&dir),
            (
                Some("203.0.113.5".to_string()),
                Some("2001:db8::1".to_string())
            )
        );
    }
}
