//! The connection engine: one owner thread, one tunnel list, one planner.
//!
//! Callers send [`Command`]s and read [`Snapshot`]s. The engine thread owns
//! the tunnel list ([`state`]), starts and stops protocol processes
//! ([`tunnels`]), and after every change moves the host to
//! [`plan::plan`]'s answer through [`net`].

pub mod apps;
pub mod dns;
mod engine;
pub mod killswitch;
pub mod net;
pub mod plan;
pub mod scanner;
pub mod specs;
pub mod state;
pub mod tunnels;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::cidr::Cidr;
use crate::config::openvpn_credentials::{
    CredentialClearOutcome, FsOpenVpnCredentialStore, RememberedOpenVpnCredentials,
};
use crate::config::profiles::VpnProfile;
use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
use crate::profile::ProfileId;
use crate::tunnel::DetailedConnectionInfo;

pub use state::{classify_route_conflict, Conflict, Phase};

#[derive(Debug, Clone)]
pub enum Command {
    /// Bring a profile up next to whatever is running.
    Connect(ProfileId),
    /// Bring a profile up, then stop the tunnels it conflicts with.
    Switch(ProfileId),
    Disconnect(ProfileId),
    DisconnectAll,
    Reconnect(ProfileId),
    SetKillSwitch(KillSwitchMode),
    /// The profile catalog changed on disk.
    Profiles(Vec<VpnProfile>),
}

/// Answer to a credential prompt.
#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub otp: Option<String>,
    pub remember: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub id: u64,
    pub profile_id: ProfileId,
    pub name: String,
    /// The server's one-time-code challenge text, when it asks for one.
    pub otp_label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Success,
    Warning,
    Error,
}

/// Something the user should hear about. Clients show each once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub seq: u64,
    pub level: Level,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Pending,
    Done,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TunnelView {
    pub profile_id: ProfileId,
    pub name: String,
    pub protocol: crate::profile::ProtocolKind,
    pub phase: Phase,
    pub interface: Option<String>,
    pub since: SystemTime,
    pub routes: Vec<Cidr>,
    pub dns: Vec<IpAddr>,
    /// A `WireGuard` profile that sets its own `FwMark`.
    pub fwmark: bool,
    pub details: DetailedConnectionInfo,
    pub health: crate::tunnel::ConnectionHealth,
}

impl TunnelView {
    #[must_use]
    pub fn is_full(&self) -> bool {
        crate::cidr::is_full(&self.routes)
    }
}

/// Whether system DNS is going through the primary tunnel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DnsSecurityStatus {
    /// No tunnel owns the default route.
    #[default]
    NotActive,
    /// The primary tunnel asked for no resolvers.
    NotRequested,
    /// Resolvers are intended but could not be applied.
    Unverified,
    Protected,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsView {
    pub intended_servers: Vec<IpAddr>,
    pub status: DnsSecurityStatus,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    pub version: u64,
    pub tunnels: Vec<TunnelView>,
    /// The tunnel internet traffic goes through: the default route's owner,
    /// or a mesh network using an exit node.
    pub primary: Option<ProfileId>,
    pub kill_switch: KillSwitchMode,
    pub kill_switch_state: KillSwitchState,
    pub dns: DnsView,
    pub default_route: Option<String>,
    /// `default_route` is unknown only because the tunnel it went through was
    /// stopped; the route underneath has not been read yet.
    pub default_route_stale: bool,
    pub prompts: Vec<Prompt>,
    pub outcomes: BTreeMap<u64, Outcome>,
    pub notices: Vec<Notice>,
    /// Routes every known profile claims, for conflict previews.
    pub routes: BTreeMap<ProfileId, Vec<Cidr>>,
    /// Profiles running outside Vortix's control.
    pub external: Vec<String>,
    pub last_connected: BTreeMap<ProfileId, SystemTime>,
    /// Why the host network does not match the plan, while it does not.
    pub net_error: Option<String>,
    /// Unexpected drops since the engine started.
    pub drops: u32,
    /// What a connect in progress waits for the user to do, such as logging in.
    pub actions: BTreeMap<ProfileId, String>,
}

impl Snapshot {
    #[must_use]
    pub fn tunnel(&self, profile_id: &ProfileId) -> Option<&TunnelView> {
        self.tunnels
            .iter()
            .find(|tunnel| &tunnel.profile_id == profile_id)
    }

    /// Running tunnels that cannot coexist with `profile_id`.
    #[must_use]
    pub fn conflicts(&self, profile_id: &ProfileId) -> Vec<Conflict> {
        let requested = self.routes.get(profile_id).cloned().unwrap_or_default();
        self.tunnels
            .iter()
            .filter(|tunnel| &tunnel.profile_id != profile_id && tunnel.phase != Phase::Stopping)
            .filter_map(|tunnel| {
                classify_route_conflict(&requested, &tunnel.routes, &tunnel.profile_id)
            })
            .collect()
    }
}

/// Engine configuration read once at start.
#[derive(Debug, Clone)]
pub struct Config {
    pub config_dir: PathBuf,
    pub tunnels: tunnels::Settings,
    pub openvpn_timeout: Duration,
    pub mesh_timeout: Duration,
    pub wireguard_timeout: Duration,
    pub auto_reconnect: bool,
    pub reconnect_delay: Duration,
    pub max_retries: u32,
    pub retry_base: Duration,
    pub retry_max: Duration,
    pub wireguard_stale_after: Duration,
}

impl Config {
    #[must_use]
    pub fn from_app(config: &crate::config::AppConfig, config_dir: &Path) -> Self {
        use crate::profile::ProtocolKind;
        Self {
            config_dir: config_dir.to_path_buf(),
            tunnels: tunnels::Settings {
                config_dir: config_dir.to_path_buf(),
                openvpn_verbosity: config.openvpn_verbosity.clone(),
                connect_timeout_secs: config.connect_timeout,
                wireguard_handshake_timeout_secs: config.wireguard_handshake_timeout_secs,
                wireguard_health_targets: config.ping_targets.clone(),
            },
            openvpn_timeout: Duration::from_secs(
                config.connect_operation_timeout_secs(ProtocolKind::OpenVpn),
            ),
            mesh_timeout: Duration::from_secs(config.connect_operation_timeout_secs(
                ProtocolKind::Mesh(crate::mesh::MeshDriver::NetBird),
            )),
            wireguard_stale_after: Duration::from_secs(config.wireguard_handshake_stale_secs),
            wireguard_timeout: Duration::from_secs(
                config.connect_operation_timeout_secs(ProtocolKind::WireGuard),
            ),
            auto_reconnect: config.auto_reconnect,
            reconnect_delay: Duration::from_secs(config.auto_reconnect_delay_secs),
            max_retries: config.connect_max_retries,
            retry_base: Duration::from_secs(config.connect_retry_base_delay_secs.max(1)),
            retry_max: Duration::from_secs(config.connect_retry_max_delay_secs.max(1)),
        }
    }

    #[must_use]
    pub const fn connect_timeout(&self, protocol: crate::profile::ProtocolKind) -> Duration {
        match protocol {
            crate::profile::ProtocolKind::OpenVpn => self.openvpn_timeout,
            crate::profile::ProtocolKind::Mesh(_) => self.mesh_timeout,
            crate::profile::ProtocolKind::WireGuard => self.wireguard_timeout,
        }
    }
}

enum Msg {
    Command(u64, Command),
    Answer(u64, Option<Credentials>),
    Event(Box<engine::Event>),
    /// Cancel starts in progress and finish every start and stop, then reply.
    Settle(mpsc::Sender<()>),
    Shutdown,
}

/// The engine's latest snapshot, and whom to wake when it changes.
#[derive(Default)]
pub(crate) struct Shared {
    snapshot: Mutex<Arc<Snapshot>>,
    wake: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl Shared {
    pub(crate) fn publish(&self, snapshot: Snapshot) {
        *self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(snapshot);
        if let Some(wake) = self.wake.get() {
            wake();
        }
    }
}

/// Handle to the engine thread.
pub struct Control {
    tx: mpsc::Sender<Msg>,
    snapshot: Arc<Shared>,
    seen: std::cell::Cell<u64>,
    next_ticket: std::sync::atomic::AtomicU64,
    credentials: Arc<Mutex<FsOpenVpnCredentialStore>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Control {
    /// Adopt running tunnels, apply the plan once, and start the engine.
    pub fn start(
        config: &crate::config::AppConfig,
        config_dir: &Path,
        profiles: Vec<VpnProfile>,
    ) -> Result<Self, String> {
        // Dying mid-connect left a tunnel up that nothing owned; a signal now
        // lets the caller roll back or finish first.
        crate::process::handle_termination(&[libc::SIGINT, libc::SIGTERM, libc::SIGHUP]);
        let (uid, gid) = crate::config::config_owner(config_dir)?;
        let credentials = Arc::new(Mutex::new(FsOpenVpnCredentialStore::for_standard_owner(
            config_dir, uid, gid,
        )));
        let (tx, rx) = mpsc::channel();
        let snapshot = Arc::new(Shared::default());
        let engine = engine::Engine::start(
            Config::from_app(config, config_dir),
            uid,
            profiles,
            Arc::clone(&credentials),
            tx.clone(),
            Arc::clone(&snapshot),
        )?;
        let thread = std::thread::Builder::new()
            .name("vortix-engine".into())
            .spawn(move || engine.run(&rx))
            .map_err(|error| error.to_string())?;
        Ok(Self {
            tx,
            snapshot,
            seen: std::cell::Cell::new(0),
            next_ticket: std::sync::atomic::AtomicU64::new(1),
            credentials,
            thread: Some(thread),
        })
    }

    /// Queue a command. The returned ticket appears in [`Snapshot::outcomes`].
    pub fn send(&self, command: Command) -> u64 {
        let ticket = self
            .next_ticket
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = self.tx.send(Msg::Command(ticket, command));
        ticket
    }

    pub fn answer(&self, prompt: u64, credentials: Option<Credentials>) {
        let _ = self.tx.send(Msg::Answer(prompt, credentials));
    }

    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(
            &self
                .snapshot
                .snapshot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Call `wake` after every change the engine publishes, so a UI waiting
    /// for input redraws at once instead of on its next tick.
    pub fn on_change(&self, wake: impl Fn() + Send + Sync + 'static) {
        let _ = self.snapshot.wake.set(Box::new(wake));
    }

    /// The latest snapshot, if it changed since the last call.
    #[must_use]
    pub fn changed(&self) -> Option<Arc<Snapshot>> {
        let snapshot = self.snapshot();
        (snapshot.version != self.seen.replace(snapshot.version)).then_some(snapshot)
    }

    /// Block until `ticket` settles, answering prompts with `prompt` and
    /// passing each new thing the user must do to `act`. With `wait_for_user`,
    /// the timeout does not run out while the user is doing it.
    pub fn wait(
        &self,
        ticket: u64,
        timeout: Duration,
        mut prompt: impl FnMut(&Prompt) -> Option<Credentials>,
        mut act: impl FnMut(&str),
        wait_for_user: bool,
    ) -> Result<(), String> {
        let mut deadline = Instant::now() + timeout;
        let mut answered = std::collections::BTreeSet::new();
        let mut shown = std::collections::BTreeSet::new();
        loop {
            let snapshot = self.snapshot();
            for action in snapshot.actions.values() {
                if shown.insert(action.clone()) {
                    act(action);
                }
            }
            // The user is doing what the connect waits for; the transport
            // bounds that wait itself.
            if wait_for_user && !snapshot.actions.is_empty() {
                deadline = deadline.max(Instant::now() + Duration::from_secs(1));
            }
            for pending in &snapshot.prompts {
                if answered.insert(pending.id) {
                    self.answer(pending.id, prompt(pending));
                }
            }
            match snapshot.outcomes.get(&ticket) {
                Some(Outcome::Done) => return Ok(()),
                Some(Outcome::Failed(reason)) => return Err(reason.clone()),
                _ => {}
            }
            let interrupted = crate::process::termination_requested();
            if interrupted || Instant::now() >= deadline {
                // Rolling back can clear the error that made the connect fail.
                let net_error = snapshot.net_error.clone();
                // Exiting mid-start left half a tunnel on the host.
                let (done, settled) = mpsc::channel();
                if self.tx.send(Msg::Settle(done)).is_ok() {
                    let _ = settled.recv();
                }
                let snapshot = self.snapshot();
                if snapshot.outcomes.get(&ticket) == Some(&Outcome::Done) {
                    return Ok(());
                }
                if interrupted {
                    return Err("interrupted".into());
                }
                return Err(net_error.as_ref().map_or_else(
                    || "timed out waiting for the VPN".into(),
                    |error| format!("network settings not applied: {error}"),
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn load_credentials(
        &self,
        profile_id: &ProfileId,
        name: &str,
    ) -> Result<Option<RememberedOpenVpnCredentials>, String> {
        self.store()?
            .load(profile_id, name)
            .map_err(|error| error.to_string())
    }

    pub fn remember_credentials(
        &self,
        profile_id: &ProfileId,
        username: &str,
        password: &str,
    ) -> Result<(), String> {
        let credentials = RememberedOpenVpnCredentials::new(username, password)
            .map_err(|error| error.to_string())?;
        self.store()?
            .replace(profile_id, &credentials)
            .map_err(|error| error.to_string())
    }

    pub fn clear_credentials(
        &self,
        profile_id: &ProfileId,
        name: &str,
    ) -> Result<CredentialClearOutcome, String> {
        self.store()?
            .clear(profile_id, name)
            .map_err(|error| error.to_string())
    }

    fn store(&self) -> Result<std::sync::MutexGuard<'_, FsOpenVpnCredentialStore>, String> {
        self.credentials
            .lock()
            .map_err(|_| "credential store is unavailable".to_string())
    }
}

impl Drop for Control {
    /// Stop the engine after starts roll back and stops finish; up tunnels stay.
    fn drop(&mut self) {
        let _ = self.tx.send(Msg::Shutdown);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The TUI waits for input between one-second ticks; without a wake-up a
    /// short Connecting or Disconnecting phase was never drawn.
    #[test]
    fn publishing_a_snapshot_wakes_the_listener() {
        let shared = Shared::default();
        let (tx, rx) = mpsc::channel();
        let _ = shared.wake.set(Box::new(move || tx.send(()).unwrap()));
        shared.publish(Snapshot::default());
        assert!(rx.try_recv().is_ok());
    }

    /// An `OpenVPN` profile's file often has no default route: its server
    /// pushes one. The conflict check must use the running tunnel's live
    /// routes, or a second full tunnel slips past it.
    #[test]
    fn a_pushed_default_route_conflicts_with_another_full_tunnel() {
        let running = ProfileId::new("ovpn-full");
        let wanted = ProfileId::new("wg-full");
        let default = || vec!["0.0.0.0/0".parse().unwrap()];
        let mut view = crate::app::connection::test_view("ovpn-full", Phase::Up);
        view.routes = default();
        let mut snapshot = Snapshot::default();
        snapshot.tunnels.push(view);
        snapshot.routes.insert(running.clone(), Vec::new());
        snapshot.routes.insert(wanted.clone(), default());
        assert!(matches!(
            snapshot.conflicts(&wanted).as_slice(),
            [conflict] if conflict.is_takeover() && conflict.with == running
        ));
    }
}
