//! The engine thread: turns commands and protocol results into tunnel-list
//! transitions, then moves the host to the new plan.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use crate::config::openvpn_credentials::{FsOpenVpnCredentialStore, RememberedOpenVpnCredentials};
use crate::config::secret::Secret;
use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
use crate::control::scanner::{ActiveSession, ScannerResult};
use crate::control::Conflict;
use crate::hooks::{HookEvent, HookEventId, LifecycleFact};
use crate::openvpn::tunnel::OpenVpnStaticChallengeCredentials;
use crate::platform::DefaultRouteObservation;
use crate::profile::{ProfileId, ProtocolKind};
use crate::tunnel::{TunnelCancellation, TunnelExecutionContext};
use crate::wireguard::ownership::TunnelOwnershipStore;

use super::net::{HostCheck, Net};
use super::plan::{plan, NetworkPlan};
use super::specs::{self, Entry};
use super::state::{Phase, Refusal, State};
use super::tunnels::{self, Live, StartError};
use super::{
    Command, Config, Credentials, Level, Msg, Notice, Outcome, Prompt, Snapshot, TunnelView,
};

const SCAN_EVERY: Duration = Duration::from_secs(1);
const APPLY_RETRY: Duration = Duration::from_secs(2);
/// How often a scan also reads back the firewall and DNS Vortix applied.
const HOST_CHECK_EVERY: Duration = Duration::from_secs(10);
const KEPT_NOTICES: usize = 64;
const KEPT_OUTCOMES: usize = 256;

pub(super) enum Event {
    Started {
        profile_id: ProfileId,
        result: Result<Live, StartError>,
        remember: Option<(String, String)>,
        used_saved: bool,
    },
    Stopped {
        profile_id: ProfileId,
        result: Result<(), (Live, String)>,
    },
    Scanned {
        result: ScannerResult,
        started: Instant,
        /// The plan read back with this scan, and what no longer matches it.
        checked: Option<(NetworkPlan, Option<String>)>,
    },
    /// A dropped tunnel's teardown finished.
    Drained {
        profile_id: ProfileId,
        result: Result<(), (Live, String)>,
    },
    /// A connect in progress needs the user, e.g. to log in.
    Progress { profile_id: ProfileId, text: String },
}

enum Wait {
    Up(ProfileId),
    Gone(BTreeSet<ProfileId>),
    Net,
}

/// Credentials a start attempt needs before it can run.
enum Need {
    Ready {
        credentials: Option<OpenVpnStaticChallengeCredentials>,
        used_saved: bool,
    },
    Prompt(Option<String>),
}

pub(super) struct Engine {
    config: Config,
    state: State,
    entries: BTreeMap<ProfileId, Entry>,
    live: BTreeMap<ProfileId, Live>,
    up_at: BTreeMap<ProfileId, Instant>,
    /// Profile names by when they last stopped; a scan begun earlier may still see them.
    stopped_at: BTreeMap<String, Instant>,
    /// The last route read went through a tunnel since stopped; not read again yet.
    route_stale: bool,
    cancel: BTreeMap<ProfileId, TunnelCancellation>,
    errors: BTreeMap<ProfileId, String>,
    actions: BTreeMap<ProfileId, String>,
    prompts: BTreeMap<u64, Prompt>,
    waits: BTreeMap<u64, Wait>,
    /// Switches waiting for the tunnels they share split routes with to stop.
    after_stop: BTreeMap<ProfileId, (u64, BTreeSet<ProfileId>)>,
    outcomes: BTreeMap<u64, Outcome>,
    notices: VecDeque<Notice>,
    seq: u64,
    /// Start time; prefixes hook event ids so they differ between runs.
    started_ms: u64,
    drops: u32,
    net: Net,
    applied: Option<NetworkPlan>,
    apply_error: Option<String>,
    applied_at: Instant,
    ownership: Arc<TunnelOwnershipStore>,
    credentials: Arc<Mutex<FsOpenVpnCredentialStore>>,
    tx: mpsc::Sender<Msg>,
    shared: Arc<super::Shared>,
    published: Snapshot,
    scan: Option<ScannerResult>,
    scanning: bool,
    next_scan: Instant,
    host_checked_at: Instant,
    /// A drift was announced; quiet until a read-back matches again.
    host_drifted: bool,
    external: Vec<String>,
    last_connected: BTreeMap<ProfileId, SystemTime>,
    last_generation: u64,
    hooks: Option<Hooks>,
    /// Per up `WireGuard` tunnel: its health, peer activity and receipt as last read or written.
    health: BTreeMap<
        ProfileId,
        (
            crate::tunnel::ConnectionHealth,
            crate::wireguard::receipt::PeerActivity,
            Option<crate::wireguard::receipt::ManagedWireGuardReceipt>,
        ),
    >,
}

/// A session whose networks could not be read keeps the last list read, so
/// one failed read does not drop its exit node; a list read empty is kept empty.
fn keep_unread_networks(previous: &[ActiveSession], sessions: &mut [ActiveSession]) {
    for current in sessions
        .iter_mut()
        .filter(|current| current.networks_unread)
    {
        if let Some(before) = session(previous, &current.name) {
            current.details.networks = before.details.networks.clone();
        }
    }
}

/// The tunnel internet traffic leaves through: the one owning the default
/// route, else a mesh network whose own daemon routes it through a selected
/// exit node (Vortix shows that, but leaves its routes to the daemon).
fn carries_internet(planned: Option<&ProfileId>, tunnels: &[TunnelView]) -> Option<ProfileId> {
    planned.cloned().or_else(|| {
        tunnels
            .iter()
            .find(|tunnel| {
                tunnel.phase == Phase::Up
                    && tunnel
                        .details
                        .networks
                        .iter()
                        .any(|network| network.selected && network.is_exit_node())
            })
            .map(|tunnel| tunnel.profile_id.clone())
    })
}
impl Engine {
    pub(super) fn start(
        config: Config,
        uid: u32,
        profiles: Vec<crate::config::profiles::VpnProfile>,
        credentials: Arc<Mutex<FsOpenVpnCredentialStore>>,
        tx: mpsc::Sender<Msg>,
        shared: Arc<super::Shared>,
    ) -> Result<Self, String> {
        let last_connected = profiles
            .iter()
            .filter_map(|profile| Some((profile.id.clone(), profile.last_used?)))
            .collect();
        let entries = specs::load(&config.config_dir, profiles);
        let ownership =
            Arc::new(TunnelOwnershipStore::production(uid).map_err(|error| error.to_string())?);
        let persisted = crate::control::killswitch::load_state_checked().map_err(|error| {
            format!(
                "kill switch state is unreadable ({error}); run `sudo vortix release-killswitch`"
            )
        })?;
        let kill_switch = persisted
            .as_ref()
            .map_or(KillSwitchMode::Off, |state| state.mode);
        let catalog = entries
            .values()
            .map(|entry| entry.profile.clone())
            .collect::<Vec<_>>();
        let scan = crate::control::scanner::gather_system_state(&catalog);
        if !scan.tunnel_observation_complete {
            return Err("could not list running tunnels".into());
        }

        let mut engine = Self {
            net: Net::new(
                config.config_dir.clone(),
                NetworkPlan::default(),
                Arc::clone(&ownership),
            ),
            hooks: None,
            health: BTreeMap::new(),
            config,
            state: State::new(kill_switch),
            entries,
            live: BTreeMap::new(),
            up_at: BTreeMap::new(),
            stopped_at: BTreeMap::new(),
            route_stale: false,
            cancel: BTreeMap::new(),
            errors: BTreeMap::new(),
            actions: BTreeMap::new(),
            prompts: BTreeMap::new(),
            waits: BTreeMap::new(),
            after_stop: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            notices: VecDeque::new(),
            seq: 0,
            started_ms: super::dns::now_unix_ms(),
            drops: 0,
            applied: None,
            apply_error: None,
            applied_at: Instant::now(),
            ownership,
            credentials,
            tx,
            shared,
            published: Snapshot::default(),
            scan: None,
            scanning: false,
            next_scan: Instant::now() + SCAN_EVERY,
            host_checked_at: Instant::now(),
            host_drifted: false,
            external: Vec::new(),
            last_connected,
            last_generation: 0,
        };
        engine.state.held_drop = persisted.is_some_and(|state| {
            state.mode == KillSwitchMode::Auto && state.state == KillSwitchState::Blocking
        });
        match start_hooks(&engine.config.config_dir) {
            Ok(hooks) => engine.hooks = hooks,
            Err(error) => engine.notice(Level::Warning, format!("Hooks are off: {error}")),
        }
        engine.adopt(&scan.sessions);
        engine.net = Net::new(
            engine.config.config_dir.clone(),
            plan(&engine.state.plan_input()),
            Arc::clone(&engine.ownership),
        );
        engine.scan = Some(scan);
        engine.reconcile();
        engine.publish();
        Ok(engine)
    }

    pub(super) fn run(mut self, rx: &mpsc::Receiver<Msg>) {
        loop {
            let wait = self.next_wake().saturating_duration_since(Instant::now());
            let first = match rx.recv_timeout(wait) {
                Ok(message) => Some(message),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let mut shutdown = false;
            for message in first.into_iter().chain(rx.try_iter()) {
                match message {
                    Msg::Shutdown => shutdown = true,
                    Msg::Settle(done) => {
                        // A connect that came up in this same batch still counts.
                        self.reconcile();
                        self.settle();
                        self.abandon_connects();
                        shutdown |= self.finish_transitions(rx);
                        // The caller reads the outcome right after this reply.
                        self.publish();
                        let _ = done.send(());
                    }
                    message => self.handle(message),
                }
            }
            self.tick();
            self.reconcile();
            self.settle();
            self.publish();
            if shutdown {
                break;
            }
        }
        self.finish_transitions(rx);
        if let Some((runtime, hooks, _)) = self.hooks.take() {
            runtime.block_on(hooks.shutdown_bounded(Duration::from_secs(2)));
        }
    }

    /// The caller stopped waiting: a connect it never saw finish, up but
    /// without its network settings, is rolled back like one still starting.
    fn abandon_connects(&mut self) {
        let waited = self
            .waits
            .values()
            .filter_map(|wait| match wait {
                Wait::Up(profile_id) => Some(profile_id.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        for profile_id in &waited {
            self.stop(profile_id);
        }
    }

    /// Cancel starts and pending switches, and wait (bounded) for every stop.
    fn finish_transitions(&mut self, rx: &mpsc::Receiver<Msg>) -> bool {
        self.state.hold_drop();
        for target in self.after_stop.keys().cloned().collect::<Vec<_>>() {
            self.cancel_pending_switch(&target);
        }
        let deadline = Instant::now()
            + 2 * self
                .config
                .openvpn_timeout
                .max(self.config.wireguard_timeout);
        let mut shutdown = false;
        loop {
            let starting = self
                .state
                .tunnels()
                .filter(|tunnel| {
                    matches!(tunnel.phase, Phase::Starting | Phase::AwaitingCredentials)
                })
                .map(|tunnel| tunnel.spec.profile_id.clone())
                .collect::<Vec<_>>();
            for profile_id in &starting {
                self.stop(profile_id);
            }
            if !self.state.in_transition() || Instant::now() >= deadline {
                return shutdown;
            }
            let wait = self
                .next_wake()
                .min(deadline)
                .saturating_duration_since(Instant::now());
            match rx.recv_timeout(wait) {
                Ok(Msg::Shutdown) => shutdown = true,
                Ok(Msg::Settle(done)) => {
                    let _ = done.send(());
                }
                Ok(message) => self.handle(message),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return true,
            }
            self.tick();
            self.reconcile();
            self.settle();
            self.publish();
        }
    }

    fn handle(&mut self, message: Msg) {
        match message {
            Msg::Command(ticket, command) => self.command(ticket, command),
            Msg::Answer(prompt, credentials) => self.answer(prompt, credentials),
            Msg::Event(event) => match *event {
                Event::Started {
                    profile_id,
                    result,
                    remember,
                    used_saved,
                } => self.started(&profile_id, result, remember, used_saved),
                Event::Stopped { profile_id, result } => self.stopped(&profile_id, result),
                Event::Scanned {
                    result,
                    started,
                    checked,
                } => {
                    self.scanned(result, started);
                    if let Some((plan, drift)) = checked {
                        self.host_checked(&plan, drift);
                    }
                }
                Event::Drained { profile_id, result } => self.drained(&profile_id, result),
                Event::Progress { profile_id, text } => {
                    self.actions.insert(profile_id, text);
                }
            },
            Msg::Settle(_) | Msg::Shutdown => {}
        }
    }

    // ── commands ────────────────────────────────────────────────────────

    fn command(&mut self, ticket: u64, command: Command) {
        self.outcomes.insert(ticket, Outcome::Pending);
        match command {
            Command::Connect(profile_id) => self.connect(ticket, profile_id, false),
            Command::Switch(profile_id) => self.connect(ticket, profile_id, true),
            Command::Disconnect(profile_id) => {
                self.cancel_pending_switch(&profile_id);
                if self.state.get(&profile_id).is_some() {
                    self.waits
                        .insert(ticket, Wait::Gone(BTreeSet::from([profile_id.clone()])));
                    self.stop(&profile_id);
                } else {
                    self.outcomes.insert(ticket, Outcome::Done);
                }
            }
            Command::DisconnectAll => {
                self.state.held_drop = false;
                for target in self.after_stop.keys().cloned().collect::<Vec<_>>() {
                    self.cancel_pending_switch(&target);
                }
                let all = self
                    .state
                    .tunnels()
                    .map(|tunnel| tunnel.spec.profile_id.clone())
                    .collect::<BTreeSet<_>>();
                for profile_id in &all {
                    self.stop(profile_id);
                }
                self.waits.insert(ticket, Wait::Gone(all));
            }
            Command::Reconnect(profile_id) => {
                if self.state.restart(&profile_id) {
                    self.waits.insert(ticket, Wait::Up(profile_id.clone()));
                    self.hook(HookEvent::Reconnecting, &profile_id);
                    self.begin_stop(&profile_id);
                } else {
                    self.connect(ticket, profile_id, false);
                }
            }
            Command::SetKillSwitch(mode) => {
                self.state.kill_switch = mode;
                self.state.held_drop = false;
                self.applied = None;
                self.waits.insert(ticket, Wait::Net);
            }
            Command::Profiles(profiles) => {
                self.entries = specs::load(&self.config.config_dir, profiles);
                self.outcomes.insert(ticket, Outcome::Done);
            }
        }
    }

    fn connect(&mut self, ticket: u64, profile_id: ProfileId, switch: bool) {
        let Some(entry) = self.entries.get(&profile_id) else {
            self.outcomes
                .insert(ticket, Outcome::Failed("unknown profile".into()));
            return;
        };
        let spec = match &entry.spec {
            Ok(spec) => spec.clone(),
            Err(error) => {
                let text = format!("'{}' cannot be used: {error}", entry.profile.name);
                self.notice(Level::Error, text.clone());
                self.outcomes.insert(ticket, Outcome::Failed(text));
                return;
            }
        };
        // A tunnel Vortix did not start cannot be stopped or switched away
        // from; a full tunnel stacked on top of one broke the host's routing.
        let blocking = self.external.iter().find(|name| {
            **name == entry.profile.name
                || (crate::cidr::is_full(&spec.routes)
                    && self.entries.values().any(|other| {
                        other.profile.name == **name
                            && other
                                .spec
                                .as_ref()
                                .is_ok_and(|other| crate::cidr::is_full(&other.routes))
                    }))
        });
        if let Some(name) = blocking {
            let text = format!(
                "'{name}' is up but Vortix did not start it; stop it with the tool that started it, or restart the computer"
            );
            self.notice(Level::Error, text.clone());
            self.outcomes.insert(ticket, Outcome::Failed(text));
            return;
        }
        // A running tunnel knows the routes its server pushed.
        let known = self
            .state
            .get(&profile_id)
            .map_or_else(|| spec.clone(), |tunnel| tunnel.spec.clone());
        if switch && self.state.get(&profile_id).is_none() {
            let overlapping = self
                .state
                .conflicts(&known)
                .into_iter()
                .filter(|conflict| !conflict.is_takeover())
                .map(|conflict| conflict.with)
                .collect::<BTreeSet<_>>();
            // Linux refuses a second identical route, so a tunnel cannot come
            // up beside one with the same split routes: stop those first.
            if !overlapping.is_empty() {
                // Registered first: a peer with nothing running stops at once.
                self.after_stop
                    .insert(profile_id, (ticket, overlapping.clone()));
                for peer in &overlapping {
                    self.stop(peer);
                }
                return;
            }
        }
        let replaces = switch.then(|| self.state.conflicting_peers(&known));
        let need = self.need(&profile_id);
        let rank = self.next_generation();
        let replaces_again = replaces.clone().unwrap_or_default();
        match self
            .state
            .begin(spec, rank, replaces, matches!(need, Need::Prompt(_)))
        {
            Ok(()) => {}
            Err(Refusal::Active) => {
                // Switching to a tunnel that is already up stops what it conflicts with.
                for peer in replaces_again {
                    self.stop(&peer);
                }
                self.outcomes.insert(ticket, Outcome::Done);
                return;
            }
            Err(Refusal::Busy) => {
                self.outcomes.insert(
                    ticket,
                    Outcome::Failed("still disconnecting; try again in a moment".into()),
                );
                return;
            }
        }
        self.errors.remove(&profile_id);
        self.waits.insert(ticket, Wait::Up(profile_id.clone()));
        self.hook(HookEvent::ConnectStarted, &profile_id);
        match need {
            Need::Ready {
                credentials,
                used_saved,
            } => self.spawn_start(&profile_id, credentials, None, used_saved),
            Need::Prompt(otp_label) => {
                self.seq += 1;
                let name = self.name(&profile_id);
                self.prompts.insert(
                    self.seq,
                    Prompt {
                        id: self.seq,
                        profile_id,
                        name,
                        otp_label,
                    },
                );
            }
        }
    }

    fn answer(&mut self, prompt: u64, credentials: Option<Credentials>) {
        let Some(prompt) = self.prompts.remove(&prompt) else {
            return;
        };
        let profile_id = prompt.profile_id;
        match credentials {
            Some(credentials) if self.state.credentials_given(&profile_id) => {
                let remember = credentials
                    .remember
                    .then(|| (credentials.username.clone(), credentials.password.clone()));
                let secret = Secret::new(credentials.otp.unwrap_or_default().into_bytes());
                self.spawn_start(
                    &profile_id,
                    Some(OpenVpnStaticChallengeCredentials::new(
                        credentials.username,
                        credentials.password,
                        secret,
                    )),
                    remember,
                    false,
                );
            }
            _ => {
                self.errors.insert(profile_id.clone(), "cancelled".into());
                self.stop(&profile_id);
            }
        }
    }

    // ── protocol results ────────────────────────────────────────────────

    fn started(
        &mut self,
        profile_id: &ProfileId,
        result: Result<Live, StartError>,
        remember: Option<(String, String)>,
        used_saved: bool,
    ) {
        self.cancel.remove(profile_id);
        self.actions.remove(profile_id);
        let phase = self.state.get(profile_id).map(|tunnel| tunnel.phase);
        let name = self.name(profile_id);
        match result {
            Ok(live) if phase == Some(Phase::Starting) => {
                let replaced = self.state.came_up(
                    profile_id,
                    live.handle.interface_name.clone(),
                    live.pushed_routes(),
                    live.pushed_servers(),
                    live.dns(),
                );
                self.live.insert(profile_id.clone(), live);
                self.up_at.insert(profile_id.clone(), Instant::now());
                self.last_connected
                    .insert(profile_id.clone(), SystemTime::now());
                let store = crate::config::profile_store::FsProfileStore::new(
                    self.config
                        .config_dir
                        .join(crate::constants::PROFILES_DIR_NAME),
                );
                if let Err(error) = store.touch(profile_id) {
                    tracing::warn!(%error, "could not record last-used time");
                }
                // Move the shared routes and DNS to this tunnel before the old
                // one's teardown runs: `wg-quick down` on macOS deletes routes
                // by destination, so a retarget racing it left no VPN route.
                if !replaced.is_empty() {
                    self.reconcile();
                }
                for peer in replaced {
                    self.hook(HookEvent::DisconnectStarted, &peer);
                    self.begin_stop(&peer);
                }
                if let Some((username, password)) = remember {
                    self.remember_credentials(profile_id, &username, &password);
                }
                self.notice(Level::Success, format!("Connected '{name}'"));
                self.warn_late_takeover(profile_id);
                self.hook(HookEvent::Connected, profile_id);
            }
            Ok(live) => self.spawn_stop(profile_id, live),
            Err(error) => {
                if matches!(error, StartError::AuthFailed(_)) && used_saved {
                    let cleared = self
                        .credentials
                        .lock()
                        .map_err(|_| "credential store is unavailable".to_owned())
                        .and_then(|store| {
                            store
                                .clear(profile_id, &name)
                                .map(drop)
                                .map_err(|error| error.to_string())
                        });
                    let text = match cleared {
                        Ok(()) => format!("Saved credentials for '{name}' were rejected and removed"),
                        Err(error) => format!(
                            "Saved credentials for '{name}' were rejected but could not be removed: {error}"
                        ),
                    };
                    self.notice(Level::Warning, text);
                }
                if phase == Some(Phase::Stopping) {
                    self.finish_stop(profile_id);
                    return;
                }
                let attempt = self
                    .state
                    .get(profile_id)
                    .and_then(|tunnel| tunnel.recovering);
                let retry_at = attempt
                    .filter(|attempt| *attempt < self.config.max_retries)
                    .map(|attempt| Instant::now() + self.backoff(attempt));
                let text = format!("Could not connect '{name}': {error}");
                self.errors.insert(profile_id.clone(), text.clone());
                self.state.start_failed(profile_id, retry_at);
                self.notice(Level::Error, text);
                if attempt.is_some() && retry_at.is_none() {
                    self.notice(
                        Level::Warning,
                        format!("Gave up reconnecting '{name}'. Disconnect or reconnect it."),
                    );
                }
                self.hook(HookEvent::ConnectFailed, profile_id);
            }
        }
    }

    fn stopped(&mut self, profile_id: &ProfileId, result: Result<(), (Live, String)>) {
        match result {
            Ok(()) => {
                // A teardown can remove host state the plan still needs:
                // `wg-quick down` deletes its endpoint route even when another
                // tunnel uses the same server. Re-apply once it is done.
                self.applied = None;
                self.finish_stop(profile_id);
            }
            Err((live, error)) => {
                let name = self.name(profile_id);
                self.live.insert(profile_id.clone(), live);
                self.state.stop_failed(profile_id);
                self.errors.insert(profile_id.clone(), error.clone());
                let blocked = self
                    .after_stop
                    .iter()
                    .filter(|(_, (_, peers))| peers.contains(profile_id))
                    .map(|(target, _)| target.clone())
                    .collect::<Vec<_>>();
                for target in blocked {
                    if let Some((ticket, _)) = self.after_stop.remove(&target) {
                        self.outcomes.insert(
                            ticket,
                            Outcome::Failed(format!(
                                "could not switch: '{name}' did not disconnect: {error}"
                            )),
                        );
                    }
                }
                // A reconnect waiting on this tunnel would otherwise see it
                // Up again and report the cycle as done.
                let reconnects = self
                    .waits
                    .iter()
                    .filter(|(_, wait)| matches!(wait, Wait::Up(id) if id == profile_id))
                    .map(|(ticket, _)| *ticket)
                    .collect::<Vec<_>>();
                for ticket in reconnects {
                    self.waits.remove(&ticket);
                    self.outcomes.insert(
                        ticket,
                        Outcome::Failed(format!("could not disconnect to reconnect: {error}")),
                    );
                }
                self.notice(
                    Level::Error,
                    format!("Could not disconnect '{name}': {error}"),
                );
            }
        }
    }

    fn scanned(&mut self, result: ScannerResult, started: Instant) {
        self.scanning = false;
        self.next_scan = Instant::now() + SCAN_EVERY;
        if result.tunnel_observation_complete {
            // Up since before this scan: gone, or (`true`) asking for a new sign-in.
            let lost = self
                .state
                .tunnels()
                .filter(|tunnel| tunnel.phase == Phase::Up)
                .filter(|tunnel| {
                    self.up_at
                        .get(&tunnel.spec.profile_id)
                        .is_some_and(|up| *up < started)
                })
                .filter_map(|tunnel| {
                    let found = session(&result.sessions, &tunnel.spec.name);
                    let sign_in = found.is_some_and(|session| session.needs_sign_in);
                    (found.is_none() || sign_in).then(|| (tunnel.spec.profile_id.clone(), sign_in))
                })
                .collect::<Vec<_>>();
            for (profile_id, sign_in) in lost {
                self.lost(&profile_id, sign_in);
            }
            self.external = result
                .sessions
                .iter()
                .filter(|session| {
                    !self
                        .state
                        .tunnels()
                        .any(|tunnel| tunnel.spec.name == session.name)
                        && self
                            .stopped_at
                            .get(&session.name)
                            .is_none_or(|at| *at < started)
                })
                .map(|session| session.name.clone())
                .collect();
            self.stopped_at.retain(|_, at| *at >= started);
            self.observe_wireguard_health(&result.sessions);
        }
        let mut result = result;
        if let Some(previous) = &self.scan {
            keep_unread_networks(&previous.sessions, &mut result.sessions);
            // A route read before a stop may still go through the stopped tunnel.
            if self.stopped_at.values().any(|at| *at >= started) {
                result.default_route = previous.default_route.clone();
            } else {
                self.route_stale = false;
            }
        }
        self.scan = Some(result);
    }

    /// Track handshake health of each up `WireGuard` tunnel Vortix manages,
    /// recording changes in its receipt and the journal.
    fn observe_wireguard_health(&mut self, sessions: &[ActiveSession]) {
        let up = self
            .state
            .tunnels()
            .filter(|tunnel| {
                tunnel.phase == Phase::Up && tunnel.spec.protocol == ProtocolKind::WireGuard
            })
            .map(|tunnel| (tunnel.spec.profile_id.clone(), tunnel.spec.name.clone()))
            .collect::<Vec<_>>();
        self.health
            .retain(|profile_id, _| up.iter().any(|(id, _)| id == profile_id));
        for (profile_id, name) in up {
            let Some(session) = session(sessions, &name) else {
                continue;
            };
            let (health, activity, cached) = self.health.entry(profile_id.clone()).or_default();
            if !cached
                .as_ref()
                .is_some_and(|receipt| receipt.validates(&profile_id, session))
            {
                *cached = crate::wireguard::receipt::load(&self.config.config_dir, &profile_id)
                    .filter(|receipt| receipt.validates(&profile_id, session));
            }
            let Some(receipt) = cached.as_mut() else {
                continue;
            };
            let current = crate::wireguard::receipt::health_from_peers(
                &session.wireguard_peers,
                activity,
                &receipt.probe_receipts,
                self.config.wireguard_stale_after,
            );
            // A failed write leaves `last_health` as it was, so the next scan retries.
            if !receipt.last_health.same_state(&current) {
                match crate::wireguard::receipt::update_health(
                    &self.config.config_dir,
                    receipt,
                    current.clone(),
                ) {
                    Ok(Some(old)) => {
                        if let Some(journal) = crate::journal::global_journal() {
                            let _ = journal.append(
                                crate::journal::JournalEvent::ConnectionHealthChanged {
                                    profile_id: profile_id.clone(),
                                    old,
                                    new: current.clone(),
                                },
                            );
                        }
                    }
                    // The file moved on without this process: read it again next scan.
                    Ok(None) => *cached = None,
                    Err(_) => {}
                }
            }
            *health = current;
        }
    }

    /// An up tunnel went down on its own, or (`sign_in`) its network asked
    /// for a new sign-in, which reconnecting shows.
    fn lost(&mut self, profile_id: &ProfileId, sign_in: bool) {
        self.drops = self.drops.saturating_add(1);
        let name = self.name(profile_id);
        let draining = if let Some(live) = self.live.remove(profile_id) {
            self.spawn_teardown(profile_id, live, |profile_id, result| Event::Drained {
                profile_id,
                result,
            });
            true
        } else {
            false
        };
        self.up_at.remove(profile_id);
        let retry_at = (self.config.auto_reconnect && self.config.max_retries > 0)
            .then(|| Instant::now() + self.config.reconnect_delay);
        if sign_in {
            self.state.sign_in_again(profile_id, retry_at, draining);
        } else {
            self.state.lost(profile_id, retry_at, draining);
        }
        let text = match (sign_in, retry_at.is_some()) {
            (true, true) => format!("'{name}' needs a new sign-in; reconnecting for a link"),
            (true, false) => format!("'{name}' needs a new sign-in. Reconnect for a link."),
            (false, true) => format!("'{name}' dropped; reconnecting"),
            (false, false) => format!("'{name}' dropped. Reconnect or disconnect it."),
        };
        self.notice(Level::Warning, text);
        if retry_at.is_some() {
            self.hook(HookEvent::Reconnecting, profile_id);
        }
    }

    // ── stopping ────────────────────────────────────────────────────────

    fn stop(&mut self, profile_id: &ProfileId) {
        if self.state.stop(profile_id) {
            self.hook(HookEvent::DisconnectStarted, profile_id);
            self.begin_stop(profile_id);
        }
    }

    /// Undo whatever is running for a tunnel already marked stopping.
    fn begin_stop(&mut self, profile_id: &ProfileId) {
        self.prompts
            .retain(|_, prompt| &prompt.profile_id != profile_id);
        if let Some(cancel) = self.cancel.get(profile_id) {
            // The start result arrives next and finishes the stop.
            cancel.cancel();
        } else if self
            .state
            .get(profile_id)
            .is_some_and(|tunnel| tunnel.draining)
        {
            // The dropped tunnel's teardown reports next and finishes the stop.
        } else if let Some(live) = self.live.remove(profile_id) {
            self.spawn_stop(profile_id, live);
        } else {
            self.finish_stop(profile_id);
        }
    }

    fn drained(&mut self, profile_id: &ProfileId, result: Result<(), (Live, String)>) {
        // The teardown may have removed routes the plan needs, as in `stopped`.
        self.applied = None;
        if result.is_err() {
            // What is left of it must not run beside a retry.
            self.state.drained(profile_id);
            self.stopped(profile_id, result);
            return;
        }
        let stopping = self
            .state
            .get(profile_id)
            .is_some_and(|tunnel| tunnel.phase == Phase::Stopping);
        self.state.drained(profile_id);
        if stopping {
            self.finish_stop(profile_id);
        }
    }

    fn cancel_pending_switch(&mut self, target: &ProfileId) {
        if let Some((ticket, _)) = self.after_stop.remove(target) {
            self.outcomes
                .insert(ticket, Outcome::Failed("switch cancelled".into()));
        }
    }

    /// Start the switches that were waiting only for `stopped` to go.
    fn resume_switches(&mut self, stopped: &ProfileId) {
        let ready = self
            .after_stop
            .iter_mut()
            .filter_map(|(target, (ticket, peers))| {
                peers.remove(stopped);
                peers.is_empty().then(|| (target.clone(), *ticket))
            })
            .collect::<Vec<_>>();
        for (target, ticket) in ready {
            self.after_stop.remove(&target);
            self.connect(ticket, target, true);
        }
    }

    fn finish_stop(&mut self, profile_id: &ProfileId) {
        self.up_at.remove(profile_id);
        let name = self.name(profile_id);
        self.stopped_at.insert(name.clone(), Instant::now());
        // Until the next scan, the last route read is through a tunnel that is gone.
        let interface = self
            .state
            .get(profile_id)
            .and_then(|tunnel| tunnel.interface.clone());
        if let Some(scan) = self.scan.as_mut() {
            if interface.is_some() && scan.default_route.interface() == interface.as_deref() {
                scan.default_route = DefaultRouteObservation::ProbeFailed;
                self.route_stale = true;
            }
        }
        let restart = self.state.stopped(profile_id);
        self.hook(HookEvent::Disconnected, profile_id);
        if restart.is_some() {
            let need = self.need(profile_id);
            let spec = match self.entries.get(profile_id).map(|entry| entry.spec.clone()) {
                Some(Ok(spec)) => Some(spec),
                Some(Err(error)) => {
                    let text = format!("'{name}' cannot be used: {error}");
                    self.errors.insert(profile_id.clone(), text.clone());
                    self.notice(Level::Error, text);
                    None
                }
                None => None,
            };
            let rank = self.next_generation();
            if let Some(spec) = spec {
                if self
                    .state
                    .begin(spec, rank, None, matches!(need, Need::Prompt(_)))
                    .is_ok()
                {
                    if let Some(old) = &restart {
                        self.state.resume_recovery(profile_id, old);
                    }
                    match need {
                        Need::Ready {
                            credentials,
                            used_saved,
                        } => self.spawn_start(profile_id, credentials, None, used_saved),
                        Need::Prompt(otp_label) => {
                            self.seq += 1;
                            self.prompts.insert(
                                self.seq,
                                Prompt {
                                    id: self.seq,
                                    profile_id: profile_id.clone(),
                                    name,
                                    otp_label,
                                },
                            );
                        }
                    }
                }
            }
        } else if !self.errors.contains_key(profile_id) {
            self.notice(Level::Info, format!("Disconnected '{name}'"));
        }
        self.resume_switches(profile_id);
    }

    // ── workers ─────────────────────────────────────────────────────────

    fn spawn_start(
        &mut self,
        profile_id: &ProfileId,
        credentials: Option<OpenVpnStaticChallengeCredentials>,
        remember: Option<(String, String)>,
        used_saved: bool,
    ) {
        let Some(entry) = self.entries.get(profile_id) else {
            self.state.start_failed(profile_id, None);
            return;
        };
        let profile = entry.core_profile();
        let timeout = self.config.connect_timeout(profile.protocol);
        let generation = self.next_generation();
        let cancel = TunnelCancellation::default();
        self.cancel.insert(profile_id.clone(), cancel.clone());
        let settings = self.config.tunnels.clone();
        let ownership = Arc::clone(&self.ownership);
        let tx = self.tx.clone();
        let profile_id = profile_id.clone();
        // `start` blocks, so what it reports on the way arrives through here.
        let (progress, reports) = mpsc::channel::<String>();
        let forward = self.tx.clone();
        let reporting = profile_id.clone();
        std::thread::spawn(move || {
            for text in reports {
                let _ = forward.send(Msg::Event(Box::new(Event::Progress {
                    profile_id: reporting.clone(),
                    text,
                })));
            }
        });
        std::thread::spawn(move || {
            let result = caught(
                || {
                    tunnels::start(
                        &settings,
                        &ownership,
                        &profile,
                        generation,
                        credentials,
                        TunnelExecutionContext {
                            cancellation: cancel,
                            deadline: Instant::now() + timeout,
                            progress: Some(progress),
                        },
                    )
                },
                || Err(StartError::Failed("the connect panicked".into())),
            );
            let _ = tx.send(Msg::Event(Box::new(Event::Started {
                profile_id,
                result,
                remember,
                used_saved,
            })));
        });
    }

    fn spawn_stop(&self, profile_id: &ProfileId, live: Live) {
        self.spawn_teardown(profile_id, live, |profile_id, result| Event::Stopped {
            profile_id,
            result,
        });
    }

    /// Tear `live` down off the engine thread and report it as `event`.
    fn spawn_teardown(
        &self,
        profile_id: &ProfileId,
        live: Live,
        event: fn(ProfileId, Result<(), (Live, String)>) -> Event,
    ) {
        let settings = self.config.tunnels.clone();
        let ownership = Arc::clone(&self.ownership);
        let tx = self.tx.clone();
        let profile_id = profile_id.clone();
        std::thread::spawn(move || {
            let backup = Live {
                kind: live.kind.clone(),
                handle: live.handle.clone(),
            };
            let result = caught(
                || tunnels::stop(&settings, &ownership, live),
                || Err("the teardown panicked".into()),
            )
            .map_err(|error| (backup, error));
            let _ = tx.send(Msg::Event(Box::new(event(profile_id, result))));
        });
    }

    // ── loop steps ──────────────────────────────────────────────────────

    fn tick(&mut self) {
        self.report_hook_failures();
        let now = Instant::now();
        let due = self
            .state
            .tunnels()
            .filter(
                |tunnel| matches!(tunnel.phase, Phase::Waiting { retry_at: Some(at) } if at <= now),
            )
            .map(|tunnel| tunnel.spec.profile_id.clone())
            .collect::<Vec<_>>();
        for profile_id in due {
            if self.state.retry(&profile_id).is_none() {
                continue;
            }
            match self.need(&profile_id) {
                Need::Ready {
                    credentials,
                    used_saved,
                } => self.spawn_start(&profile_id, credentials, None, used_saved),
                // A recovery cannot stop to ask; it waits for the user.
                Need::Prompt(_) => {
                    self.state.start_failed(&profile_id, None);
                    let name = self.name(&profile_id);
                    let text = format!(
                        "Gave up reconnecting '{name}': it needs your password. Reconnect to enter it."
                    );
                    self.errors.insert(profile_id.clone(), text.clone());
                    self.notice(Level::Warning, text);
                    self.hook(HookEvent::ConnectFailed, &profile_id);
                }
            }
        }
        if !self.scanning && now >= self.next_scan {
            self.scanning = true;
            let catalog = self
                .entries
                .values()
                .map(|entry| entry.profile.clone())
                .collect::<Vec<_>>();
            let check = self.host_check_due(now);
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let started = Instant::now();
                let result = crate::control::scanner::gather_system_state(&catalog);
                let checked = check.map(|check| {
                    let drift = check.drift();
                    (check.plan, drift)
                });
                let _ = tx.send(Msg::Event(Box::new(Event::Scanned {
                    result,
                    started,
                    checked,
                })));
            });
        }
    }

    /// The applied plan to read back with this scan, at most every
    /// [`HOST_CHECK_EVERY`] and only while it holds something others can undo.
    fn host_check_due(&mut self, now: Instant) -> Option<HostCheck> {
        if self.apply_error.is_some() || now < self.host_checked_at + HOST_CHECK_EVERY {
            return None;
        }
        let check = self.net.host_check(self.applied.as_ref()?)?;
        self.host_checked_at = now;
        Some(check)
    }

    /// Something outside Vortix changed what it applied: forget the applied
    /// state so the next reconcile puts it back. A result for a plan that has
    /// since changed is stale and dropped.
    fn host_checked(&mut self, plan: &NetworkPlan, drift: Option<String>) {
        if self.applied.as_ref() != Some(plan) {
            return;
        }
        let Some(drift) = drift else {
            self.host_drifted = false;
            return;
        };
        tracing::warn!(target: "vortix::engine", %drift, "applied network state drifted");
        if !self.host_drifted {
            self.host_drifted = true;
            self.notice(Level::Warning, format!("{drift}; restoring it"));
        }
        self.net.forget_applied();
        self.applied = None;
    }

    fn reconcile(&mut self) {
        let target = plan(&self.state.plan_input());
        let unchanged = self.applied.as_ref() == Some(&target);
        if unchanged && (self.apply_error.is_none() || self.applied_at.elapsed() < APPLY_RETRY) {
            return;
        }
        let result = self.net.apply(&target, self.state.kill_switch);
        let firewall_in_place = self.net.firewall_in_place(&target, self.state.kill_switch);
        self.applied_at = Instant::now();
        self.applied = Some(target);
        let settled = match result {
            Ok(()) => {
                if self.apply_error.take().is_some() {
                    self.notice(Level::Success, "Network settings applied".into());
                }
                Outcome::Done
            }
            Err(error) => {
                tracing::warn!(target: "vortix::engine", %error, "network apply failed");
                if self.apply_error.as_ref() != Some(&error) {
                    self.notice(
                        Level::Error,
                        format!("Network settings not applied: {error}"),
                    );
                }
                self.apply_error = Some(error.clone());
                // Only a kill switch change waits here; a DNS or route failure is not its.
                if firewall_in_place {
                    Outcome::Done
                } else {
                    Outcome::Failed(error)
                }
            }
        };
        let waiting = self
            .waits
            .iter()
            .filter(|(_, wait)| matches!(wait, Wait::Net))
            .map(|(ticket, _)| *ticket)
            .collect::<Vec<_>>();
        for ticket in waiting {
            self.waits.remove(&ticket);
            self.outcomes.insert(ticket, settled.clone());
        }
    }

    /// Resolve tickets whose condition now holds.
    fn settle(&mut self) {
        // Up or gone is not done until the host network matches; a failed
        // apply is retried, and the caller's own deadline reports it.
        let net_ok = self.apply_error.is_none();
        let mut done = Vec::new();
        for (ticket, wait) in &self.waits {
            let outcome = match wait {
                Wait::Up(profile_id) => match self.state.get(profile_id).map(|tunnel| tunnel.phase)
                {
                    Some(Phase::Up) => net_ok.then_some(Outcome::Done),
                    None | Some(Phase::Waiting { .. }) => Some(Outcome::Failed(
                        self.errors
                            .get(profile_id)
                            .cloned()
                            .unwrap_or_else(|| "cancelled".into()),
                    )),
                    _ => None,
                },
                Wait::Gone(profiles) => {
                    let remaining = profiles
                        .iter()
                        .filter(|profile_id| self.state.get(profile_id).is_some())
                        .collect::<Vec<_>>();
                    if remaining.is_empty() {
                        net_ok.then_some(Outcome::Done)
                    } else {
                        remaining
                            .iter()
                            .find(|profile_id| {
                                self.state
                                    .get(profile_id)
                                    .is_some_and(|tunnel| tunnel.phase != Phase::Stopping)
                            })
                            .map(|profile_id| {
                                Outcome::Failed(
                                    self.errors
                                        .get(*profile_id)
                                        .cloned()
                                        .unwrap_or_else(|| "disconnect failed".into()),
                                )
                            })
                    }
                }
                Wait::Net => None,
            };
            if let Some(outcome) = outcome {
                done.push((*ticket, outcome));
            }
        }
        for (ticket, outcome) in done {
            self.waits.remove(&ticket);
            self.outcomes.insert(ticket, outcome);
        }
        while self.outcomes.len() > KEPT_OUTCOMES {
            self.outcomes.pop_first();
        }
    }

    fn publish(&mut self) {
        let target = self.applied.clone().unwrap_or_default();
        let scan = self.scan.as_ref();
        let mut tunnels = self
            .state
            .tunnels()
            .map(|tunnel| TunnelView {
                profile_id: tunnel.spec.profile_id.clone(),
                name: tunnel.spec.name.clone(),
                protocol: tunnel.spec.protocol,
                phase: tunnel.phase,
                interface: tunnel.interface.clone(),
                since: tunnel.since,
                routes: tunnel.spec.routes.iter().copied().collect(),
                dns: tunnel.spec.dns.servers.clone(),
                fwmark: tunnel.spec.fwmark,
                details: scan
                    .and_then(|scan| session(&scan.sessions, &tunnel.spec.name))
                    .map(|session| session.details.clone())
                    .unwrap_or_default(),
                health: self
                    .health
                    .get(&tunnel.spec.profile_id)
                    .map(|(health, _, _)| health.clone())
                    .unwrap_or_default(),
            })
            .collect::<Vec<_>>();
        let primary = carries_internet(target.primary.as_ref(), &tunnels);
        let intended_servers = primary
            .as_ref()
            .and_then(|primary| tunnels.iter().find(|tunnel| &tunnel.profile_id == primary))
            .map(|tunnel| tunnel.dns.clone())
            .unwrap_or_default();
        let dns = super::DnsView {
            status: if primary.is_none() {
                super::DnsSecurityStatus::NotActive
            } else if intended_servers.is_empty() {
                super::DnsSecurityStatus::NotRequested
            } else if self.apply_error.is_some() {
                super::DnsSecurityStatus::Unverified
            } else {
                super::DnsSecurityStatus::Protected
            },
            intended_servers,
        };
        if dns.status == super::DnsSecurityStatus::Unverified {
            if let Some(tunnel) = tunnels
                .iter_mut()
                .find(|tunnel| primary.as_ref() == Some(&tunnel.profile_id))
            {
                tunnel.health = crate::tunnel::ConnectionHealth::Degraded {
                    reason: crate::tunnel::DegradedReason::DnsNotApplied,
                };
            }
        }
        let kill_switch_state = if self.state.kill_switch != KillSwitchMode::Off
            && self.apply_error.is_some()
            && !self.net.firewall_in_place(&target, self.state.kill_switch)
        {
            KillSwitchState::Degraded
        } else {
            target.kill_switch_state
        };
        let mut routes = self
            .entries
            .iter()
            .filter_map(|(profile_id, entry)| {
                let spec = entry.spec.as_ref().ok()?;
                Some((profile_id.clone(), spec.routes.iter().copied().collect()))
            })
            .collect::<BTreeMap<_, Vec<_>>>();
        for tunnel in &tunnels {
            routes.insert(tunnel.profile_id.clone(), tunnel.routes.clone());
        }
        let next = Snapshot {
            version: self.published.version,
            tunnels,
            primary,
            kill_switch: self.state.kill_switch,
            kill_switch_state,
            dns,
            default_route: scan.and_then(|scan| scan.default_route.interface().map(str::to_owned)),
            default_route_stale: self.route_stale,
            prompts: self.prompts.values().cloned().collect(),
            outcomes: self.outcomes.clone(),
            notices: self.notices.iter().cloned().collect(),
            routes,
            external: self.external.clone(),
            last_connected: self.last_connected.clone(),
            net_error: self.apply_error.clone(),
            drops: self.drops,
            actions: self.actions.clone(),
        };
        if next == self.published {
            return;
        }
        self.published = next;
        self.published.version += 1;
        self.shared.publish(self.published.clone());
    }

    fn next_wake(&self) -> Instant {
        let mut wake = self.next_scan;
        for tunnel in self.state.tunnels() {
            if let Phase::Waiting { retry_at: Some(at) } = tunnel.phase {
                if !tunnel.draining {
                    wake = wake.min(at);
                }
            }
        }
        if self.apply_error.is_some() {
            wake = wake.min(self.applied_at + APPLY_RETRY);
        }
        wake
    }

    // ── helpers ─────────────────────────────────────────────────────────

    fn adopt(&mut self, sessions: &[ActiveSession]) {
        for session in sessions {
            let Some(entry) = self
                .entries
                .values()
                .find(|entry| entry.profile.name == session.name)
            else {
                continue;
            };
            let Ok(spec) = entry.spec.clone() else {
                self.external.push(session.name.clone());
                continue;
            };
            match tunnels::adopt(
                &self.config.tunnels,
                &self.ownership,
                &entry.core_profile(),
                session,
            ) {
                Ok(Some(live)) => {
                    let mut spec = spec;
                    spec.routes.extend(live.pushed_routes());
                    spec.server_ips.extend(live.pushed_servers());
                    spec.server_ips.extend(session.peer_servers());
                    if let Some(dns) = live.dns() {
                        spec.dns = dns;
                    }
                    let profile_id = spec.profile_id.clone();
                    self.last_generation = self.last_generation.max(live.handle.generation);
                    self.state.adopt(
                        spec,
                        live.handle.interface_name.clone(),
                        live.handle.generation,
                        live.handle.started_at,
                    );
                    self.up_at.insert(profile_id.clone(), Instant::now());
                    self.live.insert(profile_id, live);
                }
                Ok(None)
                    if tunnels::reclaim(
                        &self.config.tunnels,
                        &self.ownership,
                        &entry.core_profile(),
                        session,
                    ) =>
                {
                    self.notice(
                        Level::Warning,
                        format!(
                            "Removed '{}', left half-connected by a Vortix that was killed",
                            session.name
                        ),
                    );
                }
                Ok(None) => self.external.push(session.name.clone()),
                Err(error) => {
                    tracing::warn!(target: "vortix::engine", profile = %session.name, %error, "adoption refused");
                    self.external.push(session.name.clone());
                }
            }
        }
    }

    fn need(&mut self, profile_id: &ProfileId) -> Need {
        let ready = Need::Ready {
            credentials: None,
            used_saved: false,
        };
        let Some(entry) = self.entries.get(profile_id) else {
            return ready;
        };
        let path = &entry.profile.config_path;
        if entry.profile.protocol != ProtocolKind::OpenVpn
            || !crate::openvpn::parser::needs_credentials(path)
        {
            return ready;
        }
        let otp_label = crate::openvpn::parser::static_challenge_prompt(path);
        let loaded = self
            .credentials
            .lock()
            .map_err(|_| "credential store is unavailable".to_owned())
            .and_then(|store| {
                store
                    .load(profile_id, &entry.profile.name)
                    .map_err(|error| error.to_string())
            });
        let name = entry.profile.name.clone();
        let saved = loaded.unwrap_or_else(|error| {
            self.notice(
                Level::Warning,
                format!("Saved credentials for '{name}' were not used: {error}"),
            );
            None
        });
        match (otp_label, saved) {
            (None, Some(saved)) => Need::Ready {
                credentials: Some(OpenVpnStaticChallengeCredentials::new(
                    saved.username().to_owned(),
                    saved.password().to_owned(),
                    Secret::new(Vec::new()),
                )),
                used_saved: true,
            },
            (otp_label, _) => Need::Prompt(otp_label),
        }
    }

    fn remember_credentials(&mut self, profile_id: &ProfileId, username: &str, password: &str) {
        let saved = RememberedOpenVpnCredentials::new(username, password)
            .map_err(|error| error.to_string())
            .and_then(|credentials| {
                self.credentials
                    .lock()
                    .map_err(|_| "credential store is unavailable".to_string())?
                    .replace(profile_id, &credentials)
                    .map_err(|error| error.to_string())
            });
        if let Err(error) = saved {
            let name = self.name(profile_id);
            self.notice(
                Level::Warning,
                format!("Connected '{name}', but its credentials were not saved: {error}"),
            );
        }
    }

    fn warn_late_takeover(&mut self, profile_id: &ProfileId) {
        let Some(tunnel) = self.state.get(profile_id) else {
            return;
        };
        let spec = tunnel.spec.clone();
        let holders = self
            .state
            .conflicts(&spec)
            .into_iter()
            .filter(Conflict::is_takeover)
            .map(|conflict| conflict.with)
            .collect::<Vec<_>>();
        for holder in holders {
            let holder = self.name(&holder);
            self.notice(
                Level::Warning,
                format!(
                    "'{}' also routes all traffic and now carries it. '{holder}' is still connected.",
                    spec.name
                ),
            );
        }
    }

    fn backoff(&self, attempt: u32) -> Duration {
        let factor = 2u32.saturating_pow(attempt.saturating_sub(1));
        self.config
            .retry_base
            .saturating_mul(factor)
            .min(self.config.retry_max)
    }

    fn next_generation(&mut self) -> u64 {
        let now = super::dns::now_unix_ms();
        self.last_generation = now.max(self.last_generation + 1);
        self.last_generation
    }

    fn name(&self, profile_id: &ProfileId) -> String {
        self.entries.get(profile_id).map_or_else(
            || profile_id.to_string(),
            |entry| entry.profile.name.clone(),
        )
    }

    fn report_hook_failures(&mut self) {
        let mut failures = Vec::new();
        if let Some((_, _, diagnostics)) = &mut self.hooks {
            while let Ok(diagnostic) = diagnostics.try_recv() {
                if let crate::hooks::HookDiagnosticKind::Failed(failure) = diagnostic.kind {
                    failures.push((diagnostic.attempt_id.hook_index + 1, failure));
                }
            }
        }
        for (hook, failure) in failures {
            self.notice(Level::Warning, format!("Hook {hook} failed: {failure}"));
        }
    }

    fn notice(&mut self, level: Level, text: String) {
        tracing::info!(target: "vortix::engine", ?level, %text);
        if let Some(journal) = crate::journal::global_journal() {
            let _ = journal.append(crate::journal::JournalEvent::Notice {
                level: format!("{level:?}").to_ascii_lowercase(),
                text: text.clone(),
            });
        }
        self.seq += 1;
        self.notices.push_back(Notice {
            seq: self.seq,
            level,
            text,
        });
        while self.notices.len() > KEPT_NOTICES {
            self.notices.pop_front();
        }
    }

    fn hook(&mut self, event: HookEvent, profile_id: &ProfileId) {
        let Some((_, hooks, _)) = &self.hooks else {
            return;
        };
        let Some(entry) = self.entries.get(profile_id) else {
            return;
        };
        self.seq += 1;
        hooks.dispatcher().dispatch(&LifecycleFact {
            event_id: HookEventId::from_parts(self.started_ms, self.seq),
            event,
            profile_id: profile_id.clone(),
            display_name: entry.profile.name.clone(),
            protocol: entry.profile.protocol,
            occurred_at_millis: super::dns::now_unix_ms(),
        });
    }
}

fn session<'a>(sessions: &'a [ActiveSession], name: &str) -> Option<&'a ActiveSession> {
    sessions.iter().find(|session| session.name == name)
}

type Hooks = (
    tokio::runtime::Runtime,
    crate::hooks::HookRunner,
    crate::hooks::HookDiagnostics,
);

fn start_hooks(config_dir: &std::path::Path) -> Result<Option<Hooks>, String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("vortix-hooks")
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let started = {
        let _guard = runtime.enter();
        crate::hooks::start(config_dir)?
    };
    Ok(started.map(|(runner, diagnostics)| (runtime, runner, diagnostics)))
}

/// A worker's result, or `panicked()` if it panics: its event must still
/// arrive, or the tunnel would stay starting or stopping.
fn caught<T>(work: impl FnOnce() -> T, panicked: impl FnOnce() -> T) -> T {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|_| panicked())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::RoutedNetwork;

    #[test]
    fn a_panicking_worker_still_reports_a_result() {
        assert_eq!(caught(|| 1, || 2), 1);
        assert_eq!(caught(|| panic!("worker"), || 2), 2);
    }

    fn network(range: &str, selected: bool) -> RoutedNetwork {
        RoutedNetwork {
            name: "Exit Node".into(),
            range: range.into(),
            selected,
        }
    }

    fn ovpn(dir: &std::path::Path, name: &str, server: u8) -> crate::config::profiles::VpnProfile {
        let path = dir.join(format!("{name}.ovpn"));
        std::fs::write(
            &path,
            format!("client\ndev tun\nremote 203.0.113.{server} 1194\nroute 10.250.0.0 255.255.255.0\nauth-user-pass\n"),
        )
        .unwrap();
        crate::config::profiles::VpnProfile {
            id: ProfileId::new(name),
            name: name.into(),
            protocol: ProtocolKind::OpenVpn,
            location: String::new(),
            config_path: path,
            last_used: None,
            group: None,
        }
    }

    fn test_engine(
        dir: &std::path::Path,
        profiles: Vec<crate::config::profiles::VpnProfile>,
    ) -> (Engine, mpsc::Receiver<Msg>) {
        let (uid, gid) = crate::platform::effective_user_group_ids();
        let ownership =
            Arc::new(TunnelOwnershipStore::new(dir.join("runtime"), uid, uid, "boot").unwrap());
        let (tx, rx) = mpsc::channel();
        let config = Config {
            config_dir: dir.to_path_buf(),
            tunnels: tunnels::Settings {
                config_dir: dir.to_path_buf(),
                openvpn_verbosity: "3".into(),
                connect_timeout_secs: 5,
                wireguard_handshake_timeout_secs: 5,
                wireguard_health_targets: Vec::new(),
            },
            openvpn_timeout: Duration::from_secs(5),
            mesh_timeout: Duration::from_secs(5),
            wireguard_timeout: Duration::from_secs(5),
            auto_reconnect: true,
            reconnect_delay: Duration::ZERO,
            max_retries: 3,
            retry_base: Duration::from_secs(1),
            retry_max: Duration::from_secs(8),
            wireguard_stale_after: Duration::from_secs(180),
        };
        let engine = Engine {
            net: Net::new(
                dir.to_path_buf(),
                NetworkPlan::default(),
                Arc::clone(&ownership),
            ),
            hooks: None,
            health: BTreeMap::new(),
            entries: specs::load(dir, profiles),
            config,
            state: State::new(KillSwitchMode::Auto),
            live: BTreeMap::new(),
            up_at: BTreeMap::new(),
            stopped_at: BTreeMap::new(),
            route_stale: false,
            cancel: BTreeMap::new(),
            errors: BTreeMap::new(),
            actions: BTreeMap::new(),
            prompts: BTreeMap::new(),
            waits: BTreeMap::new(),
            after_stop: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            notices: VecDeque::new(),
            seq: 0,
            started_ms: 0,
            drops: 0,
            applied: None,
            apply_error: None,
            applied_at: Instant::now(),
            ownership,
            credentials: Arc::new(Mutex::new(FsOpenVpnCredentialStore::for_owner(
                dir, uid, gid,
            ))),
            tx,
            shared: Arc::new(super::super::Shared::default()),
            published: Snapshot::default(),
            scan: None,
            scanning: false,
            next_scan: Instant::now() + Duration::from_secs(3600),
            host_checked_at: Instant::now(),
            host_drifted: false,
            external: Vec::new(),
            last_connected: BTreeMap::new(),
            last_generation: 0,
        };
        (engine, rx)
    }

    /// Bring `id` up in the tunnel list without starting a process.
    fn up(engine: &mut Engine, id: &str, rank: u64) {
        let spec = engine.entries[&ProfileId::new(id)].spec.clone().unwrap();
        engine.state.begin(spec, rank, None, false).unwrap();
        engine
            .state
            .came_up(&ProfileId::new(id), format!("utun{rank}"), [], [], None);
        engine.up_at.insert(ProfileId::new(id), Instant::now());
    }

    fn openvpn_live(engine: &Engine, id: &str, pid: Option<u32>) -> Live {
        Live {
            kind: tunnels::TunnelKind::new(ProtocolKind::OpenVpn, &engine.config.tunnels),
            handle: crate::tunnel::TunnelHandle {
                profile_id: ProfileId::new(id),
                display_name: id.into(),
                interface_name: "utun9".into(),
                pid,
                started_at: SystemTime::now(),
                kind: crate::tunnel::TunnelKindTag::OpenVpn,
                generation: 1,
                handshake: None,
                probe_receipts: Vec::new(),
                process_ownership: None,
                teardown_config: None,
                dns_request: crate::control::dns::DnsRequest::default(),
                openvpn_routes: None,
            },
        }
    }

    fn blocking_plan() -> NetworkPlan {
        NetworkPlan {
            firewall: crate::control::plan::Firewall::Block(Vec::new()),
            ..NetworkPlan::default()
        }
    }

    /// The firewall is read back at most every ten seconds, and only while it
    /// blocks.
    #[test]
    fn the_host_is_read_back_only_while_blocking_and_not_every_scan() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), Vec::new());
        let start = Instant::now();
        engine.host_checked_at = start;
        let due = start + HOST_CHECK_EVERY;
        engine.applied = Some(NetworkPlan::default());
        assert!(engine.host_check_due(due).is_none(), "nothing to check");

        engine.applied = Some(blocking_plan());
        assert_eq!(
            engine.host_check_due(due).map(|check| check.plan),
            Some(blocking_plan())
        );
        assert!(
            engine.host_check_due(due + SCAN_EVERY).is_none(),
            "too soon"
        );
        assert!(engine.host_check_due(due + HOST_CHECK_EVERY).is_some());
    }

    /// Rules removed by someone else are put back by the next reconcile, and
    /// the user hears about it once, not every ten seconds.
    #[test]
    fn a_drifted_kill_switch_is_reapplied_and_announced_once() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), Vec::new());
        let plan = blocking_plan();
        let before = engine.notices.len();

        engine.applied = Some(NetworkPlan::default());
        engine.host_checked(&plan, Some("rules gone".into()));
        assert_eq!(engine.applied, Some(NetworkPlan::default()), "stale result");
        assert_eq!(engine.notices.len(), before);

        engine.applied = Some(plan.clone());
        engine.host_checked(&plan, Some("rules gone".into()));
        assert_eq!(engine.applied, None, "next reconcile reapplies");
        assert_eq!(engine.notices.len(), before + 1);

        engine.applied = Some(plan.clone());
        engine.host_checked(&plan, Some("rules gone".into()));
        assert_eq!(engine.notices.len(), before + 1, "announced once");

        engine.applied = Some(plan.clone());
        engine.host_checked(&plan, None);
        engine.host_checked(&plan, Some("rules gone".into()));
        assert_eq!(engine.notices.len(), before + 2, "a new drift is announced");
    }

    /// A split tunnel waiting to reconnect stops at once; the switch to a
    /// profile with the same routes must still start.
    #[test]
    fn a_switch_past_a_waiting_split_tunnel_starts() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = vec![ovpn(dir.path(), "a", 5), ovpn(dir.path(), "b", 6)];
        let (mut engine, _rx) = test_engine(dir.path(), profiles);
        up(&mut engine, "a", 1);
        engine.lost(&ProfileId::new("a"), false);

        engine.command(7, Command::Switch(ProfileId::new("b")));

        assert!(
            engine.state.get(&ProfileId::new("a")).is_none(),
            "a stopped"
        );
        assert!(
            engine.state.get(&ProfileId::new("b")).is_some(),
            "b never starts; pending switches: {:?}",
            engine.after_stop.keys().collect::<Vec<_>>()
        );
    }

    /// A drop says "reconnecting"; when the retry finds it needs a password it
    /// cannot ask for, it gives up, and block-on-drop blocks. Say so.
    #[test]
    fn a_retry_that_needs_a_password_says_it_gave_up() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        up(&mut engine, "a", 1);
        engine.lost(&ProfileId::new("a"), false);
        let before = engine.notices.len();

        engine.tick();

        let tunnel = engine.state.get(&ProfileId::new("a")).unwrap();
        assert_eq!(tunnel.phase, Phase::Waiting { retry_at: None }, "gave up");
        assert!(engine.state.plan_input().dropped, "block-on-drop blocks");
        assert!(
            engine.notices.len() > before,
            "no notice after {:?}",
            engine.notices.back().map(|notice| &notice.text)
        );
    }

    /// `r` on a healthy tunnel under block-on-drop: the firewall blocks until
    /// the tunnel is back.
    #[test]
    fn a_reconnect_keeps_block_on_drop_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        engine.state.kill_switch = KillSwitchMode::Auto;
        up(&mut engine, "a", 1);
        assert!(!engine.state.plan_input().dropped);

        engine.command(2, Command::Reconnect(ProfileId::new("a")));
        let tunnel = engine.state.get(&ProfileId::new("a")).expect("restarting");
        assert_ne!(tunnel.phase, Phase::Up);
        assert!(engine.state.plan_input().dropped, "blocks until it is back");
    }

    /// A reconnect whose profile no longer parses says why instead of "cancelled".
    #[test]
    fn a_reconnect_of_a_profile_that_no_longer_parses_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        up(&mut engine, "a", 1);
        let id = ProfileId::new("a");
        engine.entries.get_mut(&id).unwrap().spec = Err("unknown directive".into());

        engine.command(1, Command::Reconnect(id.clone()));
        engine.settle();

        assert!(engine.state.get(&id).is_none());
        assert!(
            matches!(&engine.outcomes[&1], Outcome::Failed(text) if text.contains("unknown directive")),
            "{:?}",
            engine.outcomes[&1]
        );
    }

    /// A dropped tunnel's teardown that fails leaves its process behind, and
    /// the retry starts beside it. The failure must reach the user.
    #[test]
    fn a_failed_teardown_of_a_dropped_tunnel_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        up(&mut engine, "a", 1);
        // A live process without an ownership receipt: `down` refuses it.
        let probe = openvpn_live(&engine, "a", Some(std::process::id()));
        let stop = tunnels::stop(&engine.config.tunnels, &engine.ownership, probe);
        assert!(stop.is_err(), "this teardown fails: {stop:?}");
        let live = openvpn_live(&engine, "a", Some(std::process::id()));
        engine.live.insert(ProfileId::new("a"), live);
        engine.lost(&ProfileId::new("a"), false);
        let drained = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        engine.handle(drained);

        assert_eq!(
            engine.state.get(&ProfileId::new("a")).unwrap().phase,
            Phase::Waiting { retry_at: None },
            "no retry beside what is left of it"
        );

        let texts = engine
            .notices
            .iter()
            .map(|notice| notice.text.clone())
            .collect::<Vec<_>>();
        assert!(
            texts.iter().any(|text| text.contains("OpenVPN")),
            "teardown error dropped; notices: {texts:?}"
        );
    }

    fn with_hooks(engine: &mut Engine) -> crate::hooks::HookDiagnostics {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let specs = HOOK_EVENTS
            .iter()
            .map(|event| crate::config::settings::HookSpec {
                event: *event,
                executable: "/usr/bin/true".into(),
                args: Vec::new(),
                timeout_secs: 5,
            })
            .collect();
        let (runner, diagnostics) = {
            let _guard = runtime.enter();
            crate::hooks::HookRunner::start(
                specs,
                crate::config::owned_file::VerifiedOwner::from_ids(501, 20),
                crate::process::CommandRunner::mock_default_success(),
            )
            .unwrap()
            .unwrap()
        };
        engine.hooks = Some((runtime, runner, diagnostics.resubscribe()));
        diagnostics
    }

    const HOOK_EVENTS: [HookEvent; 6] = [
        HookEvent::ConnectStarted,
        HookEvent::Connected,
        HookEvent::DisconnectStarted,
        HookEvent::Disconnected,
        HookEvent::ConnectFailed,
        HookEvent::Reconnecting,
    ];

    fn fired(diagnostics: &mut crate::hooks::HookDiagnostics) -> Vec<HookEvent> {
        let mut events = Vec::new();
        while let Ok(diagnostic) = diagnostics.try_recv() {
            if diagnostic.kind == crate::hooks::HookDiagnosticKind::Queued {
                events.push(HOOK_EVENTS[diagnostic.attempt_id.hook_index]);
            }
        }
        events
    }

    /// With auto-reconnect off nothing reconnects, so `reconnecting` must not fire.
    #[test]
    fn a_drop_without_auto_reconnect_is_not_reconnecting() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        engine.config.auto_reconnect = false;
        let mut diagnostics = with_hooks(&mut engine);
        up(&mut engine, "a", 1);
        engine.lost(&ProfileId::new("a"), false);
        assert_eq!(
            engine.state.get(&ProfileId::new("a")).unwrap().phase,
            Phase::Waiting { retry_at: None }
        );
        assert_eq!(fired(&mut diagnostics), Vec::<HookEvent>::new());
    }

    /// A tunnel a switch replaces gets `disconnected`; it must get
    /// `disconnect_started` first, like every other stop.
    #[test]
    fn a_tunnel_replaced_by_a_switch_fires_disconnect_started() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = vec![ovpn(dir.path(), "a", 5), ovpn(dir.path(), "b", 6)];
        let (mut engine, _rx) = test_engine(dir.path(), profiles);
        up(&mut engine, "a", 1);
        let spec = engine.entries[&ProfileId::new("b")].spec.clone().unwrap();
        engine
            .state
            .begin(spec, 2, Some(BTreeSet::from([ProfileId::new("a")])), false)
            .unwrap();
        let mut diagnostics = with_hooks(&mut engine);
        let live = openvpn_live(&engine, "b", None);
        engine.started(&ProfileId::new("b"), Ok(live), None, false);
        // `a` has no process here, so its stop finishes at once.
        assert!(engine.state.get(&ProfileId::new("a")).is_none());
        assert_eq!(
            fired(&mut diagnostics),
            [
                HookEvent::DisconnectStarted,
                HookEvent::Disconnected,
                HookEvent::Connected
            ]
        );
    }

    /// DNS that failed to apply shows on the primary's health, not only in
    /// Security Guard: a handshake alone does not make it healthy.
    #[test]
    fn a_primary_whose_dns_failed_is_not_healthy() {
        let dir = tempfile::tempdir().unwrap();
        let profile = ovpn(dir.path(), "a", 5);
        let mut text = std::fs::read_to_string(&profile.config_path).unwrap();
        text.push_str("redirect-gateway def1\ndhcp-option DNS 10.0.0.53\n");
        std::fs::write(&profile.config_path, text).unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![profile]);
        up(&mut engine, "a", 1);
        engine.applied = Some(plan(&engine.state.plan_input()));
        engine.publish();
        assert_eq!(
            engine.published.tunnels[0].health,
            crate::tunnel::ConnectionHealth::Unknown
        );
        engine.apply_error = Some("DNS could not be applied".into());
        engine.publish();
        assert_eq!(
            engine.published.dns.status,
            super::super::DnsSecurityStatus::Unverified
        );
        assert_eq!(
            engine.published.tunnels[0].health,
            crate::tunnel::ConnectionHealth::Degraded {
                reason: crate::tunnel::DegradedReason::DnsNotApplied
            }
        );
    }

    /// The kill switch reports the firewall alone: DNS that failed to apply
    /// reads as a DNS problem, and only a firewall not in place as Degraded.
    #[test]
    fn a_dns_failure_leaves_the_kill_switch_state_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        up(&mut engine, "a", 1);
        let target = plan(&engine.state.plan_input());
        engine.applied = Some(target.clone());
        engine.apply_error = Some("DNS could not be applied".into());

        engine.publish();
        assert_eq!(
            engine.published.kill_switch_state,
            KillSwitchState::Degraded
        );

        engine
            .net
            .assume_firewall(&target, engine.state.kill_switch);
        engine.publish();
        assert_eq!(engine.published.kill_switch_state, target.kill_switch_state);
        assert_ne!(target.kill_switch_state, KillSwitchState::Degraded);
    }

    /// A full tunnel Vortix did not start cannot be switched away from, so
    /// another full tunnel is refused rather than stacked on top of it.
    #[test]
    fn a_full_tunnel_vortix_did_not_start_blocks_another_full_connect() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = vec![ovpn(dir.path(), "a", 5), ovpn(dir.path(), "b", 6)];
        for profile in &profiles {
            let mut text = std::fs::read_to_string(&profile.config_path).unwrap();
            text.push_str("redirect-gateway def1\n");
            std::fs::write(&profile.config_path, text).unwrap();
        }
        let (mut engine, _rx) = test_engine(dir.path(), profiles);
        engine.external = vec!["a".into()];
        engine.connect(7, ProfileId::new("b"), true);
        assert!(
            matches!(&engine.outcomes[&7], Outcome::Failed(text) if text.contains("'a' is up but Vortix did not start it")),
            "{:?}",
            engine.outcomes.get(&7)
        );
        assert!(engine.state.get(&ProfileId::new("b")).is_none());
    }

    /// A scan begun before a teardown finished still sees the tunnel; it must
    /// not mark it as started outside Vortix and refuse the reconnect.
    #[test]
    fn a_scan_older_than_a_stop_does_not_block_the_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        up(&mut engine, "a", 1);
        let started = Instant::now();
        let id = ProfileId::new("a");
        engine.stop(&id);
        assert!(engine.state.get(&id).is_none());
        let seen = || ScannerResult {
            sessions: vec![ActiveSession {
                name: "a".into(),
                ..ActiveSession::default()
            }],
            tunnel_observation_complete: true,
            ..ScannerResult::default()
        };
        engine.scanned(seen(), started);
        assert!(engine.external.is_empty(), "{:?}", engine.external);
        engine.scanned(seen(), Instant::now());
        assert_eq!(engine.external, vec!["a".to_string()]);
    }

    /// After a stop, the route read through the stopped tunnel is not published as the
    /// default route (the Guard would call it another VPN) until a scan begun later reads it.
    #[test]
    fn a_stopped_tunnels_route_is_not_published_until_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        up(&mut engine, "a", 1);
        let through = || ScannerResult {
            default_route: DefaultRouteObservation::Interface("utun1".into()),
            ..ScannerResult::default()
        };
        let published = |engine: &mut Engine| {
            engine.publish();
            let route = engine.published.default_route.clone();
            (route, engine.published.default_route_stale)
        };
        engine.scanned(through(), Instant::now());
        assert_eq!(published(&mut engine), (Some("utun1".into()), false));
        let started = Instant::now();
        engine.stop(&ProfileId::new("a"));
        assert_eq!(published(&mut engine), (None, true));
        engine.scanned(through(), started);
        assert_eq!(published(&mut engine), (None, true));
        engine.scanned(through(), Instant::now() + Duration::from_millis(1));
        assert_eq!(published(&mut engine), (Some("utun1".into()), false));
    }

    /// The routes move to the new tunnel before the old one's teardown starts:
    /// macOS `wg-quick down` deletes routes by destination, so a teardown that
    /// races the retarget leaves no VPN route for a moment.
    #[test]
    fn a_switch_moves_routes_to_the_new_tunnel_before_stopping_the_old() {
        let dir = tempfile::tempdir().unwrap();
        let profiles = vec![ovpn(dir.path(), "a", 5), ovpn(dir.path(), "b", 6)];
        let (mut engine, _rx) = test_engine(dir.path(), profiles);
        up(&mut engine, "a", 1);
        let spec = engine.entries[&ProfileId::new("b")].spec.clone().unwrap();
        engine
            .state
            .begin(spec, 2, Some(BTreeSet::from([ProfileId::new("a")])), false)
            .unwrap();
        let mut live = openvpn_live(&engine, "b", None);
        live.handle.interface_name = "utun2".into();
        engine.started(&ProfileId::new("b"), Ok(live), None, false);
        let applied = engine.applied.as_ref().expect("reconciled before the stop");
        assert_eq!(
            applied.routes.values().collect::<Vec<_>>(),
            vec!["utun2"],
            "{:?}",
            applied.routes
        );
    }

    /// Rejected saved credentials that could not be removed are retried on
    /// the next connect; the notice must not say they were removed.
    #[test]
    fn rejected_credentials_that_stay_are_not_called_removed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut engine, _rx) = test_engine(dir.path(), vec![ovpn(dir.path(), "a", 5)]);
        let (uid, gid) = crate::platform::effective_user_group_ids();
        // A store that cannot open its directory: every clear fails.
        engine.credentials = Arc::new(Mutex::new(FsOpenVpnCredentialStore::for_owner(
            dir.path(),
            uid + 1,
            gid,
        )));
        assert!(engine
            .credentials
            .lock()
            .unwrap()
            .clear(&ProfileId::new("a"), "a")
            .is_err());
        let spec = engine.entries[&ProfileId::new("a")].spec.clone().unwrap();
        engine.state.begin(spec, 1, None, false).unwrap();

        engine.started(
            &ProfileId::new("a"),
            Err(StartError::AuthFailed(String::new())),
            None,
            true,
        );

        let texts = engine
            .notices
            .iter()
            .map(|notice| notice.text.clone())
            .collect::<Vec<_>>();
        assert!(
            !texts
                .iter()
                .any(|text| text.contains("rejected and removed")),
            "{texts:?}"
        );
    }

    /// Health that did not change touches no file; a write that failed is retried next scan.
    #[test]
    fn steady_wireguard_health_is_not_rewritten_and_a_failed_write_is_retried() {
        use crate::tunnel::ConnectionHealth;
        use crate::wireguard::receipt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("w.conf");
        std::fs::write(
            &path,
            "[Interface]\nPrivateKey = k\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = peer-a\nAllowedIPs = 0.0.0.0/0\nEndpoint = 203.0.113.9:51820\n",
        )
        .unwrap();
        let profile = crate::config::profiles::VpnProfile {
            id: ProfileId::new("w"),
            name: "w".into(),
            protocol: ProtocolKind::WireGuard,
            location: String::new(),
            config_path: path,
            last_used: None,
            group: None,
        };
        let (mut engine, _rx) = test_engine(dir.path(), vec![profile]);
        up(&mut engine, "w", 1);
        let id = ProfileId::new("w");
        let at = SystemTime::now() - Duration::from_secs(5);
        let handshake = crate::tunnel::HandshakeEvidence {
            generation: 3,
            peer_public_key: "peer-a".into(),
            handshake_at: at,
            observed_at: at,
            allowed_routes: vec!["0.0.0.0/0".into()],
        };
        let mut issued =
            receipt::issue(dir.path(), &id, "utun1".into(), 3, handshake, Vec::new()).unwrap();
        let mut session = ActiveSession {
            name: "w".into(),
            wireguard_peers: vec![crate::tunnel::TunnelPeerStatus {
                public_key: "peer-a".into(),
                endpoint: None,
                allowed_routes: vec!["0.0.0.0/0".into()],
                latest_handshake: Some(at),
                evidence_observed_at: SystemTime::now(),
                evidence_generation: 3,
                persistent_keepalive: Some(Duration::from_secs(25)),
                bytes_rx: 0,
                bytes_tx: 0,
            }],
            ..ActiveSession::default()
        };
        session.details.interface = "utun1".into();
        let lock = dir.path().join("managed-wireguard.lock");
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        engine.observe_wireguard_health(std::slice::from_ref(&session));
        let healthy = engine.health[&id].0.clone();
        assert!(!healthy.same_state(&ConnectionHealth::Unknown));
        assert!(receipt::load(dir.path(), &id)
            .unwrap()
            .last_health
            .same_state(&ConnectionHealth::Unknown));

        std::fs::remove_dir(&lock).unwrap();
        engine.observe_wireguard_health(std::slice::from_ref(&session));
        assert!(receipt::load(dir.path(), &id)
            .unwrap()
            .last_health
            .same_state(&healthy));

        // Another process wrote the file; an unchanged health here leaves it alone.
        receipt::update_health(dir.path(), &mut issued, ConnectionHealth::Unknown).unwrap();
        engine.observe_wireguard_health(std::slice::from_ref(&session));
        assert!(receipt::load(dir.path(), &id)
            .unwrap()
            .last_health
            .same_state(&ConnectionHealth::Unknown));
    }

    /// A failed read keeps the last networks; a list read empty (the admin
    /// removed the exit node) clears them.
    #[test]
    fn only_a_failed_networks_read_keeps_the_last_list() {
        let named = |networks: Vec<RoutedNetwork>, unread: bool| {
            let mut session = ActiveSession {
                name: "work".into(),
                networks_unread: unread,
                ..Default::default()
            };
            session.details.networks = networks;
            session
        };
        let before = [named(vec![network("0.0.0.0/0, ::/0", true)], false)];

        let mut failed = [named(Vec::new(), true)];
        keep_unread_networks(&before, &mut failed);
        assert_eq!(failed[0].details.networks, before[0].details.networks);

        let mut removed = [named(Vec::new(), false)];
        keep_unread_networks(&before, &mut removed);
        assert!(removed[0].details.networks.is_empty());
    }

    /// A `NetBird` network whose selected exit node carries the internet is
    /// shown as doing so; one that only offers an exit node is not, and a
    /// tunnel owning the default route always wins.
    #[test]
    fn a_selected_mesh_exit_node_carries_the_internet() {
        let mut mesh = crate::app::connection::test_view("work", Phase::Up);
        mesh.details.networks = vec![network("0.0.0.0/0, ::/0", false)];
        assert_eq!(carries_internet(None, std::slice::from_ref(&mesh)), None);

        mesh.details.networks[0].selected = true;
        assert_eq!(
            carries_internet(None, std::slice::from_ref(&mesh)),
            Some(ProfileId::new("work"))
        );
        let full = ProfileId::new("wg08");
        assert_eq!(carries_internet(Some(&full), &[mesh]), Some(full));
    }
}
