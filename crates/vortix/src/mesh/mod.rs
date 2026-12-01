//! Mesh networks (`NetBird`, and the next ones like it), run by Vortix through
//! the vendor's own client.
//!
//! Everything here is the kind: each profile gets its own daemon under a
//! Vortix custodian, with its identity in a private state directory and a
//! private control socket, so it never meets the vendor app's own service; the
//! daemon runs under the kill switch's transport group and installs its own
//! routes, DNS and firewall tables. A vendor is a [`MeshDriver`]: its commands,
//! output formats, paths and labels, in a file of its own.

mod netbird;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::process::{CommandSpec, ManagedProcessId, PrivilegeReq};
use crate::profile::{Profile, ProfileId};
use crate::tunnel::{
    MeshPeer, RoutedNetwork, TunnelCancellation, TunnelError, TunnelExecutionContext, TunnelHandle,
    TunnelKindTag,
};

/// Root-only, like a vendor's own state directory: it holds each network's identity.
const STATE_ROOT: &str = "/var/lib/vortix";
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Time a daemon that failed to connect takes to stop, on top of the connect.
pub const STOP_SECS: u64 = 10;
/// Time to sign in in a browser once the link shows; `NetBird`'s own is 5 minutes.
const LOGIN_WAIT: Duration = Duration::from_secs(300);

/// A mesh network vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MeshDriver {
    NetBird,
}

impl MeshDriver {
    pub const ALL: [Self; 1] = [Self::NetBird];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NetBird => "NetBird",
        }
    }

    /// Two letters for the sidebar and header.
    #[must_use]
    pub const fn short(self) -> &'static str {
        match self {
            Self::NetBird => "NB",
        }
    }

    /// Its CLI binary, profile file extension, hook value and the stem of its
    /// state and socket names.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::NetBird => "netbird",
        }
    }

    /// The vendor's command and the arguments that print its version.
    #[must_use]
    pub const fn version_command(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::NetBird => ("netbird", &["version"]),
        }
    }

    /// Every driver's profile extension, for messages: `.netbird`.
    #[must_use]
    pub fn extensions() -> String {
        Self::ALL
            .iter()
            .map(|driver| format!(".{}", driver.slug()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    #[must_use]
    pub fn from_extension(extension: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|driver| driver.slug() == extension)
    }

    /// The mark its daemon puts on its own traffic (Linux), which the kill
    /// switch lets out. Kernel `WireGuard` sends from a socket with no process
    /// group, so the group alone does not cover it there.
    #[must_use]
    pub const fn transport_mark(self) -> Option<u32> {
        match self {
            Self::NetBird => Some(netbird::MARK),
        }
    }

    /// Its hosted service, for a network added by name alone.
    const fn default_server(self) -> &'static str {
        match self {
            Self::NetBird => "https://api.netbird.io",
        }
    }

    /// Every driver's name, for counts: `NetBird`.
    #[must_use]
    pub fn names() -> String {
        Self::ALL.map(Self::name).join("/")
    }

    /// The interface its daemon is told to create.
    #[must_use]
    pub const fn interface(self) -> &'static str {
        match self {
            Self::NetBird => crate::platform::NETBIRD_INTERFACE,
        }
    }

    const fn app(self) -> AppInstall {
        match self {
            Self::NetBird => netbird::APP,
        }
    }

    fn daemon(self, state_dir: &Path) -> Launch {
        match self {
            Self::NetBird => netbird::daemon(state_dir),
        }
    }

    fn control(self, socket: &Path) -> Vec<String> {
        match self {
            Self::NetBird => netbird::control(socket),
        }
    }

    fn up(self, profile: &MeshProfile, key_file: Option<&Path>) -> Vec<String> {
        match self {
            Self::NetBird => netbird::up(profile, key_file, self.interface()),
        }
    }

    const fn down(self) -> &'static [&'static str] {
        match self {
            Self::NetBird => netbird::DOWN,
        }
    }

    const fn status(self) -> &'static [&'static str] {
        match self {
            Self::NetBird => netbird::STATUS,
        }
    }

    const fn networks(self) -> &'static [&'static str] {
        match self {
            Self::NetBird => netbird::NETWORKS,
        }
    }

    fn parse_status(self, json: &[u8]) -> Result<MeshStatus, String> {
        match self {
            Self::NetBird => netbird::parse_status(json),
        }
    }

    fn parse_networks(self, text: &str) -> Vec<RoutedNetwork> {
        match self {
            Self::NetBird => netbird::parse_networks(text),
        }
    }

    fn profile_from_app(self, dir: &Path) -> Result<MeshProfile, String> {
        match self {
            Self::NetBird => netbird::profile_from_app(dir),
        }
    }

    /// Where a network's daemon writes its log (root only).
    #[must_use]
    pub fn log_path(self, profile_id: &ProfileId) -> PathBuf {
        self.state_dir(profile_id).join(match self {
            Self::NetBird => netbird::LOG_FILE,
        })
    }

    fn state_dir(self, profile_id: &ProfileId) -> PathBuf {
        Path::new(STATE_ROOT)
            .join(self.slug())
            .join(profile_id.digest_key(8))
    }

    /// One socket per profile, outside wherever the vendor's CLI looks for a
    /// daemon on its own.
    fn socket(self, profile_id: &ProfileId) -> PathBuf {
        PathBuf::from(format!(
            "/var/run/vortix-{}-{}.sock",
            self.slug(),
            profile_id.digest_key(8)
        ))
    }
}

impl std::fmt::Display for MeshDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// How the vendor's own app is installed, for moving from it.
struct AppInstall {
    state_dir: &'static str,
    /// Present and answering while its service runs.
    socket: &'static str,
    /// The file in its state directory (and in Vortix's) that holds the identity.
    identity: &'static str,
    /// Its CLI's arguments that stop its service, then keep it stopped after
    /// a reboot.
    stop: [&'static [&'static str]; 2],
    /// Its CLI's arguments that bring its service back.
    restore: [&'static [&'static str]; 2],
}

/// The daemon's program, arguments and environment.
struct Launch {
    program: &'static str,
    args: Vec<String>,
    env: Vec<(&'static str, String)>,
}

/// What a mesh profile file holds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MeshProfile {
    /// The network's control server (`NetBird`'s management URL).
    pub server_url: String,
    /// Registers this device on first connect; unused once it has an identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    /// The vendor app's identity file, copied in on first connect so this
    /// device stays the same peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<PathBuf>,
}

impl MeshProfile {
    /// Read and parse the profile at `path`.
    pub fn parse_file(path: &Path) -> Result<Self, String> {
        Self::parse(&crate::profile::read_profile_body(path)?)
    }

    pub fn parse(content: &str) -> Result<Self, String> {
        let profile: Self = toml::from_str(content).map_err(|error: toml::de::Error| {
            // The error's own text quotes the line, which may hold the key.
            let line = error
                .span()
                .map_or(0, |span| content[..span.start].matches('\n').count() + 1);
            format!("Invalid profile (line {line}): {}", error.message())
        })?;
        profile.server()?;
        Ok(profile)
    }

    /// Host and port of the control server.
    pub fn server(&self) -> Result<(String, u16), String> {
        server(&self.server_url)
    }
}

/// A server URL's host and port (443 for https, 80 for http by default).
fn server(url: &str) -> Result<(String, u16), String> {
    let (rest, default_port) = url
        .strip_prefix("https://")
        .map(|rest| (rest, 443))
        .or_else(|| url.strip_prefix("http://").map(|rest| (rest, 80)))
        .ok_or("the server URL must start with https:// or http://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => v6.split_once(']').unwrap_or((v6, "")),
        None => authority.split_once(':').unwrap_or((authority, "")),
    };
    let port = match port.trim_start_matches(':') {
        "" => default_port,
        port => port
            .parse()
            .map_err(|_| format!("the server URL has a bad port: {port}"))?,
    };
    if host.is_empty() {
        return Err("the server URL has no host".into());
    }
    Ok((host.to_string(), port))
}

/// The vendor app's state directory, if `dir` is one: its active network
/// becomes a profile that takes over that identity.
#[must_use]
pub fn app_driver(dir: &Path) -> Option<MeshDriver> {
    MeshDriver::ALL
        .into_iter()
        .find(|driver| dir.join(driver.app().identity).is_file())
}

/// `netbird` or `netbird https://nb.example.com`, typed where a file would go:
/// a profile for that network that signs in on first connect. With no server,
/// the one the vendor's app on this computer uses, else its hosted service.
#[must_use]
pub fn profile_from_words(words: &str) -> Option<(MeshDriver, Result<String, String>)> {
    profile_from_words_in(words, Path::new("/"))
}

fn profile_from_words_in(words: &str, root: &Path) -> Option<(MeshDriver, Result<String, String>)> {
    let mut words = words.split_whitespace();
    let first = words.next()?;
    let driver = MeshDriver::ALL
        .into_iter()
        .find(|driver| first.eq_ignore_ascii_case(driver.slug()))?;
    let server_url = match words.next() {
        Some(_) if words.next().is_some() => Err("a server URL has no spaces".to_string()),
        // A bare server name means its https address.
        Some(url) if url.contains("://") => Ok(url.to_string()),
        Some(host) => Ok(format!("https://{host}")),
        None => app_server(
            driver,
            &root.join(driver.app().state_dir.trim_start_matches('/')),
        )
        .map(|server| server.unwrap_or_else(|| driver.default_server().to_string())),
    };
    let text = server_url.and_then(|server_url| {
        let profile = MeshProfile {
            server_url,
            auth_key: None,
            identity: None,
        };
        profile.server()?;
        toml::to_string(&profile).map_err(|error| error.to_string())
    });
    Some((driver, text))
}

/// The server the vendor's app uses, when the app is set up on this computer.
fn app_server(driver: MeshDriver, dir: &Path) -> Result<Option<String>, String> {
    if let Err(error) = std::fs::read_dir(dir) {
        return match error.kind() {
            std::io::ErrorKind::PermissionDenied => Err(format!(
                "the {driver} app is set up on this computer: run with sudo to use its \
                 server, or name one: {} https://server.url",
                driver.slug()
            )),
            _ => Ok(None),
        };
    }
    Ok(driver.profile_from_app(dir).ok().map(|app| app.server_url))
}

/// A new network's name: its server's host, or the vendor's for its hosted
/// service.
#[must_use]
pub fn network_name(driver: MeshDriver, profile: &str) -> String {
    let host = |url: &str| server(url).ok().map(|(host, _)| host);
    MeshProfile::parse(profile)
        .ok()
        .and_then(|profile| host(&profile.server_url))
        .filter(|server| Some(server) != host(driver.default_server()).as_ref())
        .unwrap_or_else(|| driver.slug().to_string())
}

/// What `v` adds after a mesh profile: the settings its network's own client
/// got from the server, as `name = value` lines (the private key for the
/// viewer to mask), or why there are none yet.
#[must_use]
pub fn client_config(driver: MeshDriver, profile_id: &ProfileId) -> String {
    let state_dir = driver.state_dir(profile_id);
    let rows = match driver {
        MeshDriver::NetBird => netbird::client_config(&state_dir),
    };
    let name = driver.name();
    match rows {
        Err(error) => format!("# {name} client: {error}\n"),
        Ok(Some(rows)) => {
            use std::fmt::Write as _;
            let mut text = format!("# {name} client (set by the server at connect)\n");
            for (key, value) in rows {
                let _ = writeln!(text, "{key} = {value}");
            }
            let _ = writeln!(text, "StateFolder = {}", state_dir.display());
            text
        }
        Ok(None) => format!(
            "# {name} client: not connected yet; the server sets the rest at first connect.\n"
        ),
    }
}

/// The profile file that moves the vendor app's active network here.
pub fn profile_from_app(driver: MeshDriver, dir: &Path) -> Result<String, String> {
    let profile = driver.profile_from_app(dir)?;
    profile.server()?;
    toml::to_string(&profile).map_err(|error| error.to_string())
}

/// A daemon's state, in the terms every mesh network shares.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MeshStatus {
    pub state: MeshState,
    /// This device's address in the network.
    pub address: String,
    /// The control server, `host:port`.
    pub server: String,
    /// Why the control server cannot be reached, when it cannot.
    pub error: String,
    pub rx: u64,
    pub tx: u64,
    pub peers: Vec<MeshPeer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshState {
    Connected,
    /// No identity, or the network refused the one it has; the vendor's word.
    NeedsLogin(String),
    Other(String),
}

impl Default for MeshState {
    fn default() -> Self {
        Self::Other(String::new())
    }
}

impl MeshStatus {
    /// The session the scanner reports for a running network.
    fn session(self) -> crate::control::scanner::ActiveSession {
        crate::control::scanner::ActiveSession {
            details: crate::tunnel::DetailedConnectionInfo {
                internal_ip: self.address,
                endpoint: self.server,
                transfer_rx: self.rx.to_string(),
                transfer_tx: self.tx.to_string(),
                peers: self.peers,
                ..Default::default()
            },
            needs_sign_in: matches!(self.state, MeshState::NeedsLogin(_)),
            ..Default::default()
        }
    }
}

/// The mesh transport for one connect or disconnect.
#[derive(Debug, Clone)]
pub struct MeshTunnel {
    driver: MeshDriver,
    connect_timeout: Duration,
    generation: Option<u64>,
    execution_context: Option<TunnelExecutionContext>,
}

impl MeshTunnel {
    #[must_use]
    pub fn new(driver: MeshDriver, connect_timeout_secs: u64) -> Self {
        Self {
            driver,
            connect_timeout: Duration::from_secs(connect_timeout_secs),
            generation: None,
            execution_context: None,
        }
    }

    #[must_use]
    pub fn for_generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }

    #[must_use]
    pub fn with_execution_context(mut self, context: TunnelExecutionContext) -> Self {
        self.execution_context = Some(context);
        self
    }

    fn remaining(&self) -> Result<Duration, TunnelError> {
        let Some(context) = &self.execution_context else {
            return Ok(self.connect_timeout);
        };
        if context.cancellation.is_cancelled() {
            return Err(TunnelError::Cancelled);
        }
        let remaining = self
            .connect_timeout
            .min(context.deadline.saturating_duration_since(Instant::now()));
        if remaining.is_zero() {
            return Err(TunnelError::Timeout(self.connect_timeout));
        }
        Ok(remaining)
    }

    pub fn up(&mut self, profile: &Profile) -> Result<TunnelHandle, TunnelError> {
        self.remaining()?;
        let driver = self.driver;
        let name = driver.name();
        let content = std::fs::read_to_string(&profile.config_path)?;
        let settings = MeshProfile::parse(&content).map_err(TunnelError::Other)?;
        let cli = binary(driver.slug())?;
        let app = driver.app();
        if app_running(driver) {
            let [stop, uninstall] = stop_commands(driver);
            return Err(TunnelError::Other(format!(
                "the {name} app's service is running, and only one {name} can run at a time: \
                 stop it with `{stop}` (and `{uninstall}` so it stays stopped after a reboot)"
            )));
        }
        let socket = driver.socket(&profile.id);
        if other_network_running(driver, &socket) {
            return Err(TunnelError::Other(format!(
                "another {name} network is connected, and only one {name} can run at a time: \
                 disconnect it first"
            )));
        }
        let state_dir = driver.state_dir(&profile.id);
        create_private_dir(&state_dir)?;
        let own_identity = state_dir.join(app.identity);
        if let (Some(identity), false) = (&settings.identity, own_identity.exists()) {
            write_private(&own_identity, &read_app_identity(&app, identity)?)?;
        }
        let _ = std::fs::remove_file(&socket);

        let mut identity = ManagedProcessId::generate(profile.id.clone())
            .map_err(|error| TunnelError::Subprocess(format!("allocate ownership: {error}")))?;
        if let Some(generation) = self.generation {
            identity.generation = generation;
        }
        let launch = driver.daemon(&state_dir);
        let mut daemon = command(
            &binary(launch.program)?,
            driver.control(&socket),
            launch.args,
        );
        daemon.env.extend(
            launch
                .env
                .into_iter()
                .map(|(key, value)| (key.into(), value)),
        );
        daemon.firewall_group = Some(crate::control::killswitch::TRANSPORT_GROUP);
        let custody = crate::process::custodian::spawn_custodian(
            identity.clone(),
            daemon,
            vec![socket.clone()],
            None,
        )
        .map_err(|error| TunnelError::Subprocess(format!("start the {name} daemon: {error}")))?;

        let started = self.connect(profile, &settings, &cli, &socket, &state_dir, &custody);
        if let Err(error) = started {
            return Err(
                match crate::process::custodian::remote_stop_after_startup(&custody) {
                    Ok(()) => error,
                    Err(stop) => TunnelError::Subprocess(format!(
                        "{error}; stopping the {name} daemon also failed: {stop}"
                    )),
                },
            );
        }
        Ok(TunnelHandle {
            profile_id: profile.id.clone(),
            display_name: profile.display_name.clone(),
            interface_name: driver.interface().into(),
            pid: Some(custody.pid),
            started_at: SystemTime::now(),
            kind: TunnelKindTag::Mesh,
            generation: identity.generation,
            handshake: None,
            probe_receipts: Vec::new(),
            process_ownership: Some(identity),
            teardown_config: None,
            dns_request: crate::control::dns::DnsRequest::default(),
            openvpn_routes: None,
        })
    }

    /// Bring the network up through a running daemon.
    fn connect(
        &self,
        profile: &Profile,
        settings: &MeshProfile,
        cli: &Path,
        socket: &Path,
        state_dir: &Path,
        custody: &crate::process::CustodianHandshake,
    ) -> Result<(), TunnelError> {
        let driver = self.driver;
        wait_for(
            socket,
            self.remaining()?,
            custody,
            &driver.log_path(&profile.id),
        )?;
        let budget = self.remaining()?;
        // A fresh daemon may not report that it needs a login, so the key goes
        // with every connect; a registered device logs in by its own key.
        let key_file = settings
            .auth_key
            .as_deref()
            .map(|key| write_key_file(state_dir, key))
            .transpose()?;
        let mut up = command(
            cli,
            driver.control(socket),
            driver.up(settings, key_file.as_deref()),
        );
        // A sign-in gets its own window; anything else keeps the connect's.
        up.timeout = Some(budget.max(LOGIN_WAIT));
        let (lines, printed) = std::sync::mpsc::channel();
        up.stdout_lines = Some(lines);
        let stop_up = std::sync::Arc::new(AtomicBool::new(false));
        up.stop = Some(stop_up.clone());
        let progress = self
            .execution_context
            .as_ref()
            .and_then(|context| context.progress.as_ref());
        let cancellation = self
            .execution_context
            .as_ref()
            .map(|context| &context.cancellation);
        let done = AtomicBool::new(false);
        let signing_in = AtomicBool::new(false);
        let timed_out = AtomicBool::new(false);
        let started = Instant::now();
        let outcome = std::thread::scope(|scope| {
            scope.spawn(|| {
                for line in printed {
                    if let Some(text) = sign_in(&line, profile) {
                        signing_in.store(true, Ordering::Release);
                        if let Some(progress) = progress {
                            let _ = progress.send(text);
                        }
                    }
                }
            });
            // On a disconnect, or when no sign-in link came within the connect's
            // own budget, end it: `down` stops a sign-in; a daemon retrying a
            // server it cannot reach, and its client, only stop when stopped.
            scope.spawn(|| {
                while !done.load(Ordering::Acquire) {
                    let cancelled = cancellation.is_some_and(TunnelCancellation::is_cancelled);
                    let overdue = !signing_in.load(Ordering::Acquire) && started.elapsed() > budget;
                    if cancelled || overdue {
                        timed_out.store(overdue, Ordering::Release);
                        if cancelled {
                            let _ = run(driver, cli, socket, driver.down());
                        }
                        stop_up.store(true, Ordering::Release);
                        let _ = crate::process::custodian::remote_stop_after_startup(custody);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
            let outcome = crate::process::run(up);
            done.store(true, Ordering::Release);
            outcome
        });
        if let Some(key_file) = &key_file {
            let _ = std::fs::remove_file(key_file);
        }
        if timed_out.load(Ordering::Acquire) {
            let server = settings.server().map_or_else(
                |_| settings.server_url.clone(),
                |(host, port)| format!("{host}:{port}"),
            );
            return Err(TunnelError::Other(format!(
                "the {} server {server} timed out after {}s: check its address and the network",
                driver.name(),
                budget.as_secs()
            )));
        }
        if signing_in.load(Ordering::Acquire)
            && matches!(outcome, Err(crate::process::ProcessError::Timeout { .. }))
        {
            return Err(TunnelError::Other(format!(
                "the sign-in was not finished within {} min: connect again for a new link",
                LOGIN_WAIT.as_secs().div_ceil(60)
            )));
        }
        let outcome = outcome.map_err(|error| TunnelError::Subprocess(error.to_string()))?;
        let after = status(driver, cli, socket)?;
        if !outcome.success() || after.state != MeshState::Connected {
            return Err(up_failure(
                driver,
                settings,
                &after,
                &String::from_utf8_lossy(&outcome.stderr),
            ));
        }
        Ok(())
    }

    pub fn down(&mut self, handle: &TunnelHandle) -> Result<(), TunnelError> {
        let name = self.driver.name();
        let identity = match handle.process_ownership.clone() {
            Some(identity) => Some(identity),
            None => crate::process::custodian::load_identity(&handle.profile_id)
                .map_err(|error| TunnelError::Subprocess(format!("{name} ownership: {error}")))?,
        };
        let Some(identity) = identity else {
            return Ok(());
        };
        // Stopping the daemon also takes the network down; `down` first
        // makes that quick enough for the custodian's grace period.
        if let Ok(cli) = binary(self.driver.slug()) {
            let socket = self.driver.socket(&handle.profile_id);
            let _ = run(self.driver, &cli, &socket, self.driver.down());
        }
        crate::process::custodian::remote_stop(&identity).map_err(|error| {
            TunnelError::Subprocess(format!("{name} daemon did not stop: {error}"))
        })
    }
}

/// A running network as the scanner reports it. Without its status (a reader
/// that is not root cannot ask the daemon) the session still shows, unfilled.
#[must_use]
pub fn observe(
    driver: MeshDriver,
    profile_id: &ProfileId,
) -> Option<crate::control::scanner::ActiveSession> {
    let custody = crate::process::custodian::running(profile_id)?;
    let socket = driver.socket(profile_id);
    let cli = binary(driver.slug()).ok();
    let mut session = cli
        .as_ref()
        .and_then(|cli| status(driver, cli, &socket).ok())
        .map(MeshStatus::session)
        .unwrap_or_default();
    match cli
        .as_ref()
        .and_then(|cli| run(driver, cli, &socket, driver.networks()).ok())
        .filter(crate::process::CommandOutcome::success)
    {
        Some(listed) => session.details.networks = driver.parse_networks(&listed.stdout_lossy()),
        None => session.networks_unread = true,
    }
    session.details.interface = driver.interface().into();
    session.details.interface_authoritative = true;
    session.details.pid = Some(custody.pid);
    Some(session)
}

/// The vendor's own app has its service running, which Vortix cannot run beside.
#[must_use]
pub fn app_running(driver: MeshDriver) -> bool {
    answers(Path::new(driver.app().socket))
}

/// What a user types to stop the vendor app's service and keep it stopped.
#[must_use]
pub fn stop_commands(driver: MeshDriver) -> [String; 2] {
    typed(driver, driver.app().stop)
}

/// What a user types to bring the vendor app's service back.
#[must_use]
pub fn restore_commands(driver: MeshDriver) -> [String; 2] {
    typed(driver, driver.app().restore)
}

fn typed(driver: MeshDriver, commands: [&[&str]; 2]) -> [String; 2] {
    commands.map(|args| format!("sudo {} {}", driver.slug(), args.join(" ")))
}

/// Stop the vendor app's service and keep it stopped after a reboot. Its
/// files stay, so reinstalling the service is the way back.
pub fn stop_app(driver: MeshDriver) -> Result<(), String> {
    let cli = binary(driver.slug()).map_err(|error| error.to_string())?;
    for args in driver.app().stop {
        let mut spec = CommandSpec::oneshot(
            cli.to_string_lossy(),
            args.iter().map(ToString::to_string).collect(),
        )
        .privilege(PrivilegeReq::Root);
        spec.timeout = Some(Duration::from_secs(30));
        let outcome = crate::process::run(spec).map_err(|error| error.to_string())?;
        if !outcome.success() {
            return Err(format!(
                "`{} {}` failed: {}",
                driver.slug(),
                args.join(" "),
                String::from_utf8_lossy(&outcome.stderr).trim()
            ));
        }
    }
    Ok(())
}

/// Remove a deleted profile's state: its identity must not outlive it.
pub fn forget(driver: MeshDriver, profile_id: &ProfileId) -> std::io::Result<()> {
    match std::fs::remove_dir_all(driver.state_dir(profile_id)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Whether this process can remove a profile's identity: as root, or when
/// there is none.
#[must_use]
pub fn can_forget(driver: MeshDriver, profile_id: &ProfileId) -> bool {
    crate::platform::is_root() || absent(&driver.state_dir(profile_id))
}

/// Known not to exist; a directory this user cannot read may hide it.
fn absent(path: &Path) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// A daemon listens on this socket; a file left by a crash does not count.
fn answers(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

/// Another network of this vendor that Vortix started is running: its daemons
/// share one interface and port.
fn other_network_running(driver: MeshDriver, own: &Path) -> bool {
    let prefix = format!("vortix-{}-", driver.slug());
    std::fs::read_dir("/var/run").is_ok_and(|entries| {
        entries.flatten().map(|entry| entry.path()).any(|path| {
            path != own
                && path
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|name| name.starts_with(&prefix))
                && answers(&path)
        })
    })
}

fn binary(name: &str) -> Result<PathBuf, TunnelError> {
    crate::platform::find_binary_path(name)
        .ok_or_else(|| {
            TunnelError::Subprocess(format!(
                "{name} was not found on PATH (install it: {})",
                crate::platform::install_hint(name)
            ))
        })?
        .canonicalize()
        .map_err(TunnelError::Io)
}

fn command(program: &Path, control: Vec<String>, args: Vec<String>) -> CommandSpec {
    let mut spec = CommandSpec::oneshot(
        program.to_string_lossy(),
        args.into_iter().chain(control).collect(),
    )
    .privilege(PrivilegeReq::Root);
    spec.env_clear = true;
    spec.env.insert("PATH".into(), PATH.into());
    spec
}

/// One short command against a running daemon.
fn run(
    driver: MeshDriver,
    cli: &Path,
    socket: &Path,
    args: &[&str],
) -> Result<crate::process::CommandOutcome, TunnelError> {
    let mut spec = command(
        cli,
        driver.control(socket),
        args.iter().map(ToString::to_string).collect(),
    );
    spec.timeout = Some(Duration::from_secs(10));
    crate::process::run(spec).map_err(|error| TunnelError::Subprocess(error.to_string()))
}

fn status(driver: MeshDriver, cli: &Path, socket: &Path) -> Result<MeshStatus, TunnelError> {
    let outcome = run(driver, cli, socket, driver.status())?;
    if !outcome.success() {
        return Err(TunnelError::Subprocess(format!(
            "{} status: {}",
            driver.slug(),
            String::from_utf8_lossy(&outcome.stderr).trim()
        )));
    }
    driver
        .parse_status(&outcome.stdout)
        .map_err(|error| TunnelError::MalformedStatus(format!("{} status: {error}", driver.slug())))
}

/// The sign-in link in a line the client prints, and the rest of that line
/// (a code to enter, when the link does not carry it).
fn login_link(printed: &str) -> Option<(&str, &str)> {
    let trimmed = printed.trim();
    let (url, rest) = trimmed.split_once(' ').unwrap_or((trimmed, ""));
    url.starts_with("https://").then_some((url, rest.trim()))
}

/// For a line with the sign-in link: open it in the user's browser, and say
/// what to do.
fn sign_in(printed: &str, profile: &Profile) -> Option<String> {
    let (link, rest) = login_link(printed)?;
    let opened = crate::platform::open_in_browser(link, &profile.config_path);
    Some(login_notice(link, rest, &profile.display_name, opened))
}

/// What to tell the user once the client prints its sign-in link.
fn login_notice(link: &str, rest: &str, name: &str, opened: bool) -> String {
    let minutes = LOGIN_WAIT.as_secs().div_ceil(60);
    let link = [link, rest].join(" ").trim().to_string();
    // A link that returns to localhost works only in a browser on this computer.
    let place = if link.contains("localhost") {
        "on this computer"
    } else {
        "on any device"
    };
    if opened {
        format!(
            "Sign in to '{name}' in your browser, which should have opened; Vortix connects \
             when you are done (within {minutes} min).\n\nNo browser? Open this link {place}:\n{link}"
        )
    } else {
        format!(
            "Sign in to '{name}': open this link in a browser {place} \
             (within {minutes} min).\n\n{link}"
        )
    }
}

fn up_failure(
    driver: MeshDriver,
    settings: &MeshProfile,
    status: &MeshStatus,
    stderr: &str,
) -> TunnelError {
    let name = driver.name();
    if let Some(message) = server_overridden(name, settings, &status.server) {
        return TunnelError::Other(message);
    }
    // An unreachable server also leaves a new device needing a login; the
    // server is the cause to report.
    if !status.error.is_empty() {
        return TunnelError::Other(format!("{name} server: {}", status.error));
    }
    let unreachable = [
        "deadline exceeded",
        "connection refused",
        "no such host",
        "network is unreachable",
    ];
    if unreachable.iter().any(|sign| stderr.contains(sign)) {
        return TunnelError::Other(format!(
            "the {name} server {} cannot be reached: check its address and the network",
            status.server
        ));
    }
    if stderr.contains("no peer auth method provided") {
        return TunnelError::AuthFailed(format!(
            "this {name} server has no sign-in page: ask its admin for a setup key and add it \
             to the profile as auth_key"
        ));
    }
    if let MeshState::NeedsLogin(why) = &status.state {
        return TunnelError::AuthFailed(format!("{name} refused this device ({why})"));
    }
    let detail = stderr.trim();
    TunnelError::Other(if detail.is_empty() {
        format!("{name} did not connect ({:?})", status.state)
    } else {
        format!("{} up: {detail}", driver.slug())
    })
}

/// The daemon's control socket appears, unless the daemon exits first: then
/// the last line of its log says why.
fn wait_for(
    socket: &Path,
    timeout: Duration,
    custody: &crate::process::CustodianHandshake,
    log: &Path,
) -> Result<(), TunnelError> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if socket.exists() {
            return Ok(());
        }
        if matches!(
            crate::process::custodian::remote_status(&custody.identity),
            Ok(false) | Err(crate::process::custodian::CustodianError::NotOwned)
        ) {
            let text =
                String::from_utf8_lossy(&std::fs::read(log).unwrap_or_default()).into_owned();
            let last = text
                .lines()
                .rfind(|line| !line.trim().is_empty())
                .map_or_else(|| format!("see {}", log.display()), str::to_string);
            return Err(TunnelError::DaemonExited(last));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(TunnelError::Timeout(timeout))
}

fn create_private_dir(dir: &Path) -> Result<(), TunnelError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// The profile file is user-editable but read as root, so only a root-owned
/// `.json` file inside the vendor app's state directory is accepted.
fn read_app_identity(app: &AppInstall, path: &Path) -> Result<Vec<u8>, TunnelError> {
    use std::os::unix::fs::MetadataExt as _;
    let refuse = |why: &str| {
        TunnelError::Other(format!(
            "cannot use {} as the app's identity: {why}",
            path.display()
        ))
    };
    let real = path
        .canonicalize()
        .map_err(|error| refuse(&error.to_string()))?;
    let root = Path::new(app.state_dir)
        .canonicalize()
        .map_err(|error| refuse(&error.to_string()))?;
    let meta = std::fs::metadata(&real).map_err(|error| refuse(&error.to_string()))?;
    if !real.starts_with(&root)
        || real.extension().and_then(std::ffi::OsStr::to_str) != Some("json")
        || !meta.is_file()
        || meta.uid() != 0
    {
        return Err(refuse(&format!(
            "it must be a root-owned .json file in {}",
            app.state_dir
        )));
    }
    std::fs::read(&real).map_err(|error| refuse(&error.to_string()))
}

/// Root-only, and never over an existing file.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), TunnelError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)?;
    Ok(())
}

/// The daemon reports a server other than the profile's when something on
/// this computer overrides it, such as an organization's device management.
fn server_overridden(name: &str, settings: &MeshProfile, reported: &str) -> Option<String> {
    if !reported.contains(':') {
        return None;
    }
    let (host, port) = server(&format!("https://{reported}")).ok()?;
    let (ours, our_port) = settings.server().ok()?;
    (!host.eq_ignore_ascii_case(&ours) || port != our_port).then(|| {
        format!(
            "{name} on this computer is set to use {host}, not {ours} (your organization may \
             manage it): use this network on another device, or ask your IT team"
        )
    })
}

fn write_key_file(state_dir: &Path, key: &str) -> Result<PathBuf, TunnelError> {
    let path = state_dir.join("auth-key");
    let _ = std::fs::remove_file(&path);
    write_private(&path, key.trim().as_bytes())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identity_behind_an_unreadable_directory_is_not_assumed_gone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        assert!(absent(&dir.path().join("none")));
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let hidden = absent(&locked.join("identity"));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(crate::platform::is_root() || !hidden);
    }

    /// A daemon that exits before its socket appears is reported at once,
    /// with its log's last line, not after the whole connect timeout.
    #[test]
    fn a_daemon_that_exits_at_start_is_not_a_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("netbird.log");
        std::fs::write(
            &log,
            "INFO starting\nFATAL listen udp :51820: address already in use\n\n",
        )
        .unwrap();
        let identity =
            crate::process::ManagedProcessId::generate(ProfileId::generate().unwrap()).unwrap();
        let gone = crate::process::CustodianHandshake {
            identity,
            pid: u32::MAX,
            operation_id: None,
        };
        let start = Instant::now();
        let error = wait_for(
            &dir.path().join("sock"),
            Duration::from_secs(5),
            &gone,
            &log,
        )
        .unwrap_err();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(
            matches!(&error, TunnelError::DaemonExited(why) if why.ends_with("address already in use")),
            "{error}"
        );
    }

    #[test]
    fn a_server_overridden_on_this_computer_is_named() {
        let company = MeshProfile {
            server_url: "https://nb.corp.example".into(),
            auth_key: None,
            identity: None,
        };
        assert_eq!(
            server_overridden("NetBird", &company, "nb.corp.example:443"),
            None
        );
        assert_eq!(server_overridden("NetBird", &company, ""), None);
        let message = server_overridden("NetBird", &company, "spider.example.com:443").unwrap();
        assert!(message.contains("set to use spider.example.com, not nb.corp.example"));
        assert!(server_overridden("NetBird", &company, "nb.corp.example:33073").is_some());
        let v6 = MeshProfile {
            server_url: "https://[2001:db8::1]:443".into(),
            auth_key: None,
            identity: None,
        };
        assert_eq!(server_overridden("NetBird", &v6, "[2001:db8::1]:443"), None);
        assert!(server_overridden("NetBird", &v6, "[2001:db8::2]:443").is_some());
    }

    #[test]
    fn a_driver_is_found_by_its_extension_only() {
        for driver in MeshDriver::ALL {
            assert_eq!(MeshDriver::from_extension(driver.slug()), Some(driver));
        }
        assert_eq!(MeshDriver::from_extension("conf"), None);
    }

    /// Typing the vendor's name adds its hosted network; a URL after it, a
    /// self-hosted one. Anything else is not a mesh network.
    #[test]
    fn a_network_is_added_by_name() {
        let nothing_installed = tempfile::tempdir().unwrap();
        let profile = |words: &str| {
            let (driver, text) = profile_from_words_in(words, nothing_installed.path())?;
            Some((driver, MeshProfile::parse(&text.ok()?).ok()?.server_url))
        };
        assert_eq!(
            profile("netbird"),
            Some((MeshDriver::NetBird, "https://api.netbird.io".into()))
        );
        assert_eq!(
            profile(" netbird  https://nb.corp.example:33073 "),
            Some((MeshDriver::NetBird, "https://nb.corp.example:33073".into()))
        );
        assert_eq!(
            profile("netbird nb.corp.example"),
            Some((MeshDriver::NetBird, "https://nb.corp.example".into()))
        );
        assert!(profile_from_words("netbird ftp://nb.corp").is_some_and(|(_, text)| text.is_err()));
        assert!(
            profile_from_words("netbird https://nb corp").is_some_and(|(_, text)| text.is_err())
        );
        assert!(profile_from_words("work.conf").is_none());
        assert!(
            profile_from_words("NetBird").is_some(),
            "the name as the docs write it"
        );
        assert!(profile_from_words("").is_none());
    }

    /// A bare name joins the server the vendor's app here uses; a server
    /// named after it always wins.
    #[test]
    fn a_bare_name_uses_the_apps_server_when_the_app_is_set_up() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("var/lib/netbird");
        std::fs::create_dir_all(&app).unwrap();
        let server = |words: &str| {
            let (_, text) = profile_from_words_in(words, root.path()).unwrap();
            text.map(|text| MeshProfile::parse(&text).unwrap().server_url)
        };
        assert_eq!(
            server("netbird").unwrap(),
            "https://api.netbird.io",
            "not set up"
        );
        std::fs::write(
            app.join("default.json"),
            r#"{"ManagementURL": {"Scheme": "https", "Host": "nb.corp.example:443"}}"#,
        )
        .unwrap();
        assert_eq!(server("netbird").unwrap(), "https://nb.corp.example:443");
        assert_eq!(
            server("netbird https://other.example").unwrap(),
            "https://other.example"
        );

        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = server("netbird");
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o700)).unwrap();
        if !crate::platform::is_root() {
            assert!(unreadable.unwrap_err().contains("run with sudo"));
        }
    }

    #[test]
    fn a_network_is_named_after_its_server() {
        let name =
            |url: &str| network_name(MeshDriver::NetBird, &format!("server_url = \"{url}\"\n"));
        assert_eq!(name("https://spider.example.com"), "spider.example.com");
        assert_eq!(name("https://nb.corp.example:33073"), "nb.corp.example");
        assert_eq!(
            name("https://api.netbird.io"),
            "netbird",
            "the hosted service"
        );
        assert_eq!(network_name(MeshDriver::NetBird, "not toml"), "netbird");
    }

    #[test]
    fn only_the_sign_in_link_becomes_a_notice() {
        let printed = "https://idp.example/device and enter the code AB12 to authenticate.";
        let (link, rest) = login_link(printed).unwrap();
        assert_eq!(
            link, "https://idp.example/device",
            "only the link is opened"
        );
        for other in ["Use this URL to log in:", "", "Connected", "http://plain"] {
            assert_eq!(login_link(other), None, "{other}");
        }
        let opened = login_notice(link, rest, "work", true);
        assert!(opened.starts_with("Sign in to 'work' in your browser"));
        assert!(opened.contains("(within 5 min)"), "{opened}");
        assert!(opened
            .ends_with("\nhttps://idp.example/device and enter the code AB12 to authenticate."));
        let back_here = "https://idp.example/auth?redirect_uri=http%3A%2F%2Flocalhost%3A53000%2F";
        for opened in [true, false] {
            let notice = login_notice(back_here, "", "work", opened);
            assert!(notice.contains("on this computer"), "{notice}");
        }
        let elsewhere = login_notice(link, "", "work", false);
        assert!(
            elsewhere.contains("on any device")
                && elsewhere.ends_with("\nhttps://idp.example/device")
        );
    }

    #[test]
    fn up_failure_names_the_server_then_the_refusal_then_the_client() {
        let failure = |state, error: &str, stderr| {
            up_failure(
                MeshDriver::NetBird,
                &MeshProfile {
                    server_url: "https://api.netbird.io".into(),
                    auth_key: None,
                    identity: None,
                },
                &MeshStatus {
                    state,
                    error: error.into(),
                    ..MeshStatus::default()
                },
                stderr,
            )
        };
        assert!(matches!(
            failure(MeshState::NeedsLogin("SessionExpired".into()), "", ""),
            TunnelError::AuthFailed(_)
        ));
        assert!(failure(
            MeshState::NeedsLogin("NeedsLogin".into()),
            "dial tcp: i/o timeout",
            ""
        )
        .to_string()
        .ends_with("NetBird server: dial tcp: i/o timeout"));
        assert!(
            failure(MeshState::default(), "dial tcp: refused", "ignored")
                .to_string()
                .contains("dial tcp: refused")
        );
        assert!(failure(MeshState::default(), "", "interface wt0 is busy\n")
            .to_string()
            .ends_with("netbird up: interface wt0 is busy"));
        // NetBird reports a server it cannot reach as a failed login.
        let unreachable = failure(
            MeshState::NeedsLogin("LoginFailed".into()),
            "",
            "Error: daemon up failed: login backoff cycle failed: rpc error: code = DeadlineExceeded desc = create connection: dial context: context deadline exceeded",
        );
        assert!(!matches!(unreachable, TunnelError::AuthFailed(_)));
        assert!(
            unreachable.to_string().contains("cannot be reached"),
            "{unreachable}"
        );
        let no_sign_in = failure(
            MeshState::NeedsLogin("NeedsLogin".into()),
            "",
            "Error: login failed: rpc error: code = Unknown desc = no peer auth method provided, please use a setup key or interactive SSO login",
        );
        assert!(
            no_sign_in
                .to_string()
                .contains("has no sign-in page: ask its admin for a setup key"),
            "{no_sign_in}"
        );
    }

    /// The moved profile points at the app's identity, so the device stays the
    /// same peer, and parses back as a profile.
    #[test]
    fn the_app_state_dir_becomes_a_profile() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(app_driver(dir.path()), None);
        std::fs::write(
            dir.path().join("default.json"),
            r#"{"ManagementURL": {"Scheme": "https", "Host": "nb.corp.example:443"}}"#,
        )
        .unwrap();
        assert_eq!(app_driver(dir.path()), Some(MeshDriver::NetBird));
        let profile =
            MeshProfile::parse(&profile_from_app(MeshDriver::NetBird, dir.path()).unwrap())
                .unwrap();
        assert_eq!(profile.server_url, "https://nb.corp.example:443");
        assert_eq!(profile.identity, Some(dir.path().join("default.json")));
    }

    /// The profile is user-editable but read as root: an identity outside the
    /// app's state directory is refused, never copied.
    #[test]
    fn an_identity_outside_the_app_state_dir_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("default.json");
        std::fs::write(&elsewhere, "{}").unwrap();
        let app = MeshDriver::NetBird.app();
        assert!(read_app_identity(&app, &elsewhere).is_err());
        assert!(read_app_identity(&app, Path::new("/etc/passwd")).is_err());
    }

    /// toml quotes the offending line in its message; the key must not reach
    /// a log or the CLI that way.
    #[test]
    fn a_bad_profile_line_is_not_quoted_back() {
        for text in [
            "server_url = \"https://a\"\nauthkey = \"SECRET-KEY-123\"",
            "server_url = \"https://a\"\nauth_key = SECRET-KEY-123",
        ] {
            let error = MeshProfile::parse(text).unwrap_err();
            assert!(!error.contains("SECRET"), "{error}");
            assert!(error.contains("line 2"), "{error}");
        }
    }

    #[test]
    fn profile_parses_server_host_and_port() {
        let host = |url: &str| {
            MeshProfile::parse(&format!("server_url = \"{url}\"")).and_then(|p| p.server())
        };
        assert_eq!(
            host("https://api.netbird.io").unwrap(),
            ("api.netbird.io".into(), 443)
        );
        assert_eq!(
            host("https://nb.corp:33073/x").unwrap(),
            ("nb.corp".into(), 33073)
        );
        assert_eq!(host("http://10.0.0.5").unwrap(), ("10.0.0.5".into(), 80));
        assert_eq!(
            host("https://[fd00::1]:8443").unwrap(),
            ("fd00::1".into(), 8443)
        );
        assert!(host("ftp://x").is_err());
        assert!(host("https://").is_err());
        assert!(host("https://nb.corp:port").is_err());
        let keyed = MeshProfile::parse("server_url = \"https://a\"\nauth_key = \"K\"").unwrap();
        assert_eq!(keyed.auth_key.as_deref(), Some("K"));
    }
}
