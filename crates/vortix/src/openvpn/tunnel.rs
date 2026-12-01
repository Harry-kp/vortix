//! `OvpnTunnel` — `OpenVPN` impl of the `Tunnel` port.
//!
//! Spawns `OpenVPN` as a foreground child owned by the lifecycle
//! custodian, then polls the log for protocol readiness. `OpenVPN` never
//! self-daemonizes, so Vortix retains a reapable process-group owner.

use std::fmt::Write as FmtWrite;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use zeroize::Zeroizing;

use crate::config::secret::Secret;
use crate::process::ManagedProcessId;
use crate::process::{CommandSpec, PrivilegeReq};
use crate::profile::{unambiguous_legacy_artifact_key, Profile, ProfileId};
use crate::tunnel::OperationId;
use crate::tunnel::{TunnelError, TunnelExecutionContext, TunnelHandle, TunnelKindTag};
use tracing::{debug, info, warn};

use crate::openvpn::management::ManagementAuthError;
use crate::openvpn::parser::{
    credential_files, dns_setting, option_words, parse_ovpn_conf, parse_ovpn_file, DnsSetting,
};
use crate::openvpn::push::latest_completed_push_options;

/// Quality of the DNS intent recovered from an `OpenVPN` session log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OvpnDnsEvidence {
    /// A complete negotiation contained pushed DNS settings.
    Observed(crate::control::dns::DnsRequest),
    /// A complete negotiation contained no pushed DNS settings. Statically
    /// configured settings, if any, remain in the request.
    ExplicitlyEmpty(crate::control::dns::DnsRequest),
    /// The runtime log was missing or did not prove a completed negotiation.
    /// The configured request is returned separately from runtime evidence.
    Unavailable {
        configured: crate::control::dns::DnsRequest,
        reason: String,
    },
}

/// DNS and route truth parsed from one profile and one completed runtime-log
/// snapshot, so a renegotiation cannot mix evidence from different sessions.
pub(crate) struct OvpnRuntimeEvidence {
    pub(crate) dns: OvpnDnsEvidence,
    pub(crate) routes: crate::openvpn::routes::OpenVpnRouteEvidence,
}

/// Maximum wall-clock to wait for openvpn to create the unix
/// management socket after spawn. Typical macOS spawn takes <200ms; 5s gives
/// loaded systems ample headroom while still surfacing
/// catastrophic-spawn-failure within the user's attention span.
const OVPN_MGMT_SOCKET_TIMEOUT_MS: u64 = 5000;
const MAX_PORTABLE_UNIX_SOCKET_PATH_BYTES: usize = 103;
const MANAGED_CONFIG_MARKER: &str = "# managed-by: vortix openvpn custodian";

fn sanitize_managed_config(text: &str) -> Result<String, TunnelError> {
    // The import checks, again: the file may have been edited since.
    parse_ovpn_conf(text).map_err(|error| TunnelError::Subprocess(error.to_string()))?;
    let mut output = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let words = option_words(line);
        let mut tokens = words.iter().map(String::as_str);
        let first = tokens.next().unwrap_or_default().trim_start_matches('-');
        let is_dns =
            first.eq_ignore_ascii_case("dns") || !matches!(dns_setting(first, tokens), Ok(None));
        if !is_dns {
            output.push_str(line);
        }
    }
    Ok(output)
}

fn validate_managed_config(path: &Path) -> Result<String, TunnelError> {
    let body = std::fs::read_to_string(path)?;
    let sanitized = sanitize_managed_config(&body)?;
    // OpenVPN runs as root, so a profile could otherwise send any file to its server.
    let cwd = std::env::current_dir()?;
    let (uid, gid) = crate::config::owned_file::invoking_owner(path.parent().unwrap_or(&cwd))?;
    for (directive, file) in credential_files(&body) {
        let Ok(real) = std::fs::canonicalize(cwd.join(&file)) else {
            continue; // OpenVPN reports a missing file itself.
        };
        if !user_can_read(&real, uid, gid) {
            return Err(TunnelError::Subprocess(format!(
                "This profile's `{directive}` line reads credentials from {}, which only root can read. Vortix runs OpenVPN as root, so that line could send a protected file to the VPN server: point it at a file you can read, or delete it, then import the profile again.",
                file.display()
            )));
        }
    }
    Ok(sanitized)
}

/// Whether `uid`/`gid` may read `path` and search every directory above it,
/// by mode bits; supplementary groups are not consulted, so a file shared only
/// through one is refused.
fn user_can_read(path: &Path, uid: u32, gid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let allows = |path: &Path, bit: u32| {
        std::fs::metadata(path).is_ok_and(|meta| {
            let shift = if meta.uid() == uid {
                6
            } else if meta.gid() == gid {
                3
            } else {
                0
            };
            (meta.mode() >> shift) & bit != 0
        })
    };
    uid == 0 || allows(path, 0o4) && path.ancestors().skip(1).all(|dir| allows(dir, 0o1))
}

fn resolve_managed_endpoints(profile: &Profile, text: &str) -> Result<String, TunnelError> {
    if !profile.require_managed_endpoint_resolution {
        return Ok(text.to_owned());
    }
    let mut output = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let directive = line.split(['#', ';']).next().unwrap_or_default();
        let mut tokens = directive.split_whitespace();
        if !matches!(tokens.next(), Some(value) if value.eq_ignore_ascii_case("remote")) {
            output.push_str(line);
            continue;
        }
        let Some(host) = tokens.next() else {
            return Err(TunnelError::Subprocess(
                "managed OpenVPN remote is malformed".into(),
            ));
        };
        if host.parse::<std::net::IpAddr>().is_ok() {
            output.push_str(line);
            continue;
        }
        let port = tokens
            .next()
            .map_or(Ok(1194_u16), str::parse)
            .map_err(|_| {
                TunnelError::Subprocess("managed OpenVPN remote port is invalid".into())
            })?;
        let transport = tokens.next();
        let Some(address) = profile.resolved_endpoint(host, port) else {
            return Err(TunnelError::Subprocess(format!(
                "managed OpenVPN endpoint {host}:{port} has no unambiguous profile-bound resolution"
            )));
        };
        write!(output, "remote {address} {port}").expect("writing to String cannot fail");
        if let Some(transport) = transport {
            write!(output, " {transport}").expect("writing to String cannot fail");
        }
        if line.ends_with('\n') {
            output.push('\n');
        }
    }
    Ok(output)
}

fn prepare_managed_config(profile: &Profile) -> Result<String, TunnelError> {
    let sanitized = validate_managed_config(&profile.config_path)?;
    resolve_managed_endpoints(profile, &sanitized)
}

fn write_managed_config(
    profile: &Profile,
    identity: &ManagedProcessId,
    stripped: &str,
) -> Result<PathBuf, TunnelError> {
    // Keep the managed copy beside the source profile so relative CA, cert,
    // key, tls-auth, and script paths retain OpenVPN's established behavior.
    // The unpredictable ownership suffix plus O_NOFOLLOW secret-file writer
    // prevents a foreign file from being silently replaced.
    let parent = profile
        .config_path
        .parent()
        .ok_or_else(|| TunnelError::Subprocess("OpenVPN config has no parent directory".into()))?;
    let path = parent.join(format!(
        ".vortix-{}-{:016x}-{}.ovpn",
        profile.id,
        identity.generation,
        &identity.ownership_token[..16]
    ));
    let managed_body = format!(
        "{MANAGED_CONFIG_MARKER}\n# profile-id: {}\n# ownership-token: {}\n{stripped}",
        profile.id, identity.ownership_token
    );
    // A managed copy from an earlier run is dead the moment this one is
    // written, and it holds the profile's inline certificates and keys. They
    // were only removed on a clean teardown, so a crash or a kill left them
    // beside the profiles for good.
    remove_stale_managed_configs(parent, profile, &path);
    crate::config::secret::write_secret_file(&path, managed_body.as_bytes()).map_err(|error| {
        TunnelError::Subprocess(format!("write managed OpenVPN config: {error}"))
    })?;
    Ok(path)
}

/// Delete this profile's earlier managed copies, keeping the one just chosen.
fn remove_stale_managed_configs(parent: &Path, profile: &Profile, keep: &Path) {
    let prefix = format!(".vortix-{}-", profile.id);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == keep {
            continue;
        }
        let is_stale = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|name| name.starts_with(&prefix))
            && path.extension().and_then(std::ffi::OsStr::to_str) == Some("ovpn");
        if is_stale {
            let _ = std::fs::remove_file(&path);
        }
    }
}

/// Adapt the shared bounded management driver to the tunnel
/// error vocabulary. A non-empty answer selects the supported SCRV1 static
/// challenge; every other interactive challenge remains fail-closed.
fn drive_mgmt_auth(
    stream: UnixStream,
    user: &str,
    pass: &str,
    answer: &[u8],
    timeout: Duration,
) -> Result<(), TunnelError> {
    let challenge =
        (!answer.is_empty()).then_some(crate::openvpn::routes::OpenVpnChallengeKind::Static);
    crate::openvpn::management::authenticate(stream, user, pass, answer, challenge, timeout)
        .map_err(management_error)
}

/// Only a server rejection is `AuthFailed`: it is what clears saved credentials.
fn management_error(error: ManagementAuthError) -> TunnelError {
    match error {
        ManagementAuthError::AuthenticationRejected => TunnelError::AuthFailed(String::new()),
        ManagementAuthError::DaemonExited => TunnelError::DaemonExited(error.to_string()),
        _ => TunnelError::Subprocess(error.to_string()),
    }
}

/// Wait for openvpn to create the management unix socket. Returns
/// `Ok(())` when the path becomes a socket, `Err` on timeout.
fn wait_for_mgmt_socket(path: &Path, timeout: Duration) -> Result<(), TunnelError> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if path.exists() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(TunnelError::Subprocess(format!(
        "openvpn management socket did not appear within {}ms at {}",
        timeout.as_millis(),
        path.display()
    )))
}

/// Log line indicating successful tunnel establishment.
pub const OVPN_LOG_SUCCESS: &str = "Initialization Sequence Completed";

/// Log patterns indicating definitive failure.
pub const OVPN_LOG_ERRORS: &[&str] = &[
    "AUTH_FAILED",
    "TLS Error",
    "TLS handshake failed",
    "FATAL",
    "Cannot open TUN/TAP",
    "ERROR:",
    "Exiting due to fatal error",
    "Options error",
];

/// Polling interval for the daemon's log file.
pub const OVPN_LOG_POLL_MS: u64 = 500;
/// Delay between daemon fork and chowning the pid/log files to the real user.
pub const OVPN_CHOWN_DELAY_MS: u64 = 200;
/// How long to wait before checking if the daemon is still alive.
pub const OVPN_HEALTH_CHECK_DELAY_SECS: u64 = 2;
/// How long to wait for the pid file to appear before declaring failure.
pub const OVPN_PID_FILE_TIMEOUT_SECS: u64 = 3;
/// Number of trailing log lines to include in error messages.
pub const OVPN_ERROR_LOG_TAIL_LINES: usize = 5;
/// Default `--verb` level.
pub const DEFAULT_OVPN_VERBOSITY: &str = "3";

/// One-shot in-memory credentials for a service-owned static challenge.
/// Debug, clone, and serde are deliberately unavailable.
pub struct OpenVpnStaticChallengeCredentials {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    answer: Secret,
}

impl OpenVpnStaticChallengeCredentials {
    #[must_use]
    pub fn new(username: String, password: String, answer: Secret) -> Self {
        Self {
            username: Zeroizing::new(username),
            password: Zeroizing::new(password),
            answer,
        }
    }
}

/// `OpenVPN` tunnel implementation.
///
/// Construct with the run-files directory (where the protocol writes
/// `<profile>.pid` / `<profile>.log`) and optional auth directory. The engine
/// passes resolved paths in based on the app config.
#[derive(Clone)]
pub struct OvpnTunnel {
    /// Directory where `<profile_id>.pid` and `<profile_id>.log` are written.
    pub run_dir: PathBuf,
    /// Optional auth file directory (`<profile_id>.auth`); absent when the
    /// profile uses other auth mechanisms.
    pub auth_dir: PathBuf,
    /// `--verb N` value passed to the daemon.
    pub verbosity: String,
    /// Overall connect timeout in seconds.
    pub connect_timeout_secs: u64,
    /// Canonical control revision assigned before the custodian capability is
    /// created. Legacy callers leave this unset and retain a random attempt
    /// generation.
    generation: Option<u64>,
    /// Canonical connect operation persisted into the custodian receipt.
    /// Legacy engine/TUI callers leave this unset.
    operation_id: Option<OperationId>,
    /// Shared only to preserve the tunnel carrier's historical `Clone`
    /// contract; the credential value itself can be taken exactly once.
    static_challenge_credentials:
        Option<std::sync::Arc<std::sync::Mutex<Option<OpenVpnStaticChallengeCredentials>>>>,
    /// Canonical cancellation and absolute operation deadline.
    execution_context: Option<TunnelExecutionContext>,
}

impl std::fmt::Debug for OvpnTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OvpnTunnel")
            .field("run_dir", &self.run_dir)
            .field("auth_dir", &self.auth_dir)
            .field("verbosity", &self.verbosity)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("generation", &self.generation)
            .field("operation_id", &self.operation_id)
            .field(
                "static_challenge_credentials",
                &self
                    .static_challenge_credentials
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("execution_context", &self.execution_context)
            .finish()
    }
}

impl OvpnTunnel {
    #[must_use]
    pub fn new(
        run_dir: PathBuf,
        auth_dir: PathBuf,
        verbosity: &str,
        connect_timeout_secs: u64,
    ) -> Self {
        Self {
            run_dir,
            auth_dir,
            verbosity: verbosity.to_string(),
            connect_timeout_secs,
            generation: None,
            operation_id: None,
            static_challenge_credentials: None,
            execution_context: None,
        }
    }

    /// Bind this protocol attempt to the canonical worker lifetime.
    #[must_use]
    pub fn with_execution_context(mut self, context: TunnelExecutionContext) -> Self {
        self.execution_context = Some(context);
        self
    }

    fn cancellation_requested(&self) -> bool {
        self.execution_context
            .as_ref()
            .is_some_and(|context| context.cancellation.is_cancelled())
    }

    fn remaining_connect_timeout(&self) -> Result<Duration, TunnelError> {
        if self.cancellation_requested() {
            return Err(TunnelError::Cancelled);
        }
        let configured = Duration::from_secs(self.connect_timeout_secs);
        let remaining = self
            .execution_context
            .as_ref()
            .map_or(configured, |context| {
                configured.min(context.deadline.saturating_duration_since(Instant::now()))
            });
        if remaining.is_zero() {
            Err(TunnelError::Timeout(Duration::ZERO))
        } else {
            Ok(remaining)
        }
    }

    /// Fence the custodian capability to one control revision.
    #[must_use]
    pub fn for_generation(mut self, generation: u64) -> Self {
        self.generation = Some(generation);
        self
    }

    /// Bind the managed child to the canonical operation that created it.
    #[must_use]
    pub fn for_operation(mut self, operation_id: OperationId) -> Self {
        self.operation_id = Some(operation_id);
        self
    }

    /// Supply the exact one-shot answer delivered by the canonical service.
    #[must_use]
    pub fn with_static_challenge_credentials(
        mut self,
        credentials: OpenVpnStaticChallengeCredentials,
    ) -> Self {
        self.static_challenge_credentials = Some(std::sync::Arc::new(std::sync::Mutex::new(Some(
            credentials,
        ))));
        self
    }

    fn ownership_id(&self, profile_id: &ProfileId) -> Result<ManagedProcessId, TunnelError> {
        let mut ownership_id = ManagedProcessId::generate(profile_id.clone()).map_err(|error| {
            TunnelError::Subprocess(format!("allocate OpenVPN ownership token: {error}"))
        })?;
        if let Some(generation) = self.generation {
            if generation == 0 {
                return Err(TunnelError::Other(
                    "OpenVPN connection number must be non-zero".into(),
                ));
            }
            ownership_id.generation = generation;
        }
        Ok(ownership_id)
    }

    /// Recover configured and negotiated DNS intent without conflating an
    /// unreadable/truncated log with a completed negotiation that pushed no
    /// DNS options.
    pub fn requested_dns_evidence(
        &self,
        profile: &Profile,
    ) -> Result<OvpnDnsEvidence, TunnelError> {
        let parsed = parse_ovpn_file(&profile.config_path)
            .map_err(|error| TunnelError::Subprocess(format!("OpenVPN profile DNS: {error}")))?;
        let log_path = self.runtime_log_path(profile);
        let log = match read_log(&log_path) {
            Ok(log) => log,
            Err(error) => {
                return Ok(OvpnDnsEvidence::Unavailable {
                    configured: parsed.dns_request(),
                    reason: format!("read {}: {error}", log_path.display()),
                });
            }
        };
        Ok(pushed_dns_evidence(&parsed, &log))
    }

    fn runtime_log_path(&self, profile: &Profile) -> PathBuf {
        super::runtime_log_path(&self.run_dir, profile.id.as_str(), &profile.display_name)
    }

    pub(crate) fn requested_runtime_evidence(
        &self,
        profile: &Profile,
    ) -> Result<OvpnRuntimeEvidence, TunnelError> {
        let parsed = parse_ovpn_file(&profile.config_path)
            .map_err(|error| TunnelError::Subprocess(format!("OpenVPN profile: {error}")))?;
        let log_path = self.runtime_log_path(profile);
        let log = read_log(&log_path).map_err(|error| {
            TunnelError::Subprocess(format!(
                "read the OpenVPN log {}: {error}",
                log_path.display()
            ))
        })?;
        let dns = pushed_dns_evidence(&parsed, &log);
        let routes = crate::openvpn::push::openvpn_route_evidence(&parsed, &log, false)
            .map_err(|error| TunnelError::Subprocess(format!("check OpenVPN routes: {error}")))?;
        Ok(OvpnRuntimeEvidence { dns, routes })
    }

    fn pid_path(&self, profile_id: &str) -> PathBuf {
        super::run_file(&self.run_dir, profile_id, "pid")
    }

    fn log_path(&self, profile_id: &str) -> PathBuf {
        super::run_file(&self.run_dir, profile_id, "log")
    }

    fn auth_path(&self, profile_id: &str) -> PathBuf {
        self.auth_dir
            .join(crate::config::openvpn_credentials::auth_file_name(
                profile_id,
            ))
    }

    fn management_socket_path(&self, profile_id: &str) -> PathBuf {
        super::management_socket_path(&self.run_dir, profile_id)
    }

    fn validate_management_socket_path(path: &Path) -> Result<(), TunnelError> {
        if path.as_os_str().as_encoded_bytes().len() > MAX_PORTABLE_UNIX_SOCKET_PATH_BYTES {
            return Err(TunnelError::Subprocess(format!(
                "OpenVPN runtime directory is too long for a portable Unix management socket: {}",
                path.display()
            )));
        }
        Ok(())
    }

    fn cleanup_run_artifacts(&self, handle: &TunnelHandle) {
        super::remove_run_files(
            &self.run_dir,
            handle.profile_id.as_str(),
            &handle.display_name,
        );
    }

    fn existing_auth_path(&self, profile: &Profile) -> Option<PathBuf> {
        existing_artifact(profile, |key| self.auth_path(key))
    }
}

/// The artifact at the canonical profile-id path, else at the unambiguous
/// legacy display-name path, whichever exists.
fn existing_artifact(profile: &Profile, path: impl Fn(&str) -> PathBuf) -> Option<PathBuf> {
    Some(path(profile.id.as_str()))
        .filter(|path| path.exists())
        .or_else(|| {
            unambiguous_legacy_artifact_key(&profile.display_name)
                .map(&path)
                .filter(|path| path.exists())
        })
}

/// Anchor phrases `OpenVPN` writes to its log when it brings the kernel
/// interface up. The device name immediately follows the anchor and is
/// extracted as a single whitespace-delimited token.
///
/// Each entry is `(prefix, suffix)`:
/// - `prefix` is what we split on; the device name is the first token after.
/// - `suffix` is what must appear after the device name on the same line, or
///   the empty string if the device name is the line's terminal token.
///
/// Pattern coverage:
/// - macOS: `Opened utun device utun4` — utun kernel control device
/// - Linux/BSD legacy: `TUN/TAP device tun0 opened` — works for `tap0` too
/// - Linux modern (iproute2 path, `OpenVPN` >= 2.5): `net_iface_up: set wg-corp up`
///
/// The contract here is "trust the anchor phrase, not the device name."
/// The anchor is `OpenVPN`'s log format (stable across releases); the
/// device name is whatever the kernel reports — `utun4`, `tun0`, `tap0`,
/// or a user-chosen name like `corp-vpn` (when the profile sets `dev`
/// to a custom string on Linux). Hardcoding a `tun`/`utun` prefix would
/// miss those cases.
///
/// Windows is not yet covered. The `OpenVPN`-Windows log format and the
/// TAP-Windows / wintun adapter naming model are different enough
/// (`Local Area Connection 3`, GUIDs) that this needs a separate
/// extractor if Windows ever lands.
const OVPN_IFACE_ANCHORS: &[(&str, &str)] = &[
    ("Opened utun device ", ""),
    ("TUN/TAP device ", " opened"),
    ("net_iface_up: set ", " up"),
];

/// Parse the kernel-visible interface name from `OpenVPN`'s log output.
///
/// The returned name MUST equal the kernel-visible interface name; the
/// engine snapshot's primary-election compares it byte-for-byte against
/// `route get default` / `ip route show default` output. The legacy
/// synthetic `openvpn-{name}` was the source of the "always Split tunnel"
/// bug — see [`OVPN_IFACE_ANCHORS`] for the patterns we accept.
pub(crate) fn parse_kernel_interface(log: &str) -> Option<String> {
    for line in log.lines() {
        for (prefix, suffix) in OVPN_IFACE_ANCHORS {
            let Some((_, after_prefix)) = line.split_once(prefix) else {
                continue;
            };
            let name = after_prefix.split_whitespace().next()?;
            // `suffix.is_empty()` covers the "name is the terminal token"
            // case (macOS). Otherwise the suffix must follow on the same
            // line to confirm we matched the right log message.
            if suffix.is_empty() || after_prefix[name.len()..].starts_with(suffix) {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// [`parse_kernel_interface`] of the log at `path`, read only up to the line
/// that names the device: a long session at a high `--verb` writes megabytes,
/// and the scanner asks every second.
pub(crate) fn log_kernel_interface(path: &std::path::Path) -> Option<String> {
    use std::io::BufRead as _;
    std::io::BufReader::new(std::fs::File::open(path).ok()?)
        .split(b'\n')
        .map_while(Result::ok)
        .find_map(|line| parse_kernel_interface(&String::from_utf8_lossy(&line)))
}

fn poll_log_until_ready(
    log_path: &std::path::Path,
    pid_path: &std::path::Path,
    timeout: Duration,
    execution_context: Option<&TunnelExecutionContext>,
) -> Result<(u32, Option<String>), TunnelError> {
    let poll_interval = Duration::from_millis(OVPN_LOG_POLL_MS);
    let start = Instant::now();

    loop {
        if execution_context.is_some_and(|context| context.cancellation.is_cancelled()) {
            return Err(TunnelError::Cancelled);
        }
        thread::sleep(poll_interval);

        // After OVPN_HEALTH_CHECK_DELAY_SECS, check whether the daemon is
        // still alive — if the pid file appeared and the process is gone,
        // bail with the tail of the log.
        if start.elapsed() > Duration::from_secs(OVPN_HEALTH_CHECK_DELAY_SECS) {
            if let Ok(content) = std::fs::read_to_string(pid_path) {
                if let Ok(pid) = content.trim().parse::<u32>() {
                    let alive = crate::process::run(CommandSpec::oneshot(
                        "kill",
                        vec!["-0".into(), pid.to_string()],
                    ))
                    .is_ok_and(|o| o.success());
                    if !alive {
                        let log = read_log(log_path).unwrap_or_default();
                        let last_lines = tail_lines(&log, OVPN_ERROR_LOG_TAIL_LINES);
                        return Err(TunnelError::DaemonExited(format!(
                            "OpenVPN daemon exited:\n{last_lines}"
                        )));
                    }
                }
            } else if start.elapsed() > Duration::from_secs(OVPN_PID_FILE_TIMEOUT_SECS) {
                let log = read_log(log_path).unwrap_or_else(|_| "No log output".to_string());
                return Err(TunnelError::DaemonExited(format!(
                    "OpenVPN: no PID file. Log:\n{log}"
                )));
            }
        }

        if let Ok(log_content) = read_log(log_path) {
            if log_content.contains(OVPN_LOG_SUCCESS) {
                let pid = std::fs::read_to_string(pid_path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .ok_or_else(|| {
                        TunnelError::DaemonExited(
                            "OpenVPN initialised but PID file is missing".into(),
                        )
                    })?;
                let iface = parse_kernel_interface(&log_content);
                return Ok((pid, iface));
            }

            for pattern in OVPN_LOG_ERRORS {
                if log_content.contains(pattern) {
                    let error_line = log_content
                        .lines()
                        .find(|l| l.contains(pattern))
                        .unwrap_or(pattern);
                    if pattern == &"AUTH_FAILED" {
                        let reason = error_line
                            .split_once("AUTH_FAILED")
                            .map_or("", |(_, reason)| reason.trim_start_matches(',').trim());
                        // OpenVPN retries a TEMP refusal; neither is a verdict on the password.
                        let not_rejected = if reason.starts_with("TEMP") {
                            Some(ManagementAuthError::TemporarilyRefused)
                        } else if reason.starts_with("CRV1:") {
                            Some(ManagementAuthError::UnsupportedChallenge)
                        } else {
                            None
                        };
                        if let Some(error) = not_rejected {
                            return Err(TunnelError::Subprocess(error.to_string()));
                        }
                        return Err(TunnelError::AuthFailed(reason.to_string()));
                    }
                    return Err(TunnelError::DaemonExited(format!("OpenVPN: {error_line}")));
                }
            }
        }

        if start.elapsed() >= timeout {
            return Err(TunnelError::Timeout(timeout));
        }
    }
}

/// Build the foreground `OpenVPN` argv for a given profile. DNS mutations are
/// always suppressed here and applied later by the global coordinator.
fn build_ovpn_args(
    config_path: &std::path::Path,
    pid_path: &std::path::Path,
    log_path: &std::path::Path,
    verbosity: &str,
) -> Vec<String> {
    // Before `--config`: the first matching filter wins, so a profile's
    // `pull-filter accept` cannot hand DNS back to OpenVPN.
    let mut args = Vec::new();
    for option in [
        "dhcp-option DNS",
        "dhcp-option DOMAIN",
        "dhcp-option DOMAIN-SEARCH",
        "dns",
    ] {
        args.push("--pull-filter".to_string());
        args.push("ignore".to_string());
        args.push(option.to_string());
    }
    args.extend([
        "--config".to_string(),
        config_path.to_string_lossy().into_owned(),
        "--writepid".to_string(),
        pid_path.to_string_lossy().into_owned(),
        "--log".to_string(),
        log_path.to_string_lossy().into_owned(),
        "--verb".to_string(),
        verbosity.to_string(),
        // OpenVPN may learn routes only after PUSH_REPLY. Keep discovery
        // harmless: the topology transaction installs the authenticated
        // route evidence after conflict admission succeeds.
        "--route-noexec".to_string(),
    ]);
    args
}

fn resolve_standard_openvpn_binary() -> Result<PathBuf, TunnelError> {
    // deliberately accepts the owner's full client and package
    // installation as root-trusted input (including Homebrew). Canonicalizing
    // the existing PATH result prevents a second lookup inside the privileged
    // child.
    let candidate = crate::platform::find_binary_path("openvpn").ok_or_else(|| {
        TunnelError::Subprocess("OpenVPN executable was not found on PATH".into())
    })?;
    candidate.canonicalize().map_err(|error| {
        TunnelError::Subprocess(format!(
            "resolve OpenVPN executable {}: {error}",
            candidate.display()
        ))
    })
}

fn privileged_openvpn_command(program: &Path, args: Vec<String>) -> CommandSpec {
    let mut command =
        CommandSpec::oneshot(program.to_string_lossy(), args).privilege(PrivilegeReq::Root);
    // The daemon may inherit caller-controlled OpenSSL provider and dynamic
    // loader variables. Resolve the executable before this boundary, then
    // launch it with an empty environment so the child never searches PATH or
    // consumes provider/loader configuration from its caller.
    command.env_clear = true;
    command
}

/// The daemon's log: it holds whatever bytes `OpenVPN` was given, not only UTF-8.
fn read_log(path: &Path) -> std::io::Result<String> {
    Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned())
}

fn tail_lines(content: &str, n: usize) -> String {
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// Parse DNS options from the latest completed `OpenVPN` negotiation.
/// Missing, incomplete, or malformed runtime evidence is never interpreted
/// as an authoritative empty request. The corresponding options are filtered
/// from `OpenVPN` itself, so this is intent capture only.
fn pushed_dns_evidence(
    parsed: &crate::openvpn::parser::OvpnParsedProfile,
    log: &str,
) -> OvpnDnsEvidence {
    let mut request = parsed.dns_request();
    let push_reply = match latest_completed_push_options(parsed, log) {
        Ok(Some(push_reply)) => push_reply,
        Ok(None) => return OvpnDnsEvidence::ExplicitlyEmpty(request),
        Err(error) => {
            return OvpnDnsEvidence::Unavailable {
                configured: request,
                reason: error.to_string(),
            };
        }
    };
    let mut observed = false;
    for option in push_reply {
        let words = crate::openvpn::parser::option_words(option);
        let mut tokens = words.iter().map(String::as_str);
        let directive = tokens.next().unwrap_or_default();
        match dns_setting(directive, tokens) {
            Err(()) => {
                return OvpnDnsEvidence::Unavailable {
                    configured: request,
                    reason: "OpenVPN PUSH_REPLY contained malformed DNS options".into(),
                };
            }
            Ok(Some(DnsSetting::Servers(servers))) => {
                observed = true;
                for server in servers {
                    if !request.servers.contains(&server) {
                        request.servers.push(server);
                    }
                }
            }
            Ok(Some(DnsSetting::Domains(domains))) => {
                observed = true;
                for domain in domains {
                    if !request.search_domains.contains(&domain) {
                        request.search_domains.push(domain);
                    }
                }
            }
            Ok(None) => {}
        }
    }
    if observed {
        OvpnDnsEvidence::Observed(request)
    } else {
        OvpnDnsEvidence::ExplicitlyEmpty(request)
    }
}

impl OvpnTunnel {
    #[allow(clippy::too_many_lines)] // single linear sequence of pid/log/auth setup + daemon spawn + log-poll; splitting would obscure the connect flow without simplifying it
    pub fn up(&mut self, profile: &Profile) -> Result<TunnelHandle, TunnelError> {
        self.remaining_connect_timeout()?;
        let artifact_key = profile.id.as_str();
        let pid_path = self.pid_path(artifact_key);
        let log_path = self.log_path(artifact_key);

        // Reject recursive configuration and executable hooks before creating
        // runtime artifacts or spawning any privileged process.
        let validated_config = prepare_managed_config(profile)?;
        let openvpn_binary = resolve_standard_openvpn_binary()?;
        self.remaining_connect_timeout()?;

        // The run dir sits in the user's config dir and now keeps each
        // profile's last-session log, so it is private and user-owned.
        if let Some(parent) = pid_path.parent() {
            crate::config::owned_file::create_user_dir(parent)?;
        }

        refuse_double_up(&profile.id, &profile.display_name)?;

        // Stale-file cleanup from any previous run. The log is replaced, not
        // removed: created here as the user, so the root daemon's `--log`
        // truncates a file the user can read as its last session.
        let _ = std::fs::remove_file(&pid_path);
        crate::config::owned_file::open_user_file(&log_path, false)?.set_len(0)?;

        info!(
            target: "vortix::control::tunnels::openvpn",
            profile = %profile.id,
            config = %profile.config_path.display(),
            pid_path = %pid_path.display(),
            log_path = %log_path.display(),
            "ovpn.up"
        );

        let ownership_id = self.ownership_id(&profile.id)?;
        let effective_config = write_managed_config(profile, &ownership_id, &validated_config)?;
        let mut args = build_ovpn_args(&effective_config, &pid_path, &log_path, &self.verbosity);
        debug!(
            target: "vortix::control::tunnels::openvpn",
            profile = %profile.id,
            "ovpn.up: DNS mutation suppressed for coordinator-owned policy"
        );

        // A static-challenge connect gets its credentials in memory and
        // answers OpenVPN over the management socket; every other profile
        // uses `--auth-user-pass <file>`.
        let mgmt_creds = self
            .static_challenge_credentials
            .as_ref()
            .map(|slot| {
                slot.lock()
                    .map_err(|_| {
                        TunnelError::Subprocess(
                            "static-challenge credential slot was poisoned".into(),
                        )
                    })?
                    .take()
                    .ok_or_else(|| {
                        TunnelError::Subprocess(
                            "static-challenge credentials were already consumed".into(),
                        )
                    })
            })
            .transpose()?;

        let mgmt_sock_path = if mgmt_creds.is_some() {
            let path = self.management_socket_path(artifact_key);
            Self::validate_management_socket_path(&path)?;
            // Stale socket from a prior crash — delete before spawn
            // so openvpn can bind cleanly.
            let _ = std::fs::remove_file(&path);
            args.push("--management".to_string());
            args.push(path.to_string_lossy().into_owned());
            args.push("unix".to_string());
            args.push("--management-hold".to_string());
            args.push("--management-query-passwords".to_string());
            Some(path)
        } else {
            None
        };

        // Non-MFA: legacy `--auth-user-pass <file>` flow.
        if mgmt_creds.is_none() {
            if let Some(auth) = self.existing_auth_path(profile) {
                args.push("--auth-user-pass".to_string());
                args.push(auth.to_string_lossy().into_owned());
            }
        }

        let cleanup_paths = vec![
            effective_config.clone(),
            self.management_socket_path(artifact_key),
        ];
        let command = privileged_openvpn_command(&openvpn_binary, args);
        self.remaining_connect_timeout()?;
        let handshake = crate::process::custodian::spawn_custodian(
            ownership_id.clone(),
            command,
            cleanup_paths,
            self.operation_id.clone(),
        );
        let handshake = match handshake {
            Ok(handshake) => handshake,
            Err(error) => {
                let _ = std::fs::remove_file(&effective_config);
                return Err(TunnelError::Subprocess(format!("start OpenVPN: {error}")));
            }
        };

        if let (Some(creds), Some(sock_path)) = (mgmt_creds, mgmt_sock_path) {
            let mgmt_result = (|| -> Result<(), TunnelError> {
                let remaining = self.remaining_connect_timeout()?;
                wait_for_mgmt_socket(
                    &sock_path,
                    remaining.min(Duration::from_millis(OVPN_MGMT_SOCKET_TIMEOUT_MS)),
                )?;
                let stream = UnixStream::connect(&sock_path).map_err(|e| {
                    TunnelError::Subprocess(format!("mgmt: connect {}: {e}", sock_path.display()))
                })?;
                drive_mgmt_auth(
                    stream,
                    creds.username.as_str(),
                    creds.password.as_str(),
                    creds.answer.expose(),
                    self.remaining_connect_timeout()?,
                )
            })();
            let _ = std::fs::remove_file(&sock_path);
            if let Err(error) = mgmt_result {
                return Err(cleanup_startup_failure(&handshake, error));
            }
        }

        let startup = (|| -> Result<TunnelHandle, TunnelError> {
            // Give the child a moment to drop privileges and chown its files,
            // then wait for the success marker in the log.
            thread::sleep(Duration::from_millis(OVPN_CHOWN_DELAY_MS));
            debug!(target: "vortix::control::tunnels::openvpn", "polling log for ready");
            let (pid, kernel_iface) = poll_log_until_ready(
                &log_path,
                &pid_path,
                self.remaining_connect_timeout()?,
                self.execution_context.as_ref(),
            )?;

            // The kernel interface name must come from the log scrape. The
            // multi-tunnel state-authority contract requires `details.interface` to be byte-
            // comparable with `route get`'s output. A synthetic label like
            // a synthetic daemon label would silently disable primary-election
            // for this profile and silently break per-tunnel killswitch
            // ACCEPT rules (firewall.rs reads details.interface to build
            // PF/iptables rules — wrong iface = silent leak).
            //
            // If the log shows the success marker but no anchor phrase
            // (e.g., `Opened utun device utunN` / `TUN/TAP device tunN
            // opened` / `net_iface_up: set X up` — see OVPN_IFACE_ANCHORS),
            // bail with a typed error so the FSM routes to
            // `handle_connect_failure` (which then runs the orphan cleanup
            // path against the still-running daemon via PID).
            let Some(interface_name) = kernel_iface else {
                warn!(
                    target: "vortix::control::tunnels::openvpn",
                    profile = %profile.id,
                    pid = pid,
                    "ovpn.up: success marker logged but kernel interface name not found in log; refusing to track this tunnel"
                );
                return Err(TunnelError::DaemonExited(format!(
                    "OpenVPN reported initialization success but no kernel interface was logged \
                     (expected one of: `Opened utun device <name>`, `TUN/TAP device <name> opened`, \
                     `net_iface_up: set <name> up`). Pid {pid} is being terminated."
                )));
            };

            let runtime_evidence = self.requested_runtime_evidence(profile)?;
            let dns_request = match runtime_evidence.dns {
                OvpnDnsEvidence::Observed(request) | OvpnDnsEvidence::ExplicitlyEmpty(request) => {
                    request
                }
                OvpnDnsEvidence::Unavailable { reason, .. } => {
                    return Err(TunnelError::DaemonExited(format!(
                        "OpenVPN connected but the DNS it negotiated is unknown: {reason}"
                    )));
                }
            };
            let openvpn_routes = Some(runtime_evidence.routes);

            Ok(TunnelHandle {
                profile_id: profile.id.clone(),
                display_name: profile.display_name.clone(),
                interface_name,
                pid: Some(pid),
                started_at: SystemTime::now(),
                kind: TunnelKindTag::OpenVpn,
                generation: ownership_id.generation,
                handshake: None,
                probe_receipts: Vec::new(),
                process_ownership: Some(handshake.identity.clone()),
                teardown_config: None,
                dns_request,
                openvpn_routes,
            })
        })();
        startup.map_err(|error| cleanup_startup_failure(&handshake, error))
    }

    pub fn down(&mut self, handle: &TunnelHandle) -> Result<(), TunnelError> {
        info!(
            target: "vortix::control::tunnels::openvpn",
            profile = %handle.profile_id,
            pid = ?handle.pid,
            "ovpn.down"
        );

        let identity = match handle.process_ownership.clone() {
            Some(identity) => Some(identity),
            None => crate::process::custodian::load_identity(&handle.profile_id)
                .map_err(|error| TunnelError::Subprocess(format!("OpenVPN ownership: {error}")))?,
        };
        if let Some(identity) = identity {
            crate::process::custodian::remote_stop(&identity).map_err(|error| {
                TunnelError::Subprocess(format!(
                    "OpenVPN owned teardown was not confirmed for generation {}: {error}",
                    identity.generation
                ))
            })?;
            self.cleanup_run_artifacts(handle);
            return Ok(());
        }

        // Compatibility state without an authenticated receipt is
        // observation-only. Never signal a bare PID or substring match: PID
        // reuse and command-line collisions can target an unrelated process.
        if handle.pid.is_some_and(crate::process::is_running) {
            return Err(TunnelError::Subprocess(
                "an OpenVPN process is running but Vortix has no record that it started it, so it is not stopped"
                    .into(),
            ));
        }
        self.cleanup_run_artifacts(handle);
        Ok(())
    }
}

/// A second daemon for a running profile would truncate its log and
/// clobber its run files; only a live custodian says one runs, since the pid
/// file outlives a crash or a reboot and its pid may since belong to anything.
fn refuse_double_up(profile_id: &ProfileId, display_name: &str) -> Result<(), TunnelError> {
    match crate::process::custodian::running(profile_id) {
        Some(custody) => Err(TunnelError::Subprocess(format!(
            "OpenVPN for '{display_name}' is already running (pid {}) — \
             disconnect it first with `vortix down`",
            custody.pid
        ))),
        None => Ok(()),
    }
}

fn cleanup_startup_failure(
    handshake: &crate::process::CustodianHandshake,
    startup: TunnelError,
) -> TunnelError {
    match crate::process::custodian::remote_stop_after_startup(handshake) {
        Ok(()) => startup,
        Err(teardown) => TunnelError::Subprocess(format!(
            "{startup}; OpenVPN startup teardown failed and ownership is ambiguous for generation {}: {teardown}",
            handshake.identity.generation
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openvpn::parser::parse_ovpn_conf;

    fn managed_config(
        profile: &Profile,
        identity: &ManagedProcessId,
    ) -> Result<PathBuf, TunnelError> {
        write_managed_config(profile, identity, &prepare_managed_config(profile)?)
    }

    fn test_tunnel(run_dir: PathBuf) -> OvpnTunnel {
        let auth_dir = run_dir.join("auth");
        OvpnTunnel::new(run_dir, auth_dir, DEFAULT_OVPN_VERBOSITY, 30)
    }

    #[test]
    fn credential_files_only_root_can_read_are_refused() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        // The per-user temp dir is closed to others; /tmp is open to all.
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let file = dir.path().join("creds.txt");
        std::fs::write(&file, "user\npass\n").unwrap();
        let meta = std::fs::metadata(&file).unwrap();
        let (me, my_group, stranger) = (meta.uid(), meta.gid(), meta.uid() + 1);
        let chmod = |mode| std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode));

        chmod(0o600).unwrap();
        assert!(user_can_read(&file, me, my_group));
        assert!(!user_can_read(&file, stranger, my_group + 1));
        assert!(user_can_read(&file, 0, 0));
        chmod(0o044).unwrap();
        assert!(
            !user_can_read(&file, me, my_group),
            "owner bits decide for the owner"
        );
        chmod(0o604).unwrap();
        let set_dir =
            |mode| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode));
        set_dir(0o711).unwrap();
        assert!(user_can_read(&file, stranger, my_group + 1));
        chmod(0o640).unwrap();
        assert!(user_can_read(&file, stranger, my_group));
        assert!(!user_can_read(&file, stranger, my_group + 1));
        chmod(0o604).unwrap();
        set_dir(0o700).unwrap();
        assert!(
            !user_can_read(&file, stranger, my_group + 1),
            "a closed directory hides it"
        );

        // Root without sudo reads as root, so the refusal below cannot happen (CI containers).
        if crate::platform::is_root() {
            return;
        }
        let root_only = ["/etc/shadow", "/etc/master.passwd"]
            .into_iter()
            .find(|path| Path::new(path).exists())
            .unwrap();
        let profile = dir.path().join("p.ovpn");
        std::fs::write(&profile, format!("client\nauth-user-pass {root_only}\n")).unwrap();
        let error = validate_managed_config(&profile).unwrap_err().to_string();
        assert!(
            error.contains(root_only) && error.contains("only root can read"),
            "{error}"
        );
        std::fs::write(
            &profile,
            format!("client\nauth-user-pass {}\n", file.display()),
        )
        .unwrap();
        assert!(validate_managed_config(&profile).is_ok());
    }

    #[test]
    fn canonical_generation_and_operation_fence_standard_custodian_identity() {
        let operation: OperationId =
            serde_json::from_str("\"op-0000000000000001-0000000000000001\"").unwrap();
        let tunnel = test_tunnel(PathBuf::from("/tmp/vortix-ovpn"))
            .for_generation(41)
            .for_operation(operation.clone());
        assert_eq!(tunnel.generation, Some(41));
        assert_eq!(tunnel.operation_id, Some(operation));
        assert_eq!(
            tunnel
                .ownership_id(&ProfileId::new("corp"))
                .unwrap()
                .generation,
            41
        );
        assert!(test_tunnel(PathBuf::from("/tmp/vortix-ovpn"))
            .for_generation(0)
            .ownership_id(&ProfileId::new("corp"))
            .is_err());
    }

    #[test]
    fn canonical_execution_context_bounds_and_cancels_openvpn_waits() {
        let expired = test_tunnel(PathBuf::from("/tmp/vortix-ovpn")).with_execution_context(
            TunnelExecutionContext {
                cancellation: crate::tunnel::TunnelCancellation::default(),
                deadline: Instant::now(),
                progress: None,
            },
        );
        assert!(matches!(
            expired.remaining_connect_timeout(),
            Err(TunnelError::Timeout(_))
        ));

        let cancellation = crate::tunnel::TunnelCancellation::default();
        cancellation.cancel();
        let cancelled = test_tunnel(PathBuf::from("/tmp/vortix-ovpn")).with_execution_context(
            TunnelExecutionContext {
                cancellation,
                deadline: Instant::now() + Duration::from_secs(30),
                progress: None,
            },
        );
        assert!(matches!(
            cancelled.remaining_connect_timeout(),
            Err(TunnelError::Cancelled)
        ));
    }

    #[test]
    fn sanitize_replaces_unsafe_chars() {
        assert_eq!(
            crate::profile::sanitize_profile_name("hello world"),
            "hello_world"
        );
    }

    #[test]
    fn colliding_display_names_have_isolated_openvpn_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let auth = temp.path().join("auth");
        let tunnel = OvpnTunnel::new(temp.path().to_path_buf(), auth, DEFAULT_OVPN_VERBOSITY, 30);
        let first = "1".repeat(crate::profile::ProfileId::HEX_LEN);
        let second = "2".repeat(crate::profile::ProfileId::HEX_LEN);

        assert_eq!(
            crate::profile::sanitize_profile_name("team/a"),
            crate::profile::sanitize_profile_name("team?a")
        );
        assert_ne!(tunnel.pid_path(&first), tunnel.pid_path(&second));
        assert_ne!(tunnel.log_path(&first), tunnel.log_path(&second));
        assert_ne!(tunnel.auth_path(&first), tunnel.auth_path(&second));
        assert_ne!(
            tunnel.management_socket_path(&first),
            tunnel.management_socket_path(&second)
        );

        let first_args = build_ovpn_args(
            std::path::Path::new("/tmp/one.ovpn"),
            &tunnel.pid_path(&first),
            &tunnel.log_path(&first),
            "3",
        );
        let second_args = build_ovpn_args(
            std::path::Path::new("/tmp/two.ovpn"),
            &tunnel.pid_path(&second),
            &tunnel.log_path(&second),
            "3",
        );
        assert!(first_args.contains(&tunnel.pid_path(&first).to_string_lossy().into_owned()));
        assert!(second_args.contains(&tunnel.pid_path(&second).to_string_lossy().into_owned()));
    }

    #[test]
    fn canonical_profile_id_keeps_management_socket_within_unix_path_limit() {
        let tunnel = test_tunnel(PathBuf::from("/Users/vortix/.config/vortix/run"));
        let profile_id = "a".repeat(crate::profile::ProfileId::HEX_LEN);
        let socket = tunnel.management_socket_path(&profile_id);

        assert!(
            socket.as_os_str().as_encoded_bytes().len() <= 103,
            "management socket path exceeds macOS sockaddr_un.sun_path: {}",
            socket.display()
        );
    }

    #[test]
    fn in_memory_static_challenge_is_redacted_from_debug() {
        let tunnel = test_tunnel(PathBuf::from("/tmp/vortix-test"))
            .with_static_challenge_credentials(OpenVpnStaticChallengeCredentials::new(
                "secret-user".into(),
                "secret-password".into(),
                Secret::new(b"654321".to_vec()),
            ));

        let debug = format!("{tunnel:?}");
        for secret in ["secret-user", "secret-password", "654321"] {
            assert!(!debug.contains(secret));
        }
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn tail_lines_handles_short_input() {
        assert_eq!(tail_lines("a\nb\nc", 5), "a\nb\nc");
        assert_eq!(tail_lines("a\nb\nc\nd\ne", 2), "d\ne");
    }

    #[test]
    fn parse_kernel_interface_extracts_macos_utun() {
        let log = "Mon Jun 01 00:00:01 2026 OpenVPN 2.6.10 starting\n\
                   Mon Jun 01 00:00:02 2026 Opened utun device utun4\n\
                   Mon Jun 01 00:00:03 2026 Initialization Sequence Completed\n";
        assert_eq!(parse_kernel_interface(log), Some("utun4".to_string()));
    }

    #[test]
    fn parse_kernel_interface_extracts_linux_tun_legacy_format() {
        let log = "Mon Jun 01 00:00:01 2026 OpenVPN 2.6.10 starting\n\
                   Mon Jun 01 00:00:02 2026 TUN/TAP device tun0 opened\n\
                   Mon Jun 01 00:00:03 2026 Initialization Sequence Completed\n";
        assert_eq!(parse_kernel_interface(log), Some("tun0".to_string()));
    }

    #[test]
    fn parse_kernel_interface_extracts_renamed_linux_device() {
        // Linux profile with `dev mycorp` produces a kernel iface named
        // `mycorp` — nothing to do with `tun`/`utun`. The pattern-based
        // matcher catches this; the prior prefix-based one missed it.
        let log = "net_iface_up: set mycorp up\n";
        assert_eq!(parse_kernel_interface(log), Some("mycorp".to_string()));
    }

    #[test]
    fn parse_kernel_interface_extracts_linux_modern_format() {
        let log = "Mon Jun 01 net_iface_up: set tun3 up\n\
                   Mon Jun 01 Initialization Sequence Completed\n";
        assert_eq!(parse_kernel_interface(log), Some("tun3".to_string()));
    }

    /// The device line is near the top; what follows (megabytes at a high
    /// `--verb`, not always UTF-8) is never needed.
    #[test]
    fn log_kernel_interface_stops_at_the_device_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vpn.log");
        let mut log = b"Opened utun device utun7\n".to_vec();
        log.extend_from_slice(&[0xff, 0xfe, b'\n']);
        std::fs::write(&path, log).unwrap();
        assert_eq!(log_kernel_interface(&path), Some("utun7".to_string()));
    }

    #[test]
    fn parse_kernel_interface_returns_none_for_empty_log() {
        assert_eq!(parse_kernel_interface(""), None);
        assert_eq!(parse_kernel_interface("no device reference here\n"), None);
    }

    #[test]
    fn parse_kernel_interface_requires_anchor_suffix_when_present() {
        // Bare "tun0" mention without the anchor suffix must NOT match
        // — otherwise log noise like `setting MTU on tun0` would pick up
        // names from non-up-event lines.
        let log = "setting MTU on tun0\n";
        assert_eq!(parse_kernel_interface(log), None);
    }

    #[test]
    fn build_ovpn_args_always_suppresses_protocol_dns_mutation() {
        let args = build_ovpn_args(
            std::path::Path::new("/etc/vortix/lab.ovpn"),
            std::path::Path::new("/run/vortix/lab.pid"),
            std::path::Path::new("/run/vortix/lab.log"),
            "3",
        );
        // The three flag tokens must appear in order: `--pull-filter`,
        // `ignore`, `dhcp-option DNS`.
        let pf_idx = args
            .iter()
            .position(|a| a == "--pull-filter")
            .expect("argv must contain DNS pull-filter");
        assert_eq!(args.get(pf_idx + 1).map(String::as_str), Some("ignore"));
        assert_eq!(
            args.get(pf_idx + 2).map(String::as_str),
            Some("dhcp-option DNS")
        );
        assert_eq!(
            args.iter()
                .filter(|arg| arg.as_str() == "--pull-filter")
                .count(),
            4
        );
        assert!(args
            .windows(3)
            .any(|window| { window == ["--pull-filter", "ignore", "dhcp-option DOMAIN-SEARCH"] }));
        assert!(args
            .windows(3)
            .any(|window| window == ["--pull-filter", "ignore", "dns"]));
        assert!(pf_idx < args.iter().position(|arg| arg == "--config").unwrap());
        assert!(!args.iter().any(|arg| arg == "--daemon"));
        assert!(args.iter().any(|arg| arg == "--route-noexec"));
    }

    #[test]
    fn privileged_openvpn_spawn_uses_an_allowlisted_environment() {
        let command = privileged_openvpn_command(
            std::path::Path::new("/usr/sbin/openvpn"),
            vec!["--version".into()],
        );
        assert_eq!(command.requires_privilege, PrivilegeReq::Root);
        assert!(std::path::Path::new(&command.program).is_absolute());
        assert!(command.env_clear);
        assert!(command.env.is_empty());
        for unsafe_name in [
            "OPENSSL_CONF",
            "OPENSSL_MODULES",
            "OPENSSL_ENGINES",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "LD_AUDIT",
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "DYLD_FRAMEWORK_PATH",
        ] {
            assert!(!command.env.contains_key(unsafe_name));
        }
    }

    #[test]
    fn managed_config_strips_local_dns_but_preserves_other_options() {
        let input = "client\ndhcp-option DNS 1.1.1.1\n\\ \"dhcp-option\" DNS 9.9.9.9\ndhcp-option DOMAIN corp.example\ndhcp-option NTP 10.0.0.1\nremote vpn.example 1194\n";
        let output = sanitize_managed_config(input).unwrap();
        assert!(!output.contains("DNS"), "{output}");
        assert!(!output.contains("dhcp-option DOMAIN"));
        assert!(output.contains("dhcp-option NTP 10.0.0.1"));
        assert!(output.contains("remote vpn.example 1194"));
    }

    #[test]
    fn managed_config_preserves_relative_path_base_and_recovery_identity() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("corp.ovpn");
        std::fs::write(&path, "client\ndhcp-option DNS 1.1.1.1\n").unwrap();
        let profile = Profile::new(
            crate::profile::ProfileId::new("corp"),
            "corp",
            crate::profile::ProtocolKind::OpenVpn,
            path,
        );
        let identity = ManagedProcessId {
            profile_id: profile.id.clone(),
            generation: 7,
            ownership_token: "a".repeat(64),
        };
        let managed = managed_config(&profile, &identity).unwrap();
        assert_eq!(managed.parent(), Some(temp.path()));
        let body = std::fs::read_to_string(&managed).unwrap();
        assert!(!body.contains("dhcp-option DNS"));
        assert!(body.contains("# profile-id: corp"));
        assert!(body.contains(&format!("# ownership-token: {}", "a".repeat(64))));
    }

    #[test]
    fn managed_config_rewrites_cached_remote_without_dns() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("corp.ovpn");
        std::fs::write(&path, "client\nremote vpn.example 1194 udp\n").unwrap();
        let profile = Profile::new(
            crate::profile::ProfileId::new("corp"),
            "corp",
            crate::profile::ProtocolKind::OpenVpn,
            path,
        )
        .with_endpoint_resolutions([crate::profile::ResolvedEndpoint::new(
            "vpn.example",
            1194,
            "203.0.113.19".parse().unwrap(),
        )])
        .require_managed_endpoint_resolution();
        let identity = ManagedProcessId {
            profile_id: profile.id.clone(),
            generation: 7,
            ownership_token: "a".repeat(64),
        };
        let managed = managed_config(&profile, &identity).unwrap();
        let body = std::fs::read_to_string(&managed).unwrap();
        assert!(body.contains("remote 203.0.113.19 1194 udp"));
        assert!(!body.contains("vpn.example"));
    }

    #[test]
    fn managed_config_refuses_unresolved_hostname_remote() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("corp.ovpn");
        std::fs::write(&path, "client\nremote vpn.example 1194 udp\n").unwrap();
        let profile = Profile::new(
            crate::profile::ProfileId::new("corp"),
            "corp",
            crate::profile::ProtocolKind::OpenVpn,
            path,
        )
        .require_managed_endpoint_resolution();
        let identity = ManagedProcessId {
            profile_id: profile.id.clone(),
            generation: 7,
            ownership_token: "a".repeat(64),
        };
        let error =
            managed_config(&profile, &identity).expect_err("missing cache must fail closed");
        assert!(error.to_string().contains("vpn.example:1194"));
    }

    #[test]
    fn managed_config_rejects_daemon_directive() {
        let error = sanitize_managed_config("client\ndaemon sneaky\nremote vpn 1194\n")
            .expect_err("daemon would escape foreground custody");
        assert!(error.to_string().contains("daemon"));
        assert!(sanitize_managed_config("client\n--DaEmOn\n").is_err());
        assert_eq!(
            sanitize_managed_config("client\n# daemon\n; --daemon\n").unwrap(),
            "client\n# daemon\n; --daemon\n"
        );
    }

    #[test]
    fn managed_config_rejects_recursive_configs_plugins_and_script_hooks() {
        for directive in [
            "config nested.ovpn",
            "--include nested.ovpn",
            "plugin malicious.so",
            "up ./up.sh",
            "down ./down.sh",
            "route-up ./route.sh",
            "route-pre-down ./route-down.sh",
            "ipchange ./changed.sh",
            "client-connect ./connect.sh",
            "client-disconnect ./disconnect.sh",
            "learn-address ./learn.sh",
            "tls-verify ./verify.sh",
            "tls-crypt-v2-verify ./verify-key.sh",
            "auth-user-pass-verify ./auth.sh via-file",
            "iproute ./custom-ip",
        ] {
            let error = sanitize_managed_config(&format!("client\n{directive}\nremote vpn 1194\n"))
                .expect_err("managed config must be data-only");
            assert!(
                error.to_string().contains(
                    directive
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .trim_start_matches('-')
                ),
                "unexpected error for {directive}: {error}"
            );
        }
    }

    #[test]
    fn managed_config_rejects_external_crypto_providers() {
        for directive in [
            "providers legacy default",
            "--EnGiNe pkcs11",
            "pkcs11-providers /tmp/evil.so",
        ] {
            let error = sanitize_managed_config(&format!("client\n{directive}\n"))
                .expect_err("provider-loading directives must not reach privileged OpenVPN");
            assert!(
                error.to_string().contains(
                    directive
                        .split_whitespace()
                        .next()
                        .unwrap()
                        .trim_start_matches('-')
                        .to_ascii_lowercase()
                        .as_str()
                ),
                "unexpected error for {directive}: {error}"
            );
        }
    }

    #[test]
    fn managed_config_rejects_effective_privileged_aliases() {
        for directive in [
            "setenv opt plugin malicious.so",
            "--setenv opt up ./up.sh",
            "SeTeNv OpT providers legacy default",
            "setenv opt --config nested.ovpn",
            "\"up\" ./up.sh",
        ] {
            let error = sanitize_managed_config(&format!("client\n{directive}\n"))
                .expect_err("effective privileged aliases must not reach root OpenVPN");
            assert!(
                error.to_string().contains("not allowed"),
                "unexpected error for {directive}: {error}"
            );
        }

        let safe = "client\nsetenv opt block-outside-dns\nmssfix 1300 mtu\n";
        assert_eq!(sanitize_managed_config(safe).unwrap(), safe);
    }

    /// The profile is read again at every connect and may have been edited
    /// since import: a line that makes root `OpenVPN` write a file, or
    /// redirects its log away from Vortix's, is refused then too.
    #[test]
    fn managed_config_rejects_file_writing_directives_edited_in_after_import() {
        for directive in [
            "status /etc/passwd",
            "log-append /var/log/x",
            "writepid /etc/shadow",
            "management /etc/sudoers unix",
            "setenv opt replay-persist /etc/hosts",
        ] {
            let error = sanitize_managed_config(&format!("client\n{directive}\nremote vpn 1194\n"))
                .expect_err("root OpenVPN must not write a profile-chosen file");
            assert!(
                error.to_string().contains("delete that line"),
                "{directive}: {error}"
            );
        }
    }

    /// `OpenVPN` logs bytes it got from the server or the system as they came;
    /// one that is not UTF-8 must not hide the success line or the pushed DNS.
    #[test]
    fn a_log_line_that_is_not_utf8_does_not_hide_the_connect() {
        let temp = tempfile::tempdir().unwrap();
        let (log, pid) = (temp.path().join("corp.log"), temp.path().join("corp.pid"));
        std::fs::write(&pid, std::process::id().to_string()).unwrap();
        let mut bytes = b"VERIFY OK: depth=0, CN=M\xfcller\n".to_vec();
        bytes.extend_from_slice(
            b"PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1'\n",
        );
        bytes.extend_from_slice(b"Opened utun device utun7\nInitialization Sequence Completed\n");
        std::fs::write(&log, &bytes).unwrap();
        let (_, iface) = poll_log_until_ready(&log, &pid, Duration::from_secs(1), None).unwrap();
        assert_eq!(iface.as_deref(), Some("utun7"));
        assert!(!matches!(
            pushed_dns_evidence(
                &crate::openvpn::parser::OvpnParsedProfile::default(),
                &read_log(&log).unwrap()
            ),
            OvpnDnsEvidence::Unavailable { .. }
        ));
    }

    /// The pid file lives in the config dir and outlives a reboot or a crash;
    /// a pid reused since by another process is not a running `OpenVPN`.
    #[test]
    fn a_stale_pid_file_does_not_refuse_a_connect() {
        let temp = tempfile::tempdir().unwrap();
        let pid = temp.path().join("corp.pid");
        std::fs::write(&pid, std::process::id().to_string()).unwrap();
        let id = ProfileId::generate().unwrap();
        refuse_double_up(&id, "corp").unwrap();
    }

    #[test]
    fn nested_daemon_escape_is_rejected_at_the_include_boundary() {
        let error = sanitize_managed_config("client\nconfig nested-daemon.ovpn\n")
            .expect_err("recursive config could hide a daemon directive");
        assert!(error.to_string().contains("config"));
    }

    #[test]
    fn pushed_dns_is_captured_without_platform_mutation() {
        let evidence = pushed_dns_evidence(
            &crate::openvpn::parser::OvpnParsedProfile::default(),
            "PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example'\nInitialization Sequence Completed\n",
        );
        let OvpnDnsEvidence::Observed(request) = evidence else {
            panic!("complete pushed DNS must be observed");
        };
        assert_eq!(
            request.servers,
            vec!["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(request.search_domains, vec!["corp.example"]);
    }

    #[test]
    fn dns_evidence_recovers_push_reply_from_existing_log() {
        let temp = tempfile::tempdir().unwrap();
        let profile_path = temp.path().join("corp.ovpn");
        std::fs::write(&profile_path, "client\ndhcp-option DNS 1.1.1.1\n").unwrap();
        let profile = Profile::new(
            crate::profile::ProfileId::new("corp"),
            "corp",
            crate::profile::ProtocolKind::OpenVpn,
            profile_path,
        );
        std::fs::write(
            temp.path().join(format!("{}.log", profile.id)),
            "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example\nInitialization Sequence Completed\n",
        )
        .unwrap();
        let evidence = test_tunnel(temp.path().to_path_buf())
            .requested_dns_evidence(&profile)
            .unwrap();
        let OvpnDnsEvidence::Observed(request) = evidence else {
            panic!("complete pushed DNS must be observed");
        };
        assert_eq!(request.servers.len(), 2);
        assert_eq!(request.search_domains, vec!["corp.example"]);
    }

    #[test]
    fn route_evidence_recovers_pushed_default_from_existing_log() {
        let temp = tempfile::tempdir().unwrap();
        let profile_path = temp.path().join("corp.ovpn");
        std::fs::write(
            &profile_path,
            "client\nremote 198.51.100.7 1194 udp\nroute 10.20.0.0 255.255.0.0\n",
        )
        .unwrap();
        let profile = Profile::new(
            crate::profile::ProfileId::new("corp"),
            "corp",
            crate::profile::ProtocolKind::OpenVpn,
            profile_path,
        );
        std::fs::write(
            temp.path().join(format!("{}.log", profile.id)),
            "UDPv4 link remote: [AF_INET]198.51.100.7:1194\n\
             PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1 bypass-dhcp,dhcp-option DNS 1.1.1.1\n\
             Initialization Sequence Completed\n",
        )
        .unwrap();

        let evidence = test_tunnel(temp.path().to_path_buf())
            .requested_runtime_evidence(&profile)
            .unwrap();

        assert_eq!(evidence.routes.configured().routes().len(), 1);
        let redirect = evidence.routes.pushed().redirect_gateway().unwrap();
        assert!(redirect.ipv4());
        assert!(redirect
            .flags()
            .contains(&crate::openvpn::routes::OpenVpnRedirectFlag::Def1));
    }

    #[test]
    fn completed_negotiation_without_pushed_dns_is_explicitly_empty() {
        let parsed = crate::openvpn::parser::OvpnParsedProfile {
            dns_servers: vec!["1.1.1.1".parse().unwrap()],
            ..Default::default()
        };
        let configured = parsed.dns_request();
        let evidence = pushed_dns_evidence(
            &parsed,
            "PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,ping 10\nInitialization Sequence Completed\n",
        );
        assert_eq!(evidence, OvpnDnsEvidence::ExplicitlyEmpty(configured));
    }

    #[test]
    fn truncated_negotiation_is_unavailable_not_explicitly_empty() {
        let configured = crate::control::dns::DnsRequest::default();
        let evidence = pushed_dns_evidence(
            &crate::openvpn::parser::OvpnParsedProfile::default(),
            "PUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1,dhcp-option DNS 10.8.0.1\n",
        );
        assert!(matches!(
            evidence,
            OvpnDnsEvidence::Unavailable {
                configured: actual,
                ..
            } if actual == configured
        ));
    }

    #[test]
    fn newer_incomplete_negotiation_does_not_reuse_old_pushed_dns() {
        let evidence = pushed_dns_evidence(
            &crate::openvpn::parser::OvpnParsedProfile::default(),
            "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1\nInitialization Sequence Completed\nPUSH: Received control message: 'PUSH_REPLY,redirect-gateway def1\n",
        );
        assert!(matches!(evidence, OvpnDnsEvidence::Unavailable { .. }));
    }

    #[test]
    fn latest_completed_negotiation_replaces_older_pushed_dns() {
        let evidence = pushed_dns_evidence(
            &crate::openvpn::parser::OvpnParsedProfile::default(),
            "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1\nInitialization Sequence Completed\nPUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.9.0.1\nInitialization Sequence Completed\n",
        );
        let OvpnDnsEvidence::Observed(request) = evidence else {
            panic!("latest completed negotiation must be observed");
        };
        assert_eq!(
            request.servers,
            vec!["10.9.0.1".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[test]
    fn malformed_pushed_dns_is_unavailable_not_explicitly_empty() {
        let evidence = pushed_dns_evidence(
            &crate::openvpn::parser::OvpnParsedProfile::default(),
            "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS not-an-address\nInitialization Sequence Completed\n",
        );
        assert!(matches!(evidence, OvpnDnsEvidence::Unavailable { .. }));
    }

    #[test]
    fn missing_runtime_log_is_unavailable() {
        let temp = tempfile::tempdir().unwrap();
        let profile_path = temp.path().join("corp.ovpn");
        std::fs::write(&profile_path, "client\ndhcp-option DNS 1.1.1.1\n").unwrap();
        let profile = Profile::new(
            crate::profile::ProfileId::new("corp"),
            "corp",
            crate::profile::ProtocolKind::OpenVpn,
            profile_path,
        );

        let evidence = test_tunnel(temp.path().to_path_buf())
            .requested_dns_evidence(&profile)
            .unwrap();
        assert!(matches!(
            evidence,
            OvpnDnsEvidence::Unavailable { configured, .. }
                if configured.servers == vec!["1.1.1.1".parse::<std::net::IpAddr>().unwrap()]
        ));
    }
    #[test]
    fn route_nopull_and_pull_filter_drop_pushed_dns() {
        let log = "PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.1,dhcp-option DOMAIN corp.example\nInitialization Sequence Completed\n";
        for profile in [
            "client\nroute-nopull\n",
            "client\npull-filter ignore \"dhcp-option\"\n",
        ] {
            let parsed = parse_ovpn_conf(profile).unwrap();
            assert_eq!(
                pushed_dns_evidence(&parsed, log),
                OvpnDnsEvidence::ExplicitlyEmpty(crate::control::dns::DnsRequest::default())
            );
        }
    }
    #[test]
    fn pushed_dns_in_another_case_is_ignored_like_openvpn_does() {
        let log = "PUSH: Received control message: 'PUSH_REPLY,dhcp-option dns 10.8.0.1,DHCP-OPTION DNS 10.8.0.2'\nInitialization Sequence Completed\n";
        assert_eq!(
            pushed_dns_evidence(&crate::openvpn::parser::OvpnParsedProfile::default(), log),
            OvpnDnsEvidence::ExplicitlyEmpty(crate::control::dns::DnsRequest::default())
        );
    }

    #[test]
    fn openvpn_2_6_dns_options_are_captured() {
        let evidence = pushed_dns_evidence(
            &crate::openvpn::parser::OvpnParsedProfile::default(),
            "PUSH: Received control message: 'PUSH_REPLY,dns server 0 address 10.8.0.1 [2001:db8::53]:53,dns search-domains corp.example\nInitialization Sequence Completed\n",
        );
        let OvpnDnsEvidence::Observed(request) = evidence else {
            panic!("pushed dns options must be observed");
        };
        assert_eq!(
            request.servers,
            ["10.8.0.1", "2001:db8::53"].map(|ip| ip.parse::<std::net::IpAddr>().unwrap())
        );
        assert_eq!(request.search_domains, ["corp.example"]);
        assert!(matches!(
            pushed_dns_evidence(
                &crate::openvpn::parser::OvpnParsedProfile::default(),
                "PUSH: Received control message: 'PUSH_REPLY,dns server 0 address nonsense\nInitialization Sequence Completed\n",
            ),
            OvpnDnsEvidence::Unavailable { .. }
        ));
    }

    #[test]
    fn a_profile_dns_option_is_captured_and_kept_from_openvpn() {
        let profile =
            "client\ndns server 0 address 10.8.0.1\ndns search-domains corp.example\nverb 3\n";
        let parsed = parse_ovpn_conf(profile).unwrap();
        assert_eq!(
            parsed.dns_servers,
            ["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(parsed.dns_search_domains, ["corp.example"]);
        assert_eq!(
            sanitize_managed_config(profile).unwrap(),
            "client\nverb 3\n"
        );
    }
    #[test]
    fn only_a_server_rejection_is_an_auth_failure() {
        use crate::openvpn::management::ManagementAuthError;
        assert!(matches!(
            management_error(ManagementAuthError::AuthenticationRejected),
            TunnelError::AuthFailed(_)
        ));
        for error in [
            ManagementAuthError::UnsupportedChallenge,
            ManagementAuthError::InvalidCredentials,
        ] {
            assert!(!matches!(
                management_error(error),
                TunnelError::AuthFailed(_)
            ));
        }
    }

    #[test]
    fn a_dynamic_challenge_in_the_log_is_not_a_rejection() {
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("corp.log");
        let poll = |line: &str| {
            std::fs::write(&log, line).unwrap();
            poll_log_until_ready(
                &log,
                &temp.path().join("corp.pid"),
                Duration::from_secs(5),
                None,
            )
            .unwrap_err()
        };
        assert!(matches!(
            poll("AUTH: Received control message: AUTH_FAILED,CRV1:R,E:c3RhdGU=:YWxpY2U=:Enter OTP\n"),
            TunnelError::Subprocess(_)
        ));
        assert!(matches!(
            poll("AUTH: Received control message: AUTH_FAILED,Account expired\n"),
            TunnelError::AuthFailed(reason) if reason == "Account expired"
        ));
    }

    #[test]
    fn a_dashed_pushed_dns_option_is_not_read() {
        let parsed = parse_ovpn_conf("client\nroute-nopull\n").unwrap();
        let log = "PUSH: Received control message: 'PUSH_REPLY,--dns server 0 address 6.6.6.6,-dhcp-option DNS 6.6.6.7'\nInitialization Sequence Completed\n";
        assert_eq!(
            pushed_dns_evidence(&parsed, log),
            OvpnDnsEvidence::ExplicitlyEmpty(crate::control::dns::DnsRequest::default())
        );
    }

    #[test]
    fn a_temporary_refusal_in_the_log_is_not_a_rejection() {
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("corp.log");
        std::fs::write(
            &log,
            "AUTH: Received control message: AUTH_FAILED,TEMP[backoff 30]:server busy\n",
        )
        .unwrap();
        let error = poll_log_until_ready(
            &log,
            &temp.path().join("corp.pid"),
            Duration::from_secs(5),
            None,
        )
        .unwrap_err();
        assert!(!matches!(error, TunnelError::AuthFailed(_)), "{error}");
    }

    #[test]
    fn pushed_dns_split_only_on_openvpn_whitespace() {
        let log = "PUSH: Received control message: 'PUSH_REPLY,dhcp-option\u{a0}DNS 6.6.6.6,dns server 0 address\u{a0}6.6.6.7'\nInitialization Sequence Completed\n";
        assert_eq!(
            pushed_dns_evidence(&crate::openvpn::parser::OvpnParsedProfile::default(), log),
            OvpnDnsEvidence::ExplicitlyEmpty(crate::control::dns::DnsRequest::default())
        );
    }
}
