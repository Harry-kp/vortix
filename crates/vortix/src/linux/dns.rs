//! Linux DNS resolver using resolvectl, nmcli, and /etc/resolv.conf.
//!
//! Read-only inspection and generation-owned mutation both live behind DNS
//! ports. Protocol adapters never invoke resolver commands directly.

use crate::control::dns::{
    parse_resolv_conf_server, preferred_resolver, DnsAssignment, DnsEffectiveState,
    DnsEffectiveStatus, DnsOwnedResource, DnsPlatformCapabilities, DnsPolicy, DnsPolicyAdapter,
    DnsScope,
};
use crate::process::{CommandSpec, PrivilegeReq};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

/// Timeout for each resolver mutation/read-back invocation.
///
/// 5s is generous for a healthy resolved (typical roundtrip is ~10ms over
/// the local `DBus` / `Varlink` socket). Caps the failure window when
/// resolved is wedged or `DBus` is stuck — the caller's fail-open posture
/// surfaces the timeout as degraded effective DNS rather than blocking the
/// tunnel data path.
const RESOLVECTL_CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Linux DNS resolution with fallback chain:
/// 1. `resolvectl` (systemd-resolved)
/// 2. `nmcli` (`NetworkManager`)
/// 3. `/etc/resolv.conf` (universal fallback)
pub struct LinuxDns;

#[derive(Debug)]
struct DnsCommandOutput {
    success: bool,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

trait DnsCommandRunner {
    fn run(&mut self, spec: CommandSpec) -> Result<DnsCommandOutput, String>;
}

#[derive(Debug, Default)]
struct RealDnsCommandRunner;

impl DnsCommandRunner for RealDnsCommandRunner {
    fn run(&mut self, spec: CommandSpec) -> Result<DnsCommandOutput, String> {
        let output = crate::process::run(spec).map_err(|error| error.to_string())?;
        Ok(DnsCommandOutput {
            success: output.success(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ResolvedLinkState {
    pub(crate) servers: Vec<String>,
    pub(crate) domains: Vec<String>,
    pub(crate) default_route: Option<bool>,
}

#[derive(Debug, Clone)]
struct ResolvedOwnership {
    resource: DnsOwnedResource,
    prior: ResolvedLinkState,
    applied: ResolvedLinkState,
}

#[derive(Debug, Clone)]
struct ResolvconfOwnership {
    resource: DnsOwnedResource,
    prior: Option<Vec<u8>>,
    applied: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
struct LinuxDnsOwnership {
    resolved: HashMap<String, ResolvedOwnership>,
    resolvconf: HashMap<String, ResolvconfOwnership>,
}

struct LinuxDnsPolicyEngine<R> {
    runner: R,
    ownership: LinuxDnsOwnership,
    mutated_resolved: HashSet<String>,
    mutated_resolvconf: HashSet<String>,
}

impl<R> LinuxDnsPolicyEngine<R> {
    fn new(runner: R) -> Self {
        Self {
            runner,
            ownership: LinuxDnsOwnership::default(),
            mutated_resolved: HashSet::new(),
            mutated_resolvconf: HashSet::new(),
        }
    }
}

static POLICY_ENGINE: OnceLock<Mutex<LinuxDnsPolicyEngine<RealDnsCommandRunner>>> = OnceLock::new();

fn policy_engine() -> &'static Mutex<LinuxDnsPolicyEngine<RealDnsCommandRunner>> {
    POLICY_ENGINE.get_or_init(|| Mutex::new(LinuxDnsPolicyEngine::new(RealDnsCommandRunner)))
}

impl LinuxDns {
    #[must_use]
    pub fn get_dns_server() -> Option<String> {
        try_get_dns_resolvectl()
            .or_else(try_get_dns_nmcli)
            .or_else(try_get_dns_resolv_conf)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxDnsBackend {
    Resolved,
    Resolvconf,
    Unavailable,
}

fn selected_backend() -> LinuxDnsBackend {
    if crate::linux::dns::use_resolvectl_path() {
        LinuxDnsBackend::Resolved
    } else if crate::linux::dns::resolvconf_works() {
        LinuxDnsBackend::Resolvconf
    } else {
        LinuxDnsBackend::Unavailable
    }
}

impl DnsPolicyAdapter for LinuxDns {
    fn capabilities(&self) -> DnsPlatformCapabilities {
        DnsPlatformCapabilities {
            scoped_domains: selected_backend() == LinuxDnsBackend::Resolved,
        }
    }

    fn apply(
        &self,
        desired: &DnsPolicy,
        previous_desired: Option<&DnsPolicy>,
        previous_effective: &DnsEffectiveState,
    ) -> DnsEffectiveState {
        let Ok(mut engine) = policy_engine().lock() else {
            return degraded(
                desired.generation,
                previous_effective,
                "Linux DNS ownership record is unavailable".into(),
            );
        };
        engine.apply(
            selected_backend(),
            desired,
            previous_desired,
            previous_effective,
        )
    }

    fn verify(
        &self,
        desired: &DnsPolicy,
        _effective: &DnsEffectiveState,
    ) -> Result<(), Vec<String>> {
        let Ok(mut engine) = policy_engine().lock() else {
            return Err(vec!["Linux DNS ownership record is unavailable".into()]);
        };
        engine.verify_policy(selected_backend(), desired)
    }
}

fn active_assignments(policy: &DnsPolicy) -> impl Iterator<Item = &DnsAssignment> {
    policy
        .assignments
        .iter()
        .filter(|assignment| !matches!(assignment.scope, DnsScope::Suppressed))
}

impl<R: DnsCommandRunner> LinuxDnsPolicyEngine<R> {
    fn apply(
        &mut self,
        backend: LinuxDnsBackend,
        desired: &DnsPolicy,
        previous_desired: Option<&DnsPolicy>,
        previous_effective: &DnsEffectiveState,
    ) -> DnsEffectiveState {
        self.mutated_resolved.clear();
        self.mutated_resolvconf.clear();
        if backend == LinuxDnsBackend::Unavailable && active_assignments(desired).next().is_some() {
            return degraded(
                desired.generation,
                previous_effective,
                "no supported Linux DNS mutation backend (resolved or resolvconf)".into(),
            );
        }

        let before = self.ownership.clone();
        let effective =
            match self.apply_transaction(backend, desired, previous_desired, previous_effective) {
                Ok(()) => {
                    let owned = self.owned_resources();
                    DnsEffectiveState {
                        requested_generation: desired.generation,
                        applied_generation: Some(desired.generation),
                        status: if owned.is_empty() {
                            DnsEffectiveStatus::Released
                        } else {
                            DnsEffectiveStatus::Applied
                        },
                        owned,
                        errors: Vec::new(),
                    }
                }
                Err(error) => {
                    let rollback_errors = self.restore_ownership_snapshot(&before);
                    let rollback_complete = rollback_errors.is_empty();
                    let mut errors = vec![error];
                    errors.extend(rollback_errors);
                    DnsEffectiveState {
                        requested_generation: desired.generation,
                        applied_generation: rollback_complete
                            .then_some(previous_effective.applied_generation)
                            .flatten(),
                        status: DnsEffectiveStatus::Degraded,
                        owned: self.owned_resources(),
                        errors,
                    }
                }
            };
        self.mutated_resolved.clear();
        self.mutated_resolvconf.clear();
        effective
    }

    fn verify_policy(
        &mut self,
        backend: LinuxDnsBackend,
        desired: &DnsPolicy,
    ) -> Result<(), Vec<String>> {
        if backend == LinuxDnsBackend::Unavailable && active_assignments(desired).next().is_some() {
            return Err(vec![
                "no supported Linux DNS read-back backend (resolved or resolvconf)".into(),
            ]);
        }
        let errors = active_assignments(desired)
            .filter_map(|assignment| self.verify_assignment(backend, assignment).err())
            .collect::<Vec<_>>();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    fn verify_assignment(
        &mut self,
        backend: LinuxDnsBackend,
        assignment: &DnsAssignment,
    ) -> Result<(), String> {
        match backend {
            LinuxDnsBackend::Resolved => verify_resolved_state(
                &mut self.runner,
                &assignment.interface,
                &resolved_state_for(assignment),
            ),
            LinuxDnsBackend::Resolvconf => verify_resolvconf_record(&mut self.runner, assignment),
            LinuxDnsBackend::Unavailable => Ok(()),
        }
    }

    fn apply_transaction(
        &mut self,
        backend: LinuxDnsBackend,
        desired: &DnsPolicy,
        previous_desired: Option<&DnsPolicy>,
        previous_effective: &DnsEffectiveState,
    ) -> Result<(), String> {
        let desired_assignments = active_assignments(desired).collect::<Vec<_>>();
        let new_primary = desired_assignments
            .iter()
            .copied()
            .find(|assignment| matches!(assignment.scope, DnsScope::CatchAll));
        let old_primary_interface = previous_desired.and_then(|policy| {
            active_assignments(policy)
                .find(|assignment| matches!(assignment.scope, DnsScope::CatchAll))
                .map(|assignment| assignment.interface.as_str())
        });
        let promoted_interface = new_primary
            .filter(|primary| Some(primary.interface.as_str()) != old_primary_interface)
            .map(|primary| primary.interface.as_str());

        // Establish and exactly verify the new catch-all before narrowing or
        // releasing the old one. Any later failure restores the snapshot.
        if let Some(primary) =
            new_primary.filter(|primary| Some(primary.interface.as_str()) != old_primary_interface)
        {
            self.apply_assignment(backend, desired.generation, primary)?;
        }
        for assignment in desired_assignments {
            if Some(assignment.interface.as_str()) == promoted_interface {
                continue;
            }
            self.apply_assignment(backend, desired.generation, assignment)?;
        }
        self.release_stale(backend, desired, previous_effective)
    }

    fn apply_assignment(
        &mut self,
        backend: LinuxDnsBackend,
        generation: u64,
        assignment: &DnsAssignment,
    ) -> Result<(), String> {
        match backend {
            LinuxDnsBackend::Resolved => self.apply_resolved(generation, assignment),
            LinuxDnsBackend::Resolvconf => self.apply_resolvconf(generation, assignment),
            LinuxDnsBackend::Unavailable => Ok(()),
        }
    }

    fn apply_resolved(
        &mut self,
        generation: u64,
        assignment: &DnsAssignment,
    ) -> Result<(), String> {
        let interface = assignment.interface.as_str();
        let expected = resolved_state_for(assignment);
        let current = read_resolved_state(&mut self.runner, interface)?;
        if let Some(owned) = self.ownership.resolved.get(interface) {
            // A reconnect destroys the tunnel interface and creates a new one
            // with the same name. Ownership is keyed by that name, so the
            // record still describes the link that went away and every later
            // reconnect refused to program DNS, silently leaving the tunnel
            // resolving through the LAN. An empty link is nobody's, so take it;
            // only a link carrying someone else's settings is a real conflict.
            let unconfigured = current.servers.is_empty() && current.domains.is_empty();
            if current != owned.applied && !unconfigured {
                return Err(format!(
                    "refusing to overwrite DNS on {interface}: current resolved state no longer matches Vortix ownership"
                ));
            }
            if current == expected {
                self.ownership
                    .resolved
                    .get_mut(interface)
                    .expect("checked")
                    .resource = resource_for(LinuxDnsBackend::Resolved, generation, assignment);
                return Ok(());
            }
        } else {
            self.ownership.resolved.insert(
                interface.to_string(),
                ResolvedOwnership {
                    resource: resource_for(LinuxDnsBackend::Resolved, generation, assignment),
                    prior: current.clone(),
                    applied: current,
                },
            );
        }

        self.mutated_resolved.insert(interface.to_string());
        for spec in build_resolved_apply_specs(assignment) {
            run_spec(&mut self.runner, spec)?;
        }
        // Reconnect still reports this failure: the interface is replaced
        // while the policy is being programmed, so this read-back can describe
        // a link that is already gone. Retrying here does not help — a later
        // reconciliation applies the same policy successfully, which is why
        // DNS ends up correct. The fix belongs in the ordering, not here.
        if let Err(error) = verify_resolved_state(&mut self.runner, interface, &expected) {
            // A reconnect fails here every time while the same commands applied
            // by hand stick instantly, so record exactly what was asked for and
            // of which interface.
            tracing::warn!(
                target: "vortix::dns",
                interface,
                requested = ?expected,
                specs = ?build_resolved_apply_specs(assignment)
                    .iter()
                    .map(|spec| spec.args.join(" "))
                    .collect::<Vec<_>>(),
                "resolved accepted the commands but does not report the policy"
            );
            return Err(error);
        }
        let owned = self
            .ownership
            .resolved
            .get_mut(interface)
            .expect("inserted");
        owned.resource = resource_for(LinuxDnsBackend::Resolved, generation, assignment);
        owned.applied = expected;
        Ok(())
    }

    fn apply_resolvconf(
        &mut self,
        generation: u64,
        assignment: &DnsAssignment,
    ) -> Result<(), String> {
        if !matches!(assignment.scope, DnsScope::CatchAll) {
            return Ok(());
        }
        let interface = assignment.interface.as_str();
        let expected = resolvconf_body(generation, assignment);
        let current = read_resolvconf_record(&mut self.runner, interface)?;
        if let Some(owned) = self.ownership.resolvconf.get(interface) {
            if current.as_deref().map(normalized_record) != Some(normalized_record(&owned.applied))
            {
                return Err(format!(
                    "refusing to overwrite DNS record vortix.{interface}: current record no longer matches Vortix ownership"
                ));
            }
            if normalized_record(current.as_deref().unwrap_or_default())
                == normalized_record(&expected)
            {
                self.ownership
                    .resolvconf
                    .get_mut(interface)
                    .expect("checked")
                    .resource = resource_for(LinuxDnsBackend::Resolvconf, generation, assignment);
                return Ok(());
            }
        } else {
            self.ownership.resolvconf.insert(
                interface.to_string(),
                ResolvconfOwnership {
                    resource: resource_for(LinuxDnsBackend::Resolvconf, generation, assignment),
                    // An earlier run's record is not what the host had before it.
                    prior: current.filter(|record| !is_vortix_record(record)),
                    applied: Vec::new(),
                },
            );
        }

        self.mutated_resolvconf.insert(interface.to_string());
        run_spec(
            &mut self.runner,
            build_resolvconf_apply_spec(interface, expected.clone()),
        )?;
        verify_resolvconf_record(&mut self.runner, assignment)?;
        let owned = self
            .ownership
            .resolvconf
            .get_mut(interface)
            .expect("inserted");
        owned.resource = resource_for(LinuxDnsBackend::Resolvconf, generation, assignment);
        owned.applied = expected;
        Ok(())
    }

    fn release_stale(
        &mut self,
        backend: LinuxDnsBackend,
        desired: &DnsPolicy,
        previous_effective: &DnsEffectiveState,
    ) -> Result<(), String> {
        let desired_resolved = if backend == LinuxDnsBackend::Resolved {
            active_assignments(desired)
                .map(|assignment| format!("resolved:{}", assignment.interface))
                .collect::<HashSet<_>>()
        } else {
            HashSet::new()
        };
        let desired_resolvconf = if backend == LinuxDnsBackend::Resolvconf {
            active_assignments(desired)
                .filter(|assignment| matches!(assignment.scope, DnsScope::CatchAll))
                .map(|assignment| format!("resolvconf:{}", assignment.interface))
                .collect::<HashSet<_>>()
        } else {
            HashSet::new()
        };
        let authorized_ids = self
            .ownership
            .resolved
            .values()
            .map(|owned| owned.resource.id.clone())
            .chain(
                self.ownership
                    .resolvconf
                    .values()
                    .map(|owned| owned.resource.id.clone()),
            )
            .collect::<HashSet<_>>();

        let stale_resolved = self
            .ownership
            .resolved
            .values()
            .filter(|owned| !desired_resolved.contains(&owned.resource.id))
            .map(|owned| owned.resource.interface.clone())
            .collect::<Vec<_>>();
        for interface in stale_resolved {
            self.release_resolved(&interface)?;
        }
        let stale_resolvconf = self
            .ownership
            .resolvconf
            .values()
            .filter(|owned| !desired_resolvconf.contains(&owned.resource.id))
            .map(|owned| owned.resource.interface.clone())
            .collect::<Vec<_>>();
        for interface in stale_resolvconf {
            self.release_resolvconf(&interface)?;
        }

        for resource in &previous_effective.owned {
            let desired = desired_resolved.contains(&resource.id)
                || desired_resolvconf.contains(&resource.id);
            if desired || authorized_ids.contains(&resource.id) {
                continue;
            }
            // `vortix.<interface>` is Vortix's own key: a record an earlier run
            // left there is removed, or its resolver outlives the tunnel.
            if let Some(interface) = resource.id.strip_prefix("resolvconf:") {
                if read_resolvconf_record(&mut self.runner, interface)?
                    .is_none_or(|record| is_vortix_record(&record))
                {
                    write_resolvconf_record(&mut self.runner, interface, None)?;
                    continue;
                }
            }
            return Err(format!(
                "refusing to release {} from persisted DNS ownership alone; current process did not create or verify it",
                resource.id
            ));
        }
        Ok(())
    }

    fn release_resolved(&mut self, interface: &str) -> Result<(), String> {
        let owned = self
            .ownership
            .resolved
            .get(interface)
            .cloned()
            .ok_or_else(|| format!("resolved DNS on {interface} is not owned by this process"))?;

        // Read first, and only ask whether the link still exists if that
        // read fails. A disconnect tears the link down before DNS is
        // released, so `resolvectl` often reports `Failed to resolve
        // interface "tun0": No such device` — which was surfaced as
        // "Disconnect could not finish safely", the opposite of the truth.
        // systemd-resolved drops per-link configuration with the link, so
        // there is nothing left to restore and nothing that could leak.
        //
        // Checking existence up front instead skipped the restore whenever
        // the name was not a live link on this host, which silently disabled
        // the whole release path under test.
        let current = match read_resolved_state(&mut self.runner, interface) {
            Ok(current) => current,
            Err(error) => {
                if crate::platform::interface_exists(interface) {
                    return Err(error);
                }
                self.ownership.resolved.remove(interface);
                return Ok(());
            }
        };
        if current != owned.applied {
            return Err(format!(
                "refusing to restore DNS on {interface}: current resolved state no longer matches Vortix ownership"
            ));
        }
        self.mutated_resolved.insert(interface.to_string());
        // The link can also vanish between that read and the restore.
        if let Err(error) = write_resolved_state(&mut self.runner, interface, &owned.prior)
            .and_then(|()| verify_resolved_state(&mut self.runner, interface, &owned.prior))
        {
            if crate::platform::interface_exists(interface) {
                return Err(error);
            }
        }
        self.ownership.resolved.remove(interface);
        Ok(())
    }

    fn release_resolvconf(&mut self, interface: &str) -> Result<(), String> {
        let owned = self
            .ownership
            .resolvconf
            .get(interface)
            .cloned()
            .ok_or_else(|| {
                format!("resolvconf record on {interface} is not owned by this process")
            })?;
        let current = read_resolvconf_record(&mut self.runner, interface)?;
        if current.as_deref().map(normalized_record) != Some(normalized_record(&owned.applied)) {
            return Err(format!(
                "refusing to restore DNS record vortix.{interface}: current record no longer matches Vortix ownership"
            ));
        }
        self.mutated_resolvconf.insert(interface.to_string());
        write_resolvconf_record(&mut self.runner, interface, owned.prior.as_deref())?;
        let restored = read_resolvconf_record(&mut self.runner, interface)?;
        if restored.as_deref().map(normalized_record)
            != owned.prior.as_deref().map(normalized_record)
        {
            return Err(format!(
                "restored DNS record vortix.{interface} does not match the captured prior record"
            ));
        }
        self.ownership.resolvconf.remove(interface);
        Ok(())
    }

    fn restore_ownership_snapshot(&mut self, before: &LinuxDnsOwnership) -> Vec<String> {
        let mut errors = Vec::new();
        let current_resolved = self.ownership.resolved.clone();
        for (interface, owned) in &current_resolved {
            if !self.mutated_resolved.contains(interface) {
                continue;
            }
            let target = before
                .resolved
                .get(interface)
                .map_or(&owned.prior, |previous| &previous.applied);
            if let Err(error) = write_resolved_state(&mut self.runner, interface, target)
                .and_then(|()| verify_resolved_state(&mut self.runner, interface, target))
            {
                // A link that is gone has nothing to restore and cannot leak;
                // resolved dropped its configuration with it. Anything else is
                // a real rollback failure. Checking existence before
                // attempting the write would skip the rollback entirely
                // whenever the name is not a live link on this host.
                if crate::platform::interface_exists(interface) {
                    errors.push(format!("rollback DNS on {interface}: {error}"));
                }
            }
        }
        for (interface, previous) in &before.resolved {
            if current_resolved.contains_key(interface)
                || !self.mutated_resolved.contains(interface)
            {
                continue;
            }
            if let Err(error) = write_resolved_state(&mut self.runner, interface, &previous.applied)
                .and_then(|()| {
                    verify_resolved_state(&mut self.runner, interface, &previous.applied)
                })
            {
                if crate::platform::interface_exists(interface) {
                    errors.push(format!("rollback released DNS on {interface}: {error}"));
                }
            }
        }

        let current_resolvconf = self.ownership.resolvconf.clone();
        for (interface, owned) in &current_resolvconf {
            if !self.mutated_resolvconf.contains(interface) {
                continue;
            }
            let target = before
                .resolvconf
                .get(interface)
                .map_or(owned.prior.as_deref(), |previous| {
                    Some(previous.applied.as_slice())
                });
            if let Err(error) = write_resolvconf_record(&mut self.runner, interface, target) {
                errors.push(format!("rollback DNS record vortix.{interface}: {error}"));
            }
        }
        for (interface, previous) in &before.resolvconf {
            if current_resolvconf.contains_key(interface)
                || !self.mutated_resolvconf.contains(interface)
            {
                continue;
            }
            if let Err(error) = write_resolvconf_record(
                &mut self.runner,
                interface,
                Some(previous.applied.as_slice()),
            ) {
                errors.push(format!(
                    "rollback released DNS record vortix.{interface}: {error}"
                ));
            }
        }

        if errors.is_empty() {
            self.ownership = before.clone();
        } else {
            for (interface, owned) in &before.resolved {
                self.ownership
                    .resolved
                    .entry(interface.clone())
                    .or_insert_with(|| owned.clone());
            }
            for (interface, owned) in &before.resolvconf {
                self.ownership
                    .resolvconf
                    .entry(interface.clone())
                    .or_insert_with(|| owned.clone());
            }
        }
        errors
    }

    fn owned_resources(&self) -> Vec<DnsOwnedResource> {
        let mut resources = self
            .ownership
            .resolved
            .values()
            .map(|owned| owned.resource.clone())
            .chain(
                self.ownership
                    .resolvconf
                    .values()
                    .map(|owned| owned.resource.clone()),
            )
            .collect::<Vec<_>>();
        resources.sort_by(|a, b| a.id.cmp(&b.id));
        resources
    }
}

fn degraded(generation: u64, previous: &DnsEffectiveState, error: String) -> DnsEffectiveState {
    DnsEffectiveState {
        requested_generation: generation,
        applied_generation: previous.applied_generation,
        status: DnsEffectiveStatus::Degraded,
        owned: previous.owned.clone(),
        errors: vec![error],
    }
}

fn resource_for(
    backend: LinuxDnsBackend,
    generation: u64,
    assignment: &DnsAssignment,
) -> DnsOwnedResource {
    let prefix = match backend {
        LinuxDnsBackend::Resolved => "resolved",
        LinuxDnsBackend::Resolvconf => "resolvconf",
        LinuxDnsBackend::Unavailable => "unavailable",
    };
    DnsOwnedResource {
        generation,
        id: format!("{prefix}:{}", assignment.interface),
        profile_id: assignment.profile_id.clone(),
        interface: assignment.interface.clone(),
    }
}

fn run_spec<R: DnsCommandRunner>(runner: &mut R, spec: CommandSpec) -> Result<(), String> {
    let output = runner.run(spec)?;
    if output.success {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

pub(crate) fn resolved_state_for(assignment: &DnsAssignment) -> ResolvedLinkState {
    let mut servers = assignment
        .servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    servers.sort();
    servers.dedup();

    let mut domains = assignment.search_domains.clone();
    match &assignment.scope {
        DnsScope::CatchAll => domains.push("~.".into()),
        DnsScope::Scoped { domains: scoped } => domains.extend(scoped.iter().cloned()),
        DnsScope::Suppressed => {}
    }
    domains.sort();
    domains.dedup();

    ResolvedLinkState {
        servers,
        domains,
        default_route: match assignment.scope {
            DnsScope::CatchAll => Some(true),
            DnsScope::Scoped { .. } => Some(false),
            DnsScope::Suppressed => None,
        },
    }
}

fn read_resolved_state<R: DnsCommandRunner>(
    runner: &mut R,
    interface: &str,
) -> Result<ResolvedLinkState, String> {
    let mut servers = read_resolvectl_values(runner, "dns", interface)?;
    let mut domains = read_resolvectl_values(runner, "domain", interface)?;
    servers.sort();
    servers.dedup();
    domains.sort();
    domains.dedup();

    let values = read_resolvectl_values(runner, "default-route", interface)?;
    let default_route = match values.as_slice() {
        [] => None,
        [value] if value.eq_ignore_ascii_case("yes") || value == "1" => Some(true),
        [value] if value.eq_ignore_ascii_case("no") || value == "0" => Some(false),
        _ => {
            return Err(format!(
                "unrecognized resolved default-route read-back for {interface}: {values:?}"
            ));
        }
    };
    Ok(ResolvedLinkState {
        servers,
        domains,
        default_route,
    })
}

fn read_resolvectl_values<R: DnsCommandRunner>(
    runner: &mut R,
    property: &str,
    interface: &str,
) -> Result<Vec<String>, String> {
    let output = runner.run(
        CommandSpec::oneshot("resolvectl", vec![property.into(), interface.to_string()])
            .timeout(RESOLVECTL_CALL_TIMEOUT),
    )?;
    if !output.success {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_resolvectl_values(&text))
}

pub(crate) fn parse_resolvectl_values(text: &str) -> Vec<String> {
    let mut values = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let value_text = if index == 0 {
            line.split_once(':').map_or(line, |(_, values)| values)
        } else {
            line
        };
        values.extend(value_text.split_whitespace().map(ToOwned::to_owned));
    }
    values
}

fn write_resolved_state<R: DnsCommandRunner>(
    runner: &mut R,
    interface: &str,
    state: &ResolvedLinkState,
) -> Result<(), String> {
    let mut dns_args = vec!["dns".into(), interface.to_string()];
    if state.servers.is_empty() {
        dns_args.push(String::new());
    } else {
        dns_args.extend(state.servers.iter().cloned());
    }
    let mut domain_args = vec!["domain".into(), interface.to_string()];
    if state.domains.is_empty() {
        domain_args.push(String::new());
    } else {
        domain_args.extend(state.domains.iter().cloned());
    }
    let default_route = state
        .default_route
        .map_or_else(String::new, |value| if value { "yes" } else { "no" }.into());
    for spec in [
        CommandSpec::oneshot("resolvectl", dns_args)
            .timeout(RESOLVECTL_CALL_TIMEOUT)
            .privilege(PrivilegeReq::Root),
        CommandSpec::oneshot("resolvectl", domain_args)
            .timeout(RESOLVECTL_CALL_TIMEOUT)
            .privilege(PrivilegeReq::Root),
        CommandSpec::oneshot(
            "resolvectl",
            vec!["default-route".into(), interface.to_string(), default_route],
        )
        .timeout(RESOLVECTL_CALL_TIMEOUT)
        .privilege(PrivilegeReq::Root),
    ] {
        run_spec(runner, spec)?;
    }
    Ok(())
}

fn verify_resolved_state<R: DnsCommandRunner>(
    runner: &mut R,
    interface: &str,
    expected: &ResolvedLinkState,
) -> Result<(), String> {
    let actual = read_resolved_state(runner, interface)?;
    if actual == *expected {
        Ok(())
    } else {
        Err(format!(
            "DNS read-back for {interface} differs from the complete requested resolved policy: expected {expected:?}, got {actual:?}"
        ))
    }
}

const RESOLVCONF_MARKER: &str = "# managed-by: vortix dns";

fn is_vortix_record(record: &[u8]) -> bool {
    record.starts_with(RESOLVCONF_MARKER.as_bytes())
}

pub(crate) fn resolvconf_body(generation: u64, assignment: &DnsAssignment) -> Vec<u8> {
    let mut body = format!("{RESOLVCONF_MARKER} generation {generation}\n").into_bytes();
    for server in &assignment.servers {
        body.extend(format!("nameserver {server}\n").into_bytes());
    }
    if !assignment.search_domains.is_empty() {
        body.extend(format!("search {}\n", assignment.search_domains.join(" ")).into_bytes());
    }
    body
}

fn read_resolvconf_record<R: DnsCommandRunner>(
    runner: &mut R,
    interface: &str,
) -> Result<Option<Vec<u8>>, String> {
    let output = runner.run(
        CommandSpec::oneshot(
            "resolvconf",
            vec!["-l".into(), format!("vortix.{interface}")],
        )
        .timeout(RESOLVECTL_CALL_TIMEOUT),
    )?;
    if output.success {
        // openresolv lists a record under a `# resolv.conf from <key>` header.
        let header = format!("# resolv.conf from vortix.{interface}\n");
        let body = output
            .stdout
            .strip_prefix(header.as_bytes())
            .unwrap_or(&output.stdout);
        return Ok((!normalized_record(body).is_empty()).then(|| body.to_vec()));
    }
    let error = String::from_utf8_lossy(&output.stderr).into_owned();
    let lower = error.to_ascii_lowercase();
    if lower.is_empty()
        || lower.contains("not found")
        || lower.contains("no such")
        || lower.contains("no resolv.conf for")
    {
        Ok(None)
    } else {
        Err(error)
    }
}

fn verify_resolvconf_record<R: DnsCommandRunner>(
    runner: &mut R,
    assignment: &DnsAssignment,
) -> Result<(), String> {
    let Some(record) = read_resolvconf_record(runner, &assignment.interface)? else {
        return Err(format!(
            "Vortix resolvconf record for {} is missing",
            assignment.interface
        ));
    };
    let text = String::from_utf8_lossy(&record);
    let mut servers = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver "))
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    let mut expected_servers = assignment
        .servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    servers.sort();
    servers.dedup();
    expected_servers.sort();
    expected_servers.dedup();

    let mut search_domains = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("search "))
        .flat_map(str::split_whitespace)
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    let mut expected_search_domains = assignment.search_domains.clone();
    search_domains.sort();
    search_domains.dedup();
    expected_search_domains.sort();
    expected_search_domains.dedup();
    if servers == expected_servers && search_domains == expected_search_domains {
        Ok(())
    } else {
        Err(format!(
            "Vortix resolvconf record for {} differs from requested servers/search domains",
            assignment.interface
        ))
    }
}

pub(crate) fn normalized_record(record: &[u8]) -> String {
    String::from_utf8_lossy(record)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn write_resolvconf_record<R: DnsCommandRunner>(
    runner: &mut R,
    interface: &str,
    record: Option<&[u8]>,
) -> Result<(), String> {
    if let Some(record) = record {
        return run_spec(
            runner,
            build_resolvconf_apply_spec(interface, record.to_vec()),
        );
    }
    let output = runner.run(
        CommandSpec::oneshot(
            "resolvconf",
            vec!["-d".into(), format!("vortix.{interface}"), "-f".into()],
        )
        .timeout(RESOLVECTL_CALL_TIMEOUT)
        .privilege(PrivilegeReq::Root),
    )?;
    if output.success {
        Ok(())
    } else {
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        let lower = error.to_ascii_lowercase();
        if lower.is_empty() || lower.contains("not found") || lower.contains("no such") {
            Ok(())
        } else {
            Err(error)
        }
    }
}

fn build_resolved_apply_specs(assignment: &DnsAssignment) -> Vec<CommandSpec> {
    let mut dns_args = vec!["dns".into(), assignment.interface.clone()];
    dns_args.extend(assignment.servers.iter().map(ToString::to_string));
    let mut domains = assignment.search_domains.clone();
    match &assignment.scope {
        DnsScope::CatchAll => domains.push("~.".to_string()),
        DnsScope::Scoped { domains: scoped } => {
            // A systemd-resolved search domain is also a per-link routing
            // domain, so the plain suffix preserves both semantics.
            for domain in scoped {
                if !domains.contains(domain) {
                    domains.push(domain.clone());
                }
            }
        }
        DnsScope::Suppressed => return Vec::new(),
    }
    let mut domain_args = vec!["domain".into(), assignment.interface.clone()];
    domain_args.extend(domains);
    let default_route = if matches!(assignment.scope, DnsScope::CatchAll) {
        "yes"
    } else {
        "no"
    };
    vec![
        CommandSpec::oneshot("resolvectl", dns_args)
            .timeout(RESOLVECTL_CALL_TIMEOUT)
            .privilege(PrivilegeReq::Root),
        CommandSpec::oneshot("resolvectl", domain_args)
            .timeout(RESOLVECTL_CALL_TIMEOUT)
            .privilege(PrivilegeReq::Root),
        CommandSpec::oneshot(
            "resolvectl",
            vec![
                "default-route".into(),
                assignment.interface.clone(),
                default_route.into(),
            ],
        )
        .timeout(RESOLVECTL_CALL_TIMEOUT)
        .privilege(PrivilegeReq::Root),
    ]
}

fn build_resolvconf_apply_spec(interface: &str, body: Vec<u8>) -> CommandSpec {
    CommandSpec::oneshot(
        "resolvconf",
        vec![
            "-a".into(),
            format!("vortix.{interface}"),
            "-m".into(),
            "0".into(),
            "-x".into(),
        ],
    )
    .stdin(body)
    .timeout(RESOLVECTL_CALL_TIMEOUT)
    .privilege(PrivilegeReq::Root)
}

/// Read the active resolver out of `resolvectl status` output.
///
/// Splits each row on its **first** colon only. Splitting on every colon
/// truncated every IPv6 answer at its first one, so a link's real
/// `Current DNS Server: fe80::1` was reported as the string `fe80`.
/// A link with `Default Route: no`, such as a mesh network's, answers only
/// its own domains, so it is not the system's resolver. A link that claims
/// every name (`DNS Domain: ~.`, as a full tunnel's does) gets every query.
pub(crate) fn parse_resolvectl_status_server(text: &str) -> Option<String> {
    let mut current = Vec::new();
    let mut configured = Vec::new();
    let default_route = |link: &&str| !link.lines().any(|line| line.trim() == "Default Route: no");
    let claims_every_name = |link: &&str| {
        link.lines().any(|line| {
            line.trim()
                .strip_prefix("DNS Domain:")
                .is_some_and(|domains| domains.split_whitespace().any(|d| d == "~."))
        })
    };
    let links: Vec<&str> = text.split("\nLink ").filter(default_route).collect();
    let catch_all = links.iter().any(claims_every_name);
    for line in links
        .iter()
        .filter(|link| !catch_all || claims_every_name(link))
        .flat_map(|link| link.lines())
    {
        let trimmed = line.trim();
        let Some((label, values)) = trimmed.split_once(':') else {
            continue;
        };
        let bucket = match label.trim() {
            "Current DNS Server" => &mut current,
            "DNS Servers" => &mut configured,
            _ => continue,
        };
        bucket.extend(values.split_whitespace().map(ToOwned::to_owned));
    }
    // The server in use comes first; the link's configured list backs it up.
    preferred_resolver(current.into_iter().chain(configured))
}

/// Read the active resolver out of `nmcli dev show` output.
///
/// Same first-colon rule, and IPv6 rows count: a link whose only resolver
/// is an `IP6.DNS` entry still has a resolver.
pub(crate) fn parse_nmcli_dns_server(text: &str) -> Option<String> {
    let mut candidates = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("IP4.DNS") && !trimmed.starts_with("IP6.DNS") {
            continue;
        }
        if let Some((_, value)) = trimmed.split_once(':') {
            candidates.extend(value.split_whitespace().map(ToOwned::to_owned));
        }
    }
    preferred_resolver(candidates)
}

/// Try to get DNS from resolvectl (systemd-resolved, most modern distros).
fn try_get_dns_resolvectl() -> Option<String> {
    let output = crate::process::run(
        CommandSpec::oneshot("resolvectl", vec!["status".into()]).timeout(Duration::from_secs(2)),
    )
    .ok()?;

    if !output.success() {
        return None;
    }

    parse_resolvectl_status_server(&String::from_utf8_lossy(&output.stdout))
}

/// Try to get DNS from `nmcli` (`NetworkManager` distros).
fn try_get_dns_nmcli() -> Option<String> {
    let output = crate::process::run(
        CommandSpec::oneshot("nmcli", vec!["dev".into(), "show".into()])
            .timeout(Duration::from_secs(2)),
    )
    .ok()?;

    if !output.success() {
        return None;
    }

    parse_nmcli_dns_server(&String::from_utf8_lossy(&output.stdout))
}

/// Try to get DNS from /etc/resolv.conf (universal fallback).
fn try_get_dns_resolv_conf() -> Option<String> {
    let content = std::fs::read_to_string(RESOLV_CONF_PATH).ok()?;
    parse_resolv_conf_server(&content)
}

/// Check whether `resolvconf` is installed and functional.
///
/// Returns `true` only when the `resolvconf` binary exists **and** can
/// operate on the current system.  `openresolv` will fail with a
/// "signature mismatch" error when `systemd-resolved` manages
/// `/etc/resolv.conf`, so a simple `which resolvconf` is not enough.
pub(crate) fn resolvconf_works() -> bool {
    use crate::process::CommandSpec;
    use std::time::Duration;
    if !crate::platform::binary_exists("resolvconf") {
        return false;
    }
    // `-l` is what reading a record back runs; systemd's `resolvconf` shim
    // answers `--version` but refuses `-l`, so it cannot carry this backend.
    //
    // The 10s cap mirrors the OpenVPN version probe: this probe is called from
    // `check_dependencies` before every connect, so a hung subprocess
    // (broken DNS plumbing, locked /etc/resolv.conf, an openresolv shim
    // stuck on a syscall) would stall the connect. 10s is generous for any healthy probe; on
    // timeout we return `false`, which routes the user to the existing
    // "resolvconf not available" error path — strictly better than a
    // wedged panel.
    crate::process::run(
        CommandSpec::oneshot("resolvconf", vec!["-l".into()]).timeout(Duration::from_secs(10)),
    )
    .is_ok_and(|o| o.success())
}

/// Check whether `resolvectl` is installed and functional.
///
/// Returns `true` only when the `resolvectl` binary exists **and** a
/// `--version` probe succeeds. `resolvectl` ships with systemd itself, so
/// presence on PATH plus a working probe is a sufficient signal that the
/// resolved per-link DNS API is callable.
///
/// The 10s cap mirrors the [`resolvconf_works`] probe shape — a hung
/// resolved/DBus would otherwise wedge the connect-success path on the
/// UI thread.
pub(crate) fn resolvectl_works() -> bool {
    use crate::process::CommandSpec;
    use std::time::Duration;
    if !crate::platform::binary_exists("resolvectl") {
        return false;
    }
    crate::process::run(
        CommandSpec::oneshot("resolvectl", vec!["--version".into()])
            .timeout(Duration::from_secs(10)),
    )
    .is_ok_and(|o| o.success())
}

/// Should the resolvectl-based DNS path be used on this Linux host?
///
/// True when systemd-resolved is detected ([`is_systemd_resolved`]) AND
/// `resolvectl` works ([`resolvectl_works`]). False otherwise — callers
/// fall back to the legacy resolvconf path (the existing `wg-quick`
/// behaviour) when this returns false.
///
/// All callers (dep-check, `WgTunnel::up`) MUST go through this single
/// accessor so a subtle drift between two predicates can't make
/// `check_dependencies` say "OK, no resolvconf needed" while the tunnel
/// path then takes the resolvconf branch.
pub(crate) fn use_resolvectl_path() -> bool {
    is_systemd_resolved() && resolvectl_works()
}

/// Detect whether `systemd-resolved` is managing DNS on this system.
///
/// True when `/etc/resolv.conf` is a symlink into a `systemd`-owned path
/// (e.g. `/run/systemd/resolve/`), or a plain file that sends lookups to
/// resolved's stub, as `NetworkManager` writes with `dns=systemd-resolved`.
pub(crate) fn is_systemd_resolved() -> bool {
    match std::fs::read_link(RESOLV_CONF_PATH) {
        Ok(target) => {
            let s = target.to_string_lossy();
            s.contains("systemd") || s.contains("resolvconf/run")
        }
        Err(_) => std::fs::read_to_string(RESOLV_CONF_PATH)
            .is_ok_and(|content| names_resolved_stub(&content)),
    }
}

/// `127.0.0.53` is resolved's stub listener, `127.0.0.54` its proxy-only one.
fn names_resolved_stub(resolv_conf: &str) -> bool {
    matches!(
        crate::control::dns::parse_resolv_conf_server(resolv_conf).as_deref(),
        Some("127.0.0.53" | "127.0.0.54")
    )
}

/// systemd-resolved is running: it keeps its stub `resolv.conf` only while it is up.
pub(crate) fn resolved_running() -> bool {
    std::path::Path::new("/run/systemd/resolve/stub-resolv.conf").exists()
}

/// Detect whether the kernel has IPv6 disabled.
///
/// True when `/proc/sys/net/ipv6` is absent (booted with
/// `ipv6.disable=1`) or either the `all` or `default` `disable_ipv6`
/// sysctl reads `1`. `default` matters because `wg-quick` creates a
/// fresh interface, which inherits the `default` setting.
pub(crate) fn host_ipv6_disabled() -> bool {
    if !std::path::Path::new("/proc/sys/net/ipv6").exists() {
        return true;
    }
    ["all", "default"].iter().any(|scope| {
        std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{scope}/disable_ipv6"))
            .is_ok_and(|v| v.trim() == "1")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProfileId;
    use std::collections::VecDeque;

    #[derive(Debug)]
    struct FailureRule {
        program: String,
        args: Vec<String>,
        skip_matches: usize,
    }

    #[derive(Debug, Default)]
    struct FakeDnsCommandRunner {
        resolved: HashMap<String, ResolvedLinkState>,
        resolvconf: HashMap<String, Vec<u8>>,
        calls: Vec<CommandSpec>,
        failures: VecDeque<FailureRule>,
    }

    impl FakeDnsCommandRunner {
        fn fail(&mut self, program: &str, args: &[&str], skip_matches: usize) {
            self.failures.push_back(FailureRule {
                program: program.into(),
                args: args.iter().map(|arg| (*arg).into()).collect(),
                skip_matches,
            });
        }

        fn mutations(&self) -> Vec<Vec<String>> {
            self.calls
                .iter()
                .filter(|spec| {
                    (spec.program == "resolvectl" && spec.args.len() > 2)
                        || (spec.program == "resolvconf"
                            && matches!(spec.args.first().map(String::as_str), Some("-a" | "-d")))
                })
                .map(|spec| spec.args.clone())
                .collect()
        }

        fn output(stdout: impl Into<Vec<u8>>) -> DnsCommandOutput {
            DnsCommandOutput {
                success: true,
                stdout: stdout.into(),
                stderr: Vec::new(),
            }
        }
    }

    impl DnsCommandRunner for FakeDnsCommandRunner {
        fn run(&mut self, spec: CommandSpec) -> Result<DnsCommandOutput, String> {
            self.calls.push(spec.clone());
            if let Some(rule) = self.failures.front_mut() {
                if rule.program == spec.program && rule.args == spec.args {
                    if rule.skip_matches == 0 {
                        self.failures.pop_front();
                        return Ok(DnsCommandOutput {
                            success: false,
                            stdout: Vec::new(),
                            stderr: b"injected failure".to_vec(),
                        });
                    }
                    rule.skip_matches -= 1;
                }
            }

            match (spec.program.as_str(), spec.args.as_slice()) {
                ("resolvectl", [property, interface]) => {
                    let state = self.resolved.entry(interface.clone()).or_default();
                    let values = match property.as_str() {
                        "dns" => state.servers.join(" "),
                        "domain" => state.domains.join(" "),
                        "default-route" => state
                            .default_route
                            .map(|value| if value { "yes" } else { "no" })
                            .unwrap_or_default()
                            .into(),
                        _ => return Err(format!("unsupported resolvectl query: {spec:?}")),
                    };
                    Ok(Self::output(
                        format!("Link 7 ({interface}): {values}\n").into_bytes(),
                    ))
                }
                ("resolvectl", [property, interface, values @ ..]) => {
                    let state = self.resolved.entry(interface.clone()).or_default();
                    match property.as_str() {
                        "dns" => {
                            state.servers = values
                                .iter()
                                .filter(|value| !value.is_empty())
                                .cloned()
                                .collect();
                        }
                        "domain" => {
                            state.domains = values
                                .iter()
                                .filter(|value| !value.is_empty())
                                .cloned()
                                .collect();
                        }
                        "default-route" => {
                            state.default_route = match values.first().map(String::as_str) {
                                Some("yes") => Some(true),
                                Some("no") => Some(false),
                                Some("") | None => None,
                                other => return Err(format!("invalid default route: {other:?}")),
                            };
                        }
                        _ => return Err(format!("unsupported resolvectl mutation: {spec:?}")),
                    }
                    Ok(Self::output(Vec::new()))
                }
                // What openresolv prints: a header per record, and exit 2 for none.
                ("resolvconf", [flag, record]) if flag == "-l" => {
                    Ok(match self.resolvconf.get(record) {
                        Some(body) => {
                            let mut listed = format!("# resolv.conf from {record}\n").into_bytes();
                            listed.extend(body);
                            listed.push(b'\n');
                            Self::output(listed)
                        }
                        None => DnsCommandOutput {
                            success: false,
                            stdout: Vec::new(),
                            stderr: format!("No resolv.conf for key {record}\n").into_bytes(),
                        },
                    })
                }
                ("resolvconf", [flag, record, ..]) if flag == "-a" => {
                    self.resolvconf
                        .insert(record.clone(), spec.stdin_bytes.unwrap_or_default());
                    Ok(Self::output(Vec::new()))
                }
                ("resolvconf", [flag, record, ..]) if flag == "-d" => {
                    self.resolvconf.remove(record);
                    Ok(Self::output(Vec::new()))
                }
                _ => Err(format!("unsupported command: {spec:?}")),
            }
        }
    }

    fn args_of(spec: &CommandSpec) -> Vec<String> {
        spec.args.clone()
    }

    fn assignment(scope: DnsScope) -> DnsAssignment {
        DnsAssignment {
            profile_id: ProfileId::new("corp"),
            interface: "wg0".into(),
            servers: vec!["1.1.1.1".parse().unwrap()],
            search_domains: Vec::new(),
            scope,
        }
    }

    fn assignment_for(interface: &str, server: &str, scope: DnsScope) -> DnsAssignment {
        DnsAssignment {
            profile_id: ProfileId::new(interface),
            interface: interface.into(),
            servers: vec![server.parse().unwrap()],
            search_domains: match &scope {
                DnsScope::Scoped { domains } => domains.clone(),
                DnsScope::CatchAll | DnsScope::Suppressed => Vec::new(),
            },
            scope,
        }
    }

    fn policy(generation: u64, assignments: Vec<DnsAssignment>) -> DnsPolicy {
        DnsPolicy {
            generation,
            assignments,
        }
    }

    /// `NetworkManager` with `dns=systemd-resolved` writes a plain file, not a
    /// symlink; resolved still answers every lookup.
    #[test]
    fn a_plain_resolv_conf_naming_the_stub_is_resolved() {
        assert!(names_resolved_stub(
            "# Generated by NetworkManager\nnameserver 127.0.0.53\noptions edns0 trust-ad\n"
        ));
        assert!(names_resolved_stub("nameserver 127.0.0.54\n"));
        assert!(!names_resolved_stub("nameserver 192.168.1.1\n"));
        assert!(!names_resolved_stub(
            "# nameserver 127.0.0.53\nnameserver 1.1.1.1\n"
        ));
        assert!(!names_resolved_stub(""));
    }

    #[test]
    fn resolved_primary_is_complete_per_link_policy() {
        let specs = build_resolved_apply_specs(&assignment(DnsScope::CatchAll));
        assert_eq!(args_of(&specs[0]), vec!["dns", "wg0", "1.1.1.1"]);
        assert_eq!(args_of(&specs[1]), vec!["domain", "wg0", "~."]);
        assert_eq!(args_of(&specs[2]), vec!["default-route", "wg0", "yes"]);
    }

    #[test]
    fn resolved_secondary_uses_only_explicit_search_domains() {
        let mut assignment = assignment(DnsScope::Scoped {
            domains: vec!["corp.example".into()],
        });
        assignment.search_domains = vec!["corp.example".into()];
        let specs = build_resolved_apply_specs(&assignment);
        assert_eq!(args_of(&specs[1]), vec!["domain", "wg0", "corp.example"]);
        assert!(!args_of(&specs[1]).iter().any(|argument| argument == "~."));
    }

    #[test]
    fn resolved_primary_keeps_search_domains_with_catch_all_route() {
        let mut assignment = assignment(DnsScope::CatchAll);
        assignment.search_domains = vec!["corp.example".into()];
        let specs = build_resolved_apply_specs(&assignment);
        assert_eq!(
            args_of(&specs[1]),
            vec!["domain", "wg0", "corp.example", "~."]
        );
    }

    #[test]
    fn resolvconf_uses_vortix_owned_record_and_stdin() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        engine
            .apply_assignment(
                LinuxDnsBackend::Resolvconf,
                7,
                &assignment(DnsScope::CatchAll),
            )
            .unwrap();
        let spec = engine
            .runner
            .calls
            .iter()
            .find(|spec| {
                spec.program == "resolvconf" && spec.args.first().is_some_and(|arg| arg == "-a")
            })
            .expect("production apply path must write the Vortix-owned record");
        assert_eq!(args_of(spec), vec!["-a", "vortix.wg0", "-m", "0", "-x"]);
        assert_eq!(
            spec.stdin_bytes.as_deref(),
            Some(b"# managed-by: vortix dns generation 7\nnameserver 1.1.1.1\n".as_slice())
        );
    }

    #[test]
    fn suppressed_secondary_has_no_platform_commands() {
        assert!(build_resolved_apply_specs(&assignment(DnsScope::Suppressed)).is_empty());
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        engine
            .apply_assignment(
                LinuxDnsBackend::Resolvconf,
                7,
                &assignment(DnsScope::Suppressed),
            )
            .unwrap();
        assert!(engine.runner.calls.is_empty());
    }

    #[test]
    fn primary_transfer_verifies_new_catchall_first_and_rolls_back_on_failure() {
        let mut runner = FakeDnsCommandRunner::default();
        runner.resolved.insert(
            "wg0".into(),
            ResolvedLinkState {
                servers: vec!["9.9.9.9".into()],
                domains: vec!["foreign.example".into()],
                default_route: Some(false),
            },
        );
        let previous = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let mut engine = LinuxDnsPolicyEngine::new(runner);
        let previous_effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &previous,
            None,
            &DnsEffectiveState::default(),
        );
        assert_eq!(previous_effective.status, DnsEffectiveStatus::Applied);

        engine.runner.calls.clear();
        engine
            .runner
            .fail("resolvectl", &["domain", "wg0", "corp.example"], 0);
        let desired = policy(
            2,
            vec![
                assignment_for(
                    "wg0",
                    "1.1.1.1",
                    DnsScope::Scoped {
                        domains: vec!["corp.example".into()],
                    },
                ),
                assignment_for("wg1", "8.8.8.8", DnsScope::CatchAll),
            ],
        );
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            Some(&previous),
            &previous_effective,
        );

        assert_eq!(effective.status, DnsEffectiveStatus::Degraded);
        assert_eq!(
            engine.runner.resolved["wg0"],
            resolved_state_for(&previous.assignments[0])
        );
        assert_eq!(engine.runner.resolved["wg1"], ResolvedLinkState::default());
        let promote_call = engine
            .runner
            .calls
            .iter()
            .position(|spec| spec.args == ["dns", "wg1", "8.8.8.8"])
            .unwrap();
        let verify_new_call = engine
            .runner
            .calls
            .iter()
            .enumerate()
            .skip(promote_call + 1)
            .find(|(_, spec)| spec.args == ["dns", "wg1"])
            .map(|(index, _)| index)
            .unwrap();
        let narrow_call = engine
            .runner
            .calls
            .iter()
            .position(|spec| spec.args == ["dns", "wg0", "1.1.1.1"])
            .unwrap();
        assert!(promote_call < verify_new_call && verify_new_call < narrow_call);
        let mutations = engine.runner.mutations();
        let promote = mutations
            .iter()
            .position(|args| args == &["dns", "wg1", "8.8.8.8"])
            .unwrap();
        let narrow = mutations
            .iter()
            .position(|args| args == &["dns", "wg0", "1.1.1.1"])
            .unwrap();
        assert!(promote < narrow);
    }

    #[test]
    fn resolved_readback_rejects_extra_servers_and_catchall_on_scoped_link() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        let desired = policy(
            1,
            vec![assignment_for(
                "wg0",
                "1.1.1.1",
                DnsScope::Scoped {
                    domains: vec!["corp.example".into()],
                },
            )],
        );
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Applied);
        let state = engine.runner.resolved.get_mut("wg0").unwrap();
        state.servers.push("8.8.8.8".into());
        state.domains.push("~.".into());
        assert!(engine
            .verify_policy(LinuxDnsBackend::Resolved, &desired)
            .is_err());
    }

    #[test]
    fn readback_failure_restores_preexisting_foreign_state() {
        let prior = ResolvedLinkState {
            servers: vec!["9.9.9.9".into()],
            domains: vec!["lan.example".into()],
            default_route: Some(false),
        };
        let mut runner = FakeDnsCommandRunner::default();
        runner.resolved.insert("wg0".into(), prior.clone());
        // Skip the initial ownership snapshot query, then fail exact read-back.
        runner.fail("resolvectl", &["dns", "wg0"], 1);
        let mut engine = LinuxDnsPolicyEngine::new(runner);
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Degraded);
        assert_eq!(engine.runner.resolved["wg0"], prior);
        assert!(effective.owned.is_empty());
    }

    #[test]
    fn release_failure_is_degraded_and_retains_truthful_ownership() {
        let prior = ResolvedLinkState {
            servers: vec!["9.9.9.9".into()],
            domains: vec!["lan.example".into()],
            default_route: Some(false),
        };
        let mut runner = FakeDnsCommandRunner::default();
        runner.resolved.insert("lo".into(), prior);
        let mut engine = LinuxDnsPolicyEngine::new(runner);
        let desired = policy(1, vec![assignment_for("lo", "1.1.1.1", DnsScope::CatchAll)]);
        let applied = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        engine
            .runner
            .fail("resolvectl", &["dns", "lo", "9.9.9.9"], 0);
        let released = policy(2, Vec::new());
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &released,
            Some(&desired),
            &applied,
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Degraded);
        assert_eq!(effective.owned.len(), 1);
        assert_eq!(effective.owned[0].id, "resolved:lo");
    }

    /// `wg0` is not a live link here: the restore failed because it is gone.
    #[test]
    fn a_link_that_vanishes_mid_release_is_released() {
        let prior = ResolvedLinkState {
            servers: vec!["9.9.9.9".into()],
            domains: vec!["lan.example".into()],
            default_route: Some(false),
        };
        let mut runner = FakeDnsCommandRunner::default();
        runner.resolved.insert("wg0".into(), prior);
        let mut engine = LinuxDnsPolicyEngine::new(runner);
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        engine
            .runner
            .fail("resolvectl", &["dns", "wg0", "9.9.9.9"], 0);
        let released = policy(2, Vec::new());
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &released,
            Some(&desired),
            &applied,
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Released);
        assert!(effective.owned.is_empty());
    }

    #[test]
    fn successful_release_restores_exact_preexisting_link_state() {
        let prior = ResolvedLinkState {
            servers: vec!["149.112.112.112".into(), "9.9.9.9".into()],
            domains: vec!["lan.example".into(), "~internal.example".into()],
            default_route: Some(false),
        };
        let mut runner = FakeDnsCommandRunner::default();
        runner.resolved.insert("wg0".into(), prior.clone());
        let mut engine = LinuxDnsPolicyEngine::new(runner);
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &policy(2, Vec::new()),
            Some(&desired),
            &applied,
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Released);
        assert!(effective.owned.is_empty());
        assert_eq!(engine.runner.resolved["wg0"], prior);
    }

    #[test]
    fn ownership_mismatch_is_left_untouched_and_reported_degraded() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        let foreign = ResolvedLinkState {
            servers: vec!["4.4.4.4".into()],
            domains: vec!["~foreign.example".into()],
            default_route: Some(false),
        };
        engine.runner.resolved.insert("wg0".into(), foreign.clone());
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &policy(2, Vec::new()),
            Some(&desired),
            &applied,
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Degraded);
        assert_eq!(engine.runner.resolved["wg0"], foreign);
        assert_eq!(effective.owned.len(), 1);
    }

    #[test]
    fn persisted_ownership_never_authorizes_destructive_cleanup() {
        let runner = FakeDnsCommandRunner::default();
        let mut engine = LinuxDnsPolicyEngine::new(runner);
        let previous = DnsEffectiveState {
            requested_generation: 1,
            applied_generation: Some(1),
            status: DnsEffectiveStatus::Applied,
            owned: vec![DnsOwnedResource {
                generation: 1,
                id: "resolved:wg0".into(),
                profile_id: ProfileId::new("corp"),
                interface: "wg0".into(),
            }],
            errors: Vec::new(),
        };
        let effective = engine.apply(
            LinuxDnsBackend::Resolved,
            &policy(2, Vec::new()),
            None,
            &previous,
        );
        assert_eq!(effective.status, DnsEffectiveStatus::Degraded);
        assert!(effective.owned.is_empty());
        assert!(engine.runner.mutations().is_empty());
    }

    #[test]
    fn retry_of_identical_resolved_policy_is_idempotent() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        engine.runner.calls.clear();
        let retry = engine.apply(
            LinuxDnsBackend::Resolved,
            &policy(2, desired.assignments.clone()),
            Some(&desired),
            &applied,
        );
        assert_eq!(retry.status, DnsEffectiveStatus::Applied);
        assert!(engine.runner.mutations().is_empty());
    }

    #[test]
    fn a_replaced_interface_can_be_reprogrammed() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        let desired = policy(
            1,
            vec![assignment_for("tun0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolved,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        assert_eq!(applied.status, DnsEffectiveStatus::Applied);

        // A reconnect destroys tun0 and creates a new one with the same name.
        // Ownership is keyed by that name, so it still describes the link that
        // went away, while the replacement reports nothing configured.
        engine.runner.resolved.insert(
            "tun0".to_string(),
            ResolvedLinkState {
                servers: Vec::new(),
                domains: Vec::new(),
                default_route: Some(false),
            },
        );
        engine.runner.calls.clear();

        let again = engine.apply(
            LinuxDnsBackend::Resolved,
            &policy(2, desired.assignments.clone()),
            Some(&desired),
            &applied,
        );
        assert_eq!(
            again.status,
            DnsEffectiveStatus::Applied,
            "a replacement interface is nobody's, so Vortix must program it rather than refuse and leave the tunnel on LAN DNS"
        );
    }

    #[test]
    fn resolvconf_readback_is_exact_and_queries_only_the_vortix_record() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        let desired = policy(
            7,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolvconf,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        assert_eq!(applied.status, DnsEffectiveStatus::Applied);
        assert!(engine
            .runner
            .calls
            .iter()
            .any(|spec| { spec.program == "resolvconf" && spec.args == ["-l", "vortix.wg0"] }));
        engine.runner.resolvconf.insert(
            "vortix.wg0".into(),
            b"# managed-by: vortix dns generation 7\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n"
                .to_vec(),
        );
        assert!(engine
            .verify_policy(LinuxDnsBackend::Resolvconf, &desired)
            .is_err());
    }

    /// openresolv answers `-l` for a missing key with exit 2 and lists a
    /// present one under a header; the backend read both as failures.
    #[test]
    fn an_openresolv_record_is_applied_and_released() {
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let applied = engine.apply(
            LinuxDnsBackend::Resolvconf,
            &desired,
            None,
            &DnsEffectiveState::default(),
        );
        assert_eq!(applied.status, DnsEffectiveStatus::Applied, "{applied:?}");
        let released = engine.apply(
            LinuxDnsBackend::Resolvconf,
            &policy(2, Vec::new()),
            Some(&desired),
            &applied,
        );
        assert_eq!(
            released.status,
            DnsEffectiveStatus::Released,
            "{released:?}"
        );
        assert!(engine.runner.resolvconf.is_empty());
    }

    /// After a crash the in-memory ledger is empty but the exclusive record is
    /// still there: it must go, never become the "previous" DNS to restore.
    #[test]
    fn a_record_left_by_an_earlier_run_is_removed() {
        let desired = policy(
            1,
            vec![assignment_for("wg0", "1.1.1.1", DnsScope::CatchAll)],
        );
        let leftover = resolvconf_body(1, &desired.assignments[0]);
        let persisted = DnsEffectiveState {
            requested_generation: 1,
            applied_generation: Some(1),
            status: DnsEffectiveStatus::Applied,
            owned: vec![resource_for(
                LinuxDnsBackend::Resolvconf,
                1,
                &desired.assignments[0],
            )],
            errors: Vec::new(),
        };

        // The tunnel died with the old process.
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        engine
            .runner
            .resolvconf
            .insert("vortix.wg0".into(), leftover.clone());
        let released = engine.apply(
            LinuxDnsBackend::Resolvconf,
            &policy(2, Vec::new()),
            None,
            &persisted,
        );
        assert_eq!(
            released.status,
            DnsEffectiveStatus::Released,
            "{released:?}"
        );
        assert!(engine.runner.resolvconf.is_empty());

        // The tunnel survived and is adopted, then disconnected.
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        engine
            .runner
            .resolvconf
            .insert("vortix.wg0".into(), leftover);
        let adopted = engine.apply(LinuxDnsBackend::Resolvconf, &desired, None, &persisted);
        assert_eq!(adopted.status, DnsEffectiveStatus::Applied, "{adopted:?}");
        let released = engine.apply(
            LinuxDnsBackend::Resolvconf,
            &policy(2, Vec::new()),
            Some(&desired),
            &adopted,
        );
        assert_eq!(
            released.status,
            DnsEffectiveStatus::Released,
            "{released:?}"
        );
        assert!(engine.runner.resolvconf.is_empty());

        // A record Vortix did not write is left alone.
        let mut engine = LinuxDnsPolicyEngine::new(FakeDnsCommandRunner::default());
        engine
            .runner
            .resolvconf
            .insert("vortix.wg0".into(), b"nameserver 9.9.9.9\n".to_vec());
        let refused = engine.apply(
            LinuxDnsBackend::Resolvconf,
            &policy(2, Vec::new()),
            None,
            &persisted,
        );
        assert_eq!(refused.status, DnsEffectiveStatus::Degraded);
        assert!(engine.runner.mutations().is_empty());
    }

    // ── existing read-only resolver tests ────────────────────────────────

    /// Verbatim `resolvectl status` output from a systemd-resolved host whose
    /// router advertises a link-local resolver. Splitting on every colon
    /// reported the string `fe80` — a truncated address, shown to the reader
    /// as the DNS server.
    #[test]
    fn resolvectl_status_never_truncates_an_ipv6_resolver() {
        let output = "\
Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
  resolv.conf mode: stub

Link 3 (wlp3s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: fe80::1
       DNS Servers: 192.168.1.100 fe80::1
     Default Route: yes
";
        let parsed = parse_resolvectl_status_server(output);
        assert_eq!(
            parsed,
            Some("192.168.1.100".to_string()),
            "a routable resolver configured on the link must win over a link-local one"
        );
        assert_ne!(parsed.as_deref(), Some("fe80"), "never report a fragment");
    }

    #[test]
    fn resolvectl_status_skips_a_link_that_answers_only_its_own_domains() {
        let output = "\
Link 3 (wlp3s0)
Current DNS Server: fe80::1
       DNS Servers: 192.168.1.100 fe80::1
     Default Route: yes

Link 57 (wt0)
Current DNS Server: 100.126.242.55
       DNS Servers: 100.126.242.55
        DNS Domain: netbird.cloud
     Default Route: no
";
        assert_eq!(
            parse_resolvectl_status_server(output),
            Some("192.168.1.100".to_string())
        );
    }

    #[test]
    fn a_link_that_claims_every_name_is_the_resolver_in_use() {
        let status = "Global\n       Protocols: +LLMNR\n\nLink 3 (wlp3s0)\n    Current Scopes: DNS\nCurrent DNS Server: 192.168.1.100\n       DNS Servers: 192.168.1.100 fe80::1\n     Default Route: yes\n\nLink 142 (wg-full)\n    Current Scopes: DNS\nCurrent DNS Server: 1.1.1.1\n       DNS Servers: 1.1.1.1 2606:4700:4700::1111\n        DNS Domain: ~.\n     Default Route: yes\n";
        assert_eq!(
            parse_resolvectl_status_server(status).as_deref(),
            Some("1.1.1.1")
        );
    }

    #[test]
    fn resolvectl_status_keeps_a_link_local_resolver_whole_when_it_is_the_only_one() {
        let output = "\
Link 3 (wlp3s0)
Current DNS Server: fe80::1%wlp3s0
       DNS Servers: fe80::1%wlp3s0
";
        assert_eq!(
            parse_resolvectl_status_server(output),
            Some("fe80::1%wlp3s0".to_string()),
            "the only configured resolver must be reported in full, zone included"
        );
    }

    #[test]
    fn resolvectl_status_reports_nothing_when_no_link_has_a_resolver() {
        let output = "\
Global
         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported

Link 2 (enp2s0)
    Current Scopes: none
     Default Route: no
";
        assert_eq!(parse_resolvectl_status_server(output), None);
    }

    #[test]
    fn nmcli_reads_ipv6_rows_and_keeps_them_whole() {
        let output = "\
GENERAL.DEVICE:                         wlp3s0
IP4.ADDRESS[1]:                         192.168.1.97/24
IP6.DNS[1]:                             2606:4700:4700::1111
";
        assert_eq!(
            parse_nmcli_dns_server(output),
            Some("2606:4700:4700::1111".to_string())
        );
    }

    #[test]
    fn nmcli_prefers_a_routable_resolver_over_a_link_local_one() {
        let output = "\
IP6.DNS[1]:                             fe80::1
IP4.DNS[1]:                             192.168.1.100
";
        assert_eq!(
            parse_nmcli_dns_server(output),
            Some("192.168.1.100".to_string())
        );
    }
}
