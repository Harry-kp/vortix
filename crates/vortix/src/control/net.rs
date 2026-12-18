//! The one place that changes the host network: moves routes, DNS and the
//! firewall from the last applied plan to the next one.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::cidr::Cidr;
use crate::control::dns::{
    DnsEffectiveState, DnsEffectiveStatus, DnsOwnedResource, DnsPolicy, DnsPolicyCoordinator,
};
use crate::control::killswitch::{KillSwitchMode, KillSwitchState};
use crate::platform::DefaultRouteObservation;
use crate::wireguard::ownership::TunnelOwnershipStore;

use super::plan::{Firewall, NetworkPlan};

pub struct Net {
    config_dir: PathBuf,
    applied: NetworkPlan,
    /// Mode last saved with the firewall; `None` until the first apply.
    saved_mode: Option<KillSwitchMode>,
    dns: DnsPolicyCoordinator,
    store: Arc<TunnelOwnershipStore>,
}

/// What an earlier run left on the host, kept root-owned so a tunnel that
/// died while no Vortix ran is still cleaned up on the next start.
#[derive(Debug, Default, Serialize, Deserialize)]
struct HostState {
    routes: Vec<(Cidr, String)>,
    host_routes: BTreeSet<IpAddr>,
    dns: Vec<DnsOwnedResource>,
}

/// A read-back of applied host state, run off the engine thread.
pub struct HostCheck {
    pub plan: NetworkPlan,
    dns: Option<(DnsPolicy, DnsEffectiveState)>,
}

impl HostCheck {
    /// What the host no longer carries; a read-back only.
    #[must_use]
    pub fn drift(&self) -> Option<String> {
        use crate::control::dns::DnsPolicyAdapter as _;
        if let Firewall::Block(allow) = &self.plan.firewall {
            if let Err(error) = crate::platform::Firewall::verify_blocking(allow) {
                // The read-back error reads as a failed command; it is only detail.
                crate::logger::log(
                    crate::logger::LogLevel::Debug,
                    "KILLSWITCH",
                    format!("read-back: {error}"),
                );
                return Some("Kill switch rules were changed outside Vortix".to_string());
            }
        }
        let endpoints = self.plan.host_routes.iter().copied().collect::<Vec<_>>();
        if let Some(endpoint) = crate::platform::Routes::host_routes_off_gateway(&endpoints).first()
        {
            return Some(format!(
                "The route to VPN server {endpoint} no longer uses the current network gateway"
            ));
        }
        let (desired, effective) = self.dns.as_ref()?;
        crate::platform::Dns
            .verify(desired, effective)
            .err()
            .map(|errors| format!("DNS was changed outside Vortix ({})", errors.join("; ")))
    }
}

impl Net {
    /// `applied` is what the host carries for adopted tunnels; whatever the
    /// last run recorded beyond it is added so the first apply removes it.
    #[must_use]
    pub fn new(
        config_dir: PathBuf,
        mut applied: NetworkPlan,
        store: Arc<TunnelOwnershipStore>,
    ) -> Self {
        let mut dns = crate::control::dns::load_policy(&config_dir).unwrap_or_default();
        let recorded = store
            .load_host_state()
            .and_then(|bytes| serde_json::from_slice::<HostState>(&bytes).ok())
            .unwrap_or_default();
        for (cidr, interface) in recorded.routes {
            applied.routes.entry(cidr).or_insert(interface);
        }
        applied.host_routes.extend(recorded.host_routes);
        dns.restore_owned(recorded.dns);
        Self {
            dns,
            config_dir,
            applied,
            saved_mode: None,
            store,
        }
    }

    fn record_host_state(&self) {
        let state = HostState {
            routes: self
                .applied
                .routes
                .iter()
                .map(|(cidr, interface)| (*cidr, interface.clone()))
                .collect(),
            host_routes: self.applied.host_routes.clone(),
            dns: self.dns.effective().owned.clone(),
        };
        let saved = serde_json::to_vec(&state)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                self.store
                    .save_host_state(&bytes)
                    .map_err(|error| error.to_string())
            });
        if let Err(error) = saved {
            tracing::warn!(target: "vortix::net", %error, "could not record applied host state");
        }
    }

    /// Move the host to `target`. Idempotent: after a failure the next call
    /// retries whatever is still missing.
    pub fn apply(&mut self, target: &NetworkPlan, mode: KillSwitchMode) -> Result<(), String> {
        let result = self.apply_all(target, mode);
        // A split program that falls back into the tunnel is no reason to
        // fail the connect.
        if let Err(error) = crate::platform::SplitTunnel::refresh() {
            crate::logger::log(
                crate::logger::LogLevel::Warning,
                "NET",
                format!("Split tunnel not updated: {error}"),
            );
        }
        self.record_host_state();
        result
    }

    fn apply_all(&mut self, target: &NetworkPlan, mode: KillSwitchMode) -> Result<(), String> {
        let tightening = matches!(target.firewall, Firewall::Block(_));
        if tightening {
            self.apply_firewall(target, mode)?;
        }
        // Routes that failed keep the stricter firewall: traffic would leave
        // outside the tunnel. A DNS failure keeps the tunnel up (DNS reads
        // Unverified), so it must not keep an older block either; nor does
        // a stale route that would not go away.
        let removed = self.remove_routes(target);
        self.apply_routes(target)?;
        let dns_result = self.apply_dns(target);
        if !tightening {
            self.apply_firewall(target, mode)?;
        }
        dns_result?;
        let routes = std::mem::take(&mut self.applied.routes);
        let host_routes = std::mem::take(&mut self.applied.host_routes);
        self.applied = target.clone();
        self.applied.routes = routes;
        self.applied.host_routes = host_routes;
        removed?;
        Self::verify_routes(target)
    }

    /// Remove the routes `target` no longer carries. One that would not go
    /// stays recorded, so the next apply tries again.
    fn remove_routes(&mut self, target: &NetworkPlan) -> Result<(), String> {
        use crate::platform::Routes as table;
        let mut first_error = None;
        // A prefix the target still carries is retargeted in place, never
        // deleted first: that gap leaks traffic onto the real address.
        // A teardown removes its interface's routes; they stay recorded until then.
        self.applied.routes.retain(|cidr, interface| {
            if target.routes.contains_key(cidr) || target.releasing.contains(interface) {
                return true;
            }
            // A route on a vanished interface went with it.
            crate::platform::interface_exists(interface)
                && table::unbind_route(&cidr.to_string(), interface)
                    .map_err(|error| first_error.get_or_insert(error))
                    .is_err()
        });
        self.applied.host_routes.retain(|endpoint| {
            target.host_routes.contains(endpoint)
                || table::unbind_host_route(*endpoint)
                    .map_err(|error| first_error.get_or_insert(error))
                    .is_err()
        });
        first_error.map_or(Ok(()), Err)
    }

    fn apply_routes(&mut self, target: &NetworkPlan) -> Result<(), String> {
        use crate::platform::Routes as table;
        // Recorded before binding, so whatever a failed bind leaves behind is
        // still unbound by the next diff.
        self.applied.routes.extend(target.routes.clone());
        self.applied.host_routes.extend(&target.host_routes);
        let mut first_error = None;
        for v4 in [true, false] {
            let endpoints: Vec<_> = target
                .host_routes
                .iter()
                .filter(|ip| ip.is_ipv4() == v4)
                .collect();
            if endpoints.is_empty() {
                continue;
            }
            match table::default_gateway(v4) {
                Some(gateway) => {
                    for endpoint in endpoints {
                        if let Err(error) = table::bind_host_route(*endpoint, &gateway) {
                            first_error.get_or_insert(error);
                        }
                    }
                }
                None if v4 => {
                    first_error.get_or_insert(
                        "no physical default gateway to pin the VPN server route to".into(),
                    );
                }
                // No IPv6 uplink: the server cannot be reached over IPv6 anyway.
                None => {
                    tracing::warn!(target: "vortix::net", "no physical IPv6 gateway; IPv6 server routes not pinned");
                }
            }
        }
        for (cidr, interface) in Self::misrouted(target, &target.routes) {
            if let Err(error) = table::bind_route(&cidr.to_string(), &interface) {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn apply_dns(&mut self, target: &NetworkPlan) -> Result<(), String> {
        let _lock = crate::control::dns::acquire_policy_lock(&self.config_dir)
            .map_err(|error| format!("DNS policy lock failed: {error}"))?;
        let config_dir = &self.config_dir;
        let effective = self
            .dns
            .reconcile_durable(&target.dns, &crate::platform::Dns, |state| {
                crate::control::dns::save_policy(config_dir, state)
            })
            .map_err(|error| error.to_string())?;
        match effective.status {
            DnsEffectiveStatus::Applied | DnsEffectiveStatus::Released => Ok(()),
            DnsEffectiveStatus::Degraded => Err(format!(
                "DNS could not be applied: {}",
                effective.errors.join("; ")
            )),
        }
    }

    /// Whether the host carries `target`'s firewall for `mode`; what the kill
    /// switch reports, whatever happened to routes or DNS.
    #[must_use]
    pub fn firewall_in_place(&self, target: &NetworkPlan, mode: KillSwitchMode) -> bool {
        self.saved_mode == Some(mode)
            && self.applied.firewall == target.firewall
            && self.applied.kill_switch_state == target.kill_switch_state
    }

    fn apply_firewall(&mut self, target: &NetworkPlan, mode: KillSwitchMode) -> Result<(), String> {
        if self.firewall_in_place(target, mode) {
            return Ok(());
        }
        let (allow, applied) = match &target.firewall {
            Firewall::Block(allow) => (
                allow.as_slice(),
                crate::control::killswitch::enable_blocking_multi(allow),
            ),
            Firewall::Open => (&[][..], crate::control::killswitch::disable_blocking()),
        };
        // A failed apply is persisted too, so no later process trusts the
        // previous state on disk.
        let state = if applied.is_err() && mode != KillSwitchMode::Off {
            KillSwitchState::Degraded
        } else {
            target.kill_switch_state
        };
        crate::control::killswitch::save_state(
            mode,
            state,
            crate::control::killswitch::persisted_from_active(allow),
        )
        .map_err(|error| error.to_string())?;
        applied.map_err(|error| error.to_string())?;
        self.applied.firewall = target.firewall.clone();
        self.applied.kill_switch_state = target.kill_switch_state;
        self.saved_mode = Some(mode);
        Ok(())
    }

    /// What of `plan` to read back off the engine thread: the firewall while
    /// it blocks, the VPN server routes, and the DNS Vortix applied. `None`
    /// when none.
    #[must_use]
    pub fn host_check(&self, plan: &NetworkPlan) -> Option<HostCheck> {
        let dns = self
            .dns
            .desired()
            .filter(|_| self.dns.effective().status == DnsEffectiveStatus::Applied)
            .map(|desired| (desired.clone(), self.dns.effective().clone()));
        (matches!(plan.firewall, Firewall::Block(_))
            || !plan.host_routes.is_empty()
            || dns.is_some())
        .then(|| HostCheck {
            plan: plan.clone(),
            dns,
        })
    }

    /// Make the next [`Self::apply`] reapply the firewall and DNS even if the
    /// plan is unchanged.
    pub fn forget_applied(&mut self) {
        self.saved_mode = None;
        self.dns.invalidate_effective("changed outside Vortix");
    }

    #[cfg(test)]
    pub(super) fn assume_firewall(&mut self, target: &NetworkPlan, mode: KillSwitchMode) {
        self.applied.firewall = target.firewall.clone();
        self.applied.kill_switch_state = target.kill_switch_state;
        self.saved_mode = Some(mode);
    }

    fn verify_routes(target: &NetworkPlan) -> Result<(), String> {
        match Self::misrouted(target, &target.routes).first() {
            Some((cidr, interface)) => Err(format!(
                "{cidr} should route through {interface} but does not"
            )),
            None => Ok(()),
        }
    }

    /// The `routes` a packet would not take through their interface.
    fn misrouted<'a>(
        plan: &NetworkPlan,
        routes: impl IntoIterator<Item = (&'a crate::cidr::Cidr, &'a String)>,
    ) -> Vec<(crate::cidr::Cidr, String)> {
        let probed = routes
            .into_iter()
            .filter_map(|(cidr, interface)| {
                plan.probe_address(*cidr)
                    .map(|probe| (*cidr, interface, probe))
            })
            .collect::<Vec<_>>();
        let observed = crate::platform::Routes::route_interfaces_for(
            &probed
                .iter()
                .map(|(_, _, probe)| *probe)
                .collect::<Vec<_>>(),
        );
        probed
            .into_iter()
            .zip(observed)
            .filter(|((_, interface, _), seen)| {
                !matches!(seen, DefaultRouteObservation::Interface(on) if on == *interface)
            })
            .map(|((cidr, interface, _), _)| (cidr, interface.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::mock::{ScriptedOutcome, SpecMatcher};

    /// A new network gateway (Wi-Fi to Ethernet) must re-pin the VPN server
    /// route, so it is read back even with no firewall or DNS to check.
    #[test]
    fn server_routes_are_read_back() {
        let _config = crate::config::set_temp_config_dir();
        let dir = tempfile::tempdir().unwrap();
        let (uid, _) = crate::platform::effective_user_group_ids();
        let store = Arc::new(
            TunnelOwnershipStore::new(dir.path().join("runtime"), uid, uid, "boot").unwrap(),
        );
        let net = Net::new(dir.path().to_path_buf(), NetworkPlan::default(), store);
        let plan = NetworkPlan {
            host_routes: BTreeSet::from(["198.51.100.7".parse().unwrap()]),
            ..NetworkPlan::default()
        };
        assert!(net.host_check(&NetworkPlan::default()).is_none());
        assert!(net.host_check(&plan).is_some());
    }

    /// A server route that would not go stays recorded and is removed by the
    /// next apply, instead of being forgotten on the host.
    #[test]
    fn a_failed_route_removal_is_retried() {
        let _config = crate::config::set_temp_config_dir();
        let dir = crate::config::owned_file::private_tempdir();
        let (uid, _) = crate::platform::effective_user_group_ids();
        let store = Arc::new(
            TunnelOwnershipStore::new(dir.path().join("runtime"), uid, uid, "boot").unwrap(),
        );
        let endpoint: IpAddr = "198.51.100.7".parse().unwrap();
        let connected = NetworkPlan {
            host_routes: BTreeSet::from([endpoint]),
            ..NetworkPlan::default()
        };
        let mut net = Net::new(dir.path().to_path_buf(), connected, store);
        // The firewall is already open; changing it needs root.
        net.saved_mode = Some(KillSwitchMode::Off);
        let runner = crate::process::MockRunner::with_default_success();
        runner.expect(SpecMatcher::Any, ScriptedOutcome::Failure("busy".into()));
        let target = NetworkPlan::default();

        crate::process::with_runner(&runner, || {
            let failed = net.apply(&target, KillSwitchMode::Off);
            assert!(failed.is_err_and(|error| error.contains("198.51.100.7")));
            assert!(net.applied.host_routes.contains(&endpoint));
            assert_eq!(net.apply(&target, KillSwitchMode::Off), Ok(()));
        });
        assert!(net.applied.host_routes.is_empty());
        let deletes = runner
            .invocations()
            .into_iter()
            .filter(|call| {
                call.args
                    .iter()
                    .any(|arg| arg.starts_with(&endpoint.to_string()))
            })
            .count();
        assert_eq!(deletes, 2);
    }
}
