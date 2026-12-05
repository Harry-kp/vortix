//! The tunnel list: the one piece of state the engine owns.
//!
//! Every transition is a method here and none of them touch the host. The
//! engine performs the side effects a transition asks for and then asks
//! [`State::plan_input`] what the network should look like.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use crate::cidr::Cidr;
use crate::control::dns::DnsRequest;
use crate::control::killswitch::KillSwitchMode;
use crate::profile::{ProfileId, ProtocolKind};

use super::plan::{LiveTunnel, PlanInput};

/// What a profile asks of the network, read from its config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub profile_id: ProfileId,
    pub name: String,
    pub protocol: ProtocolKind,
    pub routes: BTreeSet<Cidr>,
    pub server_ips: BTreeSet<IpAddr>,
    pub dns: DnsRequest,
    /// The group its daemon runs under, for a transport that needs the firewall
    /// to let it reach any address.
    pub group: Option<u32>,
    /// The mark that daemon puts on its own traffic, which the firewall lets out.
    pub mark: Option<u32>,
    /// A `WireGuard` profile that sets its own `FwMark`.
    pub fwmark: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Starting,
    AwaitingCredentials,
    Up,
    /// Between reconnect attempts after an unexpected drop. `None` means
    /// Vortix gave up and waits for the user.
    Waiting {
        retry_at: Option<Instant>,
    },
    Stopping,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    pub spec: Spec,
    pub phase: Phase,
    pub interface: Option<String>,
    /// Larger is newer; the newest full tunnel owns the default route.
    pub rank: u64,
    /// When the current phase began: uptime while `Up`, otherwise how long
    /// the connect, disconnect or reconnect wait has run.
    pub since: SystemTime,
    /// `Some` for a switch: the tunnels to stop once this one is up. Those
    /// its server's pushed routes turn out to conflict with are added then.
    pub replaces: Option<BTreeSet<ProfileId>>,
    /// Reconnect attempt after an unexpected drop, while recovering.
    pub recovering: Option<u32>,
    /// Start again once stopped (a reconnect). Set on the new start too, until
    /// it comes up or fails: block-on-drop keeps blocking through a reconnect.
    pub restart: bool,
    /// A dropped tunnel's teardown is still running; no retry until it ends.
    pub draining: bool,
    /// Down because its network asked for a new sign-in, not a failure: the
    /// kill switch does not block for it, so the sign-in page stays reachable.
    pub signing_in: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The profile already has a tunnel.
    Active,
    /// The profile's tunnel is still stopping.
    Busy,
}

#[derive(Debug, Clone, Default)]
pub struct State {
    tunnels: BTreeMap<ProfileId, Tunnel>,
    pub kill_switch: KillSwitchMode,
    /// A block-on-drop block an earlier run left engaged: it holds until a
    /// tunnel comes up or the user lets go.
    pub held_drop: bool,
}

impl State {
    #[must_use]
    pub fn new(kill_switch: KillSwitchMode) -> Self {
        Self {
            tunnels: BTreeMap::new(),
            kill_switch,
            held_drop: false,
        }
    }

    pub fn tunnels(&self) -> impl Iterator<Item = &Tunnel> {
        self.tunnels.values()
    }

    #[must_use]
    pub fn get(&self, profile_id: &ProfileId) -> Option<&Tunnel> {
        self.tunnels.get(profile_id)
    }

    /// Tunnels that cannot coexist with `spec`.
    #[must_use]
    pub fn conflicts(&self, spec: &Spec) -> Vec<Conflict> {
        let requested = spec.routes.iter().copied().collect::<Vec<_>>();
        self.tunnels
            .values()
            .filter(|tunnel| tunnel.spec.profile_id != spec.profile_id)
            .filter(|tunnel| tunnel.phase != Phase::Stopping)
            .filter_map(|tunnel| {
                let existing = tunnel.spec.routes.iter().copied().collect::<Vec<_>>();
                classify_route_conflict(&requested, &existing, &tunnel.spec.profile_id)
            })
            .collect()
    }

    /// Start tracking a new tunnel.
    pub fn begin(
        &mut self,
        spec: Spec,
        rank: u64,
        replaces: Option<BTreeSet<ProfileId>>,
        needs_credentials: bool,
    ) -> Result<(), Refusal> {
        if let Some(existing) = self.tunnels.get(&spec.profile_id) {
            return Err(if existing.phase == Phase::Stopping {
                Refusal::Busy
            } else {
                Refusal::Active
            });
        }
        self.tunnels.insert(
            spec.profile_id.clone(),
            Tunnel {
                phase: if needs_credentials {
                    Phase::AwaitingCredentials
                } else {
                    Phase::Starting
                },
                spec,
                interface: None,
                rank,
                since: SystemTime::now(),
                replaces,
                recovering: None,
                restart: false,
                draining: false,
                signing_in: false,
            },
        );
        Ok(())
    }

    /// Adopt a tunnel that was already running when Vortix started.
    pub fn adopt(&mut self, spec: Spec, interface: String, rank: u64, since: SystemTime) {
        self.tunnels.insert(
            spec.profile_id.clone(),
            Tunnel {
                spec,
                phase: Phase::Up,
                interface: Some(interface),
                rank,
                since,
                replaces: None,
                recovering: None,
                restart: false,
                draining: false,
                signing_in: false,
            },
        );
    }

    pub fn credentials_given(&mut self, profile_id: &ProfileId) -> bool {
        self.transition(profile_id, Phase::AwaitingCredentials, Phase::Starting)
    }

    /// A start attempt succeeded. Returns the tunnels this one replaces.
    pub fn came_up(
        &mut self,
        profile_id: &ProfileId,
        interface: String,
        pushed_routes: impl IntoIterator<Item = Cidr>,
        pushed_servers: impl IntoIterator<Item = IpAddr>,
        dns: Option<DnsRequest>,
    ) -> BTreeSet<ProfileId> {
        let Some(tunnel) = self
            .tunnels
            .get_mut(profile_id)
            .filter(|tunnel| tunnel.phase == Phase::Starting)
        else {
            return BTreeSet::new();
        };
        tunnel.phase = Phase::Up;
        tunnel.interface = Some(interface);
        self.held_drop = false;
        tunnel.spec.routes.extend(pushed_routes);
        tunnel.spec.server_ips.extend(pushed_servers);
        if let Some(dns) = dns {
            tunnel.spec.dns = dns;
        }
        tunnel.since = SystemTime::now();
        tunnel.recovering = None;
        tunnel.signing_in = false;
        tunnel.restart = false;
        let Some(mut replaces) = tunnel.replaces.take() else {
            return BTreeSet::new();
        };
        let spec = tunnel.spec.clone();
        replaces.extend(self.conflicting_peers(&spec));
        replaces
            .into_iter()
            .filter(|peer| self.stop(peer))
            .collect()
    }

    /// The running tunnels `spec` conflicts with.
    #[must_use]
    pub fn conflicting_peers(&self, spec: &Spec) -> BTreeSet<ProfileId> {
        self.conflicts(spec).into_iter().map(|c| c.with).collect()
    }

    /// A start attempt failed. A fresh connect is forgotten; a recovery waits
    /// for `retry_at`. Returns whether the tunnel is still tracked.
    pub fn start_failed(&mut self, profile_id: &ProfileId, retry_at: Option<Instant>) -> bool {
        let Some(tunnel) = self.tunnels.get_mut(profile_id) else {
            return false;
        };
        if !matches!(tunnel.phase, Phase::Starting | Phase::AwaitingCredentials) {
            return true;
        }
        tunnel.restart = false;
        if tunnel.recovering.is_some() {
            tunnel.phase = Phase::Waiting { retry_at };
            true
        } else {
            self.tunnels.remove(profile_id);
            false
        }
    }

    /// The tunnel vanished without being asked to. `draining` when its
    /// teardown is still running.
    pub fn lost(&mut self, profile_id: &ProfileId, retry_at: Option<Instant>, draining: bool) {
        if let Some(tunnel) = self
            .tunnels
            .get_mut(profile_id)
            .filter(|tunnel| tunnel.phase == Phase::Up)
        {
            tunnel.phase = Phase::Waiting { retry_at };
            tunnel.since = SystemTime::now();
            tunnel.interface = None;
            tunnel.recovering = Some(0);
            tunnel.draining = draining;
        }
    }

    /// An up tunnel whose network asks for a new sign-in: it reconnects like
    /// a drop, but the kill switch does not count it as one.
    pub fn sign_in_again(
        &mut self,
        profile_id: &ProfileId,
        retry_at: Option<Instant>,
        draining: bool,
    ) {
        self.lost(profile_id, retry_at, draining);
        if let Some(tunnel) = self.tunnels.get_mut(profile_id) {
            tunnel.signing_in = matches!(tunnel.phase, Phase::Waiting { .. });
        }
    }

    /// A dropped tunnel's teardown finished.
    pub fn drained(&mut self, profile_id: &ProfileId) {
        if let Some(tunnel) = self.tunnels.get_mut(profile_id) {
            tunnel.draining = false;
        }
    }

    /// Begin the next reconnect attempt. Returns the attempt number.
    pub fn retry(&mut self, profile_id: &ProfileId) -> Option<u32> {
        let tunnel = self
            .tunnels
            .get_mut(profile_id)
            .filter(|tunnel| matches!(tunnel.phase, Phase::Waiting { .. }) && !tunnel.draining)?;
        let attempt = tunnel.recovering.unwrap_or(0) + 1;
        tunnel.recovering = Some(attempt);
        tunnel.phase = Phase::Starting;
        Some(attempt)
    }

    /// Ask a tunnel to stop. Returns whether it was running. A stop also
    /// cancels any pending restart: the latest request wins.
    pub fn stop(&mut self, profile_id: &ProfileId) -> bool {
        let Some(tunnel) = self.tunnels.get_mut(profile_id) else {
            return false;
        };
        tunnel.restart = false;
        if tunnel.phase == Phase::Stopping {
            return false;
        }
        tunnel.phase = Phase::Stopping;
        tunnel.since = SystemTime::now();
        true
    }

    /// Whether a tunnel is mid-start or mid-stop.
    #[must_use]
    pub fn in_transition(&self) -> bool {
        self.tunnels.values().any(|tunnel| {
            matches!(
                tunnel.phase,
                Phase::Starting | Phase::AwaitingCredentials | Phase::Stopping
            )
        })
    }

    /// Stop and start again. Returns false, and schedules nothing, when the
    /// tunnel is absent or already stopping.
    pub fn restart(&mut self, profile_id: &ProfileId) -> bool {
        let stopped = self.stop(profile_id);
        if stopped {
            if let Some(tunnel) = self.tunnels.get_mut(profile_id) {
                tunnel.restart = true;
            }
        }
        stopped
    }

    /// A tunnel dropped and not back yet. With `reconnecting`, a reconnect the
    /// user asked for counts too.
    fn awaiting_recovery(&self, reconnecting: bool) -> bool {
        self.tunnels.values().any(|tunnel| {
            !tunnel.signing_in
                && ((reconnecting && tunnel.restart)
                    || (tunnel.recovering.is_some() && tunnel.phase != Phase::Stopping))
        })
    }

    /// Vortix is exiting: a block-on-drop block outlives the tunnels it stops.
    /// Quitting mid-reconnect is a disconnect, so that block lifts.
    pub fn hold_drop(&mut self) {
        self.held_drop |= self.kill_switch == KillSwitchMode::Auto && self.awaiting_recovery(false);
    }

    /// The tunnel is gone. Returns it when it asked to start again.
    pub fn stopped(&mut self, profile_id: &ProfileId) -> Option<Tunnel> {
        self.tunnels
            .remove(profile_id)
            .filter(|tunnel| tunnel.restart)
    }

    /// Keep a restarted tunnel counted as dropped, so block-on-drop keeps
    /// blocking until the restart actually comes up. Only a tunnel that was
    /// already recovering retries if the new start fails.
    pub fn resume_recovery(&mut self, profile_id: &ProfileId, old: &Tunnel) {
        if let Some(tunnel) = self.tunnels.get_mut(profile_id) {
            tunnel.restart = true;
            tunnel.signing_in = old.signing_in;
            if old.recovering.is_some() {
                tunnel.recovering = Some(0);
            }
        }
    }

    /// A stop attempt failed; the tunnel is still carrying traffic.
    pub fn stop_failed(&mut self, profile_id: &ProfileId) {
        if let Some(tunnel) = self.tunnels.get_mut(profile_id) {
            tunnel.phase = if tunnel.interface.is_some() {
                Phase::Up
            } else {
                Phase::Waiting { retry_at: None }
            };
            tunnel.restart = false;
        }
    }

    #[must_use]
    pub fn plan_input(&self) -> PlanInput {
        let live = self
            .tunnels
            .values()
            .filter(|tunnel| tunnel.phase == Phase::Up)
            .filter_map(|tunnel| {
                Some(LiveTunnel {
                    profile_id: tunnel.spec.profile_id.clone(),
                    interface: tunnel.interface.clone()?,
                    routes: tunnel.spec.routes.clone(),
                    server_ips: tunnel.spec.server_ips.clone(),
                    dns: tunnel.spec.dns.clone(),
                    rank: tunnel.rank,
                    group: tunnel.spec.group,
                    mark: tunnel.spec.mark,
                })
            })
            .collect();
        // Tunnels still starting: their transport must get out before they are up.
        let pending: Vec<_> = self
            .tunnels
            .values()
            .filter(|tunnel| {
                matches!(
                    tunnel.phase,
                    Phase::Starting | Phase::AwaitingCredentials | Phase::Waiting { .. }
                )
            })
            .collect();
        let pending_endpoints = pending
            .iter()
            .flat_map(|tunnel| tunnel.spec.server_ips.iter().copied())
            .collect();
        let pending_full_endpoints = pending
            .iter()
            .filter(|tunnel| crate::cidr::is_full(&tunnel.spec.routes))
            .flat_map(|tunnel| tunnel.spec.server_ips.iter().copied())
            .collect();
        let pending_group = pending.iter().find_map(|tunnel| tunnel.spec.group);
        let pending_mark = pending.iter().find_map(|tunnel| tunnel.spec.mark);
        let dropped = self.held_drop || self.awaiting_recovery(true);
        let releasing = self
            .tunnels
            .values()
            .filter(|tunnel| tunnel.phase == Phase::Stopping)
            .filter_map(|tunnel| tunnel.interface.clone())
            .collect();
        PlanInput {
            live,
            pending_endpoints,
            pending_full_endpoints,
            pending_group,
            pending_mark,
            dropped,
            releasing,
            kill_switch: self.kill_switch,
        }
    }

    fn transition(&mut self, profile_id: &ProfileId, from: Phase, to: Phase) -> bool {
        match self.tunnels.get_mut(profile_id) {
            Some(tunnel) if tunnel.phase == from => {
                tunnel.phase = to;
                true
            }
            _ => false,
        }
    }
}

/// A running tunnel that cannot coexist with the one requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub with: ProfileId,
    /// The networks both want; empty when both want all traffic.
    pub shared: Vec<Cidr>,
}

impl Conflict {
    /// Both tunnels want the default route.
    #[must_use]
    pub fn is_takeover(&self) -> bool {
        self.shared.is_empty()
    }
}

/// Whether two route sets collide, and how.
///
/// Admission, the dashboard overlay and the CLI gate all have to answer this
/// identically: if they disagree, one refuses a connect another will not offer
/// to confirm. They each used to carry their own copy of the rule.
///
/// A default route intersects every other route, so it is only ever compared
/// against another default. That question is asked first; everything after it
/// is about specific destinations. A split tunnel alongside a full one is
/// legitimate — the more specific prefix wins, which is the point of running
/// both.
#[must_use]
pub fn classify_route_conflict(
    requested: &[Cidr],
    existing: &[Cidr],
    existing_profile: &ProfileId,
) -> Option<Conflict> {
    let specific = |routes: &[Cidr]| {
        routes
            .iter()
            .filter(|route| route.prefix_len != 0)
            .copied()
            .collect::<Vec<_>>()
    };
    if crate::cidr::is_full(requested) && crate::cidr::is_full(existing) {
        return Some(Conflict {
            with: existing_profile.clone(),
            shared: Vec::new(),
        });
    }
    let shared = crate::cidr::overlapping_cidrs(&specific(requested), &specific(existing));
    (!shared.is_empty()).then(|| Conflict {
        with: existing_profile.clone(),
        shared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::plan::{plan, tests::assert_invariants};

    const PROFILES: [(&str, &str); 3] = [
        ("01", "0.0.0.0/0"),
        ("02", "10.250.0.0/24"),
        ("03", "0.0.0.0/0"),
    ];

    fn spec(id: &str, route: &str) -> Spec {
        Spec {
            mark: None,
            group: None,
            fwmark: false,
            profile_id: ProfileId::new(id),
            name: id.into(),
            protocol: ProtocolKind::OpenVpn,
            routes: BTreeSet::from([route.parse().unwrap()]),
            server_ips: BTreeSet::from([IpAddr::from([203, 0, 113, id.as_bytes()[1]])]),
            dns: DnsRequest {
                servers: vec![IpAddr::from([10, 8, 0, 1])],
                search_domains: Vec::new(),
            },
        }
    }

    fn id(value: &str) -> ProfileId {
        ProfileId::new(value)
    }

    /// The header counts Disconnecting and Reconnecting from `since`, which
    /// still held the connect time, so an hour-long session showed 3600s.
    #[test]
    fn stopping_or_losing_a_tunnel_restarts_its_phase_clock() {
        let an_hour_ago = SystemTime::now() - std::time::Duration::from_secs(3600);
        let fresh = |state: &State, id: &ProfileId| {
            state.get(id).unwrap().since.elapsed().unwrap() < std::time::Duration::from_secs(60)
        };
        let mut state = State::default();
        state.adopt(spec("01", "0.0.0.0/0"), "utun4".into(), 1, an_hour_ago);
        state.adopt(spec("02", "10.250.0.0/24"), "utun5".into(), 2, an_hour_ago);

        state.stop(&id("01"));
        state.lost(&id("02"), None, false);

        assert_eq!(state.get(&id("01")).unwrap().phase, Phase::Stopping);
        assert!(
            fresh(&state, &id("01")),
            "Disconnecting counts from the stop"
        );
        assert!(matches!(
            state.get(&id("02")).unwrap().phase,
            Phase::Waiting { .. }
        ));
        assert!(
            fresh(&state, &id("02")),
            "Reconnecting counts from the drop"
        );
    }

    /// A server can push its full route only after connecting, so a switch
    /// found nothing to replace and left the old full tunnel up beside it.
    #[test]
    fn a_switch_also_stops_what_its_pushed_route_conflicts_with() {
        let mut state = State::default();
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);

        state
            .begin(spec("03", "10.8.0.0/24"), 2, None, false)
            .unwrap();
        let full = ["0.0.0.0/0".parse::<Cidr>().unwrap()];
        assert!(state
            .came_up(&id("03"), "utun5".into(), full, [], None)
            .is_empty());
        assert_eq!(
            state.get(&id("01")).unwrap().phase,
            Phase::Up,
            "a connect stops nothing"
        );

        state.stop(&id("03"));
        state.stopped(&id("03"));
        state
            .begin(spec("03", "10.8.0.0/24"), 3, Some(BTreeSet::new()), false)
            .unwrap();
        let stopped = state.came_up(&id("03"), "utun5".into(), full, [], None);
        assert_eq!(stopped, BTreeSet::from([id("01")]));
        assert_eq!(state.get(&id("01")).unwrap().phase, Phase::Stopping);
    }

    /// Deleting a stopping tunnel's routes one by one took 30 s for 1024 of
    /// them and starved its own `wg-quick down`; its teardown removes them.
    #[test]
    fn a_stopping_tunnels_interface_is_released_not_unrouted() {
        let mut state = State::default();
        state
            .begin(spec("01", "10.200.0.0/24"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        assert!(crate::control::plan::plan(&state.plan_input())
            .releasing
            .is_empty());
        state.stop(&id("01"));
        let plan = crate::control::plan::plan(&state.plan_input());
        assert!(plan.routes.is_empty());
        assert_eq!(plan.releasing, BTreeSet::from(["utun4".to_owned()]));
    }

    /// Shutdown waits for these; a process exit mid-start left half a tunnel
    /// Vortix no longer owned.
    #[test]
    fn a_tunnel_mid_start_or_stop_is_in_transition() {
        let mut state = State::default();
        assert!(!state.in_transition());
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        assert!(state.in_transition(), "starting");
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        assert!(!state.in_transition(), "up");
        state.stop(&id("01"));
        assert!(state.in_transition(), "stopping");
        state.stopped(&id("01"));
        assert!(!state.in_transition(), "gone");
        state
            .begin(spec("02", "10.0.0.0/24"), 2, None, true)
            .unwrap();
        assert!(state.in_transition(), "awaiting credentials");
    }

    #[test]
    fn a_switch_stops_only_what_it_replaces_and_only_once_up() {
        let mut state = State::default();
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        state
            .begin(spec("02", "10.250.0.0/24"), 2, None, false)
            .unwrap();
        state.came_up(&id("02"), "utun5".into(), [], [], None);

        let target = spec("03", "0.0.0.0/0");
        let replaces = state.conflicting_peers(&target);
        assert_eq!(replaces, BTreeSet::from([id("01")]));
        state.begin(target, 3, Some(replaces), false).unwrap();
        assert_eq!(
            state.get(&id("01")).unwrap().phase,
            Phase::Up,
            "old tunnel keeps traffic while the new one starts"
        );

        let stop = state.came_up(&id("03"), "utun6".into(), [], [], None);
        assert_eq!(stop, BTreeSet::from([id("01")]));
        assert_eq!(state.get(&id("02")).unwrap().phase, Phase::Up);
        assert_eq!(plan(&state.plan_input()).primary, Some(id("03")));
    }

    #[test]
    fn a_failed_switch_leaves_the_old_tunnel_alone() {
        let mut state = State::default();
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        state
            .begin(
                spec("03", "0.0.0.0/0"),
                2,
                Some(BTreeSet::from([id("01")])),
                false,
            )
            .unwrap();
        assert!(!state.start_failed(&id("03"), None));
        assert_eq!(state.get(&id("01")).unwrap().phase, Phase::Up);
    }

    #[test]
    fn block_on_drop_holds_through_recovery_and_releases_when_back() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        assert!(!state.plan_input().dropped);
        state.lost(&id("01"), Some(Instant::now()), false);
        assert!(state.plan_input().dropped);
        assert_eq!(state.retry(&id("01")), Some(1));
        assert!(
            state.plan_input().dropped,
            "still blocking while the retry runs"
        );
        state.came_up(&id("01"), "utun7".into(), [], [], None);
        assert!(!state.plan_input().dropped);
    }

    /// Quitting during a drop stops the tunnel it was waiting to reconnect; the
    /// block must outlive it, or quitting would open the firewall.
    #[test]
    fn quitting_during_a_drop_keeps_blocking() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        state.lost(&id("01"), Some(Instant::now()), false);
        state.hold_drop();
        state.stopped(&id("01"));
        assert!(state.plan_input().dropped);
    }

    /// A drop the last run was blocking for still blocks after a restart, and
    /// only until a tunnel is back.
    #[test]
    fn a_block_left_by_an_earlier_run_holds_until_a_tunnel_is_up() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            held_drop: true,
            ..State::default()
        };
        assert!(state.plan_input().dropped);
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        assert!(
            state.plan_input().dropped,
            "still blocking while it connects"
        );
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        assert!(!state.plan_input().dropped);
    }

    /// A network asking for a new sign-in reconnects for a link, but block-on-drop
    /// does not block: the sign-in page must stay reachable.
    #[test]
    fn a_new_sign_in_reconnects_without_blocking() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "100.64.0.0/10"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "wt0".into(), [], [], None);
        state.sign_in_again(&id("01"), Some(Instant::now()), false);
        assert!(matches!(
            state.get(&id("01")).unwrap().phase,
            Phase::Waiting { .. }
        ));
        assert!(!state.plan_input().dropped);
        assert_eq!(state.retry(&id("01")), Some(1));
        assert!(!state.plan_input().dropped, "nor while the reconnect runs");
        state.came_up(&id("01"), "wt0".into(), [], [], None);
        assert!(!state.get(&id("01")).unwrap().signing_in);
        state.lost(&id("01"), Some(Instant::now()), false);
        assert!(state.plan_input().dropped, "a real drop still blocks");
    }

    /// Reconnecting (`r`) a network that waits for a sign-in keeps it a
    /// sign-in, so block-on-drop still leaves the sign-in page reachable.
    #[test]
    fn reconnecting_a_sign_in_keeps_it_a_sign_in() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "100.64.0.0/10"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "wt0".into(), [], [], None);
        state.sign_in_again(&id("01"), None, false);
        assert!(state.restart(&id("01")));
        let old = state.stopped(&id("01")).expect("restart requested");
        state
            .begin(spec("01", "100.64.0.0/10"), 2, None, false)
            .unwrap();
        state.resume_recovery(&id("01"), &old);
        assert!(!state.plan_input().dropped);
    }

    /// The dropped tunnel's teardown removes that profile's interface and
    /// ownership files; a retry that starts before it finishes gets its new
    /// tunnel torn down by the old stop.
    #[test]
    fn a_reconnect_waits_for_the_dropped_tunnels_teardown() {
        let mut state = State::default();
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "wg0".into(), [], [], None);
        state.lost(&id("01"), Some(Instant::now()), true);
        assert!(state.retry(&id("01")).is_none(), "teardown still running");
        state.drained(&id("01"));
        assert_eq!(state.retry(&id("01")), Some(1));
    }

    #[test]
    fn a_disconnect_cancels_a_pending_reconnect() {
        let mut state = State::default();
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        assert!(state.restart(&id("01")));
        assert!(!state.stop(&id("01")), "already stopping");
        assert!(
            state.stopped(&id("01")).is_none(),
            "the disconnect must win over the earlier reconnect"
        );
    }

    #[test]
    fn a_reconnect_while_stopping_schedules_nothing() {
        let mut state = State::default();
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        assert!(state.stop(&id("01")));
        assert!(!state.restart(&id("01")));
        assert!(state.stopped(&id("01")).is_none());
    }

    #[test]
    fn a_restarted_dropped_tunnel_keeps_block_on_drop_blocking() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "utun4".into(), [], [], None);
        state.lost(&id("01"), None, false);
        assert!(state.restart(&id("01")));
        let old = state.stopped(&id("01")).expect("restart requested");
        assert!(old.recovering.is_some());
        state
            .begin(spec("01", "0.0.0.0/0"), 2, None, false)
            .unwrap();
        state.resume_recovery(&id("01"), &old);
        assert!(
            state.plan_input().dropped,
            "still blocking while it restarts"
        );
        assert!(
            state.start_failed(&id("01"), None),
            "a failed restart keeps waiting instead of forgetting the drop"
        );
        assert!(state.plan_input().dropped);
    }

    /// A reconnect is not a disconnect: block-on-drop keeps blocking, apart
    /// from the tunnel's own server, from the stop until the tunnel is back.
    #[test]
    fn reconnecting_a_healthy_tunnel_keeps_block_on_drop_blocking() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "wg0".into(), [], [], None);
        assert!(!state.plan_input().dropped);

        assert!(state.restart(&id("01")));
        assert!(state.plan_input().dropped, "while the old tunnel stops");
        let old = state.stopped(&id("01")).expect("restart requested");
        state
            .begin(spec("01", "0.0.0.0/0"), 2, None, false)
            .unwrap();
        state.resume_recovery(&id("01"), &old);
        let input = state.plan_input();
        assert!(input.dropped, "while the new one starts");
        let crate::control::plan::Firewall::Block(allow) =
            crate::control::plan::plan(&input).firewall
        else {
            panic!("block-on-drop opened the firewall during a reconnect");
        };
        assert!(!allow.is_empty(), "the tunnel's server stays reachable");

        state.came_up(&id("01"), "wg0".into(), [], [], None);
        assert!(!state.plan_input().dropped, "back up");
        assert!(state.restart(&id("01")));
        state.stopped(&id("01")).expect("restart requested");
        state
            .begin(spec("01", "0.0.0.0/0"), 3, None, false)
            .unwrap();
        state.resume_recovery(&id("01"), &old);
        assert!(
            !state.start_failed(&id("01"), None),
            "a failed reconnect of a healthy tunnel does not retry"
        );
        assert!(!state.plan_input().dropped, "and does not keep blocking");
        state
            .begin(spec("01", "0.0.0.0/0"), 4, None, false)
            .unwrap();
        state.came_up(&id("01"), "wg0".into(), [], [], None);
        assert!(state.stop(&id("01")));
        assert!(
            !state.plan_input().dropped,
            "a plain disconnect does not block"
        );
    }

    /// Quitting in the middle of a reconnect is a disconnect: the block does
    /// not outlive Vortix.
    #[test]
    fn quitting_mid_reconnect_does_not_hold_the_block() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "0.0.0.0/0"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "wg0".into(), [], [], None);
        assert!(state.restart(&id("01")));
        state.hold_drop();
        state.stopped(&id("01"));
        assert!(!state.plan_input().dropped);
    }

    /// A reconnect whose stop fails leaves the tunnel up, and not counted as
    /// dropped: block-on-drop must not block a working tunnel.
    #[test]
    fn a_reconnect_that_cannot_stop_the_tunnel_does_not_block() {
        let mut state = State {
            kill_switch: KillSwitchMode::Auto,
            ..State::default()
        };
        state
            .begin(spec("01", "10.0.0.0/8"), 1, None, false)
            .unwrap();
        state.came_up(&id("01"), "wg0".into(), [], [], None);
        assert!(state.restart(&id("01")));
        state.stop_failed(&id("01"));
        assert_eq!(state.get(&id("01")).unwrap().phase, Phase::Up);
        assert!(!state.plan_input().dropped);
    }

    /// Every sequence of up to five events over three profiles keeps every
    /// planner invariant, whatever order produced the tunnel set.
    #[test]
    fn every_event_sequence_keeps_the_plan_invariants() {
        const EVENTS: usize = 6;
        let steps = PROFILES.len() * EVENTS;
        for mode in [
            KillSwitchMode::Off,
            KillSwitchMode::Auto,
            KillSwitchMode::AlwaysOn,
        ] {
            for sequence in 0..steps.pow(4) {
                let mut state = State {
                    kill_switch: mode,
                    ..State::default()
                };
                let mut rank = 0;
                let mut rest = sequence;
                for _ in 0..4 {
                    let step = rest % steps;
                    rest /= steps;
                    let (name, route) = PROFILES[step / EVENTS];
                    let profile = id(name);
                    match step % EVENTS {
                        0 => {
                            rank += 1;
                            let target = spec(name, route);
                            let replaces = state.conflicting_peers(&target);
                            let _ = state.begin(target, rank, Some(replaces), false);
                        }
                        1 => {
                            let iface = format!("utun{rank}{name}");
                            for peer in state.came_up(&profile, iface, [], [], None) {
                                assert_ne!(peer, profile);
                            }
                        }
                        2 => {
                            state.start_failed(&profile, None);
                        }
                        3 => {
                            state.stop(&profile);
                        }
                        4 => {
                            if state
                                .get(&profile)
                                .is_some_and(|t| t.phase == Phase::Stopping)
                            {
                                state.stopped(&profile);
                            }
                        }
                        _ => state.lost(&profile, None, false),
                    }
                    let input = state.plan_input();
                    assert_invariants(&input, &plan(&input));
                    let full_up = state
                        .tunnels()
                        .filter(|t| t.phase == Phase::Up && crate::cidr::is_full(&t.spec.routes))
                        .count();
                    assert!(full_up <= 1, "two full tunnels are never both up");
                }
            }
        }
    }
}
