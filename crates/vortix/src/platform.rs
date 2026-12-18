//! The OS adapters for this build, and small per-OS helpers.

#[cfg(target_os = "linux")]
pub use crate::linux::autoconnect;
#[cfg(target_os = "linux")]
pub use crate::linux::{
    clipboard_commands, desktop_env,
    interface::{process_tun_device, tun_addresses, wireguard_started_at},
    os_description, BROWSER_OPENER, FIREWALL_TOOL, NETBIRD_INTERFACE,
};
#[cfg(target_os = "linux")]
pub use crate::linux::{
    CgroupSplitTunnel as SplitTunnel, LinuxDns as Dns, LinuxInterface as Interface,
    LinuxNetworkStats as NetworkStats, LinuxRouteTable as Routes, NftFirewall as Firewall,
    ProcSocketAudit as SocketAudit,
};
/// A socket's source address picks its interface: macOS keeps a connection
/// on the interface that owns its address. Linux routes by destination, so a
/// socket leaves the tunnel only when it is bound to another device.
#[cfg(target_os = "macos")]
pub const SOURCE_PICKS_INTERFACE: bool = true;
#[cfg(target_os = "linux")]
pub const SOURCE_PICKS_INTERFACE: bool = false;

#[cfg(target_os = "macos")]
pub use crate::macos::autoconnect;
#[cfg(target_os = "macos")]
pub use crate::macos::{
    clipboard_commands, desktop_env,
    interface::{process_tun_device, tun_addresses, wireguard_started_at},
    os_description, BROWSER_OPENER, FIREWALL_TOOL, NETBIRD_INTERFACE,
};
#[cfg(target_os = "macos")]
pub use crate::macos::{
    LsofSocketAudit as SocketAudit, MacDns as Dns, MacInterface as Interface,
    MacNetworkStats as NetworkStats, MacRouteTable as Routes, NoSplitTunnel as SplitTunnel,
    PfFirewall as Firewall,
};

/// Open a link in the browser of the user who ran Vortix, never as root;
/// false when there is no such user or no desktop answered in time. `owned_by`
/// is a file of that user's (a profile, the config folder) that proves who it is.
#[must_use]
pub fn open_in_browser(link: &str, owned_by: &std::path::Path) -> bool {
    let Ok(owner) = crate::config::owned_file::VerifiedOwner::for_standard_mode(owned_by) else {
        return false;
    };
    let credentials = owner.credentials();
    let Some(desktop) = desktop_env(credentials.uid) else {
        return false;
    };
    let mut spec = crate::process::CommandSpec::oneshot(
        crate::platform::BROWSER_OPENER,
        vec![link.to_string()],
    )
    .redact_args(0..1)
    .timeout(std::time::Duration::from_secs(3));
    spec.env = desktop;
    if let Some(home) = crate::config::user_home() {
        spec.env
            .insert("HOME".into(), home.to_string_lossy().into());
    }
    let spec = spec.run_as(credentials);
    crate::process::run(spec).is_ok_and(|outcome| outcome.success())
}

/// Whether a network interface exists; `if_nametoindex` is POSIX.
#[must_use]
pub fn interface_exists(interface: &str) -> bool {
    let Ok(name) = std::ffi::CString::new(interface) else {
        return false;
    };
    // SAFETY: `name` is a valid NUL-terminated C string that outlives the
    // call. `if_nametoindex` only reads it and returns 0 for an unknown link.
    #[allow(unsafe_code)]
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    index != 0
}

/// Live network-interface names; empty when enumeration fails, which
/// callers must read as "unknown", not "none present".
#[must_use]
pub fn available_network_interfaces() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::interface::available_network_interfaces()
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::interface::available_network_interfaces()
    }
}

/// Whether `interface` is a tunnel device by its type, not its name. On
/// macOS every tunnel is a `utun`, so the name already says it.
#[must_use]
pub fn is_tunnel_device(interface: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::linux::interface::is_tunnel_device(interface)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = interface;
        false
    }
}

/// Read the `release` field from `libc::uname` — equivalent to `uname -r`.
///
/// Replaces the shell-out to `uname` in `get_os_info`. Pure libc; no
/// PATH dependency; ~10× faster than spawning a subprocess.
///
pub(crate) fn uname_release() -> Option<String> {
    // SAFETY: `libc::uname` writes a `utsname` struct's worth of bytes
    // into the pointer we provide. We pass a zero-initialised stack
    // buffer of exactly the right size; the kernel cannot write past
    // it. Return value is 0 on success, -1 on failure.
    #[allow(unsafe_code)]
    unsafe {
        let mut buf: libc::utsname = std::mem::zeroed();
        if libc::uname(std::ptr::from_mut(&mut buf)) != 0 {
            return None;
        }
        // `release` is a fixed-size C char array; convert to &str via
        // CStr to honor null termination.
        let release_ptr = buf.release.as_ptr();
        let cstr = std::ffi::CStr::from_ptr(release_ptr);
        cstr.to_str().ok().map(str::to_string)
    }
}

pub(crate) mod route_probe {
    //! Shared failure backoff for platform route-table probes.

    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use crate::process::CommandSpec;

    pub(crate) enum ProbeOutcome {
        BackedOff,
        Success(String),
        Failed {
            consecutive_failures: u32,
            cooldown: Duration,
        },
    }

    struct ProbeBackoff {
        consecutive_failures: u32,
        next_allowed: Instant,
    }

    /// Process-wide state for one platform route probe.
    pub(crate) struct RouteProbe {
        state: OnceLock<Mutex<ProbeBackoff>>,
    }

    impl RouteProbe {
        pub(crate) const fn new() -> Self {
            Self {
                state: OnceLock::new(),
            }
        }

        pub(crate) fn run(&self, spec: CommandSpec) -> ProbeOutcome {
            let state = self.state.get_or_init(|| {
                Mutex::new(ProbeBackoff {
                    consecutive_failures: 0,
                    next_allowed: Instant::now(),
                })
            });

            {
                let state = state.lock().expect("backoff state mutex poisoned");
                if Instant::now() < state.next_allowed {
                    return ProbeOutcome::BackedOff;
                }
            }

            let result = crate::process::run(spec);
            let mut state = state.lock().expect("backoff state mutex poisoned");
            if let Some(output) = result.ok().filter(crate::process::CommandOutcome::success) {
                state.consecutive_failures = 0;
                state.next_allowed = Instant::now();
                return ProbeOutcome::Success(String::from_utf8_lossy(&output.stdout).into_owned());
            }

            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            let cooldown = cooldown_for_failures(state.consecutive_failures);
            state.next_allowed = Instant::now() + cooldown;
            ProbeOutcome::Failed {
                consecutive_failures: state.consecutive_failures,
                cooldown,
            }
        }
    }

    fn cooldown_for_failures(failures: u32) -> Duration {
        Duration::from_secs(match failures {
            0..=2 => 0,
            3..=5 => 5,
            6..=10 => 15,
            _ => 60,
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn cooldown_ladder_escalates_then_caps() {
            assert_eq!(cooldown_for_failures(0), Duration::ZERO);
            assert_eq!(cooldown_for_failures(2), Duration::ZERO);
            assert_eq!(cooldown_for_failures(3), Duration::from_secs(5));
            assert_eq!(cooldown_for_failures(5), Duration::from_secs(5));
            assert_eq!(cooldown_for_failures(6), Duration::from_secs(15));
            assert_eq!(cooldown_for_failures(10), Duration::from_secs(15));
            assert_eq!(cooldown_for_failures(11), Duration::from_secs(60));
            assert_eq!(cooldown_for_failures(1_000_000), Duration::from_secs(60));
        }
    }
}

/// Directory a confined `wg-quick` is permitted to read configs from, when
/// the platform confines it at all.
///
/// Debian and Ubuntu ship an `AppArmor` profile for wg-quick granting no read
/// access outside `/etc/wireguard`, so a lifecycle copy staged anywhere else
/// is refused by the kernel before wg-quick even runs. The profile's rule is
/// `file rw @{etc_rw}/wireguard/{,**}` — the `{,**}` covers the tree
/// recursively, so Vortix takes its own subdirectory rather than writing
/// beside configs the user manages. Nothing there is ever theirs, so there is
/// no file to avoid clobbering and none of its contents outlive a teardown.
///
/// `None` means the platform does not confine wg-quick and the caller may
/// stage wherever it likes.
pub fn wireguard_staging_dir() -> Option<&'static std::path::Path> {
    #[cfg(target_os = "linux")] // xtask:allow-platform-cfg: AppArmor confines wg-quick on Linux only
    const STAGING_DIR: Option<&str> = Some("/etc/wireguard/vortix");
    #[cfg(not(target_os = "linux"))] // xtask:allow-platform-cfg: see above
    const STAGING_DIR: Option<&str> = None;

    STAGING_DIR.map(std::path::Path::new)
}

#[cfg(target_os = "linux")]
pub(crate) fn process_group_has_live_members(group_id: u32) -> Option<bool> {
    // An unreadable /proc answers nothing; the caller then assumes the group is alive.
    crate::linux::process_identity::process_group_has_live_members(group_id)
        .ok()
        .flatten()
}

#[cfg(target_os = "macos")]
pub(crate) fn process_group_has_live_members(_group_id: u32) -> Option<bool> {
    None
}

fn syscall_result(result: libc::c_int) -> std::io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Replace the current process's supplementary groups on macOS.
///
/// This is called from a `pre_exec` closure, so it performs only bounded
/// scalar conversion and the async-signal-safe `setgroups` syscall.
#[cfg(target_os = "macos")]
pub(crate) fn set_process_supplementary_groups(groups: &[u32]) -> std::io::Result<()> {
    // macOS refuses more than 16 (NGROUPS); keep the first 16 of the sorted list.
    let groups = &groups[..groups.len().min(16)];
    let count =
        i32::try_from(groups.len()).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `groups` remains valid for the duration of the syscall.
    #[allow(unsafe_code)]
    let result = unsafe { libc::setgroups(count, groups.as_ptr()) };
    syscall_result(result)
}

/// Linux variant of [`set_process_supplementary_groups`].
#[cfg(target_os = "linux")]
pub(crate) fn set_process_supplementary_groups(groups: &[u32]) -> std::io::Result<()> {
    // SAFETY: `groups` remains valid for the duration of the syscall.
    #[allow(unsafe_code)]
    let result = unsafe { libc::setgroups(groups.len(), groups.as_ptr()) };
    syscall_result(result)
}

/// Resolve a user's complete OS group list without invoking an external
/// command. The libc signature differs between macOS and Linux, so the
/// normalization belongs at this platform boundary.
#[cfg(target_os = "macos")]
pub(crate) fn supplementary_groups_for_user(
    user: &std::ffi::CStr,
    gid: u32,
    max_groups: usize,
) -> Option<Vec<u32>> {
    let base_group = i32::try_from(gid).ok()?;
    let mut group_count = i32::try_from(max_groups).ok()?;
    let mut groups = vec![0_i32; max_groups];
    // SAFETY: the call uses the stable C string and a buffer whose length is
    // supplied through `group_count`.
    #[allow(unsafe_code)]
    unsafe {
        if libc::getgrouplist(
            user.as_ptr(),
            base_group,
            groups.as_mut_ptr(),
            &raw mut group_count,
        ) < 0
        {
            return None;
        }
        groups.truncate(usize::try_from(group_count).ok()?);
        if groups.is_empty() {
            return None;
        }
        groups
            .into_iter()
            .map(|group| u32::try_from(group).ok())
            .collect()
    }
}

/// Linux variant of [`supplementary_groups_for_user`].
#[cfg(target_os = "linux")]
pub(crate) fn supplementary_groups_for_user(
    user: &std::ffi::CStr,
    gid: u32,
    max_groups: usize,
) -> Option<Vec<u32>> {
    let mut group_count = i32::try_from(max_groups).ok()?;
    let mut groups = vec![0_u32; max_groups];
    // SAFETY: the call uses the stable C string and a buffer whose length is
    // supplied through `group_count`.
    #[allow(unsafe_code)]
    unsafe {
        if libc::getgrouplist(
            user.as_ptr(),
            gid,
            groups.as_mut_ptr(),
            &raw mut group_count,
        ) < 0
        {
            return None;
        }
        groups.truncate(usize::try_from(group_count).ok()?);
        if groups.is_empty() {
            return None;
        }
        Some(groups)
    }
}

/// Platform-appropriate install hint for a package.
#[cfg(target_os = "macos")]
#[must_use]
pub fn install_hint(pkg: &str) -> String {
    match pkg {
        // NetBird's own tap carries the command without the desktop app.
        "netbird" => "brew install netbirdio/tap/netbird".to_string(),
        _ => format!("brew install {pkg}"),
    }
}

/// The install command for this machine's package manager.
///
/// Read from `/etc/os-release`: `ID` first, then `ID_LIKE`, so derivatives
/// resolve to the family they are built on -- `CachyOS` and `EndeavourOS` report
/// `ID_LIKE=arch`, Nobara reports `fedora`, Mint reports `debian`. A distro
/// that matches nothing falls back to listing every family, which is what
/// this function used to print unconditionally.
#[cfg(target_os = "linux")]
fn install_command(pkg: &str) -> Option<String> {
    let release = std::fs::read_to_string("/etc/os-release").ok()?;
    let field = |key: &str| -> Option<String> {
        release.lines().find_map(|line| {
            let value = line.strip_prefix(key)?.strip_prefix('=')?;
            Some(value.trim_matches('"').to_lowercase())
        })
    };
    let ids = [field("ID"), field("ID_LIKE")];
    let families = ids.iter().flatten().flat_map(|v| {
        v.split_whitespace()
            .map(std::borrow::ToOwned::to_owned)
            .collect::<Vec<_>>()
    });
    for family in families {
        match family.as_str() {
            "debian" | "ubuntu" => return Some(format!("sudo apt install {pkg}")),
            "arch" | "archlinux" | "cachyos" | "manjaro" => {
                return Some(format!("sudo pacman -S {pkg}"))
            }
            "fedora" | "rhel" | "centos" => return Some(format!("sudo dnf install {pkg}")),
            _ => {}
        }
    }
    None
}

#[cfg(target_os = "linux")]
#[must_use]
pub fn install_hint(pkg: &str) -> String {
    // A package whose name differs per family, or which is not a package at
    // all, keeps its hand-written block below.
    let uniform = matches!(
        pkg,
        "wg" | "wg-quick" | "wireguard-tools" | "openvpn" | "nftables"
    );
    if uniform {
        let package = match pkg {
            "openvpn" | "nftables" => pkg,
            _ => "wireguard-tools",
        };
        if let Some(command) = install_command(package) {
            return command;
        }
    }
    match pkg {
        // systemd-resolved owns /etc/resolv.conf, so Vortix needs its `resolvectl`.
        // `openresolv` will NOT work here (causes "signature mismatch").
        "resolvconf (systemd)" => "\
sudo apt install systemd-resolved  # Debian/Ubuntu (provides resolvectl)\n\
sudo pacman -S systemd             # Arch (resolvectl ships with systemd)\n\
sudo dnf install systemd-resolved  # Fedora"
            .to_string(),
        // systemd-resolved runs but /etc/resolv.conf bypasses it, and its
        // `resolvconf` shim cannot carry Vortix's records: hand DNS to resolved.
        "systemd-resolved (resolv.conf points elsewhere)" => "\
systemctl is-active --quiet systemd-resolved && sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf"
            .to_string(),
        // Non-systemd system — standalone openresolv works fine.
        "resolvconf" => "\
sudo apt install openresolv  # Debian/Ubuntu\n\
sudo pacman -S openresolv    # Arch\n\
sudo dnf install openresolv  # Fedora"
            .to_string(),
        // Not a package (#242) — the fix is a sysctl, boot-param, or profile edit.
        "host IPv6 (kernel disabled)" => "\
sudo sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0\n\
# if that reports 'unknown oid': remove ipv6.disable=1 from the kernel cmdline\n\
# or: remove the IPv6 entry from the profile's Address line"
            .to_string(),
        // WireGuard binaries (wg, wg-quick) and the package itself all
        // share the same install hint — both binaries ship in the
        // wireguard-tools package on every supported distro.
        "wg" | "wg-quick" | "wireguard-tools" => "\
sudo apt install wireguard-tools  # Debian/Ubuntu\n\
sudo pacman -S wireguard-tools    # Arch\n\
sudo dnf install wireguard-tools  # Fedora"
            .to_string(),
        // NetBird's own installer adds its package repository.
        "netbird" => "curl -fsSL https://pkgs.netbird.io/install.sh | sh".to_string(),
        // OpenVPN ships under its eponymous package everywhere.
        "openvpn" => "\
sudo apt install openvpn  # Debian/Ubuntu\n\
sudo pacman -S openvpn    # Arch\n\
sudo dnf install openvpn  # Fedora"
            .to_string(),
        // Unknown package: best-effort generic hint (the calling code
        // should add a specific case above before relying on this).
        _ => format!(
            "\
sudo apt install {pkg}  # Debian/Ubuntu\n\
sudo pacman -S {pkg}    # Arch\n\
sudo dnf install {pkg}  # Fedora"
        ),
    }
}

/// The package a protocol's own tool comes in: what `check_dependencies`
/// reports when it is missing.
fn vpn_tool(protocol: crate::profile::ProtocolKind) -> (&'static str, Vec<&'static str>) {
    match protocol {
        crate::profile::ProtocolKind::WireGuard => ("wireguard-tools", vec!["wg-quick", "wg"]),
        crate::profile::ProtocolKind::OpenVpn => ("openvpn", vec!["openvpn"]),
        crate::profile::ProtocolKind::Mesh(driver) => (driver.slug(), vec![driver.slug()]),
    }
}

/// The protocol's own tool when it is not installed: the cheap check, by
/// `PATH` lookup only.
#[must_use]
pub fn vpn_tool_missing(protocol: crate::profile::ProtocolKind) -> Option<&'static str> {
    let (package, binaries) = vpn_tool(protocol);
    (!binaries.into_iter().all(binary_exists)).then_some(package)
}

/// What to tell a user whose profile needs `missing`: the VPN is not
/// installed and how to install it, or the list of what else is missing.
#[must_use]
pub fn missing_tools_message(
    protocol: crate::profile::ProtocolKind,
    missing: &[String],
) -> Option<String> {
    let hints = missing
        .iter()
        .map(|tool| install_hint(tool))
        .collect::<Vec<_>>()
        .join("\n");
    match missing {
        [] => None,
        [tool] if tool == vpn_tool(protocol).0 => {
            Some(format!("{protocol} isn't installed. Install it: {hints}"))
        }
        _ => Some(format!(
            "Missing dependencies: {}. Install with: {hints}",
            missing.join(", ")
        )),
    }
}

/// Check if required binaries are available for a given protocol.
///
/// Shared between TUI and CLI so both surfaces refuse the same
/// missing-dep set (and run the same `OpenVPN` 2.4+ probe — older
/// builds silently drop `--pull-filter`, breaking multi-tunnel DNS
/// scoping).
#[must_use]
pub fn check_dependencies(
    protocol: crate::profile::ProtocolKind,
    config_path: &std::path::Path,
) -> Vec<String> {
    let mut missing: Vec<String> = vpn_tool_missing(protocol)
        .map(str::to_string)
        .into_iter()
        .collect();
    match protocol {
        crate::profile::ProtocolKind::WireGuard => {
            // `DNS =` is stripped before wg-quick runs; Vortix applies it
            // through `resolvectl`, else `resolvconf` (the same choice as
            // `linux::dns`). A DNS profile with neither cannot be honoured.
            #[cfg(target_os = "linux")]
            // xtask:allow-platform-cfg: the gates below are Linux-only
            let parsed = std::fs::read_to_string(config_path)
                .ok()
                .and_then(|text| crate::wireguard::parser::parse_wg_conf(&text).ok());
            #[cfg(target_os = "linux")]
            // xtask:allow-platform-cfg: resolvconf check is Linux-only DNS plumbing
            if let Some(label) = wireguard_dns_missing_dep(WireguardDnsGateInputs {
                has_dns_directive: parsed
                    .as_ref()
                    .is_some_and(crate::wireguard::parser::WgParsedProfile::has_dns),
                resolvectl_path_available: crate::linux::dns::use_resolvectl_path(),
                resolved_running: crate::linux::dns::resolved_running(),
                resolvconf_works: crate::linux::dns::resolvconf_works(),
                is_systemd_resolved: crate::linux::dns::is_systemd_resolved(),
            }) {
                missing.push(label);
            }
            #[cfg(target_os = "linux")]
            // xtask:allow-platform-cfg: /proc sysctl gate is Linux-only (issue #242)
            if let Some(label) = wireguard_ipv6_missing_dep(
                parsed
                    .as_ref()
                    .is_some_and(crate::wireguard::parser::WgParsedProfile::has_ipv6_address),
                crate::linux::dns::host_ipv6_disabled,
            ) {
                missing.push(label);
            }
            #[cfg(not(target_os = "linux"))]
            let _ = config_path; // suppress unused warning on non-Linux
        }
        crate::profile::ProtocolKind::Mesh(_) => {}
        crate::profile::ProtocolKind::OpenVpn => {
            if crate::platform::binary_exists("openvpn") {
                // Assert OpenVPN ≥ 2.4 so `--pull-filter` (multi-tunnel
                // DNS scoping) is available. Older builds silently
                // ignore the flag and leak pushed DNS into the primary
                // tunnel's resolver. Unparseable probe = fail-open with
                // a tracing warning so vendor-patched or sandboxed
                // environments aren't blocked.
                use crate::openvpn::version::OvpnVersionProbe;
                match crate::openvpn::version::probe_openvpn_version() {
                    OvpnVersionProbe::Parsed(v) if v.supports_multi_tunnel_dns() => {}
                    OvpnVersionProbe::Parsed(v) => {
                        missing.push(format!(
                            "openvpn 2.4+ required for multi-tunnel DNS scoping (found {v})"
                        ));
                    }
                    OvpnVersionProbe::HelpFallbackOk => {}
                    OvpnVersionProbe::Unparseable => {
                        tracing::warn!(
                            target: "vortix::platform",
                            "openvpn version could not be determined; \
                             multi-tunnel DNS scoping may not work if the \
                             installed binary is older than 2.4"
                        );
                    }
                }
            }
        }
    }
    missing
}

/// Inputs to the `WireGuard` DNS-shim missing-dep decision. Wrapping the
/// five booleans in a struct keeps the call-site readable (named fields)
/// and dodges the `fn_params_excessive_bools` lint while staying purely
/// declarative — no behavior moves into the struct itself.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)] // intentional flag record; mirrors TunnelCapabilities
#[cfg(target_os = "linux")] // xtask:allow-platform-cfg: WG DNS-shim gate is Linux-only
pub(crate) struct WireguardDnsGateInputs {
    pub has_dns_directive: bool,
    pub resolvectl_path_available: bool,
    pub resolved_running: bool,
    pub resolvconf_works: bool,
    pub is_systemd_resolved: bool,
}

/// Pure decision logic for the `WireGuard` DNS-shim missing-dep label on Linux.
///
/// Returns `Some(label)` when the user must install a DNS-management shim,
/// `None` when the connect can proceed. Split out so the
/// gate can be unit-tested without depending on host state (each input
/// helper — `is_systemd_resolved`, `resolvconf_works`, `resolved_running`
/// — probes real OS state and would make these tests host-dependent).
#[must_use]
#[cfg(target_os = "linux")] // xtask:allow-platform-cfg: gate decision is Linux-only DNS plumbing
pub(crate) fn wireguard_dns_missing_dep(inputs: WireguardDnsGateInputs) -> Option<String> {
    if !inputs.has_dns_directive {
        return None;
    }
    if inputs.resolvectl_path_available {
        return None;
    }
    if inputs.resolvconf_works {
        return None;
    }
    Some(
        if inputs.is_systemd_resolved {
            "resolvconf (systemd)"
        } else if inputs.resolved_running {
            "systemd-resolved (resolv.conf points elsewhere)"
        } else {
            "resolvconf"
        }
        .to_string(),
    )
}

/// Pure decision logic for the host-IPv6 pre-flight gate on Linux (#242).
///
/// `wg-quick` runs `ip -6 address add` for each IPv6 entry on the
/// profile's `Address =` line, which aborts the whole bring-up when
/// kernel IPv6 is disabled. Refuse up front instead of surfacing raw
/// wg-quick stderr; never silently strip the user's IPv6 entry.
///
/// The host probe is a closure so its `/proc` reads only happen for
/// profiles that actually declare an IPv6 address.
#[must_use]
#[cfg(target_os = "linux")] // xtask:allow-platform-cfg: gate decision is Linux-only (issue #242)
pub(crate) fn wireguard_ipv6_missing_dep(
    profile_has_ipv6_address: bool,
    host_ipv6_disabled: impl FnOnce() -> bool,
) -> Option<String> {
    (profile_has_ipv6_address && host_ipv6_disabled())
        .then(|| "host IPv6 (kernel disabled)".to_string())
}

#[cfg(all(test, target_os = "linux"))]
mod dns_gate_tests {
    use super::{wireguard_dns_missing_dep, WireguardDnsGateInputs};

    #[allow(clippy::fn_params_excessive_bools)] // test fixture mirrors the WireguardDnsGateInputs shape
    fn inputs(
        has_dns_directive: bool,
        resolvectl_path_available: bool,
        resolvconf_works: bool,
        is_systemd_resolved: bool,
    ) -> WireguardDnsGateInputs {
        WireguardDnsGateInputs {
            has_dns_directive,
            resolvectl_path_available,
            resolved_running: resolvectl_path_available,
            resolvconf_works,
            is_systemd_resolved,
        }
    }

    #[test]
    fn no_dns_directive_returns_none_regardless_of_host_state() {
        // Every host-state combination with `has_dns = false` must return None.
        for resolvectl in [false, true] {
            for resolvconf in [false, true] {
                for resolved in [false, true] {
                    assert_eq!(
                        wireguard_dns_missing_dep(inputs(false, resolvectl, resolvconf, resolved)),
                        None,
                        "has_dns=false resolvectl={resolvectl} resolvconf={resolvconf} resolved={resolved}"
                    );
                }
            }
        }
    }

    #[test]
    fn resolved_with_resolvectl_returns_none() {
        // The headline behaviour change: a resolved host with a working
        // resolvectl no longer needs a resolvconf shim, even when the
        // .conf carries `DNS = ...`.
        assert_eq!(
            wireguard_dns_missing_dep(inputs(true, true, false, true)),
            None
        );
    }

    #[test]
    fn resolved_without_resolvectl_falls_back_to_systemd_label() {
        // Edge case: resolved is detected but resolvectl probe fails
        // (service crashed, broken systemd install). The user genuinely
        // needs the `systemd-resolvconf` shim; emit the resolved-flavoured
        // missing-dep label.
        assert_eq!(
            wireguard_dns_missing_dep(inputs(true, false, false, true)),
            Some("resolvconf (systemd)".to_string())
        );
    }

    #[test]
    fn non_resolved_without_resolvconf_returns_plain_label() {
        // Classic missing-resolvconf on a non-resolved Linux host.
        assert_eq!(
            wireguard_dns_missing_dep(inputs(true, false, false, false)),
            Some("resolvconf".to_string())
        );
    }

    #[test]
    fn resolved_running_but_bypassed_asks_to_hand_it_resolv_conf() {
        // systemd's `resolvconf` shim cannot list records, so it does not count as
        // `resolvconf`; with resolved running the fix is to point resolv.conf at it.
        let gate = |resolved_running| WireguardDnsGateInputs {
            resolved_running,
            ..inputs(true, false, false, false)
        };
        assert_eq!(
            wireguard_dns_missing_dep(gate(true)),
            Some("systemd-resolved (resolv.conf points elsewhere)".to_string())
        );
        // `resolvectl` alone (Arch ships it with systemd) is not a running resolved.
        assert_eq!(
            wireguard_dns_missing_dep(gate(false)),
            Some("resolvconf".to_string())
        );
    }

    #[test]
    fn non_resolved_with_resolvconf_returns_none() {
        // Ubuntu / Debian-shaped happy path: resolvconf is installed and
        // the host doesn't use systemd-resolved. Unchanged from today.
        assert_eq!(
            wireguard_dns_missing_dep(inputs(true, false, true, false)),
            None
        );
    }

    #[test]
    fn resolved_with_both_paths_prefers_resolvectl_over_resolvconf() {
        // Belt-and-braces: even if resolvconf is also installed, the
        // resolvectl path takes precedence. This avoids double-management
        // surprises and matches the WgTunnel::up wiring (which always
        // uses resolvectl when use_resolvectl_path() is true).
        assert_eq!(
            wireguard_dns_missing_dep(inputs(true, true, true, true)),
            None
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod ipv6_gate_tests {
    use super::wireguard_ipv6_missing_dep;

    #[test]
    fn fires_only_when_profile_declares_v6_and_host_disabled() {
        assert_eq!(
            wireguard_ipv6_missing_dep(true, || true),
            Some("host IPv6 (kernel disabled)".to_string())
        );
    }

    #[test]
    fn silent_when_profile_is_v4_only() {
        assert_eq!(wireguard_ipv6_missing_dep(false, || true), None);
    }

    #[test]
    fn silent_when_host_ipv6_enabled() {
        assert_eq!(wireguard_ipv6_missing_dep(true, || false), None);
    }

    #[test]
    fn silent_when_neither() {
        assert_eq!(wireguard_ipv6_missing_dep(false, || false), None);
    }

    #[test]
    fn host_probe_not_evaluated_for_v4_only_profiles() {
        let called = std::cell::Cell::new(false);
        let result = wireguard_ipv6_missing_dep(false, || {
            called.set(true);
            true
        });
        assert_eq!(result, None);
        assert!(!called.get(), "host probe ran for a v4-only profile");
    }

    #[test]
    fn label_maps_to_the_sysctl_hint_not_the_generic_package_fallback() {
        // The label lives here; the hint arm lives in platform::install_hint.
        // Pin the pair so a rename on either side fails loudly instead of
        // rendering "sudo apt install host IPv6 (kernel disabled)".
        let label = wireguard_ipv6_missing_dep(true, || true).unwrap();
        let hint = crate::platform::install_hint(&label);
        assert!(
            hint.contains("sysctl"),
            "hint fell back to generic package install: {hint}"
        );
    }
}

/// The address whose route stands for "the internet" when probing the default route.
pub(crate) const INTERNET_ROUTE_PROBE: std::net::IpAddr =
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

/// Result of probing the route used for public-internet traffic.
///
/// `NoDefaultRoute` is an observed kernel state. `ProbeFailed` means the
/// observation is unknown and consumers must retain their last known route
/// instead of interpreting the failure as a topology change.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DefaultRouteObservation {
    Interface(String),
    NoDefaultRoute,
    #[default]
    ProbeFailed,
}

impl DefaultRouteObservation {
    #[must_use]
    pub fn interface(&self) -> Option<&str> {
        match self {
            Self::Interface(interface) => Some(interface),
            Self::NoDefaultRoute | Self::ProbeFailed => None,
        }
    }
}

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The IP transport protocol of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[serde(rename_all = "snake_case")]
pub enum SocketProtocol {
    Tcp,
    Udp,
    Tcp6,
    Udp6,
}

impl std::fmt::Display for SocketProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Tcp6 => "tcp6",
            Self::Udp6 => "udp6",
        };
        f.pad(s)
    }
}

/// One socket as observed at snapshot time.
///
/// The vortix engine and audit CLI consume `Vec<SocketSnapshot>` from
/// the `SocketAudit::snapshot()` call. The shape is intentionally
/// simple — no continuous streaming, no diffing; future requirements
/// can extend the port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketSnapshot {
    /// Owning process id (or `0` when the impl can't resolve it,
    /// e.g. without root on Linux or when the socket belongs to
    /// another user).
    pub pid: u32,
    /// `comm` (Linux) or process name (macOS). Empty string when
    /// unknown.
    pub command: String,
    /// Local endpoint.
    pub local: SocketAddr,
    /// Remote endpoint. `None` for listening sockets.
    pub remote: Option<SocketAddr>,
    /// Transport protocol.
    pub protocol: SocketProtocol,
    /// Interface that carries the socket (e.g. `en0`, `utun4`): the one that
    /// owns its local address, else the route to the remote. Filled by
    /// `control::apps::classify`; `None` for sockets with no remote.
    pub interface: Option<String>,
    /// Whether its traffic uses a Vortix tunnel; `None` for sockets with no
    /// remote, or when the tunnels could not be seen (without root).
    pub status: Option<SocketStatus>,
}

/// Whether a connection's traffic uses a Vortix tunnel, most urgent first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SocketStatus {
    /// Meant for a tunnel, but sends from another interface.
    Leak,
    /// Meant for a tunnel or the internet, and the kill switch drops it.
    Blocked,
    /// Sends from a tunnel's address.
    InTunnel,
    /// Accepted from outside, e.g. an SSH session into this machine.
    Incoming,
    /// Belongs to a tunnel's own process (its server or control connection).
    VpnProcess,
    /// Started with `vortix split-tunnel`: kept outside the tunnels on purpose.
    SplitTunnel,
    /// Not meant for a tunnel: the local network, or outside a split tunnel.
    Direct,
}

impl SocketStatus {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::InTunnel => "vpn",
            Self::Leak => "LEAK",
            Self::Blocked => "blocked",
            Self::Incoming => "incoming",
            Self::VpnProcess => "vpn itself",
            Self::SplitTunnel => "split",
            Self::Direct => "direct",
        }
    }
}

/// The DNS servers programs outside the VPN use; empty for the ones the
/// physical network gave this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitDns(pub Vec<String>);

impl SplitDns {
    pub const CLOUDFLARE: [&'static str; 3] = ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"];
}

impl std::str::FromStr for SplitDns {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, String> {
        match value {
            "network" => Ok(Self(Vec::new())),
            "cloudflare" => Ok(Self(Self::CLOUDFLARE.map(String::from).to_vec())),
            list => list
                .split(',')
                .map(|server| {
                    server
                        .parse::<std::net::IpAddr>()
                        .map(|ip| ip.to_string())
                        .map_err(|_| {
                            "use network, cloudflare, or IP addresses separated by commas"
                                .to_string()
                        })
                })
                .collect::<Result<_, _>>()
                .map(Self),
        }
    }
}

/// Every address assigned to an interface, as `(interface, address)`.
#[must_use]
pub fn interface_addresses() -> Vec<(String, std::net::IpAddr)> {
    let mut out = Vec::new();
    // SAFETY: getifaddrs allocates a linked list we release with freeifaddrs;
    // every entry and its name/address pointers stay valid until then.
    // Each sockaddr is read unaligned as the struct its family names.
    #[allow(unsafe_code)]
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&raw mut ifap) != 0 {
            return out;
        }
        let mut current = ifap;
        while let Some(entry) = current.as_ref() {
            current = entry.ifa_next;
            if entry.ifa_name.is_null() || entry.ifa_addr.is_null() {
                continue;
            }
            let ip = match i32::from((*entry.ifa_addr).sa_family) {
                libc::AF_INET => std::net::IpAddr::from(
                    entry
                        .ifa_addr
                        .cast::<libc::sockaddr_in>()
                        .read_unaligned()
                        .sin_addr
                        .s_addr
                        .to_ne_bytes(),
                ),
                libc::AF_INET6 => std::net::IpAddr::from(
                    entry
                        .ifa_addr
                        .cast::<libc::sockaddr_in6>()
                        .read_unaligned()
                        .sin6_addr
                        .s6_addr,
                ),
                _ => continue,
            };
            let name = std::ffi::CStr::from_ptr(entry.ifa_name);
            out.push((name.to_string_lossy().into_owned(), ip));
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(target_os = "linux")]
pub use crate::linux::connects::{kill_switch_stops, recent_connects, stop_probe};

/// Connects since the last call; macOS has no eBPF, so only snapshots are used.
#[cfg(target_os = "macos")]
#[must_use]
pub fn recent_connects() -> Vec<SocketSnapshot> {
    Vec::new()
}

#[cfg(target_os = "macos")]
pub fn stop_probe() {}

/// Packets the kill switch stopped per program; pf cannot name the program.
#[cfg(target_os = "macos")]
#[must_use]
pub fn kill_switch_stops(_blocking: bool) -> Vec<(String, u64)> {
    Vec::new()
}

/// Errors produced by a socket-audit snapshot.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SocketAuditError {
    /// No socket audit on this platform.
    #[error("socket audit is not available on this platform")]
    Unsupported,
    /// The underlying tool (`ps`, `lsof`, file read) failed.
    #[error("socket audit command failed: {0}")]
    CommandFailed(String),
    /// Parsing the tool's output failed midway. The CLI surfaces this
    /// with the parser's diagnostic so a future contributor can
    /// reproduce.
    #[error("socket audit parse failed: {0}")]
    ParseFailed(String),
    /// I/O error reading `/proc` or running a command.
    #[error("socket audit I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias for socket-audit operations.
pub type SocketAuditResult<T> = std::result::Result<T, SocketAuditError>;

/// Check if the current process is running as root (UID 0)
///
/// Uses the effective user ID from the OS instead of spawning an external command.
/// This avoids silent failures if `id` is unavailable or fails.
#[must_use]
#[allow(unsafe_code)]
pub fn is_root() -> bool {
    // SAFETY: geteuid() is a simple syscall that returns the effective user ID.
    // It has no side effects and always succeeds.
    unsafe { libc::geteuid() == 0 }
}

/// Effective process uid/gid without a subprocess lookup.
#[allow(unsafe_code)]
pub(crate) fn effective_user_group_ids() -> (u32, u32) {
    // SAFETY: these libc calls return scalar process credentials.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

/// This process's supplementary groups.
#[allow(unsafe_code)]
pub(crate) fn current_groups() -> std::io::Result<Vec<u32>> {
    // SAFETY: the first call obtains the required length; the second writes
    // into a vector of exactly that length.
    unsafe {
        let count = libc::getgroups(0, std::ptr::null_mut());
        if count < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut groups = vec![0; usize::try_from(count).unwrap_or(0)];
        if count > 0 && libc::getgroups(count, groups.as_mut_ptr()) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(groups)
    }
}

/// The OS user record for `name`: uid, primary gid and home directory.
#[allow(unsafe_code)]
pub(crate) fn lookup_user(name: &std::ffi::CStr) -> Option<(u32, u32, std::path::PathBuf)> {
    let mut buffer_size = 16 * 1024;
    loop {
        let mut buffer = vec![0_u8; buffer_size];
        // SAFETY: getpwnam_r writes only into `record` and `buffer`, and the
        // home string is copied out before `buffer` drops.
        unsafe {
            let mut record = std::mem::zeroed::<libc::passwd>();
            let mut result = std::ptr::null_mut();
            let status = libc::getpwnam_r(
                name.as_ptr(),
                &raw mut record,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &raw mut result,
            );
            if status == libc::ERANGE && buffer_size < 1024 * 1024 {
                buffer_size *= 2;
                continue;
            }
            if status != 0 || result.is_null() || record.pw_dir.is_null() {
                return None;
            }
            let home = std::ffi::CStr::from_ptr(record.pw_dir).to_str().ok()?;
            return Some((record.pw_uid, record.pw_gid, home.into()));
        }
    }
}

/// Stable OS boot identity shared by persisted authority and verification.
#[cfg(target_os = "linux")] // xtask:allow-platform-cfg: boot identity reads an OS kernel primitive
pub(crate) fn boot_identity() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// Stable OS boot identity shared by persisted authority and verification.
#[cfg(target_os = "macos")]
// xtask:allow-platform-cfg: boot identity reads an OS kernel primitive
#[allow(unsafe_code)]
pub(crate) fn boot_identity() -> Option<String> {
    let mut boot_time = libc::timeval {
        tv_sec: 0,
        tv_usec: 0,
    };
    let mut size = std::mem::size_of::<libc::timeval>();
    // SAFETY: `kern.boottime` writes one timeval into the correctly sized,
    // aligned output buffer; no input buffer is supplied.
    let result = unsafe {
        libc::sysctlbyname(
            c"kern.boottime".as_ptr(),
            (&raw mut boot_time).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if result == 0 {
        Some(format!(
            "macos-boot:{}:{}",
            boot_time.tv_sec, boot_time.tv_usec
        ))
    } else {
        None
    }
}

/// Milliseconds on the OS monotonic clock, stable across process restarts
/// within one boot. Persisted deadlines must never use process-local time.
#[allow(unsafe_code)]
pub(crate) fn boot_elapsed_millis() -> Option<u64> {
    let mut time = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `clock_gettime` initializes the supplied timespec when it
    // returns zero. CLOCK_MONOTONIC is process-independent and non-adjustable.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful syscall above initialized the complete value.
    let time = unsafe { time.assume_init() };
    let seconds = u64::try_from(time.tv_sec).ok()?;
    let nanos = u64::try_from(time.tv_nsec).ok()?;
    Some(
        seconds
            .saturating_mul(1_000)
            .saturating_add(nanos / 1_000_000),
    )
}

/// First executable named `name` on `$PATH`. Walks `PATH` itself rather
/// than running `which`, which minimal distros (Fedora containers) lack.
pub(crate) fn find_binary_path(name: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|candidate| {
            candidate
                .metadata()
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

/// Write a root-owned file only root may change, whatever the umask or its old mode: it
/// holds something that runs as root.
pub(crate) fn write_root_file(path: &str, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(path)
        .and_then(|mut file| {
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            file.write_all(text.as_bytes())
        })
        .map_err(|error| format!("Could not write {path}: {error}"))
}

/// Whether an executable named `name` is on `$PATH`.
pub(crate) fn binary_exists(name: &str) -> bool {
    find_binary_path(name).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A VPN's own tool missing reads as the VPN not being installed; anything
    /// else keeps the list.
    #[test]
    fn a_missing_vpn_tool_says_the_vpn_is_not_installed() {
        use crate::profile::ProtocolKind;
        let netbird = ProtocolKind::Mesh(crate::mesh::MeshDriver::NetBird);
        assert_eq!(missing_tools_message(netbird, &[]), None);
        let message = missing_tools_message(netbird, &["netbird".to_string()]).unwrap();
        assert!(
            message.starts_with("NetBird isn't installed. Install it: "),
            "{message}"
        );
        assert!(message.contains(&install_hint("netbird")), "{message}");
        let wireguard =
            missing_tools_message(ProtocolKind::WireGuard, &["wireguard-tools".to_string()]);
        assert!(wireguard.unwrap().starts_with("WireGuard isn't installed."));
        let other = missing_tools_message(
            ProtocolKind::OpenVpn,
            &["openvpn 2.4+ required (found 2.3.10)".to_string()],
        )
        .unwrap();
        assert!(
            other.starts_with("Missing dependencies: openvpn 2.4+"),
            "{other}"
        );
    }

    #[test]
    fn socket_protocol_round_trips_through_json() {
        for proto in [
            SocketProtocol::Tcp,
            SocketProtocol::Udp,
            SocketProtocol::Tcp6,
            SocketProtocol::Udp6,
        ] {
            let json = serde_json::to_string(&proto).unwrap();
            let back: SocketProtocol = serde_json::from_str(&json).unwrap();
            assert_eq!(proto, back);
        }
    }

    #[test]
    fn socket_protocol_display() {
        assert_eq!(format!("{}", SocketProtocol::Tcp), "tcp");
        assert_eq!(format!("{}", SocketProtocol::Udp6), "udp6");
        assert_eq!(format!("{:<5}|", SocketProtocol::Tcp), "tcp  |");
    }

    #[test]
    fn socket_snapshot_round_trips() {
        let snap = SocketSnapshot {
            pid: 1234,
            command: "curl".into(),
            local: "127.0.0.1:54321".parse().unwrap(),
            remote: Some("8.8.8.8:443".parse().unwrap()),
            protocol: SocketProtocol::Tcp,
            interface: Some("en0".into()),
            status: None,
        };
        let json = serde_json::to_string(&snap).unwrap();
        let back: SocketSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(snap, back);
    }

    #[test]
    fn listening_socket_has_no_remote() {
        let snap = SocketSnapshot {
            pid: 5678,
            command: "nc".into(),
            local: "0.0.0.0:8080".parse().unwrap(),
            remote: None,
            protocol: SocketProtocol::Tcp,
            interface: None,
            status: None,
        };
        let json = serde_json::to_string(&snap).unwrap();
        // Listening sockets serialize remote as null
        assert!(json.contains("\"remote\":null"));
    }

    #[test]
    fn find_binary_path_returns_existing_path_for_known_unix_binary() {
        {
            let path =
                find_binary_path("sh").expect("`sh` should be locatable on every Unix CI runner");
            assert!(path.is_file(), "returned path must exist on disk: {path:?}");
            assert!(
                path.ends_with("sh"),
                "returned path's filename should be `sh`: {path:?}"
            );
        }
    }

    #[test]
    fn interface_addresses_include_loopback() {
        let localhost = std::net::IpAddr::from([127, 0, 0, 1]);
        let all = interface_addresses();
        assert!(
            all.iter()
                .any(|(name, ip)| *ip == localhost && name.starts_with("lo")),
            "{all:?}"
        );
    }

    #[test]
    fn find_binary_path_returns_none_for_known_absent_binary() {
        assert!(find_binary_path("vortix-nonexistent-xyz123").is_none());
    }

    #[test]
    fn find_binary_path_and_binary_exists_agree() {
        // Invariant: `binary_exists(x)` must equal `find_binary_path(x).is_some()`
        // for every input. The two functions share PATH-walking logic; they
        // should never disagree.
        for name in ["sh", "vortix-nonexistent-xyz123", "cat", "another-fake"] {
            assert_eq!(
                binary_exists(name),
                find_binary_path(name).is_some(),
                "binary_exists and find_binary_path disagree on `{name}`"
            );
        }
    }

    #[test]
    fn binary_exists_finds_a_known_present_unix_binary() {
        // `sh` is part of POSIX and present on every Unix CI runner we
        // support (macOS, Ubuntu, Fedora). On Windows the test simply
        // asserts the function doesn't panic — non-Unix runners don't
        // have a guaranteed binary at a known PATH location.
        assert!(
            binary_exists("sh"),
            "binary_exists should locate `sh` on Unix-like PATH"
        );
    }

    #[test]
    fn binary_exists_returns_false_for_known_absent_binary() {
        // Pick a name that almost certainly won't exist on any runner.
        // If this ever flakes, the runner has a binary called
        // `vortix-nonexistent-xyz123` and we have bigger problems.
        assert!(!binary_exists("vortix-nonexistent-xyz123"));
    }
}
