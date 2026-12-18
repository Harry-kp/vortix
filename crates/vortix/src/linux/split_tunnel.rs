//! Programs kept outside every VPN tunnel (`vortix split-tunnel`), the way
//! Mullvad does it on Linux.
//!
//! The programs live in their own cgroup. One nftables table marks what the
//! cgroup's sockets send and rewrites its source address to the physical
//! interface's; an `ip rule` sends marked packets through the physical
//! network; and the kill switch (`firewall.rs`) lets the mark out. Children
//! inherit the cgroup, so a program cannot drift back into the tunnel.
//!
//! Lookups need more: programs ask `systemd-resolved`, one service for the
//! whole machine, which answers through the VPN. A program started here sees
//! its own `resolv.conf` and no `systemd-resolved`, in a mount namespace.

use std::path::Path;
use std::time::Duration;

use crate::platform::SplitDns;
use crate::process::{CommandOutcome, CommandSpec, PrivilegeReq};

/// The nftables table, and the cgroup directly under the cgroup root.
const NAME: &str = "vortix_split_tunnel";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// The packet and connection mark of split traffic, also its routing table's id.
/// Only a privileged process can set a packet mark.
pub(super) const MARK: u32 = 0x5658_0001;
/// The highest (last looked up) priority the routing rules take.
const LAST_PRIORITY: u32 = 30_000;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// What split programs see in place of `systemd-resolved`'s own folder, which
/// has files of these names. Outlives `remove`: programs may still see it.
const DNS_DIR: &str = "/run/vortix_split_tunnel";
const RESOLV_CONFS: [&str; 2] = ["resolv.conf", "stub-resolv.conf"];
/// Folders of services that answer lookups over a socket, whoever asks.
const RESOLVER_SOCKETS: [&str; 2] = ["/run/systemd/resolve", "/run/nscd"];

/// Per-program split tunneling over a cgroup, nftables and policy routing.
pub struct CgroupSplitTunnel;

impl CgroupSplitTunnel {
    /// Why this machine cannot split programs, if it cannot. Needs no root.
    pub fn check() -> Result<(), String> {
        if !Path::new(CGROUP_ROOT).join("cgroup.controllers").exists() {
            return Err("split tunneling needs cgroup v2 mounted at /sys/fs/cgroup".into());
        }
        Ok(())
    }

    /// Set everything up, with the DNS servers split programs use from now on
    /// (`None`: the ones chosen before, at first the network's own).
    pub fn prepare(dns: Option<&SplitDns>) -> Result<(), String> {
        Self::check()?;
        // Not in `check`: `nft` may be in /usr/sbin, which only root's PATH has.
        if !crate::platform::binary_exists("nft") {
            return Err(format!(
                "split tunneling needs nft. Install it: {}",
                crate::platform::install_hint("nftables")
            ));
        }
        match std::fs::create_dir(cgroup()) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err(format!("could not create {}: {error}", cgroup().display()));
            }
            _ => {}
        }
        std::fs::create_dir_all(DNS_DIR)
            .map_err(|error| format!("could not create {DNS_DIR}: {error}"))?;
        if let Some(dns) = dns {
            crate::platform::write_root_file(&dns_file("choice"), &dns.0.join("\n"))?;
        }
        Self::refresh()
    }

    /// Move a running process out of the VPN: its new connections, and those
    /// of every program it starts, leave through the physical network. Call
    /// [`Self::prepare`] first, so it is never marked without a route to take.
    pub fn add(pid: u32) -> Result<(), String> {
        std::fs::write(cgroup().join("cgroup.procs"), pid.to_string())
            .map_err(|error| format!("could not move process {pid} out of the VPN: {error}"))
    }

    /// Give this thread, and what it starts, the split programs' DNS servers.
    pub fn use_split_dns() -> Result<(), String> {
        let failed = |error| format!("could not give the program its own DNS servers: {error}");
        // SAFETY: takes no pointers; affects only this thread.
        #[allow(unsafe_code)]
        let result = unsafe { libc::unshare(libc::CLONE_NEWNS) };
        if result != 0 {
            return Err(failed(std::io::Error::last_os_error()));
        }
        // Drives plugged in later still appear; nothing mounted here gets out.
        mount(None, Path::new("/"), libc::MS_REC | libc::MS_SLAVE).map_err(failed)?;
        for dir in RESOLVER_SOCKETS.map(Path::new) {
            if dir.is_dir() {
                mount(Some(DNS_DIR), dir, libc::MS_BIND).map_err(failed)?;
            }
        }
        // Often a link into one of those folders, and then already replaced.
        match std::fs::canonicalize("/etc/resolv.conf") {
            Ok(file) if !RESOLVER_SOCKETS.iter().any(|dir| file.starts_with(dir)) => {
                mount(Some(&dns_file(RESOLV_CONFS[0])), &file, libc::MS_BIND).map_err(failed)
            }
            _ => Ok(()),
        }
    }

    /// The DNS servers split programs use.
    #[must_use]
    pub fn dns_servers() -> Vec<String> {
        if !cgroup().exists() {
            return Vec::new();
        }
        nameservers(&std::fs::read_to_string(dns_file(RESOLV_CONFS[0])).unwrap_or_default())
    }

    /// Bring the rules in line with the tunnels and the network as they are
    /// now; nothing to do until a program was split. A tunnel that comes up
    /// puts its own routing rules first, so the engine calls this after every change.
    pub fn refresh() -> Result<(), String> {
        if !cgroup().exists() {
            return Ok(());
        }
        let _lock = lock()?;
        // Replies arrive on the physical interface while the unmarked route to
        // their sender is the tunnel; reverse-path filtering must see the mark.
        let valid_mark = "/proc/sys/net/ipv4/conf/all/src_valid_mark";
        std::fs::write(valid_mark, "1")
            .map_err(|error| format!("could not set {valid_mark}: {error}"))?;
        for family in families() {
            refresh_routing(family)?;
        }
        let interface = Self::interface();
        if let Some(interface) = interface.as_deref().filter(|name| is_tunnel(name)) {
            return Err(format!(
                "split programs would still go through {interface}; another program's routing rules come first (see `ip rule`)"
            ));
        }
        let servers = wanted_servers(interface.as_deref());
        write_resolv_confs(&resolv_conf(&servers))?;
        nft(&ruleset(&servers))
    }

    /// Return every program to the normal routes and remove all of the above.
    pub fn remove() -> Result<(), String> {
        if !cgroup().exists() {
            return Ok(());
        }
        let lock = lock()?;
        nft(&format!(
            "table inet {NAME} {{}}\ndelete table inet {NAME}\n"
        ))?;
        for family in families() {
            let shown = ip(&[family, "rule", "show"])?;
            let mut batch: Vec<String> = split_rules(&shown).map(|rule| rule.delete()).collect();
            batch.push(format!("route flush table {MARK}"));
            ip_batch(family, &batch)?;
            if split_rules(&ip(&[family, "rule", "show"])?)
                .next()
                .is_some()
            {
                return Err("could not remove the split-tunnel routing rules".into());
            }
        }
        // Programs that keep running still see these files: give them what
        // everything in the VPN uses, or their lookups would stay outside it.
        let _ = std::fs::remove_file(dns_file("choice"));
        if Path::new(DNS_DIR).exists() {
            write_resolv_confs(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default())?;
        }
        drop(lock);
        // A process may fork while the list is read.
        for _ in 0..10 {
            for pid in Self::pids() {
                // One that exited meanwhile is gone either way.
                let _ =
                    std::fs::write(Path::new(CGROUP_ROOT).join("cgroup.procs"), pid.to_string());
            }
            if std::fs::remove_dir(cgroup()).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!("{} is still in use", cgroup().display()))
    }

    /// The processes outside the VPN. Needs no root.
    #[must_use]
    pub fn pids() -> Vec<u32> {
        std::fs::read_to_string(cgroup().join("cgroup.procs"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.parse().ok())
            .collect()
    }

    /// The name of one of them, while it runs.
    #[must_use]
    pub fn program(pid: u32) -> Option<String> {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|name| name.trim_end().to_string())
    }

    /// The interface split internet traffic leaves from; `None` when offline.
    #[must_use]
    pub fn interface() -> Option<String> {
        let target = crate::platform::INTERNET_ROUTE_PROBE.to_string();
        let answer = ip(&["route", "get", &target, "mark", &MARK.to_string()]).ok()?;
        device(&answer).map(str::to_string)
    }
}

fn cgroup() -> std::path::PathBuf {
    Path::new(CGROUP_ROOT).join(NAME)
}

fn dns_file(name: &str) -> String {
    format!("{DNS_DIR}/{name}")
}

/// Written in place: a program sees the change through its own mount.
fn write_resolv_confs(text: &str) -> Result<(), String> {
    for name in RESOLV_CONFS {
        let file = dns_file(name);
        // The C library reads the file again only when it changes.
        if std::fs::read_to_string(&file).ok().as_deref() != Some(text) {
            crate::platform::write_root_file(&file, text)?;
        }
    }
    Ok(())
}

fn resolv_conf(servers: &[String]) -> String {
    let mut text = "# DNS servers of programs outside the VPN, written by Vortix.\n".to_string();
    // The C library reads no more than three.
    for server in servers.iter().take(3) {
        text.push_str("nameserver ");
        text.push_str(server);
        text.push('\n');
    }
    text + "options edns0\n"
}

fn nameservers(resolv_conf: &str) -> Vec<String> {
    resolv_conf
        .lines()
        .filter_map(|line| line.strip_prefix("nameserver "))
        .map(|server| server.trim().to_string())
        .collect()
}

/// The chosen servers, else those the physical network at `interface` gave
/// this machine, else the ones in use (offline), else Cloudflare.
fn wanted_servers(interface: Option<&str>) -> Vec<String> {
    let chosen = std::fs::read_to_string(dns_file("choice")).unwrap_or_default();
    if !chosen.is_empty() {
        return chosen.lines().map(str::to_string).collect();
    }
    let found = match interface {
        Some(interface) => usable_servers(&network_servers(interface)),
        None => CgroupSplitTunnel::dns_servers(),
    };
    if found.is_empty() {
        tracing::warn!(target: "vortix::split_tunnel", "no DNS server known for the physical network; using Cloudflare");
        return SplitDns::CLOUDFLARE.map(String::from).to_vec();
    }
    found
}

/// What `systemd-resolved` or `NetworkManager` got from the network.
fn network_servers(interface: &str) -> String {
    let query = |program: &str, args: &[&str]| {
        let args = args.iter().map(|arg| (*arg).to_string()).collect();
        run(CommandSpec::oneshot(program, args))
            .ok()
            .filter(CommandOutcome::success)
            .map(|output| output.stdout_lossy().into_owned())
            .unwrap_or_default()
    };
    if super::dns::use_resolvectl_path() {
        let link = query("resolvectl", &["dns", interface]);
        let servers = super::dns::parse_resolvectl_values(&link).join(" ");
        if !servers.is_empty() {
            return servers;
        }
    }
    query(
        "nmcli",
        &[
            "-e",
            "no",
            "-g",
            "IP4.DNS,IP6.DNS",
            "device",
            "show",
            interface,
        ],
    )
}

/// The addresses in `listing` a `resolv.conf` can name, IPv4 first. Without
/// this machine's own: such a service sends its lookups through the VPN.
fn usable_servers(listing: &str) -> Vec<String> {
    let mut servers: Vec<(bool, String)> = listing
        .split(|c: char| c.is_whitespace() || c == '|')
        // `1.1.1.1#cloudflare-dns.com` names the server for DNS over TLS.
        .filter_map(|word| word.split('#').next())
        .filter_map(|server| {
            let ip: std::net::IpAddr = server.split('%').next()?.parse().ok()?;
            (!ip.is_loopback()).then(|| (ip.is_ipv6(), server.to_string()))
        })
        .collect();
    servers.sort_by_key(|(v6, _)| *v6);
    servers.into_iter().map(|(_, server)| server).collect()
}

fn mount(source: Option<&str>, target: &Path, flags: libc::c_ulong) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let source = std::ffi::CString::new(source.unwrap_or("none"))?;
    let target = std::ffi::CString::new(target.as_os_str().as_bytes())?;
    // SAFETY: both paths are NUL-terminated and outlive the call; these kinds
    // of mount ignore the type and take no data.
    #[allow(unsafe_code)]
    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// One writer at a time: the dashboard's engine and a `vortix split-tunnel`
/// may refresh at once. Held until the file is dropped.
fn lock() -> Result<std::fs::File, String> {
    use std::os::fd::AsRawFd as _;
    let failed = |error| format!("could not lock {}: {error}", cgroup().display());
    let file = std::fs::File::open(cgroup()).map_err(failed)?;
    // SAFETY: `file` owns a valid descriptor for the duration of the call.
    #[allow(unsafe_code)]
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if result == 0 {
        Ok(file)
    } else {
        Err(failed(std::io::Error::last_os_error()))
    }
}

/// The `ip` family flags this kernel has.
fn families() -> impl Iterator<Item = &'static str> {
    let v6 = Path::new("/proc/sys/net/ipv6").exists();
    std::iter::once("-4").chain(v6.then_some("-6"))
}

/// A device that carries a VPN: no link layer (`WireGuard`, tun), or a tap.
fn is_tunnel(interface: &str) -> bool {
    let device = Path::new("/sys/class/net").join(interface);
    device.join("tun_flags").exists()
        || std::fs::read_to_string(device.join("type")).is_ok_and(|kind| kind.trim() == "65534")
}

/// Replaced whole, in one transaction: the cgroup is matched by id, so a
/// table from before the cgroup was last created would match nothing.
fn ruleset(servers: &[String]) -> String {
    let to_servers: String = [("ip", true), ("ip6", false)]
        .into_iter()
        .filter_map(|(family, v4)| {
            let addresses: Vec<&str> = servers
                .iter()
                .filter(|server| server.parse().is_ok_and(|ip: std::net::IpAddr| ip.is_ipv4() == v4))
                .map(String::as_str)
                .collect();
            (!addresses.is_empty()).then(|| {
                format!(
                    "    meta l4proto {{ tcp, udp }} th dport 53 {family} daddr {{ {} }} socket cgroupv2 level 1 \"{NAME}\" ct mark set {MARK:#x} meta mark set {MARK:#x} accept\n",
                    addresses.join(", ")
                )
            })
        })
        .collect();
    format!(
        r#"table inet {NAME} {{}}
delete table inet {NAME}
table inet {NAME} {{
  chain prerouting {{
    type filter hook prerouting priority mangle; policy accept;
    ct mark {MARK:#x} meta mark set {MARK:#x} accept
    iiftype != {{ 65534, loopback }} ct state new socket cgroupv2 level 1 "{NAME}" ct mark set {MARK:#x} meta mark set {MARK:#x}
  }}
  chain output {{
    type route hook output priority mangle; policy accept;
    ct mark {MARK:#x} meta mark set {MARK:#x} accept
    oifname "lo" accept
    ct direction reply accept
{to_servers}    oiftype 65534 meta l4proto {{ tcp, udp }} th dport 53 ip daddr {{ 10.0.0.0/8, 100.64.0.0/10, 172.16.0.0/12, 192.168.0.0/16 }} accept comment "the VPN's own DNS server exists only inside it"
    oiftype 65534 meta l4proto {{ tcp, udp }} th dport 53 ip6 daddr fc00::/7 accept
    socket cgroupv2 level 1 "{NAME}" ct mark set {MARK:#x} meta mark set {MARK:#x}
    meta mark {MARK:#x} meta nfproto ipv6 fib daddr . mark type unreachable reject comment "no IPv6 outside the VPN: programs fall back to IPv4 instead of timing out"
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname != "lo" ct mark {MARK:#x} masquerade
  }}
}}
"#
    )
}

/// Route marked packets of one family past the tunnels, and refuse them when
/// there is no physical route: falling through would put them in the VPN.
fn refresh_routing(family: &str) -> Result<(), String> {
    let (physical, tunneled) = physical_routes(&ip(&[family, "-o", "route", "show"])?, is_tunnel);
    let table = if tunneled {
        // OpenVPN and split routes live in the main table: use a copy without them.
        let table = MARK.to_string();
        let current = || {
            // A table nothing was added to yet does not exist.
            let shown = ip(&[family, "-o", "route", "show", "table", &table]).unwrap_or_default();
            physical_routes(&shown, |_| false).0
        };
        if current() != physical {
            let mut batch = vec![format!("route flush table {table}")];
            batch.extend(
                physical
                    .iter()
                    .map(|route| format!("route add table {table} {route}")),
            );
            ip_batch(family, &batch)?;
            if current().is_empty() && !physical.is_empty() {
                return Err("could not copy the physical network's routes".into());
            }
        }
        table
    } else {
        // The main table itself follows every network change.
        "main".to_string()
    };
    let shown = ip(&[family, "rule", "show"])?;
    if let Some(batch) = rule_changes(&shown, &table)? {
        ip_batch(family, &batch)?;
        if rule_changes(&ip(&[family, "rule", "show"])?, &table)?.is_some() {
            return Err("could not install the split-tunnel routing rules".into());
        }
    }
    Ok(())
}

/// The routes of an `ip -o route show` listing that use no tunnel, ready for
/// `ip route add`, gateways after the networks they are on; and whether a
/// tunnel carries more than the network of its own address.
fn physical_routes(listing: &str, is_tunnel: impl Fn(&str) -> bool) -> (Vec<String>, bool) {
    let mut routes = Vec::new();
    let mut tunneled = false;
    for line in listing.lines() {
        let mut words = line.split_whitespace();
        let mut route = Vec::new();
        let mut tunnel_route = false;
        while let Some(word) = words.next() {
            match word {
                // State `ip` prints but does not take.
                "\\" | "linkdown" | "dead" | "offload" | "trap" | "rt_offload" | "rt_trap" => {}
                "expires" | "nhid" | "error" => {
                    words.next();
                }
                "dev" => {
                    let device = words.next().unwrap_or_default();
                    tunnel_route |= is_tunnel(device);
                    route.extend(["dev", device]);
                }
                word => route.push(word),
            }
        }
        tunneled |= tunnel_route && !line.contains(" proto kernel ");
        if !tunnel_route && !route.is_empty() {
            routes.push(route.join(" "));
        }
    }
    routes.sort_unstable();
    routes.sort_by_key(|route| route.contains("via "));
    (routes, tunneled)
}

#[derive(Debug, PartialEq, Eq)]
struct Rule<'a> {
    priority: u32,
    action: &'a str,
}

impl Rule<'_> {
    fn add(&self) -> String {
        format!(
            "rule add pref {} fwmark {MARK:#x} {}",
            self.priority, self.action
        )
    }

    fn delete(&self) -> String {
        format!("rule del pref {} fwmark {MARK:#x}", self.priority)
    }
}

/// Vortix's own rules in an `ip rule show` listing.
fn split_rules(listing: &str) -> impl Iterator<Item = Rule<'_>> {
    let selector = format!("from all fwmark {MARK:#x} ");
    listing.lines().filter_map(move |line| {
        let (priority, rule) = line.split_once(':')?;
        Some(Rule {
            priority: priority.parse().ok()?,
            action: rule.trim().strip_prefix(&selector)?.trim(),
        })
    })
}

/// The `ip -batch` lines that put Vortix's two rules ahead of all others;
/// `None` when they are. `wg-quick` inserts its rules before the first one it
/// finds, so a tunnel that connects later overtakes them.
fn rule_changes(listing: &str, table: &str) -> Result<Option<Vec<String>>, String> {
    let ours: Vec<Rule> = split_rules(listing).collect();
    let first_other = listing
        .lines()
        .filter(|line| split_rules(line).next().is_none())
        .filter_map(|line| line.split_once(':')?.0.parse::<u32>().ok())
        // 0 is the kernel's `local` table: this machine's own addresses.
        .filter(|priority| *priority != 0)
        .min()
        .unwrap_or(u32::MAX);
    let lookup = format!("lookup {table}");
    let priority = LAST_PRIORITY.min(first_other.saturating_sub(2));
    if priority == 0 {
        return Err("another program's routing rule has priority 1 or 2 (see `ip rule`)".into());
    }
    let wanted = [
        Rule {
            priority,
            action: &lookup,
        },
        Rule {
            priority: priority + 1,
            action: "unreachable",
        },
    ];
    if ours == wanted {
        return Ok(None);
    }
    let mut batch: Vec<String> = ours.iter().map(Rule::delete).collect();
    batch.extend(wanted.iter().map(Rule::add));
    Ok(Some(batch))
}

/// The word after `dev` in `ip route get` output.
fn device(answer: &str) -> Option<&str> {
    answer
        .split_whitespace()
        .skip_while(|word| *word != "dev")
        .nth(1)
}

fn nft(ruleset: &str) -> Result<(), String> {
    let spec = CommandSpec::oneshot("nft", vec!["-f".into(), "-".into()])
        .privilege(PrivilegeReq::Root)
        .stdin(ruleset.as_bytes().to_vec());
    succeeded("nft", &run(spec)?).map(drop)
}

fn ip(args: &[&str]) -> Result<String, String> {
    let args = args.iter().map(|arg| (*arg).to_string()).collect();
    // xtask:allow-shell-regression: `ip` is the supported interface to Linux policy routing.
    succeeded("ip", &run(CommandSpec::oneshot("ip", args))?)
}

/// Several changes in one `ip` process. It keeps going past a line that
/// fails, such as flushing a table not there yet; callers read back.
fn ip_batch(family: &str, batch: &[String]) -> Result<(), String> {
    let args = [family, "-force", "-batch", "-"].map(String::from).to_vec();
    // xtask:allow-shell-regression: `ip` is the supported interface to Linux policy routing.
    let spec = CommandSpec::oneshot("ip", args)
        .privilege(PrivilegeReq::Root)
        .stdin((batch.join("\n") + "\n").into_bytes());
    let output = run(spec)?;
    if !output.success() {
        tracing::debug!(
            target: "vortix::split_tunnel",
            "ip -batch: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

fn run(mut spec: CommandSpec) -> Result<CommandOutcome, String> {
    spec.env.insert("LC_ALL".into(), "C".into());
    crate::process::run(spec.timeout(COMMAND_TIMEOUT).output_limit(4 * 1024 * 1024))
        .map_err(|error| error.to_string())
}

fn succeeded(program: &str, output: &CommandOutcome) -> Result<String, String> {
    if output.success() {
        Ok(output.stdout_lossy().into_owned())
    } else {
        Err(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WG_QUICK: &str = "0:\tfrom all lookup local\n\
        32764:\tfrom all lookup main suppress_prefixlength 0\n\
        32765:\tnot from all fwmark 0xca6c lookup 51820\n\
        32766:\tfrom all lookup main\n\
        32767:\tfrom all lookup default\n";

    /// Verbatim from `resolvectl dns eno1` values and `nmcli -g`.
    #[test]
    fn dns_servers_come_from_the_network() {
        assert_eq!(
            usable_servers("fe80::1%2 192.168.1.1 1.1.1.1#cloudflare-dns.com 127.0.0.1"),
            ["192.168.1.1", "1.1.1.1", "fe80::1%2"]
        );
        assert_eq!(
            usable_servers("10.0.0.1 | 10.0.0.2\n2001:db8::53\n"),
            ["10.0.0.1", "10.0.0.2", "2001:db8::53"]
        );
        assert!(usable_servers("").is_empty());
        let servers = ["10.0.0.1", "10.0.0.2", "9.9.9.9", "2001:db8::53"].map(String::from);
        let file = resolv_conf(&servers);
        assert_eq!(nameservers(&file), servers[..3]);
        // A server at a private address is the network's, not the VPN's.
        let rules = ruleset(&servers);
        let network = rules
            .find("ip daddr { 10.0.0.1, 10.0.0.2, 9.9.9.9 }")
            .unwrap();
        assert!(network < rules.find("ip daddr { 10.0.0.0/8").unwrap());
        assert!(rules.contains("ip6 daddr { 2001:db8::53 }"));
    }

    #[test]
    fn rules_go_before_every_other_and_then_stay() {
        assert_eq!(
            rule_changes(WG_QUICK, "main").unwrap().unwrap(),
            [
                "rule add pref 30000 fwmark 0x56580001 lookup main",
                "rule add pref 30001 fwmark 0x56580001 unreachable",
            ]
        );
        let settled = format!(
            "{WG_QUICK}30000:\tfrom all fwmark 0x56580001 lookup main\n\
             30001:\tfrom all fwmark 0x56580001 unreachable\n"
        );
        assert_eq!(rule_changes(&settled, "main"), Ok(None));
        // OpenVPN came up: the same place, another table.
        assert_eq!(
            rule_changes(&settled, "1448607745").unwrap().unwrap(),
            [
                "rule del pref 30000 fwmark 0x56580001",
                "rule del pref 30001 fwmark 0x56580001",
                "rule add pref 30000 fwmark 0x56580001 lookup 1448607745",
                "rule add pref 30001 fwmark 0x56580001 unreachable",
            ]
        );
    }

    /// `wg-quick up` after a program was split takes the two priorities before.
    #[test]
    fn a_tunnel_that_connects_later_is_overtaken_again() {
        let overtaken = "0:\tfrom all lookup local\n\
            29998:\tfrom all lookup main suppress_prefixlength 0\n\
            29999:\tnot from all fwmark 0xca6c lookup 51820\n\
            30000:\tfrom all fwmark 0x56580001 lookup main\n\
            30001:\tfrom all fwmark 0x56580001 unreachable\n\
            32766:\tfrom all lookup main\n";
        let batch = rule_changes(overtaken, "main").unwrap().unwrap();
        assert_eq!(
            batch[2..],
            [
                "rule add pref 29996 fwmark 0x56580001 lookup main",
                "rule add pref 29997 fwmark 0x56580001 unreachable",
            ]
        );
        // That tunnel is down again: back to the start, or each connect would
        // end lower than the last.
        let drifted = "0:\tfrom all lookup local\n\
            29996:\tfrom all fwmark 0x56580001 lookup main\n\
            29997:\tfrom all fwmark 0x56580001 unreachable\n\
            32766:\tfrom all lookup main\n";
        let batch = rule_changes(drifted, "main").unwrap().unwrap();
        assert_eq!(
            batch[2],
            "rule add pref 30000 fwmark 0x56580001 lookup main"
        );
        let none_free = "0:\tfrom all lookup local\n1:\tfrom all lookup 99\n";
        assert!(rule_changes(none_free, "main").is_err());
    }

    /// The `def1` halves of `OpenVPN` sit beside the physical default.
    #[test]
    fn tunnel_routes_are_left_out_and_gateways_come_last() {
        let listing = "0.0.0.0/1 via 10.8.0.1 dev tun0 \n\
            default via 192.168.1.1 dev eno1 proto dhcp src 192.168.1.5 metric 100 \n\
            10.8.0.0/24 dev tun0 proto kernel scope link src 10.8.0.2 \n\
            172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown \n\
            192.168.1.0/24 dev eno1 proto kernel scope link src 192.168.1.5 metric 100 \n";
        let (routes, tunneled) = physical_routes(listing, |device| device == "tun0");
        assert!(tunneled);
        assert_eq!(
            routes,
            [
                "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1",
                "192.168.1.0/24 dev eno1 proto kernel scope link src 192.168.1.5 metric 100",
                "default via 192.168.1.1 dev eno1 proto dhcp src 192.168.1.5 metric 100",
            ]
        );
        // `wg-quick` keeps a full tunnel out of the main table; only the
        // tunnel's own address is there.
        let v6 = "default via fe80::1 dev eno1 proto ra metric 100 expires 1790sec pref medium\n\
            fd00:9::2 dev tun0 proto kernel metric 256 pref medium\n";
        let (routes, tunneled) = physical_routes(v6, |device| device == "tun0");
        assert!(!tunneled);
        assert_eq!(
            routes,
            ["default via fe80::1 dev eno1 proto ra metric 100 pref medium"]
        );
    }
}
