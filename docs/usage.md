# Using Vortix

One engine drives the tunnels, routes, DNS and firewall; the dashboard (`sudo vortix`) and the
CLI (`vortix <command>`) are two ways to talk to it.

Every command takes `-j`/`--json` (see [JSON and exit codes](#json-and-exit-codes)),
`-q`/`--quiet` (errors only; the exit code says the rest), `-v`/`--verbose` (debug details) and
`-C`/`--config-dir <DIR>` (see [configuration](configuration.md#config-directory)).

## Root and the one-instance rule

Tunnel, route, DNS and firewall changes need root, so the dashboard and every command that
changes them need `sudo`; `import`, `rename` and `delete` only change your profiles and do not, except deleting a NetBird
network once `/var/lib/vortix` exists, which also removes its device identity. `list`, `show`, `status`, `info`, and `killswitch` and `autoconnect` without an argument,
work unprivileged; `status` without root says the state is unknown when it cannot see
WireGuard, rather than reporting Disconnected.

Only one Vortix process may change state at a time. While the dashboard is open, `up`, `down`,
`reconnect`, `killswitch <mode>`, `release-killswitch`, `import`, `delete` and `rename` exit
with code 4 and "Another Vortix process is managing VPN state". Quit the dashboard (`q`) first.

## Dashboard keys

`?` opens the in-app help, which is always current. The keys:

| Key | Action |
|---|---|
| `1`–`9` | Connect profile N from the list; on a connected profile, disconnect it |
| `c` / `Enter` | Connect or disconnect the focused profile; on a connect in progress, cancel it |
| `d` | In Profiles: disconnect the focused tunnel, or cancel it if it is still connecting. Elsewhere: disconnect the primary tunnel |
| `D` | Sidebar focused: disconnect every tunnel (asks `y`/`n` when two or more are up). Elsewhere: disconnect the primary tunnel |
| `r` | Sidebar focused: reconnect the focused profile, or connect it if it is down. Elsewhere: reconnect |
| `y` | Copy your current public IPv4 (the VPN's exit address while one is up) through the terminal (works over SSH) |
| Mouse drag | Select any text on screen; releasing the button copies it through the terminal (works over SSH; needs a terminal with OSC 52 clipboard support, such as Ghostty, iTerm2, kitty or WezTerm) |
| Click a link | Links are underlined; a click opens one in your browser (as you, never as root), or copies it where no browser opens, such as over SSH |
| `i` | Add a VPN: a file, folder, link, or `netbird` ([NetBird networks](#netbird-networks)) |
| `K` | Cycle the kill-switch mode |
| `j` `k` / `↓` `↑`, `g` `G`, `PgUp` `PgDn` | Move through the list |
| `Tab` / `Shift-Tab`, `l` / `h`, `F1`–`F5` | Move between panels (Profiles, Details, Chart, Security, Logs) |
| `z` | Zoom the focused panel |
| `f` | Flip Details to the focused tunnel's routes and peers, Security to why its verdict says that, or Throughput to the apps using each tunnel ([Flip side](#flip-side)); in the Logs panel, cycle the source |
| `x` / `b` | Action menu / bulk actions |
| `R` / `v` / `Del` | Rename / view config (keys, passwords and inline OpenVPN secrets masked; a NetBird profile adds its client's settings from the server) / delete the focused profile |
| `a` / `A` | Save / clear OpenVPN credentials |
| `s` / `/` / `p` | Sort / search / switch theme |
| `q` | Quit |

## Panels

### Connection Details: the Role line

| Role | Meaning |
|---|---|
| `Primary (0.0.0.0/0)`, `Primary (multi)` | Owns the default route: all traffic without a more specific route goes through it |
| `Split tunnel (10.200.0.0/24)`, `Split tunnel (multi)` | Carries only its own routes; everything else leaves as before |
| `Split tunnel (…, yielded)` | A full tunnel whose default route a newer full tunnel took, seen briefly during a switch |
| `Reconnecting via Primary` / `via Split tunnel` | Dropped unexpectedly; waiting for the next reconnect attempt |
| `Stopped via Primary` / `via Split tunnel` | Dropped and no longer retrying (attempts ran out, or auto-reconnect is off). The headline and header read `Stopped — press r`, the sidebar shows `■`; `r` reconnects |

`multi` means more than one route. The newest full tunnel is the primary.

A WireGuard tunnel that is not the primary, while another tunnel is, shows
`⚠ Fwmark hijack risk: add 'FwMark = 51820' to your WG config` until its profile has a `FwMark`
line (other than `off`). Without one, the tunnel's own encrypted traffic to its server can be
routed through the primary tunnel. Vortix reads the imported copy when the tunnel connects, so
re-import the profile and reconnect after editing it.

### Security Guard

Checks whether traffic is actually protected instead of trusting that a tunnel is up. The first
line is the verdict:

| Verdict | Meaning |
|---|---|
| `PROTECTED` | A full tunnel is up, your real address is hidden, DNS goes through the tunnel, the kill switch is on and working, the cipher is not broken, and no app's connections go around the tunnel |
| `PARTIAL` | A tunnel is up but one of those checks fails, or only split tunnels are up |
| `BLOCKED` | No tunnel is up and the kill switch blocks internet traffic, so sites see nothing |
| `OTHER VPN` | No Vortix tunnel is up, but a VPN started outside Vortix carries your traffic; the Exit rows show its exit address |
| `⚠ EXPOSED` | No tunnel is up: sites see your real address |

Each row ends in a mark: `✓` fine, `⚠` needs attention, `✗` a problem, `─` not applicable, not
measured yet, or not found (`unavailable`, `Unknown`).

| Row | Shows |
|---|---|
| Real IP / Real IPv4 / IPv6 | Your address without the VPN; `last known` when carried over from an earlier session |
| Exit IP / Exit IPv4 / IPv6 | The address sites see now. `real IPv4 exposed` (or `v6 exposed — matches real IPv6`) when it equals your real one; `split-route — no exit` when only split tunnels are up |
| Location | Where the exit address geolocates |
| DNS | The resolver in use. `Unverified`: the tunnel's resolvers could not be applied. `Not provided`: the profile sets none, so queries use your normal resolver |
| Killswitch | The mode, or `VPN dropped` (blocking after a drop or during a reconnect; press `r` to reconnect), `Degraded` (the firewall rules could not be verified) or `off — not protecting` |
| Encryption | The cipher and its grade: `modern AEAD`, `strong`, `deprecated` or `INSECURE` |
| Apps | While a tunnel is up: how many apps use it (`12 in VPN`), or how many the kill switch stops (`2 blocked`). `dropbox leaks` (or `3 apps leak`) when an app sends outside the tunnel it is meant for; flip Throughput (`f`) to see them. Checked every 3 seconds, as `vortix audit` does |

In a narrow panel (an 80-column terminal) the rows use short labels, so an address fits:
`Real`, `Exit` (`Real6`, `Exit6` for IPv6), `Loc`, `DNS`, `KS` and `Enc`. When rows still do
not fit, the explanations under alarm rows go last, after the other optional rows, and each one
goes whole; the mark stays.

The footer gives the age of the readings (`Updated 12s ago`); a reading too old to trust shows
`unavailable`. Addresses come from public IP lookup services (see [SECURITY.md](../SECURITY.md)).

### Flip side

`f` turns Details over to show where the focused profile's traffic goes, Security over to
show why its verdict says what it does, and Throughput over to the apps using each tunnel.
Details has `[f] routes & peers` in its bottom border once the focused profile is connected;
Security has `[f] why` when the verdict is not `PROTECTED`; Throughput has `[f] apps`
while a tunnel is up.

- **Routes & peers** (Details): the focused profile's tunnel, the same layout for every VPN,
  peers first. Peers: a mesh network's peers, connected first, then idle (online, connected to when
  traffic needs it), then offline, else the server it talks to and
  the last handshake. Routes, with their count: what it routes (WireGuard's allowed IPs,
  OpenVPN's pushed routes), or a mesh network's routed networks, in use or not and which is the
  exit node. In the panel each line keeps one status (exit, relayed, idle, offline or latency); zoomed
  (`z`), every column shows: whole names, ranges, addresses. A list longer than the panel
  scrolls with `j`/`k`, with the same scrollbar as the Logs panel.
- **Evidence** (Security): each reading behind the verdict with its age: exit and real
  addresses, the resolvers the tunnel asked for against the ones in use, the kill switch
  with what it does, the cipher, and the apps. The failing checks come first; when they do not all fit, the last line says
  `… z shows all`. A leaking app is named here, with what to do: set the kill
  switch to `VPN-only` to block it. On Linux, while the kill switch blocks, it also says how many
  packets the firewall dropped and from which apps (`It stopped 40 packets from 2 apps: dropbox 37, curl 3.`);
  another firewall's drops in that time count too; connections opened before the tunnel came
  up, the first seconds of a block (until the next app check), and a program's second and later
  new UDP sockets within one second do not.
- **Apps** (Throughput): one line per app and interface with its status (the same as
  [`vortix audit`](#diagnostics): `LEAK`, `blocked`, `vpn`, `vpn itself`, `incoming`, `split`, `direct`)
  and how many connections it has, leaks first (on Linux a `blocked` line also says how many packets
  the kill switch stopped: `blocked  37 stopped`); connections within this machine, and closed ones
  no app owns any more, are left out; a connection too short for a check stays listed for a minute. Each app that starts leaking is logged once in the Event Log. Checked every 3 seconds while a tunnel is
  up. Vortix's own lookups are left out. On Linux, when the kernel allows it (5.8 or newer, eBPF not locked
  down), connections are also caught as they start (an eBPF probe): TCP when it connects,
  UDP (DNS, QUIC, calls) when it first sends to an address, so short ones are listed too, and a DNS
  lookup around the VPN shows under the app that made it. On macOS a connection shorter than 3
  seconds can be missed. Containers and VMs have their own network: their open connections are
  not listed, and on Linux their short ones are judged by this machine's routes. Scrolls with `j`/`k`.

### Logs

`f` cycles the level filter (Live, Err, Warn+, Info+), then the own log of each active tunnel
that writes one (OpenVPN, and NetBird's daemon; WireGuard has none), titled
`<profile> · OpenVPN log · LIVE` or `<profile> · NetBird log · LIVE`; with none active, the last
session of the last one, `… · last session, ended HH:MM:SS`. `L` clears the view.

## Profiles

```bash
vortix import ./work.conf          # WireGuard .conf, OpenVPN .ovpn or .conf, NetBird .netbird
vortix import ./profiles/          # every supported file in a directory
vortix import https://example.com/work.ovpn
vortix import netbird https://nb.example.com   # a NetBird network (see NetBird networks)
vortix list                        # --sort name|protocol|last-used, --reverse, --protocol wireguard|openvpn|netbird, --names-only
vortix show work                   # name, protocol, location and file; --raw prints the file, secrets included
vortix rename work work-eu
vortix delete work-eu --yes
```

`delete` asks `[y/N]` without `--yes`; answering no exits with code 1. Under `--json` or `-q` it
never prompts, so it refuses without `--yes` (error code `usage`, exit code 2).

Import copies the profile into the config directory; later edits to the source file do not
apply until you import it again. A profile is named after its file; a name may not start with
`.`, start or end with a space, or contain `/`, `\`, `..` or a control character such as a line
break. A WireGuard profile name becomes the interface name, so it must be 1–15 characters of
letters, numbers, `_`, `.` or `-`. A name already taken gets `_1`, `_2`, … (a long WireGuard
name is shortened to fit), and `vortix import <file>` says so. WireGuard profiles may hold up to 1024 routes; OpenVPN up to 256, counting routes the server pushes. Profiles that run
commands (`PreUp`/`PostUp`/`PreDown`/`PostDown`, OpenVPN `up`/`down` and similar) are refused;
use [hooks](configuration.md#hooks) instead. An OpenVPN profile's `route-nopull` and
`pull-filter` decide which pushed routes and DNS Vortix applies, as they do for `openvpn`.

### NetBird networks

NetBird's `netbird` command must be installed (`brew install netbirdio/tap/netbird` on macOS;
on Linux, NetBird's installer). Add a network from Add a VPN (`i`, or `vortix import`):

| Type | Network |
|---|---|
| `netbird` | The server the NetBird app on this computer uses, if it is set up here; otherwise NetBird's cloud |
| `netbird https://server.url` | That server: a company's own NetBird (a port may follow, e.g. `:33073`; a bare name such as `netbird nb.example.com` means `https://`) |
| a `.netbird` file | The server and setup key in it (below) |

The profile is named after its server (`netbird` for NetBird's cloud); `R` renames it. Without
a setup key, connecting shows a sign-in box: Vortix opens the link in your browser, as you and
never as root, and connects once you sign in, within 5 minutes. The box always shows the link
too, to open on any device (for example over SSH, or when no browser opened), or only on this
computer when the link returns to `localhost`; `c` copies the whole link (a long one shows
shortened). `vortix up` prints the same.
A network you signed in to needs a new sign-in when its session ends, which NetBird's dashboard
sets (24 hours by default). Vortix notices within seconds and, with auto-reconnect on,
reconnects to show the sign-in box again (otherwise `r` does); `block-on-drop` does not block
traffic for it, so the sign-in page stays reachable.

A `.netbird` file can carry a setup key from the NetBird dashboard, so no sign-in is needed;
NetBird meant these for servers, not people's own computers:

```toml
server_url = "https://api.netbird.io"   # its management server, or your own
auth_key = "…"                         # optional: a setup key
```

Only one NetBird runs at a time. If the NetBird app's service is running, the dashboard offers
to turn it off (the CLI prints the two commands: `sudo netbird service stop && sudo netbird
service uninstall`); `sudo netbird service install && sudo netbird service start` brings it
back. To keep the app's device and login instead of signing in again, add the app's folder:
`sudo vortix import /var/lib/netbird`. Quit and remove the NetBird desktop app too; on macOS
install the `netbird` command first, because the app carries it (`/usr/local/bin/netbird` points
into `NetBird.app`). The app's own files are never changed.

After that, `up`, `down`, `status`, the dashboard keys and hooks (`VORTIX_PROTOCOL=netbird`)
work as for any profile. Vortix runs NetBird's own client with this network's identity in
`/var/lib/vortix/netbird/`, separate from the app's, and deleting the profile (with `sudo`) removes it.
NetBird is a private network: with it alone the header reads `● MESH <name> 3/7` (peers up
or idle, of all), and your public address stays your own. When the network uses an exit node (a peer that
carries all internet traffic, chosen in NetBird's dashboard), Vortix shows NetBird as carrying
your internet: the header reads `● CONNECTED (<name>/NB)` with the exit's address, and the
Security Guard checks that exit. NetBird keeps routing it; a full WireGuard or OpenVPN tunnel
connected on top takes the internet over on Linux (on macOS this is not yet verified), and the
Security Guard shows the exit actually in use.
NetBird sets up its own routes and DNS on `wt0` (macOS: `utun100`). One NetBird network can be
up at a time. Connection Details shows how many peers are up (connected or idle); its back (focus Details with `F2`, press
`f`) lists the networks it routes to (in use or not, and which is an exit node), then the peers. When NetBird is the tunnel
`status --json` describes in `network` (the primary, else the first), it adds them under
`network.networks` (`name`, `range`, `selected`) and `network.peers` (`name`, `address`,
`connected`, `idle`, `relayed`, `latency_ms`). Choosing networks and the exit node stays in NetBird's
dashboard or `netbird networks select`.

## Connecting

```bash
sudo vortix up work                # no profile: the last-used one
sudo vortix up work --timeout 60
sudo vortix down work              # no profile, or --all: every tunnel
sudo vortix reconnect work         # no profile: every tunnel; nothing up: the last-used one
```

`up` waits 22 s for WireGuard, 37 s for OpenVPN and 47 s for NetBird, and in a terminal keeps
waiting while a NetBird sign-in is open. `--timeout <seconds>` (1–86400) sets both the
wait and the time the connect may take. A connect or reconnect that runs out of time is rolled
back: nothing is left running, and Ctrl-C (or `kill`) during the connect does the same. A
dashboard that gets `kill` or loses its terminal (a dropped SSH session) quits as with `q`.
`down` on a tunnel Vortix did not start exits 4 and leaves it alone.

OpenVPN profiles that need a username and password connect from the CLI only with saved
credentials: save them once in the dashboard (`a`). A one-time code (static challenge) is
asked for on the terminal.

### Several tunnels at once

- The newest full tunnel owns the default route and DNS; split tunnels carry only their routes.
  A full tunnel routes all traffic: `0.0.0.0/0`, or pieces that add up to it such as
  `0.0.0.0/1, 128.0.0.0/1` (likewise for IPv6).
- Connecting a tunnel that conflicts with a running one (both want all traffic, or both want
  the same networks) asks in the dashboard: `[Y] Switch` stops the old one, `[Esc] Cancel`
  keeps it. The CLI refuses with exit 4; `up --yes` switches.
- A conflict can also appear after connecting, when an OpenVPN server pushes a full route the
  profile did not declare. The dashboard asks then; Cancel disconnects the new tunnel.
- A switch between full tunnels brings the new one up before stopping the old one; tunnels that
  share split routes stop the old one first.
- Disconnecting one tunnel leaves the others alone.

### Programs outside the VPN

On Linux, `vortix split-tunnel` keeps single programs out of every tunnel while everything else
stays in:

```bash
vortix split-tunnel firefox              # run it outside the VPN
vortix split-tunnel -d steam             # --detach: start it and return to the shell
vortix split-tunnel curl -4 ifconfig.me  # everything after the program goes to the program
vortix split-tunnel --dns cloudflare firefox   # pick the DNS server (default: your network's)
sudo vortix split-tunnel --pid 1234      # move a running program out
vortix split-tunnel                      # list what runs outside
sudo vortix split-tunnel --off           # return them all and remove the rules
```

Run it without `sudo`: Vortix asks for your password, sets things up as root and then starts the
program as you, with your environment, folder, terminal and exit code. If the setup fails, the
program does not start. With `sudo`, the program still runs as you, but without the
environment `sudo` drops.

- It covers the program and everything it starts, over IPv4 and IPv6, before and after a tunnel
  connects, switches or reconnects, until it exits. It also accepts connections from outside.
- The kill switch lets it out in every mode, with or without a tunnel.
- With no physical network, or no IPv6 outside the VPN, its traffic is refused, never sent
  through the VPN.
- **A program that is already open** often hands a second launch to its running copy, as browsers
  do, and that copy stays in the VPN. Close it first, or use `--pid`, which moves only
  connections opened from then on. The same goes for programs a system service starts for it.
- **DNS lookups go outside too**, also while the kill switch blocks, to the servers your router or
  provider gave this computer. `--dns` picks others: `cloudflare`, IP addresses separated by
  commas, or `network` for the default. The choice covers every program outside the VPN, running
  ones too, until you change it or use `--off`. Vortix does this by giving the program its own
  `/etc/resolv.conf` and hiding `systemd-resolved` from it. These lookups are not encrypted, and
  whoever runs the network and the DNS server sees them. If Vortix finds no server for your
  network, it uses Cloudflare.
- **Lookups that still go through the VPN:** those of a program moved with `--pid`, and of one that
  asks `systemd-resolved` over D-Bus. Where `/etc/resolv.conf` is a plain file (no
  `systemd-resolved`), a running program also returns to the VPN's DNS when the system replaces
  that file, for example on a network change; restart the program.
- After another network gives this computer new DNS servers, Vortix picks them up the next time it
  starts a split program or changes a tunnel.
- After `--off`, connections the programs had open stop working; they reconnect through the VPN.
- With an OpenVPN tunnel, or a WireGuard tunnel that routes only some networks, changing networks
  can leave split programs offline until Vortix next runs: start any program with
  `vortix split-tunnel`, or reconnect. An open dashboard repairs it for a full tunnel.

It needs cgroup v2 and `nft`. `vortix audit` and the dashboard's app list show these programs as
`split`.

### Connecting at boot

```bash
vortix autoconnect                 # show the profile connected at boot, or off
sudo vortix autoconnect work       # connect 'work' at every boot
sudo vortix autoconnect off        # stop
```

This installs a boot unit that runs `vortix up work` at every boot and retries a failed
attempt every 30 s:

- **Linux:** the systemd unit `vortix-autoconnect.service` starts once the network is online
  and gives up after 10 failed attempts in 10 minutes (`journalctl -u vortix-autoconnect` for
  its log). It needs systemd.
- **macOS:** the launchd daemon `/Library/LaunchDaemons/com.vortix.autoconnect.plist` starts at
  boot and retries until it connects, which also covers a network that comes up late. It logs
  to `/var/log/vortix-autoconnect.log`.

It takes effect from the next boot and applies the saved
kill switch mode like any connect. Renaming or deleting the profile makes the boot attempt
fail, so run `sudo vortix autoconnect <new-name>` after a rename. Run
`sudo vortix autoconnect off` before uninstalling Vortix.

## Status

```bash
vortix status                      # --brief, --watch, --interval <secs> (default 2, 1 to 86400)
```

`--watch` redraws one line in a terminal and prints a line per update into a pipe or file.

## Kill switch

| Mode | Behaviour |
|---|---|
| `off` | No firewall rules |
| `block-on-drop` | Blocks traffic when a tunnel drops unexpectedly or is reconnected (`r`, `vortix reconnect`), until it is back (not when a network only asks for a new sign-in) |
| `vpn-only` | Blocks all traffic except through a tunnel, with or without one connected |

```bash
vortix killswitch                  # show the mode
sudo vortix killswitch vpn-only    # or off, block-on-drop
sudo vortix release-killswitch     # emergency: remove Vortix's rules and set the mode to off
```

The mode is saved and re-applied whenever Vortix next runs as root. A `block-on-drop` block
after a drop (not one only for a reconnect) still holds after Vortix quits and when it runs again, even after a reboot, until a tunnel connects, `vortix down`
or a change of mode. A reboot clears the rules,
so between boot and that first run nothing is blocked; [connecting at boot](#connecting-at-boot)
shortens that gap to the time the network takes to come up. macOS uses a `pf` anchor of its own
and holds its own `pf` enable reference, so another app releasing its reference does not turn
`pf` off; Linux uses an `nftables` table. While the rules block, Vortix reads them back every
10 seconds and puts them back if other software removed or changed them, with one warning in
the Event Log.

While the rules block, the local network stays reachable only at private addresses (`10/8`,
`172.16/12`, `192.168/16`, except those a split tunnel routes), DHCP only as broadcast, and
DHCPv6 only to the all-DHCP-servers address (`ff02::1:2`), answered from link-local. On a
network with public or CGNAT (`100.64/10`) addresses, such as some campus or carrier networks,
the computer cannot renew its DHCP lease directly with the server; it renews by broadcast late
in the lease instead.

A NetBird network reaches its peers and relays at addresses nobody knows in advance, so the
blocking modes let NetBird's own daemon out to any address, while it connects and while it is
up: Vortix runs it under group 51820, and on Linux NetBird also marks its traffic (`0x1BD00`),
which covers its kernel WireGuard. [Programs you put outside the VPN](#programs-outside-the-vpn)
are let out too. Every other process stays blocked.

## Diagnostics

```bash
vortix info                        # config directory, files and counts
vortix report                      # a bug-report block with versions and system details
vortix audit                       # which process sockets use which interface (--pid, --vpn-only)
vortix completions zsh             # bash, zsh, fish, elvish, powershell
vortix update                      # runs `cargo install vortix --force`
```

`vortix audit` lists every open connection with the interface it sends from (the device it is
bound to; on macOS the one that owns its local address, so a connection opened before the VPN came
up stays on Wi-Fi; otherwise where its route goes) and a STATUS (JSON `status`):

| STATUS | JSON | Meaning |
|---|---|---|
| `vpn` | `in_tunnel` | Uses a Vortix tunnel. |
| `LEAK` | `leak` | Meant for a tunnel (its route goes into one, or a full tunnel is up and it goes to the internet) but sends from another interface: an app bound to Wi-Fi, on macOS a connection opened before the VPN came up (reconnecting it fixes that), or IPv6 beside an IPv4-only tunnel. |
| `blocked` | `blocked` | Would leak, and the kill switch drops it. |
| `incoming` | `incoming` | Accepted from outside, such as an SSH session into this machine. |
| `vpn itself` | `vpn_process` | A tunnel's own process reaching its server. |
| `split` | `split_tunnel` | Kept [outside the VPN](#programs-outside-the-vpn) on purpose with `vortix split-tunnel`. |
| `direct` | `direct` | Not meant for a tunnel: this machine, the local network, or outside a split tunnel. |

Without root the tunnels cannot be seen, so STATUS is empty and JSON `tunnels_visible` is
`false`. `--vpn-only` keeps the `vpn` rows. Container and VM traffic has its own network
namespace and is not listed; a connection that opens and closes between two runs is not seen.

`vortix completions <shell>` prints the script to stdout. Save it where your shell looks for
completions, then start a new shell:

```bash
# bash
mkdir -p ~/.local/share/bash-completion/completions
vortix completions bash > ~/.local/share/bash-completion/completions/vortix
# zsh: any directory on your fpath; add `fpath=(~/.zfunc $fpath)` before `compinit` in ~/.zshrc
mkdir -p ~/.zfunc && vortix completions zsh > ~/.zfunc/_vortix
# fish
mkdir -p ~/.config/fish/completions
vortix completions fish > ~/.config/fish/completions/vortix.fish
```

No install channel installs completions yet, so run these after installing, and again after an
upgrade that adds commands or flags.

`update` works only for a copy Cargo installed (`cargo install`). For any other install,
including the shell installer, it exits 1 and names the right way, such as running the installer
again, `brew upgrade vortix`, `npm install -g @harry-kp/vortix@latest` or the latest release's
download page.

## JSON and exit codes

`--json` gives a versioned envelope: `schema_version`, `ok`, `command`, then `data` on success
(plus `next_actions` when there are any) or `error: {code, message, hint}` on failure.
`status --watch --json` prints one object per line. `report` and `completions` always print
plain text. Under `--json`, a mistyped command line gives error code `usage`.
`list --json` and `show --json` give each profile's `profile_id`, which a rename keeps.

In `status --json`, `data.connections` lists every tunnel, `data.primary` names the one the kernel
sends internet traffic through (a full tunnel, or a NetBird network using an exit node; `null`
without one), and `data.connection` is the primary (or, without one, the first tunnel) while it
is connected, otherwise `null`.

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | General error |
| 2 | Needs root, a mistyped command line, or `delete` under `--json`/`-q` without `--yes` |
| 3 | Profile not found |
| 4 | State conflict (a conflicting tunnel, another Vortix running, a tunnel Vortix did not start, a second NetBird network or the NetBird app's own service, a profile name already taken, or renaming or deleting a connected profile) |
| 5 | Missing dependency (WireGuard tools, `openvpn`, `netbird`, or on Linux `resolvconf`/`systemd-resolved`) |
| 6 | Timeout |
| 141 | The output pipe closed early (`vortix report \| head`); nothing more is printed |

See [Configuration](configuration.md) for files and settings, and
[Troubleshooting](troubleshooting.md) when something fails.
