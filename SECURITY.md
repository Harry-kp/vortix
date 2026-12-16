# Security Policy

## Supported versions

Only the latest release gets security fixes. Upgrade with the channel you installed from.

## Reporting a vulnerability

Do not open a public issue. Report it privately through
[GitHub's vulnerability reporting](https://github.com/Harry-kp/vortix/security/advisories/new),
with what you found, how to reproduce it and its impact.

- Acknowledgment: within 48 hours
- Initial assessment: within 1 week
- Fix: critical 24–72 hours, high 1–2 weeks, medium and low in the next release

Reporters are credited in the release notes unless they prefer not to be.

## What Vortix does with privilege and data

- **Root.** The dashboard and every command that changes tunnels, routes, DNS or the firewall
  run as root, because the operating system requires it. Commands that only read (`list`,
  `show`, `status`, `info`) do not.
- **Boot unit.** `sudo vortix autoconnect <profile>` installs one root-owned unit
  (`/etc/systemd/system/vortix-autoconnect.service` or
  `/Library/LaunchDaemons/com.vortix.autoconnect.plist`) that runs `vortix up <profile>` as
  root at boot, with the invoking user's identity for their config. `autoconnect off` removes
  it. On macOS its log is `/var/log/vortix-autoconnect.log`. The unit runs the `vortix` binary
  at the path it was set up from, so whoever can replace that binary (for a Homebrew or
  `cargo install` copy, the user who owns it) gets root at the next boot, the same trust as
  running `sudo vortix`, without the prompt.
- **Nothing runs from a profile.** Script directives (`PreUp`/`PostUp`/`PreDown`/`PostDown`,
  OpenVPN `up`, `down`, plugins and similar) are refused at import and again at every connect,
  and so are OpenVPN lines that make it write a file (`status`, `log`, `writepid` and similar) or
  open a `management` interface, since root OpenVPN could overwrite or remove any file through them. [Hooks](docs/configuration.md#hooks)
  run as the invoking user, never root, from an absolute path without a shell.
- **Profiles cannot read root's files.** An OpenVPN profile's credentials file (`auth-user-pass`,
  or the third argument of `http-proxy` or `socks-proxy`) is refused at connect unless the invoking
  user could read it by its owner, group and other permission bits, directories above it
  included; supplementary groups do not count. Root OpenVPN would otherwise send any file, such as
  `/etc/shadow`, to the server the profile names.
- **Your files stay yours.** Everything under `~/.config/vortix` is owned by the invoking user
  and private (`0600` files, `0700` directories), also under `sudo`. Writes are atomic and never
  follow symlinks.
- **Credentials.** Saved OpenVPN credentials live in `~/.config/vortix/auth/`, one owner-only
  file per profile. Keys and passwords are masked in `show`, never passed on a command line, and
  kept out of logs and JSON output. A profile URL's user name, password and query reach `curl`
  on its standard input and are left out of the log.
- **NetBird.** A `.netbird` profile's setup key is a credential like a WireGuard private key:
  the file is owner-only, only `show --raw` prints it, and it reaches `netbird` through a
  root-only file that is deleted after each connect. Each network's identity lives in `/var/lib/vortix/netbird/` (root
  only), and the `netbird` daemon Vortix starts for it runs as root, as NetBird's own service does,
  under group 51820 with no other groups. The kill switch lets that group, and on Linux NetBird's
  packet mark `0x1BD00`, reach any address, so under `vpn-only` anything running as group 51820
  or marking its packets so (which needs root) is let out too. The sign-in link a NetBird server
  sends (only an `https://` link) is opened in your browser as you, never as root, and kept out
  of the log. A click on an `https://` link shown in the dashboard opens it the same way, as
  you and without a shell; with no desktop (over SSH, or Linux with no display) it is copied
  instead.
- **Programs outside the VPN (Linux).** `vortix split-tunnel` moves a program into a root-owned
  cgroup whose traffic is marked `0x56580001`, and the kill switch always lets that mark out, also
  under `vpn-only` and when no program uses it. Joining the cgroup or setting the mark needs root
  (`CAP_NET_ADMIN` or `CAP_NET_RAW`). Run as you, `split-tunnel` calls `sudo` for itself,
  then gives up root before it starts the program, which never runs as root unless you are logged
  in as root. The program gets the environment of the Vortix you ran, read from `/proc` only if
  that process is yours. It sees its own `resolv.conf` in a private mount namespace, and its DNS
  lookups leave unencrypted outside the VPN.
- **eBPF on Linux.** While a tunnel is up, the dashboard loads a small eBPF program into the
  kernel that reports each TCP connection as it starts and each new UDP destination (which program,
  and the addresses), for the Apps view. For UDP it attaches to the root cgroup's connect and send
  hooks, next to any other program there, and always lets the call through. It also counts, per
  program, the packets the firewall drops from sockets it saw open, only while the kill switch
  blocks, to show what it stopped. It only reads, never
  changes or blocks traffic, keeps nothing on disk, and is unloaded when the last tunnel goes down or Vortix exits. Its source is `crates/vortix-probe`; CI rebuilds it and checks
  that the copy Vortix embeds matches.
- **Network calls.** Vortix has no server and sends no analytics. It looks up your public
  address and its location with third-party services (by default ipinfo.io, ipwho.is,
  api.ipify.org, icanhazip.com, ifconfig.me and ident.me; see
  [`config.toml`](docs/configuration.md#configtoml)) and pings the latency targets.

## Trust assumptions

- **`vpn-only` and `block-on-drop` allow the servers of tunnels that are connecting.** While a
  profile connects, every server address it names is reachable, so a profile with many
  attacker-chosen `remote` lines opens traffic to those addresses for that time. Import profiles
  only from providers you trust.
- **`block-on-drop` does not block for a mesh network that asks for a new sign-in.** When a
  NetBird session ends, traffic flows normally, so the sign-in page stays reachable, until the
  network signs in again or is disconnected, including after its reconnects give up. `vpn-only`
  blocks as usual.
- **The kill switch starts with Vortix, not with the OS.** A reboot clears its rules, so until
  Vortix next runs as root nothing is blocked, even in `vpn-only`
  ([Kill switch](docs/usage.md#kill-switch)). `vortix autoconnect` narrows that gap.
- **A second WireGuard tunnel without `FwMark`** can have its own encrypted traffic to its
  server routed through the primary tunnel, so the primary's operator sees that you connect to
  the second server. Vortix warns about this (see
  [the Role line](docs/usage.md#connection-details-the-role-line)).
- **No outside review.** The kill switch and privilege boundaries have not been audited by a
  third party.
