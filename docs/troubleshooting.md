# Troubleshooting Vortix

`vortix report` prints a block with versions, your system and Vortix's configuration; attach it
to any issue after removing endpoint addresses you consider private.

## Starting Vortix

**`sudo: vortix: command not found`.** `cargo install`, `cargo binstall` and the shell installer put Vortix in
`~/.cargo/bin`, which `sudo` usually does not search. Link it once:

```bash
sudo ln -s ~/.cargo/bin/vortix /usr/local/bin/vortix
```

**The dashboard exits without root.** It changes routes, DNS and the firewall, so it needs
`sudo vortix`. Read-only commands (`list`, `show`, `status`, `info`) work without it.

**"Another Vortix process is managing VPN state" (exit 4).** Only one Vortix may change state
at a time; the dashboard holds that role while it is open. Quit it (`q`) or wait for the other
command to finish.

**"Vortix found a profile metadata file it has no record of".** Vortix keeps a list of the
profiles it manages and refuses to act while `profiles/` holds a file it did not create. Move
the named file out of `~/.config/vortix/profiles/` and import it with `vortix import`; never
copy files into that directory by hand.

**"config directory … is not a directory".** `-C`/`--config-dir` or `VORTIX_CONFIG_DIR` names a
file. Point it at a directory, or at a path that does not exist yet for Vortix to create.

**"warning: no session journal this run: …/sessions: …".** Vortix could not create its
journal directory (for example, `sessions` is a file); everything else works. Remove or rename
what is at that path.

**Files in `~/.config/vortix` owned by root, or "must be a file owned by you that no other user
can open".** Every file there must be yours and private. Give them back:

```bash
sudo chown -R "$(id -un):$(id -gn)" ~/.config/vortix && chmod -R go-rwx ~/.config/vortix
```

## Connecting

**`up` times out.** The connect is rolled back and nothing is left running. A slow server or a
large profile may need longer: `sudo vortix up <profile> --timeout 60`.

**`up` or `reconnect` fails with "network settings not applied".** The tunnel came up, but
Vortix could not set its routes, DNS or firewall, so the connect is rolled back and nothing is
left running. The rest of the message names what failed.

**"Network settings not applied: … could not be removed".** A route Vortix no longer needs
would not go away. Vortix keeps trying to remove it, and the notice clears once it is gone.

**"This profile needs saved credentials".** The CLI cannot type an OpenVPN username and
password. Save them once in the dashboard (`a` on the profile).

**"Not started by Vortix, left running"** or **"… is up but Vortix did not start it"**. `down`
found, or a connect would stack on, a tunnel Vortix did not start: another VPN tool's, or one an
earlier Vortix version or a crashed Vortix left behind. A full tunnel like that also blocks
connecting another full tunnel (exit 4). Stop it with the tool that started it, or restart the
computer once (see [Upgrading](MIGRATION.md) for a leftover from Vortix 0.4.3).

A WireGuard tunnel left half-connected by a Vortix that was killed mid-connect is not one of
these: the next Vortix to start removes it, and the profile connects.

**A split tunnel connects but the public IP does not change.** Expected: it carries only its
own routes. Security Guard shows `split-route — no exit`. Check a routed address instead:

```bash
route -n get 10.250.0.1        # macOS
ip route get 10.250.0.1        # Linux
```

**"Unsupported file type" or "The file is not text".** Import takes `.conf`, `.ovpn` and
`.netbird` text files. A provider's `.zip` of profiles: unzip it and import the folder.

**A profile name is refused.** WireGuard names become interface names: 1–15 characters of
letters, numbers, `_`, `.` or `-`. Rename the file (`work.conf`) and import it again.

**A profile with scripts is refused.** `PreUp`/`PostUp`/`PreDown`/`PostDown` and OpenVPN
`up`/`down`-style directives never run; move the commands to
[hooks](configuration.md#hooks).

**"This profile tells OpenVPN to write a file".** The `.ovpn` has a `status`, `log`,
`log-append`, `writepid`, `replay-persist`, `ifconfig-pool-persist`, `genkey` or
`tls-export-cert` line. OpenVPN runs as root, so that line could overwrite any file, such as
`/etc/passwd`. Vortix keeps OpenVPN's log itself (`f` in the Logs panel): delete the line the
message quotes and import the file again. A connect refuses it too, when the line was added to
an imported profile; deleting the line is then enough.

**"This profile opens an OpenVPN control interface".** The `.ovpn` has a `management` line.
OpenVPN removes whatever is at that socket's path as root, and the interface steers the tunnel;
Vortix drives OpenVPN itself. Delete the line and import the file again.

## WireGuard

**No handshake.** The server never answered. Check the endpoint address and port, both keys
and any preshared key, and that UDP to the server is not blocked. `sudo wg show` shows what the
kernel sees.

**"Fwmark hijack risk".** See [the Role line](usage.md#connection-details-the-role-line).

**Linux desktop: "Activation of network connection failed".** Harmless. NetworkManager adopts
any interface it did not create and reports its removal as a failed activation; plain
`wg-quick up`/`down` does the same. To stop it, tell NetworkManager to leave WireGuard
interfaces alone (this also covers ones Vortix does not manage):

```ini
# /etc/NetworkManager/conf.d/99-wireguard-unmanaged.conf
[keyfile]
unmanaged-devices=interface-name:wg*
```

```bash
sudo systemctl reload NetworkManager
```

## OpenVPN

Each profile's daemon log is `~/.config/vortix/run/<profile-id>.log`, also shown in the
dashboard's Logs panel (`f` until the title names the profile).

- `the server rejected the credentials`: the server refused the credentials or the one-time
  code; its reason follows when it gives one. A saved password that is rejected is removed. If
  the notice says it could not be removed, clear it with `A` in the dashboard; until then every
  connect tries it again. Any other failure keeps the saved password.
- `remembered credentials must be non-empty, without tabs, line breaks or other control
  characters`: OpenVPN cannot be handed such a username or password, so it is not saved.
- `the OpenVPN server refused the connection for now`: the server sent a temporary refusal
  (`AUTH_FAILED,TEMP`), often while busy. Connect again later; a saved password is kept.
- `OpenVPN requested an unsupported interactive challenge`: the server asks for a dynamic
  (CRV1) or push challenge, or the profile's key needs a passphrase. Vortix answers only a
  `static-challenge` one-time code; a saved password is kept.
- ``This profile's `auth-user-pass` line reads credentials from …, which only root can read``
  (or `http-proxy`, `socks-proxy`): point the line at a file you own and can read, then import the
  profile again. A file you can read only through a supplementary group is refused too. See
  [SECURITY.md](../SECURITY.md).
- TLS timeout: the server is unreachable, or the certificates or protocol do not match.
- Connected but no traffic: the server's pushed routes, forwarding or NAT.
- ``… is not supported: …`` at import, quoting a `route`, `route-ipv6`, `route-gateway`,
  `route-ipv6-gateway`, `route-metric`, `redirect-gateway`, `redirect-gateway-ipv6` or
  `redirect-private` line: Vortix sends routes only through the VPN and cannot apply that line.
  Change or remove it as the message says, then import the profile again.
- ``the server pushed `…`, which Vortix cannot apply``: the server sends a route through the
  local network, a `redirect-gateway` Vortix cannot apply, or a gateway or metric Vortix cannot
  read. Add
  `pull-filter ignore "<that directive>"` to the profile, or change it on the server.
- ``OpenVPN `pull-filter` must be …`` at import: write `pull-filter accept|ignore|reject "text"`, with
  the text quoted when it has spaces; `openvpn` refuses any other form too.

## NetBird

Each network's daemon log is `/var/lib/vortix/netbird/<id>/netbird.log` (root only); the dashboard shows it in the Logs panel (`f`).

- `NetBird isn't installed. Install it: …`: Vortix runs NetBird's own `netbird` command; run the
  command shown (on macOS `brew install netbirdio/tap/netbird`), then connect again. The same
  sentence names WireGuard or OpenVPN when their tools are missing; `vortix up` exits 5.
- `the sign-in was not finished within 5 min`: connect again for a new link, or add an
  `auth_key` (a setup key) to the `.netbird` file. A link that returns to `localhost` works only
  in a browser on the computer running Vortix.
- `timed out` with no link: the management server did not answer within the connect timeout
  (`connect_timeout`); check `server_url` and the network.
- `another NetBird network is connected`: only one NetBird runs on a computer; disconnect the
  other network first.
- `this NetBird server has no sign-in page`: the server has no sign-in set up, so a device joins
  only with a setup key. Ask its admin for one and add it to the `.netbird` file as `auth_key`
  ([NetBird networks](usage.md#netbird-networks)).
- `the NetBird app is set up on this computer: run with sudo`: `vortix import netbird` reads the
  app's server, which only root can; run it with `sudo`, or name the server:
  `vortix import "netbird https://server.url"`.
- `needs a new sign-in`: the network's sign-in session ended (24 hours by default in NetBird's
  dashboard). Sign in from the box that appears; with auto-reconnect off, reconnect (`r`) first.
- `NetBird refused this device`: the setup key is expired, used up or revoked, or the
  device was removed from the NetBird dashboard. Make a new key.
- `NetBird server: …`: `server_url` is wrong or the server is unreachable.
- `the NetBird app's service is running`: only one NetBird can run on a computer. Stop the
  app's service as the message says ([moving from the NetBird app](usage.md#netbird-networks)).
- `NetBird on this computer is set to use <server>, not <yours>`: something on this computer,
  usually an organization's device management, makes every NetBird client use its server,
  Vortix's too. Only that server's network connects there; use the other network on another
  device.
- `daemon exited unexpectedly: …`: NetBird's daemon stopped before it started; the text is
  the last line of its log (the Logs panel's tunnel view shows the rest). A busy WireGuard
  port (51820) or another VPN holding the interface are common causes.

## DNS

**Names do not resolve, or DNS shows `Unverified`.** The tunnel's resolvers could not be
applied; the tunnel stays up and Vortix keeps retrying. On Linux, Vortix needs systemd-resolved
or `resolvconf` for a profile that carries DNS (see [DNS](configuration.md#dns)). Inspect the
resolver in use:

```bash
scutil --dns                   # macOS
resolvectl status              # Linux with systemd-resolved
```

To tell a DNS problem from a routing one, query the VPN's resolver directly and fetch a page by
fixed IP:

```bash
dig +time=3 +tries=1 @<VPN_DNS_IP> example.com
curl -4 --max-time 15 --resolve cloudflare.com:443:104.16.132.229 https://cloudflare.com/cdn-cgi/trace
```

Device-management software or another VPN client that owns DNS can stop Vortix from applying
its resolvers.

On macOS, `cannot read macOS dynamic-store key` or `cannot list macOS dynamic-store keys`
means macOS failed a read of its network settings store, so Vortix did not change or restore
DNS. Reconnect, or disconnect again, once the network has settled.

**`Missing dependencies: systemd-resolved (resolv.conf points elsewhere)`.** systemd-resolved
is running, but `/etc/resolv.conf` is a plain file that does not send lookups to it, and there
is no working `resolvconf` (systemd's shim does not count: it cannot list Vortix's DNS records).
Point the file at systemd-resolved, then connect again:
`systemctl is-active --quiet systemd-resolved && sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf`.
If `/etc/resolv.conf` is unchanged afterwards, systemd-resolved is stopped: start it first.

## Connecting at boot

**The profile doesn't connect after a reboot.** Check the unit's log: `journalctl -u
vortix-autoconnect` on Linux, `/var/log/vortix-autoconnect.log` on macOS. A renamed or deleted
profile fails every attempt: set it again with `sudo vortix autoconnect <profile>`. With SELinux
enforcing (Fedora, RHEL), a boot unit can't run a binary from a home directory, such as
`~/.cargo/bin/vortix`: `autoconnect` refuses it and says how to install Vortix system-wide.
On Linux without systemd (a container, another init system) it refuses to install: "Connecting
at boot needs systemd, which isn't running here". An OpenVPN
profile that needs a password must have saved credentials, because nobody can type them at boot.

## Kill switch

**No internet after a crash or with `vpn-only` and no tunnel.** Connect a profile, or remove
Vortix's rules and set the mode to `off`:

```bash
sudo vortix release-killswitch
```

It touches only Vortix's own rules. On Linux it also removes iptables chains left by Vortix
0.4.x. The kill switch needs `nft` on Linux.

**Using UFW or another firewall on Linux.** Vortix never changes another firewall's rules. The
kill switch uses its own `nftables` table, there only while it blocks traffic (always, in
`vpn-only`), and a connection must pass both. With UFW's default setup (deny incoming, allow
outgoing) nothing needs changing. If your firewall also blocks outgoing traffic, allow the VPN
server's port and the tunnel out:

```bash
sudo ufw allow out 51820/udp      # the server's port: WireGuard usually 51820, OpenVPN 1194
sudo ufw allow out on <tunnel>    # the interface shown next to VPN IP in Details
```

**"App leak detected — … sends outside the VPN".** That app has connections that skip the
tunnel: on macOS usually ones it opened before the tunnel came up; an app bound to the Wi-Fi or
Ethernet device; or IPv6 traffic next to a tunnel that carries only IPv4. Set the kill switch to
`vpn-only` to block that traffic; on macOS, restarting the app also moves it into the tunnel. Flip Throughput (`f`) or run `sudo vortix audit` to see each
connection.

**Short connections or "stopped" counts missing on Linux.** The eBPF probe could not load (kernel
older than 5.8, or eBPF locked down), so apps are checked every 3 seconds as on macOS. Without
cgroup v2, UDP is only checked every 3 seconds. A kernel that does not label firewall drops shows
no stopped counts. Run `sudo env RUST_LOG=vortix=info vortix 2>probe.log` and read `probe.log` to see why.

## Reporting a problem

[Open an issue](https://github.com/Harry-kp/vortix/issues/new/choose) with the `vortix report`
output; say whether the same profile works with `wg-quick` or `openvpn` directly. Questions go
to [Discussions](https://github.com/Harry-kp/vortix/discussions).
