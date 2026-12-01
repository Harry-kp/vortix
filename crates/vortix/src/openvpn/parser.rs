//! Minimal `.ovpn` parser — enough to detect auth-user-pass mode and surface
//! the directives required by the multi-tunnel engine snapshot (remotes, default
//! route claim, explicit routes).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;

use crate::openvpn::routes::{
    OpenVpnDefaultGateway, OpenVpnDefaultGateways, OpenVpnRedirectFlag, OpenVpnRedirectGateway,
    OpenVpnRouteDefaults, OpenVpnRouteGateway,
};

use tracing::warn;

use crate::cidr::Cidr;
use crate::tunnel::ParseError;

/// One `remote` directive entry. Port defaults to 1194 if absent; `proto`
/// captured verbatim when present (e.g. `udp`, `tcp-client`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSpec {
    pub host: String,
    pub port: u16,
    pub proto: Option<String>,
}

/// One `route` directive entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OvpnRoute {
    pub destination: Cidr,
    pub gateway: OpenVpnRouteGateway,
    pub metric: Option<u32>,
}

/// `static-challenge` directive: the server requests an inline second-factor
/// alongside the username/password. `prompt` is the user-facing text rendered
/// next to the OTP input; `echo` records the server-declared echo bit but is
/// not used to decide masking — vortix always masks OTP input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticChallenge {
    pub prompt: String,
    pub echo: bool,
}

/// Parsed `OpenVPN` profile body.
#[derive(Debug, Default, Clone)]
pub struct OvpnParsedProfile {
    /// Whether the profile expects interactive auth (`auth-user-pass` directive
    /// without a file path).
    pub interactive_auth: bool,
    /// `static-challenge` directive when present. Drives the conditional OTP
    /// field in the auth overlay and the masked prompt in the CLI.
    pub static_challenge: Option<StaticChallenge>,
    /// Ordered list of `remote` directives.
    pub remotes: Vec<RemoteSpec>,
    /// `remote-random` flag — caller may shuffle `remotes` when true.
    pub remote_random: bool,
    /// Exact reviewed `redirect-gateway` flags.
    pub redirect_gateway: Option<OpenVpnRedirectGateway>,
    /// Exact configured `route-gateway` and `route-ipv6-gateway` directives.
    pub route_defaults: OpenVpnRouteDefaults,
    /// Whether a route-related directive could not be represented exactly.
    pub unsupported_route_semantics: bool,
    /// Explicit `route` and `route-ipv6` directives.
    pub routes: Vec<OvpnRoute>,
    /// Resolver addresses requested with `dhcp-option DNS`.
    pub dns_servers: Vec<IpAddr>,
    /// Suffixes requested with `dhcp-option DOMAIN` / `DOMAIN-SEARCH`.
    pub dns_search_domains: Vec<String>,
    /// The first `cipher` directive.
    pub cipher: Option<String>,
    /// Which pushed options the profile takes.
    pub pull: PullPolicy,
}

/// `route-nopull` and `pull-filter`: which pushed options `OpenVPN` takes.
#[derive(Debug, Default, Clone)]
pub struct PullPolicy {
    /// Pushed routes and DNS are not taken.
    pub route_nopull: bool,
    /// `pull-filter` as (accepts, text), in profile order; the first one that
    /// matches wins. `reject` counts as not accepting: `OpenVPN` restarts the
    /// connection instead, so no completed session holds such an option.
    pub filters: Vec<(bool, String)>,
}

impl PullPolicy {
    /// Whether `OpenVPN` takes this pushed option, as `pull-filter` and
    /// `route-nopull` decide.
    #[must_use]
    pub fn pulls(&self, option: &str) -> bool {
        let filtered = self
            .filters
            .iter()
            .find(|(_, text)| option.starts_with(text.as_str()))
            .is_some_and(|(accepts, _)| !accepts);
        let words = option_words(option);
        let directive = words.first().map_or("", String::as_str);
        let route_or_dns = [
            "route",
            "route-ipv6",
            "redirect-gateway",
            "redirect-gateway-ipv6",
            "redirect-private",
            "dhcp-option",
            "dns",
        ]
        .contains(&directive);
        !(filtered || self.route_nopull && route_or_dns)
    }
}

impl OvpnParsedProfile {
    #[must_use]
    pub fn dns_request(&self) -> crate::control::dns::DnsRequest {
        crate::control::dns::DnsRequest {
            servers: self.dns_servers.clone(),
            search_domains: self.dns_search_domains.clone(),
        }
    }
}

/// Whether the profile at `path` prompts for a username and password: a
/// bare `auth-user-pass` with no credentials file. Unreadable or invalid
/// profiles report `false`.
#[must_use]
pub fn needs_credentials(path: &std::path::Path) -> bool {
    parse_ovpn_file(path).is_ok_and(|parsed| parsed.interactive_auth)
}

/// The `static-challenge` prompt of the profile at `path`, if it has one.
#[must_use]
pub fn static_challenge_prompt(path: &std::path::Path) -> Option<String> {
    parse_ovpn_file(path)
        .ok()?
        .static_challenge
        .map(|sc| sc.prompt)
}

/// Read and parse the profile at `path`.
///
/// # Errors
///
/// The read error, or the parse error, as text.
pub fn parse_ovpn_file(path: &std::path::Path) -> Result<OvpnParsedProfile, String> {
    parse_ovpn_conf(&crate::profile::read_profile_body(path)?).map_err(|error| error.to_string())
}

/// Parse a `.ovpn` body into [`OvpnParsedProfile`].
///
/// # Errors
///
/// Currently returns `Ok` for any UTF-8 input; future stricter validation
/// (key blocks, malformed directives) can add error variants.
pub fn parse_ovpn_conf(text: &str) -> Result<OvpnParsedProfile, ParseError> {
    let mut profile = OvpnParsedProfile {
        ..Default::default()
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        // OpenVPN reads at most 16 words of a line, `setenv opt` included.
        if let Some(message) = effective_option_tokens(line, 14)
            .as_deref()
            .and_then(forbidden_directive)
        {
            return Err(ParseError::Unsupported(message));
        }
        let Some(tokens) = effective_option_tokens(line, 128) else {
            continue;
        };
        let Some((directive, arguments)) = tokens.split_first() else {
            continue;
        };
        let directive = directive.trim_start_matches('-').to_ascii_lowercase();
        let mut tokens = arguments.iter().map(String::as_str);
        if matches!(directive.as_str(), "dev" | "dev-type")
            && arguments
                .first()
                .is_some_and(|device| device.to_ascii_lowercase().starts_with("tap"))
        {
            return Err(ParseError::Unsupported(
                "OpenVPN TAP (`dev tap`) is not supported: Vortix routes on a layer-3 tunnel device. Use `dev tun`.".into(),
            ));
        }
        match directive.as_str() {
            "auth-user-pass" => {
                profile.interactive_auth = tokens.next().is_none();
            }
            "remote" => {
                let Some(spec) = parse_remote(&mut tokens) else {
                    return Err(ParseError::MalformedField {
                        field: "remote",
                        detail: format!("`{line}` needs a host and a port from 1 to 65535"),
                    });
                };
                profile.remotes.push(spec);
            }
            "remote-random" => {
                profile.remote_random = true;
            }
            "route-nopull" => profile.pull.route_nopull = true,
            "pull-filter" => profile.pull.filters.push(parse_pull_filter(arguments)?),
            "cipher" if profile.cipher.is_none() => {
                profile.cipher = tokens.next().map(str::to_string);
            }
            "redirect-gateway"
            | "redirect-gateway-ipv6"
            | "redirect-private"
            | "route-gateway"
            | "route-ipv6-gateway"
            | "route-metric"
            | "route"
            | "route-ipv6" => apply_route_directive(&mut profile, &directive, &mut tokens, line),
            "dhcp-option" | "dns" => match dns_setting(&directive, tokens) {
                Ok(Some(DnsSetting::Servers(servers))) => profile.dns_servers.extend(servers),
                Ok(Some(DnsSetting::Domains(domains))) => {
                    profile.dns_search_domains.extend(domains);
                }
                _ => {}
            },
            "static-challenge" => {
                if let Some(sc) = parse_static_challenge_tokens(&mut tokens) {
                    profile.static_challenge = Some(sc);
                } else {
                    warn!(line = %line, "ovpn: malformed static-challenge directive — skipping");
                }
            }
            _ => {}
        }
    }

    Ok(profile)
}

/// Resolvers or search domains one option sets.
pub(super) enum DnsSetting {
    Servers(Vec<IpAddr>),
    Domains(Vec<String>),
}

/// The DNS an option sets: `dhcp-option DNS|DNS6|DOMAIN|DOMAIN-SEARCH`, or
/// `OpenVPN` 2.6's `dns server N address` and `dns search-domains`. `Ok(None)`
/// for any other option, a dashed one included; `Err` for one of these that is
/// malformed.
pub(super) fn dns_setting<'a>(
    directive: &str,
    mut tokens: impl Iterator<Item = &'a str>,
) -> Result<Option<DnsSetting>, ()> {
    let domains = |tokens: &mut dyn Iterator<Item = &'a str>| {
        let domains = tokens.map(str::to_string).collect::<Vec<_>>();
        if domains.is_empty() {
            Err(())
        } else {
            Ok(Some(DnsSetting::Domains(domains)))
        }
    };
    match (directive, tokens.next()) {
        ("dhcp-option", Some("DNS" | "DNS6")) => {
            let server = tokens
                .next()
                .and_then(|value| value.parse().ok())
                .ok_or(())?;
            Ok(Some(DnsSetting::Servers(vec![server])))
        }
        ("dhcp-option", Some("DOMAIN" | "DOMAIN-SEARCH")) | ("dns", Some("search-domains")) => {
            domains(&mut tokens)
        }
        ("dns", Some("server")) if tokens.next().is_some() && tokens.next() == Some("address") => {
            let servers = tokens
                .map(|address| {
                    address.parse().ok().or_else(|| {
                        address
                            .parse::<std::net::SocketAddr>()
                            .ok()
                            .map(|socket| socket.ip())
                    })
                })
                .collect::<Option<Vec<IpAddr>>>()
                .filter(|servers| !servers.is_empty())
                .ok_or(())?;
            Ok(Some(DnsSetting::Servers(servers)))
        }
        _ => Ok(None),
    }
}

fn parse_pull_filter(arguments: &[String]) -> Result<(bool, String), ParseError> {
    let [action, text] = arguments else {
        return Err(pull_filter_error());
    };
    match action.as_str() {
        "accept" => Ok((true, text.clone())),
        "ignore" | "reject" => Ok((false, text.clone())),
        _ => Err(pull_filter_error()),
    }
}

fn pull_filter_error() -> ParseError {
    ParseError::Unsupported(
        "OpenVPN `pull-filter` must be `pull-filter accept|ignore|reject \"text\"`: quote text that has spaces".into(),
    )
}

fn apply_route_directive<'a, I>(
    profile: &mut OvpnParsedProfile,
    directive: &str,
    tokens: &mut I,
    line: &str,
) where
    I: Iterator<Item = &'a str>,
{
    match directive {
        "redirect-gateway" => {
            if let Some(parsed) = parse_redirect_gateway(tokens) {
                profile.redirect_gateway = Some(merge_redirect_gateways(
                    profile.redirect_gateway.as_ref(),
                    &parsed,
                ));
            } else {
                profile.unsupported_route_semantics = true;
            }
        }
        "redirect-gateway-ipv6" => {
            if tokens.next().is_some() {
                profile.unsupported_route_semantics = true;
                return;
            }
            let parsed = OpenVpnRedirectGateway::new(vec![
                OpenVpnRedirectFlag::Ipv6,
                OpenVpnRedirectFlag::DisableIpv4,
            ])
            .expect("distinct reviewed flags are valid");
            profile.redirect_gateway = Some(merge_redirect_gateways(
                profile.redirect_gateway.as_ref(),
                &parsed,
            ));
        }
        "redirect-private" => profile.unsupported_route_semantics = true,
        "route-gateway" => {
            let Some(gateway) = parse_ipv4_default_gateway(tokens) else {
                profile.unsupported_route_semantics = true;
                return;
            };
            let current = profile.route_defaults;
            let gateways = OpenVpnDefaultGateways::new(Some(gateway), current.gateways().ipv6())
                .expect("reviewed IPv4 gateway is valid");
            profile.route_defaults = OpenVpnRouteDefaults::new(gateways, current.metric());
        }
        "route-ipv6-gateway" => {
            let Some(gateway) = parse_ipv6_default_gateway(tokens) else {
                profile.unsupported_route_semantics = true;
                return;
            };
            let current = profile.route_defaults;
            let gateways = OpenVpnDefaultGateways::new(current.gateways().ipv4(), Some(gateway))
                .expect("reviewed IPv6 gateway is valid");
            profile.route_defaults = OpenVpnRouteDefaults::new(gateways, current.metric());
        }
        "route-metric" => {
            let Some(metric) = parse_default_route_metric(tokens) else {
                profile.unsupported_route_semantics = true;
                return;
            };
            profile.route_defaults =
                OpenVpnRouteDefaults::new(profile.route_defaults.gateways(), Some(metric));
        }
        "route" | "route-ipv6" => match parse_route(tokens) {
            Some(route) if route.destination.addr.is_ipv6() == (directive == "route-ipv6") => {
                profile.routes.push(route);
            }
            _ => {
                profile.unsupported_route_semantics = true;
                warn!(line = %line, "ovpn: malformed route directive — skipping");
            }
        },
        _ => unreachable!("caller filters route directives"),
    }
}

pub(super) fn parse_ipv4_default_gateway<'a, I>(tokens: &mut I) -> Option<OpenVpnDefaultGateway>
where
    I: Iterator<Item = &'a str>,
{
    let value = tokens.next()?;
    if tokens.next().is_some() {
        return None;
    }
    if value.eq_ignore_ascii_case("dhcp") {
        return Some(OpenVpnDefaultGateway::Dhcp);
    }
    let address = value.parse::<IpAddr>().ok()?;
    let gateways =
        OpenVpnDefaultGateways::new(Some(OpenVpnDefaultGateway::Address(address)), None).ok()?;
    gateways.ipv4()
}

pub(super) fn parse_ipv6_default_gateway<'a, I>(tokens: &mut I) -> Option<Ipv6Addr>
where
    I: Iterator<Item = &'a str>,
{
    let address = tokens.next()?.parse::<Ipv6Addr>().ok()?;
    if tokens.next().is_some() {
        return None;
    }
    OpenVpnDefaultGateways::new(None, Some(address))
        .ok()?
        .ipv6()
}

pub(super) fn parse_default_route_metric<'a, I>(tokens: &mut I) -> Option<u32>
where
    I: Iterator<Item = &'a str>,
{
    let metric = tokens.next()?.parse().ok()?;
    if tokens.next().is_some() {
        return None;
    }
    Some(metric)
}

/// Why root `OpenVPN` must not act on a directive.
enum Forbidden {
    RunsCode,
    WritesFile,
    Controls,
}

/// Every directive Vortix refuses, by why.
const FORBIDDEN: &[(Forbidden, &[&str])] = &[
    (
        Forbidden::RunsCode,
        &[
            "daemon",
            "config",
            "include",
            "plugin",
            "up",
            "down",
            "route-up",
            "route-pre-down",
            "ipchange",
            "client-connect",
            "client-connect-deferred",
            "client-disconnect",
            "client-crresponse",
            "dns-updown",
            "learn-address",
            "tls-verify",
            "tls-crypt-v2-verify",
            "auth-user-pass-verify",
            "iproute",
            "engine",
            "providers",
            "pkcs11-providers",
        ],
    ),
    (
        Forbidden::WritesFile,
        &[
            "status",
            "log",
            "log-append",
            "writepid",
            "replay-persist",
            "ifconfig-pool-persist",
            "genkey",
            "tls-export-cert",
        ],
    ),
    (Forbidden::Controls, &["management"]),
];

/// Why a profile line is refused, from the words `OpenVPN` would dispatch.
fn forbidden_directive(tokens: &[String]) -> Option<String> {
    let (first, arguments) = tokens.split_first()?;
    let directive = first.trim_start_matches('-').to_ascii_lowercase();
    let (why, _) = FORBIDDEN
        .iter()
        .find(|(_, names)| names.contains(&directive.as_str()))?;
    let line = format!("{directive} {}", arguments.join(" "));
    let line = line.trim_end();
    Some(match why {
        Forbidden::RunsCode => format!(
            "OpenVPN `{directive}` privileged directive is not allowed: Vortix never runs profile commands as root or loads profile-selected crypto providers; migrate lifecycle automation to a global hook using an absolute executable plus argv"
        ),
        Forbidden::WritesFile => format!(
            "This profile tells OpenVPN to write a file: `{line}`. Vortix runs OpenVPN as root, so that line could overwrite any file on this computer. Vortix keeps OpenVPN's log itself: delete that line from the file, then import it again."
        ),
        Forbidden::Controls => format!(
            "This profile opens an OpenVPN control interface: `{line}`. Vortix runs OpenVPN as root and controls it itself, so that line could remove any file on this computer or let another program steer the tunnel: delete that line from the file, then import it again."
        ),
    })
}

/// The files `OpenVPN` reads a username and password from and sends on, with
/// the directive naming each. `OpenVPN` reads them after every `cd` line has
/// run, so each is joined onto the final directory.
pub(crate) fn credential_files(text: &str) -> Vec<(String, PathBuf)> {
    let mut dir = PathBuf::new();
    let mut files = Vec::new();
    for line in text.lines() {
        let Some(tokens) = effective_option_tokens(line, 16) else {
            continue;
        };
        let Some((first, arguments)) = tokens.split_first() else {
            continue;
        };
        let directive = first.trim_start_matches('-').to_ascii_lowercase();
        let file = match directive.as_str() {
            "cd" => {
                dir = dir.join(arguments.first().map_or("", String::as_str));
                continue;
            }
            "auth-user-pass" => arguments.first(),
            "http-proxy" | "socks-proxy" => arguments.get(2),
            _ => None,
        };
        if let Some(file) = file.filter(|f| !matches!(f.as_str(), "stdin" | "auto" | "auto-nct")) {
            files.push((directive, PathBuf::from(file)));
        }
    }
    files
        .into_iter()
        .map(|(directive, file)| (directive, dir.join(file)))
        .collect()
}

/// Return the option tokens `OpenVPN` dispatches after dequoting aliases.
fn effective_option_tokens(line: &str, limit: usize) -> Option<Vec<String>> {
    let mut tokens = openvpn_option_tokens(line, limit.saturating_add(2))?;
    if tokens.len() >= 2
        && tokens[0]
            .trim_start_matches('-')
            .eq_ignore_ascii_case("setenv")
        && tokens[1].eq_ignore_ascii_case("opt")
    {
        tokens.drain(..2);
    }
    tokens.truncate(limit);
    Some(tokens)
}

/// The words of one pushed option, split as `OpenVPN` splits it; none for one
/// it cannot parse.
pub(crate) fn option_words(option: &str) -> Vec<String> {
    openvpn_option_tokens(option, 128).unwrap_or_default()
}

/// `OpenVPN`'s word separator: C `isspace`, never other Unicode spaces.
pub(crate) fn openvpn_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// A port of `OpenVPN`'s `parse_line`, fed the line as `fgets` gives it, with a
/// leading byte-order mark skipped. `None` for a line `OpenVPN` rejects itself.
fn openvpn_option_tokens(line: &str, limit: usize) -> Option<Vec<String>> {
    #[derive(PartialEq)]
    enum State {
        Initial,
        Unquoted,
        Quoted,
        SingleQuoted,
    }
    let line = line.strip_prefix('\u{feff}').unwrap_or(line);
    let mut tokens = Vec::with_capacity(limit.min(8));
    let mut token = String::new();
    let mut state = State::Initial;
    let mut backslash = false;
    for ch in line.chars().chain(['\n', '\0']) {
        if !backslash && ch == '\\' && state != State::SingleQuoted {
            backslash = true;
            continue;
        }
        let mut out = None;
        let mut done = false;
        match state {
            State::Initial if openvpn_space(ch) || ch == '\0' => {}
            State::Initial if matches!(ch, '#' | ';') => break,
            State::Initial if !backslash && ch == '"' => state = State::Quoted,
            State::Initial if !backslash && ch == '\'' => state = State::SingleQuoted,
            State::Initial => {
                out = Some(ch);
                state = State::Unquoted;
            }
            State::Unquoted if !backslash && (openvpn_space(ch) || ch == '\0') => done = true,
            State::Quoted if !backslash && ch == '"' => done = true,
            State::SingleQuoted if ch == '\'' => done = true,
            _ => out = Some(ch),
        }
        if done {
            tokens.push(std::mem::take(&mut token));
            state = State::Initial;
        }
        if backslash && out.is_some_and(|ch| !matches!(ch, '\\' | '"') && !openvpn_space(ch)) {
            return None;
        }
        backslash = false;
        token.extend(out.filter(|ch| *ch != '\0'));
        if tokens.len() >= limit {
            break;
        }
    }
    (state == State::Initial).then_some(tokens)
}

fn parse_static_challenge_tokens<'a, I>(tokens: &mut I) -> Option<StaticChallenge>
where
    I: Iterator<Item = &'a str>,
{
    let prompt = tokens.next()?.to_string();
    if prompt.is_empty() {
        return None;
    }
    let echo = matches!(tokens.next(), Some("1"));
    Some(StaticChallenge { prompt, echo })
}

fn parse_remote<'a, I>(tokens: &mut I) -> Option<RemoteSpec>
where
    I: Iterator<Item = &'a str>,
{
    let host = tokens.next()?.to_string();
    let port = match tokens.next() {
        Some(p) => p.parse::<std::num::NonZeroU16>().ok()?.get(),
        None => 1194,
    };
    let proto = tokens.next().map(str::to_string);
    Some(RemoteSpec { host, port, proto })
}

pub(super) fn parse_route<'a, I>(tokens: &mut I) -> Option<OvpnRoute>
where
    I: Iterator<Item = &'a str>,
{
    let dest_tok = tokens.next()?;
    let second = tokens.next();

    let (destination, gateway_tok) = if dest_tok.contains('/') {
        // CIDR form: `route 10.0.0.0/8 [gateway] [metric]`
        (dest_tok.parse::<Cidr>().ok()?, second)
    } else {
        // Netmask form: `route 10.0.0.0 255.0.0.0 [gateway] [metric]`
        let mask = second?;
        (Cidr::parse_netmask_v4(dest_tok, mask)?, tokens.next())
    };

    // Preserve OpenVPN gateway roles until the helper can resolve them at the
    // authenticated OS-effect boundary.
    let gateway = match gateway_tok {
        Some(tok)
            if tok.eq_ignore_ascii_case("default") || tok.eq_ignore_ascii_case("vpn_gateway") =>
        {
            OpenVpnRouteGateway::VpnDefault
        }
        Some(tok) if tok.eq_ignore_ascii_case("net_gateway") => OpenVpnRouteGateway::NetGateway,
        Some(tok) if tok.eq_ignore_ascii_case("remote_host") => OpenVpnRouteGateway::RemoteHost,
        Some(tok) => OpenVpnRouteGateway::Address(IpAddr::from_str(tok).ok()?),
        None => OpenVpnRouteGateway::VpnDefault,
    };

    let metric = match tokens.next() {
        Some(metric) => Some(metric.parse::<u32>().ok()?),
        None => None,
    };
    if tokens.next().is_some() {
        return None;
    }

    Some(OvpnRoute {
        destination,
        gateway,
        metric,
    })
}

pub(super) fn parse_redirect_gateway<'a, I>(tokens: &mut I) -> Option<OpenVpnRedirectGateway>
where
    I: Iterator<Item = &'a str>,
{
    let flags = tokens
        .map(|token| match token {
            "local" => Some(OpenVpnRedirectFlag::Local),
            "autolocal" => Some(OpenVpnRedirectFlag::AutoLocal),
            "def1" => Some(OpenVpnRedirectFlag::Def1),
            "bypass-dhcp" => Some(OpenVpnRedirectFlag::BypassDhcp),
            "bypass-dns" => Some(OpenVpnRedirectFlag::BypassDns),
            "block-local" => Some(OpenVpnRedirectFlag::BlockLocal),
            "ipv6" => Some(OpenVpnRedirectFlag::Ipv6),
            "!ipv4" => Some(OpenVpnRedirectFlag::DisableIpv4),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    OpenVpnRedirectGateway::new(flags).ok()
}

pub(super) fn merge_redirect_gateways(
    current: Option<&OpenVpnRedirectGateway>,
    added: &OpenVpnRedirectGateway,
) -> OpenVpnRedirectGateway {
    let mut flags = current
        .into_iter()
        .flat_map(OpenVpnRedirectGateway::flags)
        .copied()
        .chain(added.flags().iter().copied())
        .collect::<BTreeSet<_>>();
    if current.is_some_and(OpenVpnRedirectGateway::ipv4) || added.ipv4() {
        flags.remove(&OpenVpnRedirectFlag::DisableIpv4);
    }
    OpenVpnRedirectGateway::new(flags.into_iter().collect())
        .expect("set union contains only distinct reviewed flags")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_files_follow_the_final_cd() {
        let text = "auth-user-pass creds\ncd /etc\nhttp-proxy p 8080 shadow basic\nsocks-proxy s 1080 stdin\nauth-user-pass\n";
        assert_eq!(
            credential_files(text),
            vec![
                ("auth-user-pass".to_string(), PathBuf::from("/etc/creds")),
                ("http-proxy".to_string(), PathBuf::from("/etc/shadow")),
            ]
        );
    }

    #[test]
    fn needs_credentials_reads_the_file_and_fails_closed_to_false() {
        let dir = tempfile::tempdir().unwrap();
        let bare = dir.path().join("bare.ovpn");
        std::fs::write(
            &bare,
            "client\nremote example.com 1194\nauth-user-pass   \n",
        )
        .unwrap();
        let with_file = dir.path().join("file.ovpn");
        std::fs::write(
            &with_file,
            "client\nauth-user-pass /etc/openvpn/creds.txt\n",
        )
        .unwrap();
        assert!(needs_credentials(&bare));
        assert!(!needs_credentials(&with_file));
        assert!(!needs_credentials(&dir.path().join("missing.ovpn")));
    }
    use std::net::Ipv4Addr;

    #[test]
    fn executable_directives_fail_unprivileged_parsing_with_migration_guidance() {
        for directive in [
            "up ./up.sh",
            "--route-up ./route.sh",
            "plugin evil.so",
            "dns-updown /tmp/dns.sh",
            "client-crresponse ./cr.sh",
        ] {
            let error = parse_ovpn_conf(&format!("client\n{directive}\n"))
                .unwrap_err()
                .to_string();
            assert!(error.contains("never runs profile commands as root"));
            assert!(error.contains("global hook"));
        }
    }

    #[test]
    fn external_crypto_provider_directives_fail_unprivileged_parsing() {
        for directive in [
            "providers legacy default",
            "--EnGiNe pkcs11",
            "pkcs11-providers /tmp/evil.so",
        ] {
            let error = parse_ovpn_conf(&format!("client\n{directive}\n"))
                .expect_err("provider-loading directives must not reach privileged OpenVPN")
                .to_string();
            assert!(
                error.contains("not allowed"),
                "unexpected error for {directive}: {error}"
            );
        }
    }

    #[test]
    fn effective_privileged_aliases_fail_unprivileged_parsing() {
        for directive in [
            "setenv opt plugin malicious.so",
            "--setenv opt up ./up.sh",
            "SeTeNv OpT providers legacy default",
            "setenv opt --config nested.ovpn",
            "\"up\" ./up.sh",
            "\\ up ./up.sh",
            "\u{feff}up ./up.sh",
            "up ./up.sh \\",
        ] {
            let error = parse_ovpn_conf(&format!("client\n{directive}\n"))
                .expect_err("effective privileged aliases must be rejected")
                .to_string();
            assert!(error.contains("not allowed"), "unexpected error: {error}");
        }

        parse_ovpn_conf("client\nsetenv opt block-outside-dns\n")
            .expect("safe forward-compatibility directives must remain supported");
    }

    #[test]
    fn detects_interactive_auth() {
        let text = "client\nproto udp\nauth-user-pass\nremote example.com 1194\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.interactive_auth);
    }

    #[test]
    fn parses_dns_intent_without_applying_it() {
        let p = parse_ovpn_conf(
            "dhcp-option DNS 10.8.0.1\ndhcp-option DOMAIN corp.example\ndhcp-option DOMAIN-SEARCH dev.example lab.example\n",
        )
        .unwrap();
        assert_eq!(
            p.dns_servers,
            vec!["10.8.0.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            p.dns_search_domains,
            vec!["corp.example", "dev.example", "lab.example"]
        );
    }

    /// A server with IPv6 pushes its resolver as `DNS6`; ignoring it left an
    /// IPv6-only DNS push with no resolver at all.
    #[test]
    fn an_ipv6_resolver_pushed_as_dns6_is_a_resolver() {
        let p = parse_ovpn_conf("dhcp-option DNS6 2001:db8::53\n").unwrap();
        assert_eq!(
            p.dns_servers,
            vec!["2001:db8::53".parse::<std::net::IpAddr>().unwrap()]
        );
    }

    #[test]
    fn ignores_auth_with_file() {
        let text = "client\nauth-user-pass /etc/openvpn/creds.txt\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(!p.interactive_auth);
    }

    #[test]
    fn directive_aliases_are_recognised() {
        assert!(
            parse_ovpn_conf("client\n--AuTh-UsEr-PaSs\n")
                .unwrap()
                .interactive_auth
        );
        assert!(
            parse_ovpn_conf("client\nsetenv opt static-challenge \"OTP code\" 1\n")
                .unwrap()
                .static_challenge
                .is_some()
        );
    }

    #[test]
    fn skips_comments() {
        let text = "# auth-user-pass\n; auth-user-pass\nclient\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(!p.interactive_auth);
    }

    #[test]
    fn parses_single_remote_with_port_and_proto() {
        let text = "client\nremote vpn.example.com 1194 udp\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert_eq!(p.remotes.len(), 1);
        assert_eq!(p.remotes[0].host, "vpn.example.com");
        assert_eq!(p.remotes[0].port, 1194);
        assert_eq!(p.remotes[0].proto.as_deref(), Some("udp"));
    }

    #[test]
    fn parses_remote_random_and_multiple_remotes() {
        let text = "client\nremote-random\nremote a.example.com 1194 udp\nremote b.example.com 443 tcp\nremote c.example.com\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.remote_random);
        assert_eq!(p.remotes.len(), 3);
        assert_eq!(p.remotes[0].host, "a.example.com");
        assert_eq!(p.remotes[1].port, 443);
        assert_eq!(p.remotes[2].host, "c.example.com");
        assert_eq!(p.remotes[2].port, 1194);
        assert!(p.remotes[2].proto.is_none());
    }

    #[test]
    fn redirect_gateway_def1_sets_flag() {
        let text = "client\nredirect-gateway def1\n";
        let p = parse_ovpn_conf(text).unwrap();
        let redirect = p.redirect_gateway.unwrap();
        assert!(redirect.ipv4());
        assert!(redirect.flags().contains(&OpenVpnRedirectFlag::Def1));
    }

    #[test]
    fn redirect_gateway_bare_also_sets_flag() {
        let text = "client\nredirect-gateway\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.redirect_gateway.unwrap().ipv4());
    }

    #[test]
    fn redirect_private_is_not_a_default_route_and_ipv6_is_distinct() {
        let p = parse_ovpn_conf("redirect-private def1\nredirect-gateway-ipv6\n").unwrap();
        let redirect = p.redirect_gateway.unwrap();
        assert!(!redirect.ipv4());
        assert!(redirect.ipv6());
        assert!(p.unsupported_route_semantics);
    }

    #[test]
    fn no_redirect_with_two_routes() {
        let text = "client\nroute 10.0.0.0 255.0.0.0\nroute 192.168.1.0 255.255.255.0\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.redirect_gateway.is_none());
        assert_eq!(p.routes.len(), 2);
        assert_eq!(p.routes[0].destination.prefix_len, 8);
        assert_eq!(p.routes[1].destination.prefix_len, 24);
    }

    #[test]
    fn remote_with_no_port_defaults_to_1194() {
        let text = "client\nremote vpn.example.com\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert_eq!(p.remotes.len(), 1);
        assert_eq!(p.remotes[0].port, 1194);
        assert!(p.remotes[0].proto.is_none());
    }

    #[test]
    fn a_remote_with_a_bad_port_is_named() {
        let error = parse_ovpn_conf("client\nremote 192.0.2.1 70000\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("remote 192.0.2.1 70000"), "{error}");
    }

    #[test]
    fn remote_proto_tcp_client_captured_verbatim() {
        let text = "client\nremote vpn.example.com 443 tcp-client\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert_eq!(p.remotes[0].proto.as_deref(), Some("tcp-client"));
    }

    #[test]
    fn route_netmask_and_cidr_forms_are_equivalent() {
        let netmask = parse_ovpn_conf("route 10.0.0.0 255.0.0.0\n").unwrap();
        let cidr = parse_ovpn_conf("route 10.0.0.0/8\n").unwrap();
        assert_eq!(netmask.routes.len(), 1);
        assert_eq!(cidr.routes.len(), 1);
        assert_eq!(netmask.routes[0].destination, cidr.routes[0].destination);
        assert_eq!(
            netmask.routes[0].destination.addr,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0))
        );
        assert_eq!(netmask.routes[0].destination.prefix_len, 8);
    }

    #[test]
    fn malformed_route_is_skipped_rest_preserved() {
        let text = "client\nroute\nroute 10.0.0.0/8\nremote vpn.example.com 1194 udp\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert_eq!(p.routes.len(), 1);
        assert!(p.unsupported_route_semantics);
        assert_eq!(p.routes[0].destination.prefix_len, 8);
        assert_eq!(p.remotes.len(), 1);
    }

    #[test]
    fn route_with_gateway_and_metric() {
        let text = "route 10.0.0.0/8 192.168.1.1 100\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert_eq!(p.routes.len(), 1);
        assert_eq!(
            p.routes[0].gateway,
            OpenVpnRouteGateway::Address(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        assert_eq!(p.routes[0].metric, Some(100));
    }

    #[test]
    fn route_gateway_roles_are_preserved() {
        let text = "route 10.0.0.0 255.0.0.0 default\nroute 192.0.2.0 255.255.255.0 net_gateway\nroute 198.51.100.0 255.255.255.0 remote_host\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert_eq!(p.routes.len(), 3);
        assert_eq!(p.routes[0].gateway, OpenVpnRouteGateway::VpnDefault);
        assert_eq!(p.routes[1].gateway, OpenVpnRouteGateway::NetGateway);
        assert_eq!(p.routes[2].gateway, OpenVpnRouteGateway::RemoteHost);
    }

    #[test]
    fn route_default_gateway_directives_are_preserved_and_validated() {
        let parsed = parse_ovpn_conf(
            "route-gateway 10.8.0.1\nroute-ipv6-gateway 2001:db8::1\nroute-metric 23\n",
        )
        .unwrap();
        assert_eq!(
            parsed.route_defaults.gateways().ipv4(),
            Some(OpenVpnDefaultGateway::Address("10.8.0.1".parse().unwrap()))
        );
        assert_eq!(
            parsed.route_defaults.gateways().ipv6(),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(parsed.route_defaults.metric(), Some(23));

        let dhcp = parse_ovpn_conf("route-gateway dhcp\n").unwrap();
        assert_eq!(
            dhcp.route_defaults.gateways().ipv4(),
            Some(OpenVpnDefaultGateway::Dhcp)
        );

        for malformed in [
            "route-gateway\n",
            "route-gateway vpn.example.test\n",
            "route-gateway 10.8.0.1 trailing\n",
            "route-ipv6-gateway 10.8.0.1\n",
            "route-metric invalid\n",
        ] {
            assert!(
                parse_ovpn_conf(malformed)
                    .unwrap()
                    .unsupported_route_semantics,
                "{malformed:?} must fail closed"
            );
        }
    }

    #[test]
    fn non_contiguous_netmask_is_rejected() {
        let text = "route 10.0.0.0 255.0.255.0\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.routes.is_empty());
    }

    #[test]
    fn static_challenge_quoted_multi_word_with_echo_1() {
        let text = "client\nstatic-challenge \"Enter authenticator code\" 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.expect("static-challenge parsed");
        assert_eq!(sc.prompt, "Enter authenticator code");
        assert!(sc.echo);
    }

    #[test]
    fn static_challenge_echo_zero() {
        let text = "static-challenge \"OTP\" 0\n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "OTP");
        assert!(!sc.echo);
    }

    #[test]
    fn static_challenge_unquoted_single_token() {
        let text = "static-challenge Code 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "Code");
        assert!(sc.echo);
    }

    #[test]
    fn static_challenge_embedded_escaped_quote() {
        let text = "static-challenge \"Type \\\"code\\\" here\" 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "Type \"code\" here");
        assert!(sc.echo);
    }

    #[test]
    fn static_challenge_apostrophe_in_prompt() {
        let text = "static-challenge \"Enter user's TOTP\" 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "Enter user's TOTP");
    }

    #[test]
    fn static_challenge_empty_quoted_prompt_is_skipped() {
        let text = "static-challenge \"\" 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.static_challenge.is_none());
    }

    #[test]
    fn static_challenge_malformed_echo_defaults_to_false() {
        let text = "static-challenge \"OTP\" 2\n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "OTP");
        assert!(!sc.echo);
    }

    #[test]
    fn static_challenge_extra_whitespace_tolerated() {
        let text = "static-challenge   \"OTP\"   1   \n";
        let p = parse_ovpn_conf(text).unwrap();
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "OTP");
        assert!(sc.echo);
    }

    #[test]
    fn static_challenge_absent_when_directive_missing() {
        let text = "client\nauth-user-pass\nremote vpn.example.com\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.static_challenge.is_none());
    }

    #[test]
    fn static_challenge_commented_out_is_skipped() {
        let text = "# static-challenge \"OTP\" 1\n; static-challenge \"OTP\" 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.static_challenge.is_none());
    }

    #[test]
    fn static_challenge_coexists_with_auth_user_pass() {
        let text = "auth-user-pass\nstatic-challenge \"Enter code\" 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.interactive_auth);
        let sc = p.static_challenge.unwrap();
        assert_eq!(sc.prompt, "Enter code");
        assert!(sc.echo);
    }

    #[test]
    fn static_challenge_unterminated_quote_is_skipped() {
        let text = "static-challenge \"unterminated 1\n";
        let p = parse_ovpn_conf(text).unwrap();
        assert!(p.static_challenge.is_none());
    }

    #[test]
    fn a_remote_port_outside_1_to_65535_is_refused() {
        for port in ["0", "65536", "https"] {
            let text = format!("client\ndev tun\nremote vpn.example.com {port}\n");
            assert!(
                matches!(
                    parse_ovpn_conf(&text),
                    Err(ParseError::MalformedField {
                        field: "remote",
                        ..
                    })
                ),
                "{port}"
            );
        }
        assert!(parse_ovpn_conf("client\ndev tun\nremote vpn.example.com\n").is_ok());
    }

    #[test]
    fn the_first_cipher_directive_is_reported() {
        let parsed = parse_ovpn_conf("client\ncipher AES-128-CBC\ncipher BF-CBC\n").unwrap();
        assert_eq!(parsed.cipher.as_deref(), Some("AES-128-CBC"));
    }

    /// A profile line that makes root `OpenVPN` write a file is refused, and the
    /// message names the line so the user can fix the file themselves.
    #[test]
    fn a_profile_that_writes_files_is_refused_with_the_line() {
        for line in [
            "status /etc/passwd",
            "log-append /var/log/x",
            "writepid run.pid",
            "setenv opt status /etc/shadow",
            "genkey secret /etc/sudoers.d/x",
            "tls-export-cert /etc",
            // OpenVPN stops at 16 words, so it never sees the unclosed quote.
            "status /etc/x 1 2 3 4 5 6 7 8 9 10 11 12 13 14 \"open",
        ] {
            let text = format!("client\ndev tun\nremote 192.0.2.1 1194\n{line}\n");
            let Err(ParseError::Unsupported(message)) = parse_ovpn_conf(&text) else {
                panic!("{line} was accepted");
            };
            assert!(message.contains("could overwrite any file"), "{message}");
            assert!(message.contains("delete that line"), "{message}");
        }
        let Err(ParseError::Unsupported(message)) =
            parse_ovpn_conf("client\ndev tun\nremote 192.0.2.1 1194\nstatus /etc/passwd\n")
        else {
            unreachable!()
        };
        assert!(message.contains("`status /etc/passwd`"), "{message}");
        assert!(
            parse_ovpn_conf("client\ndev tun\nremote 192.0.2.1 1194\nstatus-version 2\n").is_ok()
        );
    }

    /// `OpenVPN` removes whatever is at a management socket's path, as root.
    #[test]
    fn a_profile_with_a_management_interface_is_refused() {
        for line in ["management /etc/sudoers unix", "management 0.0.0.0 7505"] {
            let text = format!("client\ndev tun\nremote 192.0.2.1 1194\n{line}\n");
            let Err(ParseError::Unsupported(message)) = parse_ovpn_conf(&text) else {
                panic!("{line} was accepted");
            };
            assert!(message.contains("delete that line"), "{message}");
        }
    }

    /// Vortix routes on the tunnel device, which is wrong for a layer-2 TAP
    /// (the host would ARP for every destination), so TAP is refused.
    #[test]
    fn tap_profiles_are_refused_with_a_reason() {
        for body in [
            "client\ndev tap\n",
            "client\ndev tap0\n",
            "client\ndev vpn0\ndev-type tap\n",
        ] {
            let error = parse_ovpn_conf(body).unwrap_err().to_string();
            assert!(error.contains("TAP"), "{body}: {error}");
        }
        assert!(parse_ovpn_conf("client\ndev tun\n").is_ok());
    }

    #[test]
    fn a_pull_filter_openvpn_would_refuse_is_refused() {
        for line in [
            "pull-filter ignore\n",
            "pull-filter drop \"route\"\n",
            "pull-filter ignore route 10.0.0.0\n",
        ] {
            let error = parse_ovpn_conf(&format!("client\n{line}")).unwrap_err();
            assert!(error.to_string().contains("pull-filter"), "{line}");
        }
        let parsed = parse_ovpn_conf("client\npull-filter ignore \"dhcp-option DNS\"\n").unwrap();
        assert!(!parsed.pull.pulls("dhcp-option DNS 10.8.0.1"));
        assert!(parsed.pull.pulls("dhcp-option DOMAIN corp.example"));
    }
}
