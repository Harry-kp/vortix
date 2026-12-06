//! Provider accounts: an account, a server catalog and this computer's device
//! key. Each connection is a `WireGuard` profile Vortix writes from them, so the
//! engine runs it like any other; a driver per company turns its API into this
//! model (see `docs/adapters.md`).

mod mullvad;

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderDriver {
    Mullvad,
}

impl ProviderDriver {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mullvad => "Mullvad",
        }
    }

    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Mullvad => "mullvad",
        }
    }

    pub const ALL: [Self; 1] = [Self::Mullvad];
}

/// One server a provider offers.
#[derive(Debug, Clone, PartialEq)]
pub struct Relay {
    pub hostname: String,
    pub country: String,
    pub city: String,
    pub latitude: f64,
    pub longitude: f64,
    pub public_key: String,
    /// `ip:port` to connect to.
    pub endpoint: String,
}

/// A provider's servers and the DNS server inside its tunnels.
#[derive(Debug, Clone, PartialEq)]
pub struct Catalog {
    pub relays: Vec<Relay>,
    pub dns: String,
}

/// This computer, registered with the account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub id: String,
    pub ipv4: String,
    pub ipv6: String,
}

/// `mullvad 1111 2222 3333 4444`: a provider and its account number.
#[must_use]
pub fn account_from_words(words: &str) -> Option<(ProviderDriver, Result<String, String>)> {
    let (first, rest) = words.trim().split_once(char::is_whitespace)?;
    let driver = ProviderDriver::ALL
        .into_iter()
        .find(|driver| first.eq_ignore_ascii_case(driver.slug()))?;
    let account = match driver {
        ProviderDriver::Mullvad => mullvad::account_number(rest),
    };
    Some((driver, account))
}

/// How many servers `fastest` probes.
const PROBES: usize = 8;

/// The servers worth probing, nearest to `position` first: one per city when
/// they span several cities, since servers in one city answer alike.
fn candidates<'a>(relays: &[&'a Relay], position: Option<(f64, f64)>) -> Vec<&'a Relay> {
    let mut picked: Vec<&Relay> = Vec::new();
    let one_city = relays
        .iter()
        .all(|relay| relay.city == relays[0].city && relay.country == relays[0].country);
    for relay in relays {
        if one_city
            || !picked
                .iter()
                .any(|p| p.city == relay.city && p.country == relay.country)
        {
            picked.push(relay);
        }
    }
    if let Some((lat, lon)) = position {
        let distance =
            |relay: &Relay| (relay.latitude - lat).powi(2) + (relay.longitude - lon).powi(2);
        picked.sort_by(|a, b| distance(a).total_cmp(&distance(b)));
    }
    picked.truncate(PROBES);
    picked
}

/// The quickest of `relays` to answer, from the nearest few probed at once;
/// the nearest when none answers.
fn fastest<'a>(relays: &[&'a Relay], position: Option<(f64, f64)>) -> Option<&'a Relay> {
    let picked = candidates(relays, position);
    let latency = |relay: &Relay| {
        let ip = relay.endpoint.rsplit_once(':').map_or("", |(ip, _)| ip);
        crate::telemetry::icmp::measure_latency(ip, 2, std::time::Duration::from_secs(1))
            .map(|stats| stats.latency_ms)
    };
    let measured: Vec<Option<u64>> = std::thread::scope(|scope| {
        let probes: Vec<_> = picked
            .iter()
            .map(|relay| scope.spawn(move || latency(relay)))
            .collect();
        probes
            .into_iter()
            .map(|probe| probe.join().ok().flatten())
            .collect()
    });
    picked
        .iter()
        .zip(measured)
        .filter_map(|(relay, ms)| Some((*relay, ms?)))
        .min_by_key(|(_, ms)| *ms)
        .map(|(relay, _)| relay)
        .or_else(|| picked.first().copied())
}

/// The first line of a provider profile: which device of which provider.
fn header(driver: ProviderDriver, device: &Device) -> String {
    format!("# Provider: {} device {}", driver.slug(), device.id)
}

/// A device id becomes a file name and part of a URL, so it may hold only
/// letters, digits and `-`.
fn is_safe_id(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn read_header(config: &str) -> Option<(ProviderDriver, String)> {
    let rest = config.lines().next()?.strip_prefix("# Provider: ")?;
    let (slug, id) = rest.split_once(" device ")?;
    let driver = ProviderDriver::ALL.into_iter().find(|d| d.slug() == slug)?;
    is_safe_id(id).then(|| (driver, id.to_string()))
}

/// The second line of a provider profile: which server it uses.
fn server_line(relay: &Relay) -> String {
    format!(
        "# Server: {} ({}, {})",
        relay.hostname, relay.city, relay.country
    )
}

/// The `WireGuard` profile for `device` on `relay`.
#[must_use]
pub fn wireguard_config(
    driver: ProviderDriver,
    device: &Device,
    private_key: &str,
    relay: &Relay,
    dns: &str,
) -> String {
    format!(
        "{}\n{}\n[Interface]\nPrivateKey = {private_key}\nAddress = {}, {}\nDNS = {dns}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {}\n",
        header(driver, device),
        server_line(relay),
        device.ipv4,
        device.ipv6,
        relay.public_key,
        relay.endpoint,
    )
}

/// The client for every provider call: errors come back as their status and
/// body, since a provider explains a refusal in the body.
fn agent() -> &'static ureq::Agent {
    static AGENT: std::sync::OnceLock<ureq::Agent> = std::sync::OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::config::Config::builder()
            .http_status_as_error(false)
            .timeout_global(Some(std::time::Duration::from_secs(
                crate::constants::HTTP_TIMEOUT_SECS,
            )))
            .build()
            .new_agent()
    })
}

/// The status and body of a finished request, or why it never finished.
fn reply(
    url: &str,
    response: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<(u16, Vec<u8>), String> {
    let unreachable = |error: ureq::Error| {
        format!(
            "could not reach {}: {error}",
            url.split('/').nth(2).unwrap_or(url)
        )
    };
    let mut response = response.map_err(unreachable)?;
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_vec().map_err(unreachable)?;
    Ok((status, body))
}

fn get(url: &str) -> Result<(u16, Vec<u8>), String> {
    reply(url, agent().get(url).call())
}

fn post(url: &str, bearer: Option<&str>, json: &str) -> Result<(u16, Vec<u8>), String> {
    let mut request = agent().post(url).header("Content-Type", "application/json");
    if let Some(token) = bearer {
        request = request.header("Authorization", format!("Bearer {token}"));
    }
    reply(url, request.send(json))
}

fn delete(url: &str, bearer: &str) -> Result<(u16, Vec<u8>), String> {
    reply(
        url,
        agent()
            .delete(url)
            .header("Authorization", format!("Bearer {bearer}"))
            .call(),
    )
}

fn state_dir() -> Result<PathBuf, String> {
    crate::config::get_config_dir()
        .map(|dir| dir.join("providers"))
        .map_err(|error| format!("cannot resolve the config directory: {error}"))
}

fn token(driver: ProviderDriver, account: &str) -> Result<String, String> {
    match driver {
        ProviderDriver::Mullvad => {
            let (url, body) = mullvad::token_request(account);
            let (_, reply) = post(&url, None, &body)?;
            mullvad::parse_token(&reply)
        }
    }
}

/// A saved server catalog older than this is fetched again.
const CATALOG_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The server catalog: the copy saved here while it is under a day old, else
/// fresh from the provider, else the saved copy at any age when the provider
/// cannot be reached.
pub fn catalog(driver: ProviderDriver) -> Result<Catalog, String> {
    let saved = catalog_path(driver)?;
    if let Some((catalog, age)) = saved_catalog(driver) {
        if age < CATALOG_MAX_AGE {
            return Ok(catalog);
        }
    }
    let url = match driver {
        ProviderDriver::Mullvad => format!("{}/app/v1/relays", mullvad::API),
    };
    match get(&url).and_then(|(_, body)| Ok((parse_catalog(driver, &body)?, body))) {
        Ok((catalog, body)) => {
            if let Err(error) = crate::config::profile_store::write_atomic(&saved, &body) {
                tracing::warn!(%error, "could not save the server list");
            }
            Ok(catalog)
        }
        Err(error) => saved_catalog(driver)
            .map(|(catalog, _)| catalog)
            .ok_or(error),
    }
}

fn parse_catalog(driver: ProviderDriver, body: &[u8]) -> Result<Catalog, String> {
    match driver {
        ProviderDriver::Mullvad => mullvad::parse_relays(body),
    }
}

fn catalog_path(driver: ProviderDriver) -> Result<PathBuf, String> {
    Ok(state_dir()?.join(format!("{}-servers.json", driver.slug())))
}

/// The server catalog saved here and its age, without calling the provider.
#[must_use]
pub fn saved_catalog(driver: ProviderDriver) -> Option<(Catalog, std::time::Duration)> {
    let saved = catalog_path(driver).ok()?;
    let age = std::fs::metadata(&saved)
        .ok()?
        .modified()
        .ok()?
        .elapsed()
        .ok()?;
    let catalog = parse_catalog(driver, &std::fs::read(&saved).ok()?).ok()?;
    Some((catalog, age))
}

/// How many recent choices the server picker offers.
const RECENT: usize = 3;

fn recent_path(driver: ProviderDriver) -> Result<PathBuf, String> {
    Ok(state_dir()?.join(format!("{}-recent", driver.slug())))
}

/// The places chosen last, newest first.
#[must_use]
pub fn recent(driver: ProviderDriver) -> Vec<String> {
    recent_path(driver)
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

fn remember(driver: ProviderDriver, query: &str) {
    let mut list = recent(driver);
    list.retain(|place| place != query);
    list.insert(0, query.to_string());
    list.truncate(RECENT);
    let saved = recent_path(driver).and_then(|path| {
        crate::config::profile_store::write_atomic(
            &path,
            format!("{}\n", list.join("\n")).as_bytes(),
        )
        .map_err(|error| error.to_string())
    });
    if let Err(error) = saved {
        tracing::warn!(%error, "could not save the recent server choice");
    }
}

/// One row of the server picker: what it shows, and the place (as `--server`
/// takes it) it connects to; an empty place means the fastest of all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub label: String,
    pub query: String,
}

/// The server picker's rows: Fastest, the recent choices, then every country
/// followed by its cities.
#[must_use]
pub fn places(catalog: &Catalog, recent: &[String]) -> Vec<Place> {
    let mut all: Vec<Place> = Vec::new();
    for relay in &catalog.relays {
        let mut parts = relay.hostname.splitn(3, '-');
        let (Some(country), Some(city)) = (parts.next(), parts.next()) else {
            continue;
        };
        for place in [
            Place {
                label: relay.country.clone(),
                query: country.to_string(),
            },
            Place {
                label: format!("  {}", relay.city),
                query: format!("{country}-{city}"),
            },
        ] {
            if !all.contains(&place) {
                all.push(place);
            }
        }
    }
    let mut rows = vec![Place {
        label: "Fastest".into(),
        query: String::new(),
    }];
    rows.extend(recent.iter().filter_map(|query| {
        let place = all.iter().find(|place| &place.query == query)?;
        Some(Place {
            label: format!("Recent: {}", place.label.trim()),
            query: query.clone(),
        })
    }));
    rows.extend(all);
    rows
}

/// The rows whose label contains `filter`, ignoring case; a matching city
/// keeps its country above it.
#[must_use]
pub fn filtered<'a>(rows: &'a [Place], filter: &str) -> Vec<&'a Place> {
    let filter = filter.trim().to_lowercase();
    let mut shown: Vec<&Place> = Vec::new();
    let mut country: Option<&Place> = None;
    for row in rows {
        let city = row.label.starts_with(' ');
        if !city {
            country = Some(row);
        }
        if !row.label.to_lowercase().contains(&filter) {
            continue;
        }
        if let Some(parent) = country.filter(|parent| city && !shown.contains(parent)) {
            shown.push(parent);
        }
        shown.push(row);
    }
    shown
}

/// Where this computer is, by the provider's own lookup.
fn position(driver: ProviderDriver) -> Option<(f64, f64)> {
    match driver {
        ProviderDriver::Mullvad => get(mullvad::WHERE_AM_I)
            .ok()
            .and_then(|(_, body)| mullvad::parse_position(&body)),
    }
}

/// Servers matching `query`: a hostname, a hostname prefix such as `se` or
/// `se-got`, or a country or city name.
#[must_use]
pub fn matching<'a>(catalog: &'a Catalog, query: &str) -> Vec<&'a Relay> {
    let query = query.trim().to_ascii_lowercase();
    let prefix = format!("{query}-");
    catalog
        .relays
        .iter()
        .filter(|relay| {
            let host = relay.hostname.to_ascii_lowercase();
            host == query
                || host.starts_with(&prefix)
                || relay.country.eq_ignore_ascii_case(&query)
                || relay.city.eq_ignore_ascii_case(&query)
        })
        .collect()
}

/// Point a provider profile at `relay`; its device, key and DNS stay.
pub fn set_server(config_path: &Path, relay: &Relay) -> Result<(), String> {
    let text = std::fs::read_to_string(config_path)
        .map_err(|error| format!("cannot read {}: {error}", config_path.display()))?;
    if read_header(&text).is_none() {
        return Err("only a provider profile such as Mullvad has servers to choose".into());
    }
    let mut config = String::new();
    for line in text.lines() {
        let line = if line.starts_with("# Server: ") {
            server_line(relay)
        } else if line.starts_with("PublicKey = ") {
            format!("PublicKey = {}", relay.public_key)
        } else if line.starts_with("Endpoint = ") {
            format!("Endpoint = {}", relay.endpoint)
        } else {
            line.to_string()
        };
        config.push_str(&line);
        config.push('\n');
    }
    crate::config::profile_store::write_atomic(config_path, config.as_bytes())
        .map_err(|error| format!("cannot save the server choice: {error}"))
}

/// Move a provider profile to the fastest server matching `query`, or of all
/// when it is empty.
/// Returns the chosen server's line, e.g. `se-got-wg-001 (Gothenburg, Sweden)`.
pub fn choose_server(config_path: &Path, query: &str) -> Result<String, String> {
    let (driver, _) = device_of(config_path)
        .ok_or("--server works only on a provider profile such as Mullvad")?;
    let catalog = catalog(driver)?;
    let query = query.trim();
    let found = if query.is_empty() {
        catalog.relays.iter().collect()
    } else {
        matching(&catalog, query)
    };
    if found.is_empty() {
        return Err(format!(
            "{} has no server matching '{query}'; try a country, a city or a hostname",
            driver.name()
        ));
    }
    let relay = fastest(&found, position(driver)).ok_or("no server answered")?;
    set_server(config_path, relay)?;
    if !query.is_empty() {
        remember(driver, query);
    }
    Ok(server_line(relay)
        .trim_start_matches("# Server: ")
        .to_string())
}

/// The server a provider profile uses, e.g. `se-got-wg-001 (Gothenburg, Sweden)`.
#[must_use]
pub fn server_of(config_path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(config_path).ok()?;
    read_header(&text)?;
    text.lines()
        .nth(1)?
        .strip_prefix("# Server: ")
        .map(str::to_string)
}

/// Register this computer with `account` and write its profile, on the fastest
/// nearby server, where imports are staged. Returns the staged file.
pub fn add(driver: ProviderDriver, account: &str) -> Result<PathBuf, String> {
    let catalog = catalog(driver)?;
    let every: Vec<&Relay> = catalog.relays.iter().collect();
    let relay = fastest(&every, position(driver))
        .ok_or_else(|| format!("{} lists no servers right now", driver.name()))?
        .clone();
    let (private_key, public_key) = crate::wireguard::generate_keypair()?;
    let token = token(driver, account)?;
    let device = match driver {
        ProviderDriver::Mullvad => {
            let (url, body) = mullvad::device_request(&public_key);
            let (_, reply) = post(&url, Some(&token), &body)?;
            mullvad::parse_device(&reply)?
        }
    };
    if !is_safe_id(&device.id) {
        return Err(format!(
            "{} returned a device id Vortix cannot use",
            driver.name()
        ));
    }
    // The account number is kept for removing this device again.
    let dir = state_dir()?;
    crate::config::owned_file::create_private_dir_all(&dir)
        .map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
    crate::config::secret::write_secret_file(&dir.join(&device.id), account.as_bytes())
        .map_err(|error| format!("cannot save the account: {error}"))?;
    let staged = crate::config::get_config_dir()
        .map_err(|error| format!("cannot resolve the download directory: {error}"))?
        .join("downloads");
    crate::config::owned_file::create_private_dir_all(&staged)
        .map_err(|error| format!("cannot create the download directory: {error}"))?;
    let path =
        crate::config::profiles::get_unique_path(&staged, &format!("{}.conf", driver.slug()));
    let config = wireguard_config(driver, &device, &private_key, &relay, &catalog.dns);
    crate::config::secret::write_secret_file(&path, config.as_bytes())
        .map_err(|error| format!("cannot stage the {} profile: {error}", driver.name()))?;
    Ok(path)
}

/// The provider device a profile file belongs to, if a provider wrote it.
#[must_use]
pub fn device_of(config_path: &Path) -> Option<(ProviderDriver, String)> {
    std::fs::read_to_string(config_path)
        .ok()
        .and_then(|text| read_header(&text))
}

/// Remove `device` from its account, after its profile is deleted.
pub fn release(driver: ProviderDriver, device: &str) -> Result<(), String> {
    let saved = state_dir()?.join(device);
    let account = std::fs::read_to_string(&saved).map_err(|_| {
        format!(
            "the {} account for this profile is not saved here",
            driver.name()
        )
    })?;
    let token = token(driver, account.trim())?;
    let status = match driver {
        ProviderDriver::Mullvad => delete(&mullvad::device_url(device), &token)?.0,
    };
    // Already gone counts as removed.
    if !(status == 204 || status == 404) {
        return Err(format!(
            "{} kept this device (HTTP {status})",
            driver.name()
        ));
    }
    let _ = std::fs::remove_file(saved);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn relay(hostname: &str, latitude: f64, longitude: f64) -> Relay {
        Relay {
            hostname: hostname.into(),
            country: "Sweden".into(),
            city: "Gothenburg".into(),
            latitude,
            longitude,
            public_key: "c2VydmVy".into(),
            endpoint: "185.213.154.68:51820".into(),
        }
    }

    #[test]
    fn a_provider_name_and_an_account_number_add_an_account() {
        let (driver, account) = account_from_words("Mullvad 1111 2222 3333 4444").unwrap();
        assert_eq!(
            (driver, account),
            (ProviderDriver::Mullvad, Ok("1111222233334444".into()))
        );
        assert!(account_from_words("mullvad 12").unwrap().1.is_err());
        assert!(account_from_words("netbird https://x").is_none());
        assert!(account_from_words("mullvad").is_none());
    }

    #[test]
    fn nearby_servers_are_probed_one_per_city_unless_all_share_one() {
        let mut far = relay("far", 0.0, 100.0);
        far.city = "Far".into();
        let near = relay("near", 52.0, 5.0);
        let mut other_city = relay("near-2", 52.0, 5.0);
        other_city.city = "Malmo".into();
        let picked = candidates(&[&far, &near, &other_city], Some((52.37, 4.9)));
        let names: Vec<_> = picked.iter().map(|r| r.hostname.as_str()).collect();
        assert_eq!(names, ["near", "near-2", "far"]);
        let twin = relay("twin", 0.0, 0.0);
        let picked = candidates(&[&near, &twin], None);
        assert_eq!(picked.len(), 2, "one city: every server is a candidate");
    }

    #[test]
    fn servers_match_by_hostname_prefix_country_or_city() {
        let mut berlin = relay("de-ber-wg-001", 0.0, 0.0);
        berlin.country = "Germany".into();
        berlin.city = "Berlin".into();
        let catalog = Catalog {
            relays: vec![relay("se-got-wg-001", 0.0, 0.0), berlin],
            dns: "10.64.0.1".into(),
        };
        let names = |query: &str| -> Vec<String> {
            matching(&catalog, query)
                .iter()
                .map(|r| r.hostname.clone())
                .collect()
        };
        assert_eq!(names("se"), ["se-got-wg-001"]);
        assert_eq!(names("DE-BER-WG-001"), ["de-ber-wg-001"]);
        assert_eq!(names("berlin"), ["de-ber-wg-001"]);
        assert_eq!(names("Sweden"), ["se-got-wg-001"]);
        assert!(names("s").is_empty());
    }

    #[test]
    fn the_picker_lists_fastest_recent_then_countries_with_their_cities() {
        let mut berlin = relay("de-ber-wg-001", 0.0, 0.0);
        berlin.country = "Germany".into();
        berlin.city = "Berlin".into();
        let catalog = Catalog {
            relays: vec![
                berlin,
                relay("se-got-wg-001", 0.0, 0.0),
                relay("se-got-wg-002", 0.0, 0.0),
            ],
            dns: "10.64.0.1".into(),
        };
        let rows = places(&catalog, &["se-got".into(), "gone".into()]);
        let shown: Vec<(&str, &str)> = rows
            .iter()
            .map(|row| (row.label.as_str(), row.query.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                ("Fastest", ""),
                ("Recent: Gothenburg", "se-got"),
                ("Germany", "de"),
                ("  Berlin", "de-ber"),
                ("Sweden", "se"),
                ("  Gothenburg", "se-got"),
            ]
        );
        let found: Vec<&str> = filtered(&rows, "BER")
            .iter()
            .map(|row| row.label.as_str())
            .collect();
        assert_eq!(found, ["Germany", "  Berlin"]);
    }

    #[test]
    fn a_new_server_keeps_the_device_key_and_dns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mullvad.conf");
        let device = Device {
            id: "d1".into(),
            ipv4: "10.68.1.2/32".into(),
            ipv6: "fc00::2/128".into(),
        };
        let first = relay("se-got-wg-001", 0.0, 0.0);
        std::fs::write(
            &path,
            wireguard_config(
                ProviderDriver::Mullvad,
                &device,
                "cHJpdg==",
                &first,
                "10.64.0.1",
            ),
        )
        .unwrap();
        let mut next = relay("de-ber-wg-001", 0.0, 0.0);
        next.city = "Berlin".into();
        next.country = "Germany".into();
        next.public_key = "ZGU=".into();
        next.endpoint = "193.27.14.2:51820".into();
        set_server(&path, &next).unwrap();
        let expected = wireguard_config(
            ProviderDriver::Mullvad,
            &device,
            "cHJpdg==",
            &next,
            "10.64.0.1",
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        assert_eq!(
            server_of(&path).as_deref(),
            Some("de-ber-wg-001 (Berlin, Germany)")
        );
        std::fs::write(&path, "[Interface]\n").unwrap();
        assert!(set_server(&path, &next).is_err());
        assert_eq!(server_of(&path), None);
    }

    /// A full tunnel through the server, the provider's DNS, and a first line
    /// that names the device it belongs to.
    #[test]
    fn the_profile_is_a_full_wireguard_tunnel_that_names_its_device() {
        let device = Device {
            id: "d1".into(),
            ipv4: "10.68.1.2/32".into(),
            ipv6: "fc00::2/128".into(),
        };
        let config = wireguard_config(
            ProviderDriver::Mullvad,
            &device,
            "cHJpdg==",
            &relay("se-got-wg-001", 0.0, 0.0),
            "10.64.0.1",
        );
        let parsed = crate::wireguard::parser::parse_wg_conf(&config).unwrap();
        assert!(parsed.has_dns());
        assert!(config.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(config.contains("Endpoint = 185.213.154.68:51820"));
        assert!(config.contains("# Server: se-got-wg-001 (Gothenburg, Sweden)"));
        assert_eq!(
            read_header(&config),
            Some((ProviderDriver::Mullvad, "d1".into()))
        );
        assert_eq!(read_header("[Interface]\n"), None);
        assert_eq!(
            read_header("# Provider: mullvad device ../../etc/x\n"),
            None
        );
        assert_eq!(read_header("# Provider: mullvad device \n"), None);
    }
}
