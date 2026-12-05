//! The user's VPN profiles: import, load, and the in-memory record.

use crate::config::profile_store::FsProfileStore;
use crate::constants;
use crate::logger::{self, LogLevel};
use crate::profile::{Profile, ProfileId, ProtocolKind};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use zeroize::Zeroizing;

/// VPN profile configuration.
///
/// Represents a saved VPN configuration file that can be used to establish connections.
#[derive(Clone, Debug)]
pub struct VpnProfile {
    /// Stable identity loaded from the profile's sidecar.
    pub id: ProfileId,
    /// Display name for the profile.
    pub name: String,
    /// VPN protocol type (`WireGuard` or `OpenVPN`).
    pub protocol: ProtocolKind,
    /// Geographic location or server identifier.
    pub location: String,
    /// Path to the configuration file on disk.
    pub config_path: PathBuf,
    /// Last time this profile was used.
    pub last_used: Option<SystemTime>,
    /// Optional group label from the sidecar.
    pub group: Option<String>,
}

/// Import a VPN profile from a file
pub fn import_profile(path: &Path) -> Result<VpnProfile, String> {
    let profiles_dir =
        get_profiles_dir().map_err(|e| format!("Failed to get profiles directory: {e}"))?;
    let prepared = prepare_profile_import(path, &profiles_dir)?;
    commit_profile_import(prepared, &profiles_dir)
}

/// Memory-only validated import. The private body is intentionally not
/// serializable and crosses only the injected profile-mutation boundary.
pub(crate) struct PreparedProfileImport {
    profile: VpnProfile,
    stored: Profile,
    raw_body: Zeroizing<Box<[u8]>>,
}

/// Why a file with this extension cannot be a profile.
fn unsupported_file_type(extension: &str) -> String {
    let file_type = if extension.is_empty() {
        "no extension".to_string()
    } else {
        format!(".{extension}")
    };
    let unzip = if extension == "zip" {
        "; unzip it and import the folder"
    } else {
        ""
    };
    format!(
        "Unsupported file type: {file_type} (expected .conf, .ovpn or {}){unzip}",
        crate::mesh::MeshDriver::extensions()
    )
}

pub(crate) fn prepare_profile_import(
    path: &Path,
    profiles_dir: &Path,
) -> Result<PreparedProfileImport, String> {
    logger::log(
        LogLevel::Debug,
        "IMPORT",
        format!("Importing profile from: {}", path.display()),
    );

    // Check file size before reading
    let metadata = fs::metadata(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            let message = format!("File not found: {}", path.display());
            logger::log(LogLevel::Error, "IMPORT", message.as_str());
            message
        } else {
            format!("Cannot read file metadata: {error}")
        }
    })?;
    if metadata.len() > constants::MAX_CONFIG_SIZE_BYTES {
        return Err(format!(
            "File too large ({} bytes). VPN configs should be under 1 MB",
            metadata.len()
        ));
    }
    if metadata.len() == 0 {
        return Err("File is empty".to_string());
    }

    // Determine protocol from extension
    let extension = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let mesh = crate::mesh::MeshDriver::from_extension(&extension);
    if !matches!(extension.as_str(), "conf" | "ovpn") && mesh.is_none() {
        return Err(unsupported_file_type(&extension));
    }

    let mut content = fs::read_to_string(path).map_err(|e| {
        let message = if e.kind() == std::io::ErrorKind::InvalidData {
            "The file is not text, so it is not a VPN profile".to_string()
        } else {
            format!("Failed to read file: {e}")
        };
        logger::log(LogLevel::Error, "IMPORT", message.as_str());
        message
    })?;
    // Windows editors add a byte-order mark that wg-quick does not skip.
    if content.starts_with('\u{feff}') {
        content.drain(..'\u{feff}'.len_utf8());
    }

    let protocol = match (extension.as_str(), mesh) {
        (_, Some(driver)) => ProtocolKind::Mesh(driver),
        ("ovpn", None) => ProtocolKind::OpenVpn,
        _ => crate::profile::detect_conf_protocol(&content)?,
    };

    if protocol == ProtocolKind::WireGuard {
        let interface_name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| "WireGuard profile filename is not valid UTF-8".to_string())?;
        crate::profile::validate_wireguard_interface_name(interface_name).map_err(|reason| {
            format!("'{interface_name}' is not a usable profile name. {reason}. Rename the file (for example, to wg07.conf) and import it again")
        })?;
    }

    // Extract and validate profile info
    let (name, location) = match protocol {
        ProtocolKind::WireGuard => parse_wireguard_config(&content, path)?,
        ProtocolKind::OpenVpn => parse_openvpn_config(&content, path)?,
        ProtocolKind::Mesh(_) => parse_mesh_config(&content, path)?,
    };

    crate::profile::validate_profile_name(&name)
        .map_err(|reason| format!("{reason}. Rename the file and import it again"))?;
    let dest_filename = format!("{name}.{extension}");

    // Ensure unique destination path to avoid overwriting existing profiles
    let dest_path = crate::config::profiles::get_unique_path(profiles_dir, &dest_filename);

    // Update name if filename changed (e.g. from "client" to "client(1)")
    let name = dest_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&name)
        .to_string();

    let id =
        ProfileId::generate().map_err(|error| format!("Failed to create profile ID: {error}"))?;
    let stored = Profile::new(id.clone(), &name, protocol, dest_path.clone());
    Ok(PreparedProfileImport {
        stored,
        raw_body: Zeroizing::new(content.into_bytes().into_boxed_slice()),
        profile: VpnProfile {
            id,
            name,
            protocol,
            location,
            config_path: dest_path,
            last_used: None,
            group: None,
        },
    })
}

pub(crate) fn commit_profile_import(
    prepared: PreparedProfileImport,
    profiles_dir: &Path,
) -> Result<VpnProfile, String> {
    let profile = prepared.profile.clone();
    FsProfileStore::new(profiles_dir.to_path_buf())
        .insert(&prepared.stored, prepared.raw_body.as_ref())
        .map_err(|error| format!("Failed to persist profile identity: {error}"))?;
    logger::log(
        LogLevel::Info,
        "IMPORT",
        format!(
            "✓ Imported '{}' ({}) → {}",
            prepared.profile.name,
            prepared.profile.protocol,
            prepared.profile.config_path.display()
        ),
    );
    drop(prepared);
    Ok(profile)
}

/// Parse and **validate** a `WireGuard` config file.
///
/// Required fields: `[Interface]`, `PrivateKey`, `Address`, `[Peer]`, `PublicKey`, `Endpoint`.
fn parse_wireguard_config(content: &str, path: &Path) -> Result<(String, String), String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let parsed = crate::wireguard::parser::parse_wg_conf(content)
        .map_err(|error| format!("Invalid WireGuard config: {error}"))?;
    if !parsed.has_interface {
        return Err("Missing [Interface] section in WireGuard config".to_string());
    }
    if parsed.peers.is_empty() {
        return Err("Missing [Peer] section in WireGuard config".to_string());
    }
    let mut missing = Vec::new();
    if !parsed.has_private_key {
        missing.push("PrivateKey");
    }
    if parsed.addresses.is_empty() {
        missing.push("Address");
    }
    if parsed.peers.iter().all(|peer| peer.public_key.is_empty()) {
        missing.push("PublicKey (in [Peer])");
    }
    if parsed.peers.iter().all(|peer| peer.endpoint_host.is_none()) {
        missing.push("Endpoint (in [Peer])");
    }
    if !missing.is_empty() {
        return Err(format!(
            "Invalid WireGuard config — missing required fields: {}",
            missing.join(", ")
        ));
    }
    let location = derive_location_from_name(&name);
    Ok((name, location))
}

fn parse_mesh_config(content: &str, path: &Path) -> Result<(String, String), String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();
    let (host, _) = crate::mesh::MeshProfile::parse(content)?.server()?;
    Ok((name, host))
}

/// Parse and **validate** an `OpenVPN` config file.
///
/// Required: `remote` directive. Must also contain at least one `OpenVPN`-specific
/// directive (`client`, `dev`, `proto`, `ca`, `cert`, `key`, `tls-auth`, `tls-crypt`)
/// to distinguish from random text files.
fn parse_openvpn_config(content: &str, path: &Path) -> Result<(String, String), String> {
    let name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();

    let parsed = crate::openvpn::parser::parse_ovpn_conf(content).map_err(|e| e.to_string())?;
    let mut has_openvpn_structure = false;

    // Known OpenVPN directives (presence of any confirms this is an OpenVPN config)
    let openvpn_directives = [
        "client",
        "dev ",
        "dev\t",
        "proto ",
        "proto\t",
        "ca ",
        "cert ",
        "key ",
        "tls-auth",
        "tls-crypt",
        "cipher ",
        "auth ",
        "resolv-retry",
        "nobind",
        "persist-key",
        "persist-tun",
        "verb ",
        "remote-cert-tls",
        "comp-lzo",
    ];
    // OpenVPN inline blocks
    let openvpn_blocks = ["<ca>", "<cert>", "<key>", "<tls-auth>", "<tls-crypt>"];

    for line in content.lines() {
        let trimmed = line.trim();
        let lower_line = trimmed.to_lowercase();

        // Check for any OpenVPN directive
        if !has_openvpn_structure
            && (lower_line == "client"
                || openvpn_directives.iter().any(|d| lower_line.starts_with(d))
                || openvpn_blocks.iter().any(|b| lower_line.starts_with(b)))
        {
            has_openvpn_structure = true;
        }
    }

    if parsed.remotes.is_empty() {
        return Err("No 'remote' directive found in OpenVPN config".to_string());
    }

    if !has_openvpn_structure {
        return Err(
            "File has a 'remote' line but no OpenVPN directives (client, dev, proto, etc.)"
                .to_string(),
        );
    }

    let location = derive_location_from_name(&name);
    Ok((name, location))
}

/// Derive location from profile name
///
/// IMPORTANT: This is a best-effort heuristic based on common naming patterns.
/// It's NOT reliable for security decisions. The actual VPN server location
/// should ideally be verified through:
/// 1. Parsing the VPN config for embedded location metadata
/// 2. `GeoIP` lookup of the endpoint IP address
/// 3. User-provided manual override (recommended)
///
/// This function should be considered a "display hint" only, not ground truth.
fn derive_location_from_name(name: &str) -> String {
    let name_lower = name.to_lowercase();

    // Check for explicit location markers in common VPN filename formats
    // Examples: "us-newyork-001.conf", "de-frankfurt.ovpn", "uk_london.conf"

    // First try to extract from common VPN provider patterns:
    // Format: <country>-<city>-<number>
    // Format: <country>_<city>
    // Format: <city>-<country>

    // Check longer/more specific patterns first to avoid false matches
    // These are ONLY matched if they appear as distinct components
    let city_patterns = [
        ("frankfurt", "Frankfurt, DE"),
        ("amsterdam", "Amsterdam, NL"),
        ("losangeles", "Los Angeles, US"),
        ("los-angeles", "Los Angeles, US"),
        ("newyork", "New York, US"),
        ("new-york", "New York, US"),
        ("tokyo", "Tokyo, JP"),
        ("london", "London, GB"),
        ("paris", "Paris, FR"),
        ("singapore", "Singapore, SG"),
        ("sydney", "Sydney, AU"),
        ("toronto", "Toronto, CA"),
        ("zurich", "Zurich, CH"),
    ];

    for (pattern, location) in city_patterns {
        if name_lower.contains(pattern) {
            return location.to_string();
        }
    }

    // Check country codes ONLY at start or after delimiter to avoid false positives
    // BAD: "business" contains "us" → marked as US
    // GOOD: "us-server" starts with "us" → marked as US
    let country_patterns = [
        ("nl-", "Netherlands"),
        ("us-", "United States"),
        ("uk-", "United Kingdom"),
        ("gb-", "United Kingdom"),
        ("de-", "Germany"),
        ("fr-", "France"),
        ("jp-", "Japan"),
        ("ca-", "Canada"),
        ("au-", "Australia"),
        ("sg-", "Singapore"),
        ("ch-", "Switzerland"),
        ("se-", "Sweden"),
        ("es-", "Spain"),
        ("it-", "Italy"),
    ];

    for (pattern, location) in country_patterns {
        if name_lower.starts_with(pattern) {
            return location.to_string();
        }
    }

    // Check for country codes at start (without dash) - more lenient
    // But only match 2-letter codes at the very start
    // Guard against non-ASCII characters (country codes are always ASCII)
    if name_lower.len() >= 2 && name_lower.is_char_boundary(2) {
        let prefix = &name_lower[..2];
        let rest = &name_lower[2..];

        // Only match if followed by number, underscore, or end of string
        // This avoids: "desktop" (de), "business" (us), "cache" (ca)
        let valid_separator = rest.is_empty()
            || rest.starts_with('_')
            || rest.starts_with('-')
            || rest.chars().next().is_some_and(|c| c.is_ascii_digit());

        if valid_separator {
            let country_codes = [
                ("nl", "Netherlands"),
                ("us", "United States"),
                ("uk", "United Kingdom"),
                ("gb", "United Kingdom"),
                ("de", "Germany"),
                ("fr", "France"),
                ("jp", "Japan"),
                ("ca", "Canada"),
                ("au", "Australia"),
                ("sg", "Singapore"),
                ("ch", "Switzerland"),
                ("se", "Sweden"),
                ("es", "Spain"),
                ("it", "Italy"),
            ];

            for (code, location) in country_codes {
                if prefix == code {
                    return location.to_string();
                }
            }
        }
    }

    // Default: Cannot reliably determine location from filename
    crate::constants::MSG_UNKNOWN.to_string()
}

/// Load all profiles from the profiles directory
#[must_use]
pub fn load_profiles() -> Vec<VpnProfile> {
    logger::log(LogLevel::Debug, "PROFILE", "Loading profiles from disk…");

    let Ok(profiles_dir) = get_profiles_dir() else {
        logger::log(
            LogLevel::Warning,
            "PROFILE",
            "Could not access profiles directory",
        );
        return Vec::new();
    };
    load_profiles_from(&profiles_dir)
}

/// Load the authenticated profile catalog from an explicit directory.
#[must_use]
pub(crate) fn load_profiles_from(profiles_dir: &Path) -> Vec<VpnProfile> {
    let store = FsProfileStore::new(profiles_dir.to_path_buf());
    let summaries = match store.list() {
        Ok(summaries) => summaries,
        Err(error) => {
            logger::log(
                LogLevel::Error,
                "PROFILE",
                format!("Profile identity validation failed: {error}"),
            );
            return Vec::new();
        }
    };
    let mut profiles = Vec::new();
    let mut errors = 0;
    for summary in summaries {
        let protocol = summary.protocol;
        let path = profiles_dir.join(&summary.config_file);
        if let Ok(content) = fs::read_to_string(&path) {
            let result = match protocol {
                ProtocolKind::WireGuard => parse_wireguard_config(&content, &path),
                ProtocolKind::OpenVpn => parse_openvpn_config(&content, &path),
                ProtocolKind::Mesh(_) => parse_mesh_config(&content, &path),
            };
            match result {
                Ok((name, location)) => {
                    // Enforce secure permissions (chmod 600) whenever loaded
                    if let Ok(metadata) = fs::metadata(&path) {
                        let mut perms = metadata.permissions();
                        if perms.mode() & 0o777 != 0o600 {
                            perms.set_mode(0o600);
                            // The log used to claim the fix regardless of the
                            // result, so a profile holding private keys could
                            // stay world-readable while the log said it had
                            // been tightened.
                            match fs::set_permissions(&path, perms) {
                                Ok(()) => logger::log(
                                    LogLevel::Debug,
                                    "PROFILE",
                                    format!("Fixed permissions for '{name}'"),
                                ),
                                Err(error) => logger::log(
                                    LogLevel::Warning,
                                    "PROFILE",
                                    format!(
                                        "'{name}' is readable by other accounts and could not be \
                                         restricted: {error}"
                                    ),
                                ),
                            }
                        }
                    }

                    profiles.push(VpnProfile {
                        id: summary.id,
                        name,
                        protocol,
                        location,
                        config_path: path.clone(),
                        last_used: summary.last_used,
                        group: summary.group,
                    });
                }
                Err(e) => {
                    logger::log(
                        LogLevel::Warning,
                        "PROFILE",
                        format!("Skipped {}: {}", path.display(), e),
                    );
                    errors += 1;
                }
            }
        } else {
            errors += 1;
        }
    }

    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for profile in &profiles {
        *counts.entry(profile.protocol.to_string()).or_default() += 1;
    }
    let mut parts = counts
        .iter()
        .map(|(protocol, count)| format!("{count} {protocol}"))
        .collect::<Vec<_>>();
    if errors > 0 {
        parts.push(format!("{errors} skipped"));
    }
    logger::log(
        LogLevel::Info,
        "PROFILE",
        if parts.is_empty() {
            "Loaded 0 profiles".to_string()
        } else {
            format!("Loaded {} profiles ({})", profiles.len(), parts.join(", "))
        },
    );

    profiles
}

/// Returns the VPN profiles directory path.
///
/// Creates the directory at `~/.config/vortix/profiles` if it doesn't exist.
///
/// # Errors
///
/// Returns an error if directory creation fails.
pub fn get_profiles_dir() -> std::io::Result<std::path::PathBuf> {
    let root = crate::config::get_config_dir()?;
    let path = root.join(crate::constants::PROFILES_DIR_NAME);

    // Unconditional: `create_user_dir` is idempotent, and running it on an
    // existing directory is what repairs the mode of an older install.
    crate::config::owned_file::create_user_dir(&path)?;

    Ok(path)
}

/// `dir/filename`, or `dir/<stem>_<n>.<ext>` with the first free `n`. A
/// `.conf` stem is the `WireGuard` interface name, so it is shortened to keep
/// the suffixed name within the interface-name limit.
#[must_use]
pub fn get_unique_path(dir: &std::path::Path, filename: &str) -> std::path::PathBuf {
    let path_obj = std::path::Path::new(filename);
    let stem = path_obj
        .file_stem()
        .map_or(filename, |s| s.to_str().unwrap_or(filename));
    let ext = path_obj
        .extension()
        .and_then(|e| e.to_str())
        .filter(|e| !e.is_empty());
    let mut path = dir.join(filename);
    let mut counter = 1;
    while path.exists() {
        let suffix = format!("_{counter}");
        let mut keep = stem.len();
        if ext == Some("conf") {
            keep = keep.min(
                crate::profile::MAX_WIREGUARD_INTERFACE_NAME_BYTES.saturating_sub(suffix.len()),
            );
            while !stem.is_char_boundary(keep) {
                keep -= 1;
            }
        }
        let base = format!("{}{suffix}", &stem[..keep]);
        path = dir.join(ext.map_or(base.clone(), |e| format!("{base}.{e}")));
        counter += 1;
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile_id(byte: u8) -> ProfileId {
        ProfileId::parse(format!("{byte:02x}").repeat(32)).unwrap()
    }

    #[test]
    fn load_profiles_uses_the_sidecar_config_file() {
        let profiles_dir = tempfile::tempdir().unwrap();
        let config_path = profiles_dir.path().join("corp.conf");
        let profile = Profile::new(
            profile_id(1),
            "corp",
            ProtocolKind::OpenVpn,
            config_path.clone(),
        );
        let store = FsProfileStore::new(profiles_dir.path().to_path_buf());
        store
            .insert(&profile, b"client\ndev tun\nremote vpn.example.com 1194\n")
            .unwrap();
        store.touch(&profile.id).unwrap();

        let loaded = load_profiles_from(profiles_dir.path());

        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].protocol, ProtocolKind::OpenVpn);
        assert_eq!(loaded[0].config_path, config_path);
        assert!(
            loaded[0].last_used.is_some(),
            "the stable-ID sidecar timestamp must survive catalog loading"
        );
    }

    #[test]
    fn test_derive_location_us() {
        assert_eq!(derive_location_from_name("us-east-1"), "United States");
        assert_eq!(derive_location_from_name("us-west"), "United States");
        // This should NOT match "us" in "business" - improved logic
        assert_eq!(derive_location_from_name("business-vpn"), "Unknown");
    }

    #[test]
    fn test_derive_location_eu() {
        assert_eq!(derive_location_from_name("nl-01"), "Netherlands");
        assert_eq!(derive_location_from_name("de-berlin"), "Germany");
        assert_eq!(derive_location_from_name("uk-server"), "United Kingdom");
        assert_eq!(derive_location_from_name("fr-01"), "France");
        // This should NOT match "de" in "desktop" - improved logic
        assert_eq!(derive_location_from_name("desktop-server"), "Unknown");
    }

    #[test]
    fn test_derive_location_asia() {
        assert_eq!(derive_location_from_name("jp-01"), "Japan");
        assert_eq!(derive_location_from_name("sg-01"), "Singapore");
        assert_eq!(derive_location_from_name("tokyo-server"), "Tokyo, JP");
    }

    #[test]
    fn test_derive_location_unknown() {
        assert_eq!(derive_location_from_name("my-vpn"), "Unknown");
        assert_eq!(derive_location_from_name("server-01"), "Unknown");
        // Edge cases that should NOT be misidentified as country codes
        assert_eq!(derive_location_from_name("usa-server"), "Unknown"); // does not contain exact "us-" token
        assert_eq!(derive_location_from_name("cache-server"), "Unknown"); // does not contain exact "ca-" token
    }

    #[test]
    fn test_derive_location_cities() {
        assert_eq!(derive_location_from_name("london-server"), "London, GB");
        assert_eq!(derive_location_from_name("paris-vpn"), "Paris, FR");
        assert_eq!(derive_location_from_name("amsterdam-01"), "Amsterdam, NL");
        assert_eq!(derive_location_from_name("frankfurt-dc"), "Frankfurt, DE");
        assert_eq!(derive_location_from_name("tokyo-primary"), "Tokyo, JP");
    }

    #[test]
    fn test_parse_wireguard_config_basic() {
        let config = r"
[Interface]
PrivateKey = abc123
Address = 10.0.0.2/32

[Peer]
PublicKey = xyz789
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0
";
        let path = std::path::Path::new("/tmp/us-east.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_ok());
        let (name, _location) = result.unwrap();
        assert_eq!(name, "us-east");
    }

    #[test]
    fn test_parse_wireguard_config_no_endpoint() {
        let config = r"
[Interface]
PrivateKey = abc123
Address = 10.0.0.2/32

[Peer]
PublicKey = xyz789
AllowedIPs = 0.0.0.0/0
";
        let path = std::path::Path::new("/tmp/test.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Endpoint"));
    }

    #[test]
    fn test_parse_openvpn_config_basic() {
        let config = r"
client
dev tun
proto udp
remote vpn.example.com 1194
resolv-retry infinite
";
        let path = std::path::Path::new("/tmp/nl-amsterdam.ovpn");
        let result = parse_openvpn_config(config, path);
        assert!(result.is_ok());
        let (name, _location) = result.unwrap();
        assert_eq!(name, "nl-amsterdam");
    }

    #[test]
    fn test_parse_openvpn_config_no_remote() {
        let config = r"
client
dev tun
proto udp
";
        let path = std::path::Path::new("/tmp/test.ovpn");
        let result = parse_openvpn_config(config, path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("No 'remote' directive"));
    }

    #[test]
    fn test_import_profile_nonexistent_file() {
        let path = std::path::Path::new("/nonexistent/path/file.conf");
        let result = import_profile(path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("File not found"));
    }

    #[test]
    fn test_import_profile_unsupported_extension() {
        let dir = tempfile::Builder::new()
            .prefix("vortix_test_")
            .tempdir()
            .unwrap();
        let path = dir.path().join("test.txt");
        std::fs::write(&path, "test content").unwrap();

        let result = import_profile(&path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Unsupported file type"));
    }

    #[test]
    fn importing_a_zip_or_binary_file_says_what_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let binary = [0x50, 0x4b, 0x03, 0x04, 0xff, 0xfe, 0x00, 0x9c];
        let zip = dir.path().join("mullvad.zip");
        std::fs::write(&zip, binary).unwrap();
        let error = import_profile(&zip).unwrap_err();
        assert!(
            error.contains(".zip") && error.contains("unzip it"),
            "{error}"
        );

        let conf = dir.path().join("blob.conf");
        std::fs::write(&conf, binary).unwrap();
        let error = import_profile(&conf).unwrap_err();
        assert!(error.contains("not text"), "{error}");
    }

    #[test]
    fn prepare_import_rejects_wireguard_filename_that_wg_quick_cannot_use() {
        let source = tempfile::tempdir().unwrap();
        let profiles = tempfile::tempdir().unwrap();
        let path = source.path().join("07-wireguard-split-ip.conf");
        std::fs::write(
            &path,
            "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz\nEndpoint = 192.0.2.1:51820\n",
        )
        .unwrap();

        let Err(error) = prepare_profile_import(&path, profiles.path()) else {
            panic!("invalid WireGuard filename must be rejected");
        };

        assert!(error.contains("'07-wireguard-split-ip' is not a usable profile name"));
        assert!(error.contains("1–15 characters"));
        assert!(error.contains("Rename the file"));
        assert!(error.contains("wg07.conf"));
        assert!(std::fs::read_dir(profiles.path()).unwrap().next().is_none());
    }

    // === Extended config parsing edge cases ===

    #[test]
    fn test_parse_wireguard_config_with_whitespace_and_comments() {
        let config = r"
# This is a WireGuard config with extra whitespace and comments

[Interface]
  PrivateKey = abc123
  Address = 10.0.0.2/32
  DNS = 1.1.1.1

# Peer section
[Peer]
  PublicKey = xyz789
  Endpoint = vpn.example.com:51820
  AllowedIPs = 0.0.0.0/0, ::/0
  PersistentKeepalive = 25
";
        let path = std::path::Path::new("/tmp/us-east-whitespace.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_ok());
        let (name, _) = result.unwrap();
        assert_eq!(name, "us-east-whitespace");
    }

    #[test]
    fn test_parse_wireguard_config_unusual_endpoint_formats() {
        // IP:port format (complete config)
        let config = "[Interface]\nPrivateKey = abc123\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz789\nEndpoint = 1.2.3.4:51820\n";
        let path = std::path::Path::new("/tmp/ip-endpoint.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_ok());

        // Hostname endpoint (complete config)
        let config2 = "[Interface]\nPrivateKey = abc123\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz789\nEndpoint = vpn6.example.com:51820\n";
        let path2 = std::path::Path::new("/tmp/ipv6-endpoint.conf");
        let result2 = parse_wireguard_config(config2, path2);
        assert!(result2.is_ok());
    }

    #[test]
    fn test_parse_openvpn_config_with_extras() {
        let config = r"
# OpenVPN client config
; Another comment style
client
dev tun
proto udp
remote vpn.example.com 1194
remote-random
resolv-retry infinite
nobind
persist-key
persist-tun
cipher AES-256-GCM
auth SHA256
verb 3

<ca>
-----BEGIN CERTIFICATE-----
MIIDqzCCApOgAwIB...
-----END CERTIFICATE-----
</ca>
";
        let path = std::path::Path::new("/tmp/nl-amsterdam-full.ovpn");
        let result = parse_openvpn_config(config, path);
        assert!(result.is_ok());
        let (name, location) = result.unwrap();
        assert_eq!(name, "nl-amsterdam-full");
        assert_eq!(location, "Amsterdam, NL");
    }

    #[test]
    fn test_parse_openvpn_config_empty_lines() {
        let config = "\n\n\nclient\n\n\nremote server.example.com 443\n\n\n";
        let path = std::path::Path::new("/tmp/sparse.ovpn");
        let result = parse_openvpn_config(config, path);
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_wireguard_config_missing_required_fields() {
        // Missing [Peer] section entirely
        let config = "[Interface]\nPrivateKey = abc123\nAddress = 10.0.0.2/32\n";
        let path = std::path::Path::new("/tmp/missing-peer.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("[Peer]"));

        // Missing PrivateKey
        let config2 = "[Interface]\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz\nEndpoint = 1.2.3.4:51820\n";
        let path2 = std::path::Path::new("/tmp/missing-privkey.conf");
        let result2 = parse_wireguard_config(config2, path2);
        assert!(result2.is_err());
        assert!(result2.unwrap_err().contains("PrivateKey"));

        // Missing Address
        let config3 =
            "[Interface]\nPrivateKey = abc\n\n[Peer]\nPublicKey = xyz\nEndpoint = 1.2.3.4:51820\n";
        let path3 = std::path::Path::new("/tmp/missing-addr.conf");
        let result3 = parse_wireguard_config(config3, path3);
        assert!(result3.is_err());
        assert!(result3.unwrap_err().contains("Address"));

        // Missing PublicKey in [Peer]
        let config4 = "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n\n[Peer]\nEndpoint = 1.2.3.4:51820\n";
        let path4 = std::path::Path::new("/tmp/missing-pubkey.conf");
        let result4 = parse_wireguard_config(config4, path4);
        assert!(result4.is_err());
        assert!(result4.unwrap_err().contains("PublicKey"));
    }

    #[test]
    fn test_utf8_profile_names() {
        // Unicode profile name handling (complete valid config)
        let config = "[Interface]\nPrivateKey = abc123\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = xyz789\nEndpoint = vpn.example.com:51820\n";
        let path = std::path::Path::new("/tmp/münchen-vpn.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_ok());
        let (name, _) = result.unwrap();
        assert_eq!(name, "münchen-vpn");
    }

    #[test]
    fn an_ipv6_endpoint_imports() {
        let config = "[Interface]\nPrivateKey = abc\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = xyz\nEndpoint = [2001:db8::1]:51820\n";
        assert!(parse_wireguard_config(config, Path::new("wg-v6.conf")).is_ok());
    }

    // === OpenVPN structure validation tests ===

    #[test]
    fn test_openvpn_rejects_file_with_only_remote() {
        // Has "remote" but no other OpenVPN directives -- not a real OpenVPN config
        let config = "remote 1.2.3.4 1194\nsome random data here\n";
        let path = std::path::Path::new("/tmp/suspicious.ovpn");
        let result = parse_openvpn_config(config, path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no OpenVPN directives"));
    }

    #[test]
    fn test_openvpn_accepts_config_with_inline_certs() {
        let config = "remote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----\n</ca>\n";
        let path = std::path::Path::new("/tmp/inline-cert.ovpn");
        let result = parse_openvpn_config(config, path);
        assert!(result.is_ok());
    }

    // === WireGuard missing [Interface] section test ===

    #[test]
    fn test_wireguard_rejects_missing_interface() {
        let config = "[Peer]\nPublicKey = xyz\nEndpoint = 1.2.3.4:51820\n";
        let path = std::path::Path::new("/tmp/no-interface.conf");
        let result = parse_wireguard_config(config, path);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("[Interface]"));
    }

    #[test]
    fn test_get_unique_path_no_collision() {
        let dir = tempfile::Builder::new()
            .prefix("vortix_test_")
            .tempdir()
            .unwrap();

        let path = get_unique_path(dir.path(), "test.conf");
        assert_eq!(path.file_name().unwrap(), "test.conf");
    }

    #[test]
    fn test_get_unique_path_with_collision() {
        let dir = tempfile::Builder::new()
            .prefix("vortix_test_")
            .tempdir()
            .unwrap();

        // Create the file that will collide
        std::fs::write(dir.path().join("test.conf"), "existing").unwrap();

        let path = get_unique_path(dir.path(), "test.conf");
        assert_eq!(path.file_name().unwrap(), "test_1.conf");

        // Create that too
        std::fs::write(dir.path().join("test_1.conf"), "also existing").unwrap();
        let path2 = get_unique_path(dir.path(), "test.conf");
        assert_eq!(path2.file_name().unwrap(), "test_2.conf");
    }

    #[test]
    fn a_duplicate_wireguard_name_stays_a_valid_interface_name() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("abcdefghijklmno.conf"), "").unwrap();
        let path = get_unique_path(dir.path(), "abcdefghijklmno.conf");
        assert_eq!(path.file_name().unwrap(), "abcdefghijklm_1.conf");
        std::fs::write(dir.path().join("long-openvpn-name.ovpn"), "").unwrap();
        let path = get_unique_path(dir.path(), "long-openvpn-name.ovpn");
        assert_eq!(path.file_name().unwrap(), "long-openvpn-name_1.ovpn");
    }

    #[test]
    fn import_refuses_what_the_openvpn_parser_refuses() {
        let path = std::path::Path::new("/tmp/tap.ovpn");
        let error =
            parse_openvpn_config("client\ndev tap\nremote 192.0.2.1 1194\n", path).unwrap_err();
        assert!(error.contains("TAP"), "{error}");
    }

    /// Every connect refused these after the tunnel was up; import names the line instead.
    #[test]
    fn import_names_a_route_line_vortix_cannot_apply() {
        let path = std::path::Path::new("/tmp/routes.ovpn");
        for line in [
            "redirect-private def1",
            "route 192.0.2.0 255.255.255.0 net_gateway",
            "redirect-gateway def1 block-local",
            "route-metric invalid",
        ] {
            let error = parse_openvpn_config(
                &format!("client\ndev tun\nremote 192.0.2.1 1194\n{line}\n"),
                path,
            )
            .unwrap_err();
            assert!(error.contains(line), "{line}: {error}");
        }
    }
}
