use std::path::PathBuf;

/// Target for an import operation
#[derive(Debug, Clone)]
pub enum ImportTarget {
    Url(String),
    File(PathBuf),
    Directory(PathBuf),
    /// A provider account; adding it calls the provider's API.
    Account(crate::provider::ProviderDriver, String),
}

/// Helper to expand paths with ~ to standard `PathBuf`
#[must_use]
pub fn expand_home(path_str: &str) -> PathBuf {
    if let Some(stripped) = path_str.strip_prefix("~/") {
        if let Some(home) = crate::config::user_home() {
            return home.join(stripped);
        }
    }
    PathBuf::from(path_str)
}

/// Basic URL validation - checks structure without external dependencies
fn is_valid_url(url: &str) -> bool {
    // Must start with http:// or https://
    let url = url.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return false;
    }

    // Must have a host after the scheme
    let after_scheme = if let Some(stripped) = url.strip_prefix("https://") {
        stripped
    } else if let Some(stripped) = url.strip_prefix("http://") {
        stripped
    } else {
        return false;
    };

    // Host must exist and not be empty
    let host = after_scheme.split('/').next().unwrap_or("");
    if host.is_empty() || host.starts_with(':') {
        return false;
    }

    // Basic check: host should have at least one dot or be localhost
    host.contains('.') || host.starts_with("localhost")
}

/// Resolves the import target type from a path string
pub fn resolve_target(input: &str) -> Result<ImportTarget, String> {
    let input = input.trim();

    // 1. Check for URL
    if input.starts_with("http://") || input.starts_with("https://") {
        if is_valid_url(input) {
            return Ok(ImportTarget::Url(input.to_string()));
        }
        return Err("Invalid URL format".to_string());
    }

    // 2. Expand Path
    let path = expand_home(input);

    // 3. Check file existence and type; a mesh vendor's name adds its network.
    if !path.exists() {
        if let Some((driver, account)) = crate::provider::account_from_words(input) {
            return Ok(ImportTarget::Account(driver, account?));
        }
        if let Some((driver, profile)) = crate::mesh::profile_from_words(input) {
            let profile = profile?;
            if let Some(existing) = joined_already(driver, &profile) {
                return Err(format!(
                    "'{existing}' already joins this {driver} network; connect that profile instead"
                ));
            }
            return stage_mesh_profile(driver, &profile).map(ImportTarget::File);
        }
        if input.contains("://") {
            return Err(format!(
                "Only http:// and https:// URLs can be imported: {input}"
            ));
        }
        return Err(format!("Path not found: {input}"));
    }

    // 4. Determine Type
    if path.is_file() {
        Ok(ImportTarget::File(path))
    } else if let Some(driver) = crate::mesh::app_driver(&path) {
        stage_mesh_profile(driver, &crate::mesh::profile_from_app(driver, &path)?)
            .map(ImportTarget::File)
    } else if path.is_dir() {
        Ok(ImportTarget::Directory(path))
    } else {
        Err("Invalid path type (not a file or directory)".to_string())
    }
}

/// The existing profile for the same mesh network, so adding it again does
/// not leave two that cannot both run.
fn joined_already(driver: crate::mesh::MeshDriver, profile: &str) -> Option<String> {
    let server = |text: &str| {
        crate::mesh::MeshProfile::parse(text).ok().map(|profile| {
            profile
                .server_url
                .trim_end_matches('/')
                .to_ascii_lowercase()
        })
    };
    let wanted = server(profile)?;
    crate::config::profiles::load_profiles()
        .into_iter()
        .filter(|existing| existing.protocol == crate::profile::ProtocolKind::Mesh(driver))
        .find(|existing| {
            std::fs::read_to_string(&existing.config_path)
                .ok()
                .and_then(|text| server(&text))
                .as_ref()
                == Some(&wanted)
        })
        .map(|existing| existing.name)
}

/// Write a generated mesh profile where downloads are staged, so both
/// importers clean it up the same way.
fn stage_mesh_profile(driver: crate::mesh::MeshDriver, profile: &str) -> Result<PathBuf, String> {
    use std::io::Write as _;
    let dir = crate::config::get_config_dir()
        .map_err(|error| format!("cannot resolve the download directory: {error}"))?
        .join("downloads");
    crate::config::owned_file::create_private_dir_all(&dir)
        .map_err(|error| format!("cannot create the download directory: {error}"))?;
    let path = crate::config::profiles::get_unique_path(
        &dir,
        &format!(
            "{}.{}",
            crate::mesh::network_name(driver, profile),
            driver.slug()
        ),
    );
    crate::config::owned_file::open_user_file(&path, false)
        .and_then(|mut file| file.write_all(profile.as_bytes()))
        .map_err(|error| format!("cannot stage the {driver} profile: {error}"))?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tilde_expands_to_the_invoking_users_home() {
        let home = crate::config::user_home().expect("test runs with a home directory");
        assert_eq!(expand_home("~/corp.conf"), home.join("corp.conf"));
        assert_eq!(
            expand_home("/etc/corp.conf"),
            PathBuf::from("/etc/corp.conf")
        );
    }

    #[test]
    fn test_is_valid_url_https() {
        assert!(is_valid_url("https://example.com/test.conf"));
        assert!(is_valid_url(
            "https://vpn.provider.com/configs/us-east.ovpn"
        ));
        assert!(is_valid_url(
            "https://raw.githubusercontent.com/user/repo/main/config.conf"
        ));
    }

    #[test]
    fn test_is_valid_url_http() {
        assert!(is_valid_url("http://example.com/test.conf"));
        assert!(is_valid_url("http://192.168.1.1/config.ovpn"));
    }

    #[test]
    fn test_is_valid_url_localhost() {
        assert!(is_valid_url("http://localhost/test.conf"));
        assert!(is_valid_url("http://localhost:8080/config.ovpn"));
        assert!(is_valid_url("https://localhost:3000/profiles/test.conf"));
    }

    #[test]
    fn test_is_valid_url_invalid() {
        assert!(!is_valid_url("https://"));
        assert!(!is_valid_url("https://:8080/test"));
        assert!(!is_valid_url("http://"));
        assert!(!is_valid_url("ftp://example.com/test.conf"));
        assert!(!is_valid_url("example.com/test.conf"));
        assert!(!is_valid_url("/path/to/file.conf"));
    }

    #[test]
    fn test_resolve_target_url() {
        let result = resolve_target("https://example.com/test.conf");
        assert!(matches!(result, Ok(ImportTarget::Url(_))));

        if let Ok(ImportTarget::Url(url)) = result {
            assert_eq!(url, "https://example.com/test.conf");
        }
    }

    #[test]
    fn another_url_scheme_is_named_as_unsupported() {
        let Err(error) = resolve_target("ftp://example.com/x.conf") else {
            panic!("ftp must be refused");
        };
        assert!(error.starts_with("Only http:// and https://"), "{error}");
    }

    /// The account number is checked before any call to the provider.
    #[test]
    fn a_provider_account_is_checked_before_it_is_added() {
        let Err(error) = resolve_target("mullvad 1234") else {
            panic!("a short account number must be refused");
        };
        assert!(error.contains("16 digits"), "{error}");
        assert!(matches!(
            resolve_target("mullvad 1234 5678 9012 3456"),
            Ok(ImportTarget::Account(crate::provider::ProviderDriver::Mullvad, account))
                if account == "1234567890123456"
        ));
    }

    #[test]
    fn test_resolve_target_invalid_url() {
        let result = resolve_target("https://");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Invalid URL format");
    }
}

use crate::constants;
use crate::logger::{self, LogLevel};
use crate::process::CommandSpec;

/// Downloads a VPN profile from a given URL and saves it to the profiles directory.
///
/// # Arguments
///
/// * `url` - The direct URL to download the config from.
///
/// # Returns
///
/// The `PathBuf` of the saved file, or an Error string.
#[allow(clippy::too_many_lines)]
pub fn download_profile(url: &str) -> Result<PathBuf, String> {
    // The URL reaches curl as one config line on stdin; a line break would add options.
    if url.chars().any(char::is_control) {
        return Err("Invalid URL format".to_string());
    }
    logger::log(
        LogLevel::Info,
        "DOWNLOAD",
        format!("Fetching profile from URL: {}", without_credentials(url)),
    );

    // Extract filename from URL path
    let filename = extract_filename_from_url(url);
    logger::log(
        LogLevel::Debug,
        "DOWNLOAD",
        format!("Extracted filename: {filename}"),
    );

    // A private directory: the shared temp dir let other local users read
    // the downloaded keys and plant a symlink at the predictable name.
    let download_dir = crate::config::get_config_dir()
        .map_err(|error| format!("cannot resolve the download directory: {error}"))?
        .join("downloads");
    crate::config::owned_file::create_private_dir_all(&download_dir)
        .map_err(|error| format!("cannot create the download directory: {error}"))?;
    let target_path = crate::config::profiles::get_unique_path(&download_dir, &filename);

    // Use curl to download directly to file
    // -f: Fail silently on HTTP errors (returns exit code)
    // -L: Follow redirects
    // -s: Silent mode
    // -S: Show errors even in silent mode
    // --max-time: Timeout
    // -o: Output file
    // --config -: the URL comes on stdin, so its credentials stay out of `ps`
    let spec = CommandSpec::oneshot(
        "curl",
        vec![
            "-f".into(),
            "-L".into(),
            "-s".into(),
            "-S".into(),
            "--max-time".into(),
            constants::HTTP_TIMEOUT_SECS.to_string(),
            "-A".into(),
            format!("{}/{}", constants::APP_NAME, constants::APP_VERSION),
            "-o".into(),
            target_path.to_string_lossy().into_owned(),
            "--config".into(),
            "-".into(),
        ],
    )
    .stdin(
        format!(
            "url = \"{}\"\n",
            url.replace('\\', "\\\\").replace('"', "\\\"")
        )
        .into_bytes(),
    );
    let output = crate::process::run(spec).map_err(|e| {
        logger::log(
            LogLevel::Error,
            "DOWNLOAD",
            format!("Failed to execute curl: {e}"),
        );
        format!("{}: {e}", constants::ERR_HTTP_CLIENT_BUILD_FAILED)
    })?;

    if !output.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        logger::log(
            LogLevel::Error,
            "DOWNLOAD",
            format!("curl failed: {stderr}"),
        );

        // Clean up partial download if it exists
        if target_path.exists() {
            let _ = std::fs::remove_file(&target_path);
        }

        // Parse curl error for user-friendly message
        if stderr.contains("Could not resolve host") {
            return Err(format!(
                "{}: Could not resolve host",
                constants::ERR_NETWORK_REQUEST_FAILED
            ));
        } else if stderr.contains("Connection refused") || stderr.contains("Connection timed out") {
            return Err(format!(
                "{}: Connection failed",
                constants::ERR_NETWORK_REQUEST_FAILED
            ));
        } else if stderr.contains("The requested URL returned error") {
            return Err(format!(
                "{}: {}",
                constants::ERR_SERVER_ERROR,
                stderr.trim()
            ));
        }
        return Err(format!(
            "{}: {}",
            constants::ERR_NETWORK_REQUEST_FAILED,
            stderr.trim()
        ));
    }

    // Verify the downloaded file exists and has content
    let metadata = std::fs::metadata(&target_path).map_err(|e| {
        logger::log(
            LogLevel::Error,
            "DOWNLOAD",
            format!("Failed to read downloaded file: {e}"),
        );
        format!("Failed to verify download: {e}")
    })?;

    if metadata.len() == 0 {
        logger::log(LogLevel::Error, "DOWNLOAD", "Downloaded file is empty");
        let _ = std::fs::remove_file(&target_path);
        return Err(constants::ERR_EMPTY_CONTENT.to_string());
    }

    // Check if we accidentally downloaded HTML (common with GitHub web links)
    let content_preview = std::fs::read_to_string(&target_path)
        .map(|s| s.chars().take(100).collect::<String>())
        .unwrap_or_default();

    if content_preview
        .trim_start()
        .to_lowercase()
        .starts_with("<!doctype")
        || content_preview
            .trim_start()
            .to_lowercase()
            .starts_with("<html")
    {
        logger::log(
            LogLevel::Error,
            "DOWNLOAD",
            "Received HTML instead of config file (use raw URL)",
        );
        let _ = std::fs::remove_file(&target_path);
        return Err(constants::ERR_HTML_CONTENT.to_string());
    }

    logger::log(
        LogLevel::Info,
        "DOWNLOAD",
        format!(
            "✓ Downloaded {} ({} bytes) → {}",
            filename,
            metadata.len(),
            target_path.display()
        ),
    );

    Ok(target_path)
}

/// `url` without its user info and query, either of which may hold a credential.
fn without_credentials(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or(url);
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let rest = rest
        .split_once('@')
        .filter(|(user_info, _)| !user_info.contains('/'))
        .map_or(rest, |(_, host)| host);
    format!("{scheme}://{rest}")
}

/// Remove a temp file left over from a URL download.
/// Logs on failure but never propagates errors — the import already succeeded.
pub fn cleanup_temp_download(path: &std::path::Path) {
    let downloads = crate::config::get_config_dir().map(|dir| dir.join("downloads"));
    if path.exists() && downloads.is_ok_and(|dir| path.starts_with(dir)) {
        if let Err(e) = std::fs::remove_file(path) {
            logger::log(
                LogLevel::Warning,
                "DOWNLOAD",
                format!("Failed to clean up temp file {}: {e}", path.display()),
            );
        }
    }
}

/// Extract filename from URL path
///
/// # Limitations
///
/// If no explicit `.conf` or `.ovpn` extension is found in the URL path,
/// this function uses a heuristic: if "ovpn" appears anywhere in the URL,
/// it defaults to `.ovpn`, otherwise `.conf`. This may incorrectly classify
/// URLs like `https://example.com/openvpn/download` as needing `.ovpn` when
/// the actual content might be `WireGuard`.
fn extract_filename_from_url(url: &str) -> String {
    // Try to extract filename from URL path
    // e.g., "https://example.com/configs/us-east.conf" -> "us-east.conf"

    // Remove query string and fragment
    let url_path = url.split('?').next().unwrap_or(url);
    let url_path = url_path.split('#').next().unwrap_or(url_path);

    // Get the last path segment
    if let Some(last_segment) = url_path.rsplit('/').next() {
        if !last_segment.is_empty()
            && (last_segment.ends_with(constants::EXT_OVPN)
                || last_segment.ends_with(constants::EXT_CONF))
        {
            return last_segment.to_string();
        }
    }

    // Fallback: determine extension from URL content
    let default_ext = if url.contains(constants::EXT_OVPN) {
        constants::EXT_OVPN
    } else {
        constants::EXT_CONF
    };

    format!("{}{default_ext}", constants::DEFAULT_IMPORTED_FILENAME)
}

#[cfg(test)]
mod more_tests {
    use super::*;

    #[test]
    fn test_extract_filename_conf() {
        assert_eq!(
            extract_filename_from_url("https://example.com/configs/us-east.conf"),
            "us-east.conf"
        );
    }

    #[test]
    fn test_extract_filename_ovpn() {
        assert_eq!(
            extract_filename_from_url("https://vpn.provider.com/nl-amsterdam.ovpn"),
            "nl-amsterdam.ovpn"
        );
    }

    #[test]
    fn test_extract_filename_with_query() {
        assert_eq!(
            extract_filename_from_url("https://example.com/test.conf?token=abc123"),
            "test.conf"
        );
    }

    #[test]
    fn test_extract_filename_with_fragment() {
        assert_eq!(
            extract_filename_from_url("https://example.com/config.ovpn#section"),
            "config.ovpn"
        );
    }

    #[test]
    fn test_extract_filename_github_raw() {
        assert_eq!(
            extract_filename_from_url(
                "https://raw.githubusercontent.com/user/repo/main/configs/server.conf"
            ),
            "server.conf"
        );
    }

    #[test]
    fn test_extract_filename_no_extension() {
        // Should default to .conf
        let result = extract_filename_from_url("https://example.com/api/getconfig");
        assert!(std::path::Path::new(&result)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf")));
    }

    // The stem becomes a WireGuard interface name, so it must fit one.
    #[test]
    fn a_url_without_a_filename_gives_a_usable_wireguard_name() {
        assert_eq!(
            extract_filename_from_url("https://vpn.example.com/api/wireguard?id=7"),
            "imported.conf"
        );
        assert!(crate::profile::validate_wireguard_interface_name("imported").is_ok());
    }

    #[test]
    fn download_url_credentials_stay_out_of_the_log_and_argv() {
        let _config = crate::config::set_temp_config_dir();
        let _ = download_profile("https://alice:hunter2pass@vpn.example.com/x.conf?token=s3cr3t");
        let secret = |text: &str| text.contains("hunter2pass") || text.contains("s3cr3t");
        assert!(!crate::logger::get_logs()
            .iter()
            .any(|entry| secret(&entry.message)));
        let crate::process::CommandRunner::Mock(mock) = crate::process::global_runner() else {
            panic!("unit tests run the mock runner");
        };
        assert!(!mock
            .invocations()
            .iter()
            .any(|call| call.args.iter().any(|arg| secret(arg))));
        assert_eq!(
            without_credentials("https://alice:pw@vpn.example.com/a@b.conf?t=1#x"),
            "https://vpn.example.com/a@b.conf"
        );
        assert_eq!(
            without_credentials("https://vpn.example.com/a@b.conf"),
            "https://vpn.example.com/a@b.conf"
        );
    }

    #[test]
    fn a_url_with_a_line_break_is_refused() {
        assert_eq!(
            download_profile("https://vpn.example.com/x.conf\noutput = /etc/passwd"),
            Err("Invalid URL format".to_string())
        );
    }

    #[test]
    fn test_extract_filename_ovpn_in_url() {
        // Should use .ovpn if mentioned in URL
        let result = extract_filename_from_url("https://example.com/openvpn/download");
        assert!(
            std::path::Path::new(&result)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                || result.contains("ovpn")
        );
    }

    #[test]
    fn cleanup_removes_a_downloaded_file() {
        let _config = crate::config::set_temp_config_dir();
        let dir = crate::config::get_config_dir().unwrap().join("downloads");
        crate::config::owned_file::create_private_dir_all(&dir).unwrap();
        let path = dir.join("vortix-test-cleanup.ovpn");
        std::fs::write(&path, "test").unwrap();
        assert!(path.exists());
        cleanup_temp_download(&path);
        assert!(!path.exists());
    }

    #[test]
    fn cleanup_ignores_files_outside_the_download_dir() {
        let dir = std::env::current_dir().unwrap();
        let path = dir.join("vortix-test-cleanup-nontmp.ovpn");
        std::fs::write(&path, "test").unwrap();
        assert!(path.exists());
        cleanup_temp_download(&path);
        assert!(
            path.exists(),
            "file outside the download dir must not be deleted"
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn cleanup_noop_on_missing_file() {
        let path = std::env::temp_dir().join("vortix-nonexistent-file.ovpn");
        cleanup_temp_download(&path); // should not panic
    }
}
