//! Profile CRUD and import operations.

use std::path::Path;

use super::{App, InputMode, ToastType};
use crate::config::profile_store::FsProfileStore;
use crate::constants;
use crate::profile::ProfileId;
use crate::profile::ProtocolKind;

impl App {
    /// Select row `index`, clamped to the list and none when it is empty. Another
    /// profile's routes start at the top.
    pub(crate) fn select_profile(&mut self, index: usize) {
        let index = self
            .runtime
            .profiles
            .len()
            .checked_sub(1)
            .map(|last| index.min(last));
        if index != self.profile_list_state.selected() {
            self.routes_scroll = 0;
        }
        self.profile_list_state.select(index);
    }

    pub(crate) fn profile_next(&mut self) {
        let i = match self.profile_list_state.selected() {
            Some(i) => {
                if i >= self.runtime.profiles.len().saturating_sub(1) {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.select_profile(i);
    }

    pub(crate) fn profile_previous(&mut self) {
        let i = match self.profile_list_state.selected() {
            Some(i) => {
                if i == 0 {
                    self.runtime.profiles.len().saturating_sub(1)
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.select_profile(i);
    }

    /// Request deletion of a profile (Safety Check)
    pub(crate) fn request_delete(&mut self, idx: usize) {
        if let Some(profile) = self.runtime.profiles.get(idx) {
            if self.is_profile_active(&profile.name) {
                self.show_toast(
                    "Cannot delete active profile — disconnect first".to_string(),
                    ToastType::Warning,
                );
                return;
            }

            // 2. Switch to confirm mode
            self.input_mode = InputMode::ConfirmDelete {
                profile_id: profile.id.clone(),
                name: profile.name.clone(),
                confirm_selected: false, // Default to "No" for safety
            };
        }
    }

    /// Execute deletion after confirmation
    pub(crate) fn confirm_delete_profile(&mut self, profile_id: &ProfileId) {
        self.input_mode = InputMode::Normal;
        let Some(idx) = self.profile_index(profile_id) else {
            self.show_toast(
                "This profile no longer exists".to_string(),
                ToastType::Warning,
            );
            return;
        };

        // Safety net: state may have changed since the confirm dialog opened
        if let Some(profile) = self.runtime.profiles.get(idx) {
            if self.is_profile_active(&profile.name) {
                self.show_toast(
                    "Cannot delete — profile became active".to_string(),
                    ToastType::Warning,
                );
                return;
            }
        }

        // Get profile info before removing
        let profile_id = self.runtime.profiles[idx].id.clone();
        let config_path = self.runtime.profiles[idx].config_path.clone();
        let profile_name = self.runtime.profiles[idx].name.clone();
        let protocol = self.runtime.profiles[idx].protocol;

        let Some(profiles_dir) = config_path.parent().map(Path::to_path_buf) else {
            self.show_toast(
                "Profile delete failed: invalid path".to_string(),
                ToastType::Error,
            );
            return;
        };
        if let Err(error) = FsProfileStore::new(profiles_dir).delete(&profile_id) {
            self.show_toast(format!("Profile delete failed: {error}"), ToastType::Error);
            return;
        }

        self.runtime.profiles.remove(idx);

        // The profile store owns remembered-credential cleanup as part of its
        // crash-safe delete transaction. The App only clears transient run
        // artifacts in this detached compatibility path.
        if matches!(protocol, ProtocolKind::OpenVpn) {
            crate::openvpn::cleanup_openvpn_run_files_compat(profile_id.as_str(), &profile_name);
        }

        // Adjust selection
        if self.runtime.profiles.is_empty() {
            self.profile_list_state.select(None);
        } else if let Some(selected) = self.profile_list_state.selected() {
            if selected >= self.runtime.profiles.len() {
                self.profile_list_state
                    .select(Some(self.runtime.profiles.len() - 1));
            }
        }

        self.sync_profiles();
        self.show_toast("Profile deleted".to_string(), ToastType::Success);
    }

    pub(crate) fn rename_profile_by_id(&mut self, profile_id: &ProfileId, new_name: &str) {
        let Some(idx) = self.profile_index(profile_id) else {
            self.show_toast(
                "This profile no longer exists".to_string(),
                ToastType::Warning,
            );
            self.input_mode = InputMode::Normal;
            return;
        };

        let trimmed = new_name.trim();
        if let Err(message) = crate::profile::validate_profile_name(trimmed) {
            self.show_toast(message, ToastType::Warning);
            return;
        }

        let old_name = self.runtime.profiles[idx].name.clone();
        let old_path = self.runtime.profiles[idx].config_path.clone();
        let stable_id = self.runtime.profiles[idx].id.clone();

        if let Some(parent) = old_path.parent() {
            // The rename overlay may have been open while a connection
            // started. Re-check the stable identity at the mutation point;
            // an index or display-name check can be invalidated by sorting or
            // another rename while the dialog is open.
            if self.tunnel(&stable_id).is_some() {
                self.show_toast(
                    "Cannot rename an active profile — disconnect first".to_string(),
                    ToastType::Warning,
                );
                return;
            }

            let store = FsProfileStore::new(parent.to_path_buf());
            let renamed = match store.rename(&stable_id, trimmed) {
                Ok(renamed) => renamed,
                Err(error) => {
                    self.show_toast(format!("Rename failed: {error}"), ToastType::Error);
                    return;
                }
            };

            self.runtime.profiles[idx].name = renamed.display_name;
            self.runtime.profiles[idx].config_path = renamed.config_path;

            // Registry/retry state is keyed by stable ProfileId, so no
            // in-memory re-keying is required for a display-name change.

            self.runtime.sort_profiles();
            self.sync_profiles();

            if let Some(new_idx) = self.runtime.profiles.iter().position(|p| p.name == trimmed) {
                self.profile_list_state.select(Some(new_idx));
            }

            self.show_toast(
                format!("Renamed '{old_name}' → '{trimmed}'"),
                ToastType::Success,
            );
        }
    }

    /// Import a profile from a file path or bulk import from directory
    pub(crate) fn import_profile_from_path(&mut self, path_str: &str) {
        use crate::config::import::{resolve_target, ImportTarget};
        use crate::message::Message;

        let mut last_imported_name: Option<String> = None;
        let mut should_close_overlay = false;
        let previous = self.selected_profile_id();

        match resolve_target(path_str) {
            Ok(ImportTarget::Url(url)) => {
                let tx = self.runtime.cmd_tx.clone();
                self.show_toast(constants::MSG_DOWNLOADING.to_string(), ToastType::Info);
                should_close_overlay = false;

                std::thread::spawn(
                    move || match crate::config::import::download_profile(&url) {
                        Ok(path) => {
                            let path_string = path.to_string_lossy().to_string();
                            let _ = tx.send(Message::Import(path_string));
                        }
                        Err(e) => {
                            let _ = tx.send(Message::Toast(
                                format!("{}{}", constants::MSG_DOWNLOAD_FAILED, e),
                                ToastType::Error,
                            ));
                        }
                    },
                );
            }
            Ok(ImportTarget::Account(driver, account)) => {
                let tx = self.runtime.cmd_tx.clone();
                self.show_toast(
                    format!("Adding the {} account…", driver.name()),
                    ToastType::Info,
                );
                std::thread::spawn(move || match crate::provider::add(driver, &account) {
                    Ok(path) => {
                        let _ = tx.send(Message::Import(path.to_string_lossy().to_string()));
                    }
                    Err(error) => {
                        let _ = tx.send(Message::Toast(error, ToastType::Error));
                    }
                });
            }
            Ok(ImportTarget::File(path)) => {
                last_imported_name = self.import_single_file(&path);
                should_close_overlay = last_imported_name.is_some();
                crate::config::import::cleanup_temp_download(&path);
            }
            Ok(ImportTarget::Directory(path)) => {
                let count = self.import_from_directory(&path);
                should_close_overlay = count > 0;
            }
            Err(e) => {
                self.show_toast(e, ToastType::Error);
            }
        }

        self.runtime.sort_profiles();

        // The sort moved rows: keep the selection on a profile, not an index.
        let imported = last_imported_name
            .as_ref()
            .and_then(|name| self.runtime.profiles.iter().position(|p| &p.name == name));
        let kept = previous.and_then(|id| self.profile_index(&id));
        self.select_profile(imported.or(kept).unwrap_or(0));

        if should_close_overlay {
            self.handle_message(Message::CloseOverlay);
        }
        // The vendor's own app would keep this network from connecting.
        let driver = self
            .runtime
            .profiles
            .iter()
            .find(|profile| Some(&profile.name) == last_imported_name.as_ref())
            .and_then(|profile| match profile.protocol {
                crate::profile::ProtocolKind::Mesh(driver) => Some(driver),
                _ => None,
            });
        if let Some(driver) = driver.filter(|driver| crate::mesh::app_running(*driver)) {
            self.input_mode = InputMode::ConfirmTakeover {
                driver,
                confirm_selected: true,
            };
        }
    }

    /// Stop a mesh vendor app's service, off the UI thread.
    pub(crate) fn take_over_app(&mut self, driver: crate::mesh::MeshDriver) {
        let tx = self.runtime.cmd_tx.clone();
        self.show_toast(format!("Turning off the {driver} app…"), ToastType::Info);
        std::thread::spawn(move || {
            let toast = match crate::mesh::stop_app(driver) {
                Ok(()) => (
                    format!("The {driver} app is off. Press c to connect."),
                    ToastType::Success,
                ),
                Err(error) => (
                    format!("Could not turn off the {driver} app: {error}"),
                    ToastType::Error,
                ),
            };
            let _ = tx.send(crate::message::Message::Toast(toast.0, toast.1));
        });
    }

    /// Import a single VPN profile file
    fn import_single_file(&mut self, path: &Path) -> Option<String> {
        match crate::config::profiles::import_profile(path) {
            Ok(profile) => {
                let name = profile.name.clone();
                self.runtime.profiles.push(profile);
                self.sync_profiles();

                self.show_toast(
                    format!(
                        "Added '{}'\nc to connect · R to rename",
                        crate::ui::helpers::truncate_to_width(&name, 24)
                    ),
                    ToastType::Success,
                );
                Some(name)
            }
            Err(e) => {
                self.show_toast(
                    format!("{}{}", constants::MSG_IMPORT_ERROR, e),
                    ToastType::Error,
                );
                None
            }
        }
    }

    /// Import all profile files from a directory.
    ///
    /// Returns the number imported synchronously in legacy mode or scheduled
    /// for bounded canonical admission.
    fn import_from_directory(&mut self, dir_path: &Path) -> usize {
        let mut imported = 0;
        let mut failed = 0;

        match crate::profile::importable_profile_paths(dir_path) {
            Ok(paths) => {
                for path in paths {
                    if self.import_single_file(&path).is_some() {
                        imported += 1;
                    } else {
                        self.log(&format!("ERR: Failed to import {}", path.display()));
                        failed += 1;
                    }
                }

                // Show summary feedback
                if imported > 0 {
                    let msg = if failed > 0 {
                        format!("Added {imported} profile(s), {failed} failed")
                    } else {
                        format!("Added {imported} profile(s) · c to connect")
                    };
                    let t_type = if failed > imported {
                        ToastType::Warning
                    } else {
                        ToastType::Success
                    };
                    self.show_toast(msg.clone(), t_type);

                    self.log(&format!(
                        "INFO: Batch imported {imported} profile(s) from {}",
                        dir_path.display()
                    ));
                } else if failed > 0 {
                    self.show_toast(
                        format!("Failed to import {failed} profiles"),
                        ToastType::Error,
                    );
                } else {
                    self.show_toast(
                        constants::MSG_NO_FILES_FOUND.to_string(),
                        ToastType::Warning,
                    );
                }
            }
            Err(e) => {
                self.log(&format!("ERR: Failed to read directory: {e}"));
                self.show_toast(format!("Error reading directory: {e}"), ToastType::Error);
            }
        }
        imported
    }

    /// Tell the engine the catalog changed.
    fn sync_profiles(&mut self) {
        let profiles = self.runtime.profiles.clone();
        if let Some(control) = &self.control {
            control.send(crate::control::Command::Profiles(profiles));
        }
    }

    /// Open the server picker on the selected provider profile; other
    /// profiles have no servers to choose, so nothing happens.
    pub(crate) fn open_server_picker(&mut self) {
        let Some(profile) = self
            .profile_list_state
            .selected()
            .and_then(|index| self.runtime.profiles.get(index))
        else {
            return;
        };
        let Some((driver, _)) = crate::provider::device_of(&profile.config_path) else {
            return;
        };
        let recent = crate::provider::recent(driver);
        self.server_places = crate::provider::saved_catalog(driver)
            .map(|(catalog, _)| crate::provider::places(&catalog, &recent))
            .unwrap_or_default();
        self.input_mode = InputMode::ServerPicker {
            profile_id: profile.id.clone(),
            driver,
            filter: String::new(),
            cursor: 0,
            selected: 0,
        };
        // A saved list under a day old comes back at once; else it is fetched.
        let tx = self.runtime.cmd_tx.clone();
        std::thread::spawn(move || {
            let places = crate::provider::catalog(driver)
                .map(|catalog| crate::provider::places(&catalog, &recent));
            let _ = tx.send(crate::message::Message::ServerPlaces(places));
        });
    }

    /// Move the profile to the fastest server at `place`, off the UI thread.
    pub(crate) fn choose_server(&mut self, profile_id: ProfileId, place: &str) {
        let Some(path) = self
            .profile_index(&profile_id)
            .map(|index| self.runtime.profiles[index].config_path.clone())
        else {
            return;
        };
        self.input_mode = InputMode::Normal;
        self.show_toast("Finding the fastest server…".into(), ToastType::Info);
        let tx = self.runtime.cmd_tx.clone();
        let place = place.to_string();
        std::thread::spawn(move || {
            let result = crate::provider::choose_server(&path, &place);
            let _ = tx.send(crate::message::Message::ServerChosen { profile_id, result });
        });
    }

    /// Connect through the chosen server: reconnect a running tunnel so it
    /// takes the new server, else connect as `c` does.
    pub(crate) fn server_chosen(&mut self, profile_id: ProfileId, result: Result<String, String>) {
        match result {
            Ok(server) => {
                self.show_toast(format!("Server: {server}"), ToastType::Success);
                if self.tunnel(&profile_id).is_some() {
                    self.send(crate::control::Command::Reconnect(profile_id));
                } else if let Some(index) = self.profile_index(&profile_id) {
                    self.toggle_connection(index);
                }
            }
            Err(error) => self.show_toast(error, ToastType::Error),
        }
    }
}
