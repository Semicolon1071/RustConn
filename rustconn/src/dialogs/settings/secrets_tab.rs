//! Secrets settings tab using libadwaita components

use adw::prelude::*;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::{
    Box as GtkBox, Button, CheckButton, DropDown, Entry, FileDialog, FileFilter, Label,
    Orientation, PasswordEntry, StringList, Switch,
};
use libadwaita as adw;
use rustconn_core::config::{SecretBackendType, SecretSettings};
use rustconn_core::secret::{CredentialStorage, KeyringSlot, set_session_key};
use secrecy::SecretString;
use std::cell::RefCell;
use std::rc::Rc;

use crate::i18n::{i18n, i18n_f};

/// Results of background CLI detection for all secret backends
#[allow(clippy::struct_excessive_bools)]
struct SecretCliDetection {
    keepassxc_version: Option<String>,
    bitwarden_installed: bool,
    bitwarden_cmd: String,
    bitwarden_version: Option<String>,
    bitwarden_status: Option<Status>,
    onepassword_installed: bool,
    onepassword_cmd: String,
    onepassword_version: Option<String>,
    onepassword_status: Option<Status>,
    passbolt_installed: bool,
    passbolt_version: Option<String>,
    passbolt_status: Option<Status>,
    passbolt_server_url: Option<String>,
    pass_version: Option<String>,
    pass_status: Option<Status>,
    /// Whether `secret-tool` binary is available (for keyring operations)
    secret_tool_available: bool,
}

/// Extracts a canonical version number (e.g. "2.7.6") from a backend's
/// raw `--version` output using core's [`VERSION_REGEX`]. Some core
/// `detect_*` functions return the trimmed stdout verbatim ("KeePassXC
/// 2.7.6"); the version label widget wants only the numeric part.
fn extract_version(raw: Option<String>) -> Option<String> {
    raw.and_then(|s| {
        rustconn_core::secret::VERSION_REGEX
            .captures(&s)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
    })
}

/// Fallback path probe for CLIs installed via the in-app CLI downloader
/// (`cli_install_dir/<subdir>/<binary>`). Core's `detect_*` covers
/// system paths and common user-bin directories but does not know about
/// this app-private location.
fn fill_from_flatpak_cli(
    mut info: rustconn_core::secret::PasswordManagerInfo,
    subdir: &str,
    binary: &str,
) -> rustconn_core::secret::PasswordManagerInfo {
    if info.installed {
        return info;
    }
    let Some(cli_dir) = rustconn_core::cli_download::get_cli_install_dir() else {
        return info;
    };
    let path = cli_dir.join(subdir).join(binary);
    if !path.exists() {
        return info;
    }
    let path_str = path.to_string_lossy().to_string();
    let Ok(out) = std::process::Command::new(&path_str)
        .arg("--version")
        .output()
    else {
        return info;
    };
    if !out.status.success() {
        return info;
    }
    let version_str = String::from_utf8_lossy(&out.stdout).trim().to_string();
    info.installed = true;
    info.path = Some(path);
    info.version = Some(version_str);
    info
}

/// Runs all secret backend CLI detection on a background thread.
/// This function is `Send` and performs no GTK calls.
fn detect_secret_backends() -> SecretCliDetection {
    use rustconn_core::secret::{
        detect_bitwarden, detect_keepassxc, detect_onepassword, detect_pass, detect_passbolt,
    };

    let (keepassxc, bitwarden_info, onepassword_info, passbolt_info, pass_info) =
        crate::async_utils::with_runtime(|rt| {
            rt.block_on(async {
                tokio::join!(
                    detect_keepassxc(),
                    detect_bitwarden(),
                    detect_onepassword(),
                    detect_passbolt(),
                    detect_pass(),
                )
            })
        })
        .expect("tokio runtime construction failed");

    // Core's detect_* checks the system path plus common user-bin
    // directories. The in-app CLI downloader installs into a private
    // directory that core does not know about — probe it explicitly.
    let bitwarden = fill_from_flatpak_cli(bitwarden_info, "bitwarden", "bw");
    let onepassword = fill_from_flatpak_cli(onepassword_info, "1password", "op");
    let passbolt = fill_from_flatpak_cli(passbolt_info, "passbolt", "passbolt");

    let path_or_default = |info: &rustconn_core::secret::PasswordManagerInfo, fallback: &str| {
        info.path
            .as_ref()
            .map_or_else(|| fallback.to_string(), |p| p.to_string_lossy().to_string())
    };
    let bitwarden_cmd = path_or_default(&bitwarden, "bw");
    let onepassword_cmd = path_or_default(&onepassword, "op");

    // Status checks reuse the existing i18n-aware sync helpers. Core
    // surfaces a status string but not the user's locale-appropriate
    // text or the CSS class — that mapping lives at the GUI layer.
    let bitwarden_status = bitwarden
        .installed
        .then(|| check_bitwarden_status_sync(&bitwarden_cmd));
    let onepassword_status = onepassword
        .installed
        .then(|| check_onepassword_status_sync(&onepassword_cmd));
    let passbolt_status = passbolt.installed.then(check_passbolt_status_sync);

    let passbolt_server_url = read_passbolt_server_url_sync();

    // Pass status is computed locally — the i18n'd success message
    // embeds the resolved store path, which core does not surface.
    let pass_status = if pass_info.installed {
        let store_dir = std::env::var("PASSWORD_STORE_DIR").ok().or_else(|| {
            dirs::home_dir().map(|h| h.join(".password-store").to_string_lossy().to_string())
        });
        if let Some(dir) = store_dir {
            let store_path = std::path::PathBuf::from(&dir);
            if store_path.exists() && store_path.join(".gpg-id").exists() {
                Some(Status::new(
                    i18n_f("Initialized at {}", &[&store_path.display().to_string()]),
                    StatusKind::Success,
                ))
            } else {
                Some(Status::new(
                    i18n("Not initialized (run 'pass init &lt;gpg-id&gt;')"),
                    StatusKind::Warning,
                ))
            }
        } else {
            Some(Status::new(
                i18n("Cannot determine store directory"),
                StatusKind::Error,
            ))
        }
    } else {
        None
    };

    let secret_tool_available = std::process::Command::new("which")
        .arg("secret-tool")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    SecretCliDetection {
        keepassxc_version: extract_version(keepassxc.version),
        bitwarden_installed: bitwarden.installed,
        bitwarden_cmd,
        bitwarden_version: extract_version(bitwarden.version),
        bitwarden_status,
        onepassword_installed: onepassword.installed,
        onepassword_cmd,
        onepassword_version: extract_version(onepassword.version),
        onepassword_status,
        passbolt_installed: passbolt.installed,
        passbolt_version: extract_version(passbolt.version),
        passbolt_status,
        passbolt_server_url,
        pass_version: extract_version(pass_info.version),
        pass_status,
        secret_tool_available,
    }
}

/// KeePassXC / KDBX-file related widgets.
#[derive(Clone)]
#[allow(dead_code)]
pub struct KdbxWidgets {
    pub group: adw::PreferencesGroup,
    pub auth_group: adw::PreferencesGroup,
    pub status_group: adw::PreferencesGroup,
    pub enabled_row: adw::SwitchRow,
    pub path_entry: Entry,
    pub password_entry: PasswordEntry,
    /// 3-state credential storage selector for the KDBX database password.
    pub storage_combo: adw::ComboRow,
    pub status_label: Label,
    pub browse_button: Button,
    pub check_button: Button,
    pub key_file_entry: Entry,
    pub key_file_browse_button: Button,
    pub use_key_file_check: Switch,
    pub use_password_check: Switch,
    pub password_row: adw::ActionRow,
    pub key_file_row: adw::ActionRow,
    pub status_container: GtkBox,
}

/// Bitwarden CLI related widgets.
#[derive(Clone)]
#[allow(dead_code)]
pub struct BitwardenWidgets {
    pub group: adw::PreferencesGroup,
    pub status_label: Label,
    pub unlock_button: Button,
    pub password_entry: PasswordEntry,
    /// 3-state credential storage selector for the Bitwarden master password.
    pub storage_combo: adw::ComboRow,
    pub use_api_key_check: Switch,
    pub client_id_entry: Entry,
    pub client_secret_entry: PasswordEntry,
    /// Detected Bitwarden CLI command path (updated async).
    pub cmd: Rc<RefCell<String>>,
}

/// 1Password CLI related widgets.
#[derive(Clone)]
#[allow(dead_code)]
pub struct OnePasswordWidgets {
    pub group: adw::PreferencesGroup,
    pub status_label: Label,
    pub signin_button: Button,
    pub token_entry: PasswordEntry,
    /// 3-state credential storage selector for the 1Password service token.
    pub storage_combo: adw::ComboRow,
    /// Detected 1Password CLI command path (updated async).
    pub cmd: Rc<RefCell<String>>,
}

/// Passbolt CLI related widgets.
#[derive(Clone)]
#[allow(dead_code)]
pub struct PassboltWidgets {
    pub group: adw::PreferencesGroup,
    pub status_label: Label,
    pub server_url_entry: Entry,
    pub open_vault_button: Button,
    pub passphrase_entry: PasswordEntry,
    /// 3-state credential storage selector for the Passbolt GPG passphrase.
    pub storage_combo: adw::ComboRow,
}

/// Pass (Unix Password Manager) related widgets.
#[derive(Clone)]
#[allow(dead_code)]
pub struct PassWidgets {
    pub group: adw::PreferencesGroup,
    pub store_dir_entry: Entry,
    pub store_dir_browse_button: Button,
    pub status_label: Label,
}

/// Detection state shared across backends — populated by the background
/// detection thread on first show.
#[derive(Clone)]
#[allow(dead_code)] // pub fields held for widget callbacks; consumer access via methods
pub struct SharedDetectionState {
    /// `None` = not yet detected, `Some(true/false)` = result known.
    /// Read by every storage-combo handler to gate the keyring choice.
    pub secret_tool_available: Rc<RefCell<Option<bool>>>,
}

/// Aggregate of the secrets settings page. Each backend's widgets live in
/// its own sub-struct so consumers can take only what they need (Interface
/// Segregation).
#[derive(Clone)]
#[allow(dead_code)] // page field kept for GTK widget lifecycle
pub struct SecretsPageWidgets {
    pub page: adw::PreferencesPage,
    pub secret_backend_dropdown: DropDown,
    pub enable_fallback: CheckButton,
    pub bitwarden: BitwardenWidgets,
    pub onepassword: OnePasswordWidgets,
    pub passbolt: PassboltWidgets,
    pub pass: PassWidgets,
    pub kdbx: KdbxWidgets,
    pub shared: SharedDetectionState,
}

/// Position of each backend inside the secret-backend `DropDown`'s
/// `StringList` model. The order is part of the widget contract — every
/// `selected_notify` handler and the dropdown model initializer in
/// [`create_secrets_page`] must agree on this mapping. Adding a variant
/// is a compile-time forcing function for every `match` that consumes a
/// selection.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u32)]
enum BackendIndex {
    KeePassXc = 0,
    LibSecret = 1,
    Bitwarden = 2,
    OnePassword = 3,
    Passbolt = 4,
    Pass = 5,
}

impl BackendIndex {
    const fn as_u32(self) -> u32 {
        self as u32
    }

    const fn from_u32(idx: u32) -> Option<Self> {
        match idx {
            0 => Some(Self::KeePassXc),
            1 => Some(Self::LibSecret),
            2 => Some(Self::Bitwarden),
            3 => Some(Self::OnePassword),
            4 => Some(Self::Passbolt),
            5 => Some(Self::Pass),
            _ => None,
        }
    }

    /// Reduces the wider [`SecretBackendType`] (8 variants) onto the 6
    /// dropdown positions. `KdbxFile` collapses to `KeePassXc` and
    /// `MacOsKeychain` to `LibSecret` — these pairs are visually merged
    /// in the GUI. The forward map is lossy by design; [`Self::to_settings`]
    /// returns only canonical variants.
    const fn from_settings(b: SecretBackendType) -> Self {
        match b {
            SecretBackendType::KeePassXc | SecretBackendType::KdbxFile => Self::KeePassXc,
            SecretBackendType::LibSecret | SecretBackendType::MacOsKeychain => Self::LibSecret,
            SecretBackendType::Bitwarden => Self::Bitwarden,
            SecretBackendType::OnePassword => Self::OnePassword,
            SecretBackendType::Passbolt => Self::Passbolt,
            SecretBackendType::Pass => Self::Pass,
        }
    }

    const fn to_settings(self) -> SecretBackendType {
        match self {
            Self::KeePassXc => SecretBackendType::KeePassXc,
            Self::LibSecret => SecretBackendType::LibSecret,
            Self::Bitwarden => SecretBackendType::Bitwarden,
            Self::OnePassword => SecretBackendType::OnePassword,
            Self::Passbolt => SecretBackendType::Passbolt,
            Self::Pass => SecretBackendType::Pass,
        }
    }
}

/// Builds an `AdwComboRow` with the canonical 3-state credential storage
/// choice: "Don't save" / "Encrypted file (machine-specific)" /
/// "System keyring (recommended)".
///
/// The combo enforces availability of `secret-tool` for the keyring option:
/// if the user picks "System keyring" while `secret_tool_available` is false,
/// the selection is reverted to the previous one and `status_label` shows a
/// warning.
fn make_storage_combo(
    title: &str,
    secret_tool_available: Rc<RefCell<Option<bool>>>,
    status_label: Label,
) -> adw::ComboRow {
    let model = StringList::new(&[
        i18n("Don't save").as_str(),
        i18n("Encrypted file (machine-specific)").as_str(),
        i18n("System keyring (recommended)").as_str(),
    ]);
    let combo = adw::ComboRow::builder()
        .title(title)
        .subtitle(i18n("How to persist the credential between sessions"))
        .model(&model)
        .selected(CredentialStorage::None.as_index())
        .build();

    // Track previous selection so we can revert if the user picks keyring
    // while secret-tool is unavailable.
    let previous: Rc<RefCell<CredentialStorage>> = Rc::new(RefCell::new(CredentialStorage::None));
    {
        let combo_clone = combo.clone();
        let previous_clone = previous.clone();
        combo.connect_selected_notify(move |c| {
            let new_sel =
                CredentialStorage::from_index(c.selected()).unwrap_or(CredentialStorage::None);
            if new_sel == CredentialStorage::SystemKeyring
                && !*secret_tool_available.borrow().as_ref().unwrap_or(&false)
            {
                let revert_to = *previous_clone.borrow();
                update_status_label(
                    &status_label,
                    &i18n("Install libsecret-tools for keyring"),
                    StatusKind::Warning,
                );
                tracing::warn!("secret-tool not found, cannot use system keyring");
                // Revert without re-triggering this handler infinitely:
                // selected_notify will still fire but the guard above is a
                // no-op for non-keyring indices.
                combo_clone.set_selected(revert_to.as_index());
                return;
            }
            *previous_clone.borrow_mut() = new_sel;
        });
    }

    combo
}

/// Reads the current [`CredentialStorage`] choice from a storage combo.
fn storage_combo_value(combo: &adw::ComboRow) -> CredentialStorage {
    CredentialStorage::from_index(combo.selected()).unwrap_or(CredentialStorage::None)
}

/// Sets a storage combo to the given [`CredentialStorage`] without triggering
/// validation of `secret-tool` availability — load-time positions should
/// always succeed because they came from a previously-saved config.
fn set_storage_combo_value(combo: &adw::ComboRow, storage: CredentialStorage) {
    combo.set_selected(storage.as_index());
}

/// Creates the secrets settings page using AdwPreferencesPage
#[allow(clippy::type_complexity)]
pub fn create_secrets_page() -> SecretsPageWidgets {
    let page = adw::PreferencesPage::builder()
        .title(i18n("Secrets"))
        .icon_name("dialog-password-symbolic")
        .build();

    // === Secret Backend Group ===
    let backend_group = adw::PreferencesGroup::builder()
        .title(i18n("Secret Backend"))
        .description(i18n("Choose how passwords are stored"))
        .build();

    // Simplified: KeePassXC, libsecret, Bitwarden, 1Password, Passbolt, Pass
    let backend_strings = StringList::new(&[
        "KeePassXC",
        "libsecret",
        "Bitwarden",
        "1Password",
        "Passbolt",
        "Pass",
    ]);
    let secret_backend_dropdown = DropDown::builder()
        .model(&backend_strings)
        .selected(0)
        .valign(gtk4::Align::Center)
        .build();
    let backend_row = adw::ActionRow::builder()
        .title(i18n("Backend"))
        .subtitle(i18n("Primary password storage method"))
        .build();
    backend_row.add_suffix(&secret_backend_dropdown);
    backend_row.set_activatable_widget(Some(&secret_backend_dropdown));
    backend_group.add(&backend_row);

    // Version info row - shows version of selected backend
    let version_label = Label::builder()
        .halign(gtk4::Align::End)
        .valign(gtk4::Align::Center)
        .build();
    let version_row = adw::ActionRow::builder().title(i18n("Version")).build();
    version_row.add_suffix(&version_label);
    backend_group.add(&version_row);

    let enable_fallback = CheckButton::builder()
        .valign(gtk4::Align::Center)
        .active(true)
        .build();
    let fallback_row = adw::ActionRow::builder()
        .title(i18n("Enable fallback"))
        .subtitle(i18n("Use libsecret if primary backend unavailable"))
        .activatable_widget(&enable_fallback)
        .build();
    fallback_row.add_prefix(&enable_fallback);
    backend_group.add(&fallback_row);

    page.add(&backend_group);

    // Version info label — will be populated by async detection
    // Use placeholder defaults; real values arrive from background thread.
    let keepassxc_version: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let bitwarden_version: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let onepassword_version: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let passbolt_version: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let pass_version: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));

    // Cached secret-tool availability — populated by background detection thread.
    // `None` = not yet checked, `Some(true/false)` = result known.
    let secret_tool_available: Rc<RefCell<Option<bool>>> = Rc::new(RefCell::new(None));

    // Track whether async detection has completed
    let detection_complete: Rc<RefCell<bool>> = Rc::new(RefCell::new(false));

    // Shared mutable command paths for callbacks (updated by async detection)
    let bitwarden_cmd: Rc<RefCell<String>> = Rc::new(RefCell::new("bw".to_string()));
    let onepassword_cmd: Rc<RefCell<String>> = Rc::new(RefCell::new("op".to_string()));

    // Initial version display — "Detecting..."
    version_label.set_text(&i18n("Detecting..."));
    version_label.add_css_class("dim-label");

    // === Bitwarden Configuration Group ===
    let bitwarden_group = adw::PreferencesGroup::builder()
        .title(i18n("Bitwarden"))
        .description(i18n("Configure Bitwarden CLI integration"))
        .build();

    // Password entry for unlocking
    let bitwarden_password_entry = PasswordEntry::builder()
        .placeholder_text(i18n("Master password"))
        .hexpand(true)
        .show_peek_icon(true)
        .valign(gtk4::Align::Center)
        .build();
    let bw_password_row = adw::ActionRow::builder()
        .title(i18n("Master Password"))
        .subtitle(i18n("Required to unlock vault"))
        .build();
    bw_password_row.add_suffix(&bitwarden_password_entry);
    bw_password_row.set_activatable_widget(Some(&bitwarden_password_entry));
    bitwarden_group.add(&bw_password_row);

    // Save password checkbox for Bitwarden (encrypted in settings file)
    let bitwarden_status_label = Label::builder()
        .label(&i18n("Detecting..."))
        .halign(gtk4::Align::End)
        .valign(gtk4::Align::Center)
        .css_classes(["dim-label"])
        .build();

    // 3-state credential storage selector (replaces the previous pair of
    // "Save password" + "Save to system keyring" CheckButtons + mutual
    // exclusion logic). See `make_storage_combo` for behaviour.
    let bitwarden_storage_combo = make_storage_combo(
        &i18n("Save master password"),
        secret_tool_available.clone(),
        bitwarden_status_label.clone(),
    );
    bitwarden_group.add(&bitwarden_storage_combo);

    // API Key authentication switch
    let bitwarden_use_api_key_check = Switch::builder().valign(gtk4::Align::Center).build();
    let bw_use_api_key_row = adw::ActionRow::builder()
        .title(i18n("Use API key authentication"))
        .subtitle(i18n(
            "For automation or 2FA methods not supported by CLI (FIDO2, Duo)",
        ))
        .build();
    bw_use_api_key_row.add_suffix(&bitwarden_use_api_key_check);
    bw_use_api_key_row.set_activatable_widget(Some(&bitwarden_use_api_key_check));
    bitwarden_group.add(&bw_use_api_key_row);

    // API Client ID entry
    let bitwarden_client_id_entry = Entry::builder()
        .placeholder_text(i18n("client_id"))
        .hexpand(true)
        .valign(gtk4::Align::Center)
        .build();
    let bw_client_id_row = adw::ActionRow::builder()
        .title(i18n("Client ID"))
        .subtitle(i18n(
            "From Bitwarden web vault → Settings → Security → Keys",
        ))
        .build();
    bw_client_id_row.add_suffix(&bitwarden_client_id_entry);
    bw_client_id_row.set_activatable_widget(Some(&bitwarden_client_id_entry));
    bitwarden_group.add(&bw_client_id_row);

    // API Client Secret entry
    let bitwarden_client_secret_entry = PasswordEntry::builder()
        .placeholder_text(i18n("client_secret"))
        .hexpand(true)
        .show_peek_icon(true)
        .valign(gtk4::Align::Center)
        .build();
    let bw_client_secret_row = adw::ActionRow::builder()
        .title(i18n("Client Secret"))
        .subtitle(i18n("Keep this secret safe"))
        .build();
    bw_client_secret_row.add_suffix(&bitwarden_client_secret_entry);
    bw_client_secret_row.set_activatable_widget(Some(&bitwarden_client_secret_entry));
    bitwarden_group.add(&bw_client_secret_row);

    // Setup visibility for API key fields
    let bw_client_id_row_clone = bw_client_id_row.clone();
    let bw_client_secret_row_clone = bw_client_secret_row.clone();
    bitwarden_use_api_key_check.connect_state_set(move |_, state| {
        bw_client_id_row_clone.set_visible(state);
        bw_client_secret_row_clone.set_visible(state);
        glib::Propagation::Proceed
    });

    // Initial visibility - hide API key fields by default
    bw_client_id_row.set_visible(false);
    bw_client_secret_row.set_visible(false);

    let bitwarden_unlock_button = Button::builder()
        .label(i18n("Unlock"))
        .valign(gtk4::Align::Center)
        .sensitive(false)
        .tooltip_text(i18n("Unlock Bitwarden vault"))
        .build();

    let bw_status_row = build_status_action_row(
        &i18n("Vault Status"),
        Some(&i18n("Login with 'bw login' in terminal first")),
        &bitwarden_status_label,
        &bitwarden_unlock_button,
    );
    bitwarden_group.add(&bw_status_row);

    // Connect unlock button
    {
        let status_label = bitwarden_status_label.clone();
        let password_entry = bitwarden_password_entry.clone();
        let bw_cmd = bitwarden_cmd.clone();
        let storage_combo = bitwarden_storage_combo.clone();
        bitwarden_unlock_button.connect_clicked(move |button| {
            let password_text = password_entry.text();
            let save_to_keyring =
                storage_combo_value(&storage_combo) == CredentialStorage::SystemKeyring;

            // If password field is empty, try loading from keyring
            let password = if password_text.is_empty() && save_to_keyring {
                if let Some(val) = keyring_load(KeyringSlot::BitwardenMaster) {
                    use secrecy::ExposeSecret;
                    val.expose_secret().to_string()
                } else {
                    update_status_label(
                        &status_label,
                        &i18n("Enter password"),
                        StatusKind::Warning,
                    );
                    return;
                }
            } else if password_text.is_empty() {
                update_status_label(&status_label, &i18n("Enter password"), StatusKind::Warning);
                return;
            } else {
                password_text.to_string()
            };

            button.set_sensitive(false);
            update_status_label(&status_label, &i18n("Unlocking..."), StatusKind::Dim);

            let bw_cmd_str = bw_cmd.borrow().clone();

            tracing::debug!(
                bw_cmd = %bw_cmd_str,
                password_len = password.len(),
                password_source = if password_text.is_empty() { "keyring" } else { "manual" },
                "Bitwarden GUI: unlock button clicked"
            );

            // Run unlock with password via environment variable
            // Try --raw first, then verbose output parsing as fallback
            let raw_result = std::process::Command::new(&bw_cmd_str)
                .arg("unlock")
                .arg("--passwordenv")
                .arg("BW_PASSWORD")
                .arg("--raw")
                .env("BW_PASSWORD", &password)
                .output();

            let (session_result, raw_stderr) = match raw_result {
                Ok(output) if output.status.success() => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let key = stdout.trim().to_string();
                    if key.is_empty() {
                        (None, String::new())
                    } else {
                        (Some(key), String::new())
                    }
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                    (None, stderr)
                }
                Err(_) => (None, String::new()),
            };

            // Fallback: try without --raw and parse session key from verbose output
            let session_result = session_result.or_else(|| {
                let result = std::process::Command::new(&bw_cmd_str)
                    .arg("unlock")
                    .arg("--passwordenv")
                    .arg("BW_PASSWORD")
                    .env("BW_PASSWORD", &password)
                    .output();
                match result {
                    Ok(output) if output.status.success() => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        extract_session_key(&stdout)
                    }
                    _ => None,
                }
            });

            if let Some(session_key) = session_result {
                tracing::info!(
                    session_key_len = session_key.len(),
                    "Bitwarden GUI: unlock succeeded"
                );
                set_session_key(SecretString::from(session_key));
                update_status_label(&status_label, &i18n("Unlocked"), StatusKind::Success);
                // Don't clear password_entry — it's a PasswordEntry (hidden),
                // and clearing it causes the encrypted settings to keep a stale
                // password when the user saves settings with an empty field.

                // Save to keyring if checkbox is active
                if save_to_keyring {
                    keyring_save(KeyringSlot::BitwardenMaster, &password);
                }
            } else {
                tracing::warn!(
                    raw_stderr = %raw_stderr,
                    "Bitwarden GUI: unlock failed"
                );
                let msg = if raw_stderr.contains("Invalid master password") {
                    i18n("Invalid password")
                } else if raw_stderr.contains("not logged in") {
                    i18n("Not logged in")
                } else {
                    i18n("Unlock failed")
                };
                update_status_label(&status_label, &msg, StatusKind::Error);
            }

            button.set_sensitive(true);
        });
    }

    page.add(&bitwarden_group);

    // === 1Password Configuration Group ===
    let onepassword_group = adw::PreferencesGroup::builder()
        .title(i18n("1Password"))
        .description(i18n("Configure 1Password CLI integration"))
        .build();

    // Service account token entry
    let onepassword_token_entry = PasswordEntry::builder()
        .placeholder_text(i18n("Service account token"))
        .hexpand(true)
        .show_peek_icon(true)
        .valign(gtk4::Align::Center)
        .build();
    let op_token_row = adw::ActionRow::builder()
        .title(i18n("Service Account Token"))
        .subtitle(i18n(
            "For headless/automated access (OP_SERVICE_ACCOUNT_TOKEN)",
        ))
        .build();
    op_token_row.add_suffix(&onepassword_token_entry);
    op_token_row.set_activatable_widget(Some(&onepassword_token_entry));
    onepassword_group.add(&op_token_row);

    // Save password checkbox (encrypted in settings file)
    let onepassword_status_label = Label::builder()
        .label(&i18n("Detecting..."))
        .halign(gtk4::Align::End)
        .valign(gtk4::Align::Center)
        .css_classes(["dim-label"])
        .build();

    // 3-state credential storage selector for the 1Password service account
    // token (replaces the previous "Save token" + "Save to system keyring"
    // CheckButton pair plus mutual-exclusion logic).
    let onepassword_storage_combo = make_storage_combo(
        &i18n("Save token"),
        secret_tool_available.clone(),
        onepassword_status_label.clone(),
    );
    onepassword_group.add(&onepassword_storage_combo);

    let onepassword_signin_button = Button::builder()
        .label(i18n("Sign In"))
        .valign(gtk4::Align::Center)
        .sensitive(false)
        .tooltip_text(i18n("Sign in to 1Password (biometric or master password)"))
        .build();

    let op_status_row = build_status_action_row(
        &i18n("Account Status"),
        Some(&i18n(
            "Click Sign In to authenticate (biometric or master password)",
        )),
        &onepassword_status_label,
        &onepassword_signin_button,
    );
    onepassword_group.add(&op_status_row);

    // Connect signin button - runs `op signin` directly so the session token
    // can be captured and injected into the process environment.
    //
    // The terminal-based approach was broken: `op signin` prints
    // `export OP_SESSION_<account>="<token>"` to stdout, which must be
    // eval'd in the calling process.  Spawning a terminal loses the token
    // the moment the terminal window closes, so subsequent `op whoami` calls
    // (in any other process) always fail with "account is not signed in".
    //
    // By running `op signin` directly (stdin=null so it cannot block on
    // interactive prompts), we capture the token from stdout, set it as
    // `OP_SESSION_<account>` in the RustConn process environment, and all
    // child `op` invocations from that point on inherit it automatically.
    {
        let status_label = onepassword_status_label.clone();
        let op_cmd = onepassword_cmd.clone();
        onepassword_signin_button.connect_clicked(move |button| {
            button.set_sensitive(false);
            update_status_label(&status_label, &i18n("Signing in..."), StatusKind::Dim);

            let op_cmd_str = op_cmd.borrow().clone();
            let (tx, rx) = std::sync::mpsc::channel::<(String, StatusKind)>();
            let op_cmd_thread = op_cmd_str.clone();

            std::thread::spawn(move || {
                tracing::debug!(cmd = %op_cmd_thread, "Running op signin directly (no terminal)");

                let result = std::process::Command::new(&op_cmd_thread)
                    .arg("signin")
                    // Prevent blocking on interactive prompts (account URL,
                    // email, secret key). With null stdin, `op signin` fails
                    // immediately if it needs input rather than hanging.
                    // Biometric / desktop-app auth uses the app socket and
                    // does not require stdin, so it still works correctly.
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .output();

                let status = match result {
                    Ok(output) if output.status.success() => {
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        tracing::debug!(stdout = %stdout.trim(), "op signin succeeded");

                        if let Some((shorthand, token)) = parse_op_session_output(&stdout) {
                            tracing::info!(shorthand, "op signin: got session token, verifying");
                            // Pass the token explicitly via Command::env() rather
                            // than std::env::set_var (which is unsafe in Rust 2024
                            // and is forbidden by this workspace's lint settings).
                            let env_key = format!("OP_SESSION_{shorthand}");
                            let whoami = std::process::Command::new(&op_cmd_thread)
                                .args(["whoami", "--format", "json"])
                                .env(&env_key, &token)
                                .output();
                            match whoami {
                                Ok(o) if o.status.success() => {
                                    let out = String::from_utf8_lossy(&o.stdout);
                                    if let Ok(v) =
                                        serde_json::from_str::<serde_json::Value>(&out)
                                        && let Some(email) =
                                            v.get("email").and_then(|e| e.as_str())
                                    {
                                        (i18n_f("Signed in: {}", &[email]), StatusKind::Success)
                                    } else {
                                        (i18n("Signed in"), StatusKind::Success)
                                    }
                                }
                                Ok(o) => {
                                    tracing::warn!(
                                        stderr = %String::from_utf8_lossy(&o.stderr).trim(),
                                        "op whoami failed even with session token"
                                    );
                                    (i18n("Sign in succeeded"), StatusKind::Success)
                                }
                                Err(e) => {
                                    tracing::warn!(error = %e, "op whoami spawn failed");
                                    (i18n("Sign in succeeded"), StatusKind::Success)
                                }
                            }
                        } else {
                            tracing::warn!(
                                stdout = %stdout.trim(),
                                "op signin succeeded but no OP_SESSION_ line found in output"
                            );
                            // op signin exited 0 — treat as success even if
                            // we couldn't parse the token (e.g. biometric-only
                            // flow that writes no token to stdout)
                            (i18n("Signed in"), StatusKind::Success)
                        }
                    }
                    Ok(output) => {
                        let stderr =
                            String::from_utf8_lossy(&output.stderr).trim().to_string();
                        tracing::warn!(stderr = %stderr, "op signin failed");
                        if stderr.contains("no account")
                            || stderr.contains("account list")
                            || stderr.contains("add an account")
                        {
                            (i18n("No account configured — run 'op account add' in a terminal first"), StatusKind::Error)
                        } else {
                            (i18n_f("Sign in failed: {}", &[&stderr]), StatusKind::Error)
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Failed to run op signin");
                        (i18n("Failed to run op signin"), StatusKind::Error)
                    }
                };

                let _ = tx.send(status);
            });

            let status_label_clone = status_label.clone();
            let button_clone = button.clone();
            glib::idle_add_local(move || match rx.try_recv() {
                Ok((text, css)) => {
                    update_status_label(&status_label_clone, &text, css);
                    button_clone.set_sensitive(true);
                    glib::ControlFlow::Break
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    button_clone.set_sensitive(true);
                    glib::ControlFlow::Break
                }
            });
        });
    }

    page.add(&onepassword_group);

    // === Passbolt Configuration Group ===
    let passbolt_group = adw::PreferencesGroup::builder()
        .title(i18n("Passbolt"))
        .description(i18n("Configure Passbolt CLI integration"))
        .build();

    // Server URL entry
    let passbolt_server_url_entry = Entry::builder()
        .placeholder_text("https://passbolt.example.org")
        .hexpand(true)
        .valign(gtk4::Align::Center)
        .build();
    let pb_url_row = adw::ActionRow::builder()
        .title(i18n("Server URL"))
        .subtitle(i18n("Passbolt web vault address"))
        .build();
    pb_url_row.add_suffix(&passbolt_server_url_entry);
    pb_url_row.set_activatable_widget(Some(&passbolt_server_url_entry));
    passbolt_group.add(&pb_url_row);

    // GPG Passphrase entry
    let passbolt_passphrase_entry = PasswordEntry::builder()
        .placeholder_text(i18n("GPG private key passphrase"))
        .hexpand(true)
        .show_peek_icon(true)
        .valign(gtk4::Align::Center)
        .build();
    let pb_passphrase_row = adw::ActionRow::builder()
        .title(i18n("GPG Passphrase"))
        .subtitle(i18n("Required to decrypt credentials from Passbolt"))
        .build();
    pb_passphrase_row.add_suffix(&passbolt_passphrase_entry);
    pb_passphrase_row.set_activatable_widget(Some(&passbolt_passphrase_entry));
    passbolt_group.add(&pb_passphrase_row);

    // Save passphrase checkbox (encrypted in settings file)
    let passbolt_status_label = Label::builder()
        .label(&i18n("Detecting..."))
        .halign(gtk4::Align::End)
        .valign(gtk4::Align::Center)
        .css_classes(["dim-label"])
        .build();

    // 3-state credential storage selector for the Passbolt GPG passphrase
    // (replaces the previous pair of CheckButtons + mutual-exclusion logic).
    let passbolt_storage_combo = make_storage_combo(
        &i18n("Save passphrase"),
        secret_tool_available.clone(),
        passbolt_status_label.clone(),
    );
    passbolt_group.add(&passbolt_storage_combo);

    let passbolt_open_vault_button = Button::builder()
        .label(i18n("Open Vault"))
        .valign(gtk4::Align::Center)
        .sensitive(false)
        .tooltip_text(i18n("Open Passbolt web vault in browser"))
        .build();

    let pb_status_row = build_status_action_row(
        &i18n("Server Status"),
        Some(&i18n("Configure with 'passbolt configure' in terminal")),
        &passbolt_status_label,
        &passbolt_open_vault_button,
    );
    passbolt_group.add(&pb_status_row);

    // Connect Open Vault button
    {
        let url_entry = passbolt_server_url_entry.clone();
        let status_label = passbolt_status_label.clone();
        passbolt_open_vault_button.connect_clicked(move |_| {
            let url_text = url_entry.text();
            let url = if url_text.is_empty() {
                // Try reading from CLI config as fallback
                read_passbolt_server_url_sync()
            } else {
                Some(url_text.to_string())
            };

            if let Some(ref server_url) = url {
                let result = std::process::Command::new(rustconn_core::secret::url_open_command())
                    .arg(server_url)
                    .spawn();
                if result.is_err() {
                    update_status_label(
                        &status_label,
                        &i18n("Failed to open browser"),
                        StatusKind::Error,
                    );
                }
            } else {
                update_status_label(
                    &status_label,
                    &i18n("Enter server URL or run 'passbolt configure'"),
                    StatusKind::Warning,
                );
            }
        });
    }

    page.add(&passbolt_group);

    // === Pass (Unix Password Manager) Group ===
    let pass_group = adw::PreferencesGroup::builder()
        .title(i18n("Pass"))
        .description(i18n("Configure Pass (passwordstore.org) integration"))
        .build();

    // Store directory entry with browse button
    let pass_store_dir_entry = Entry::builder()
        .placeholder_text(&i18n("~/.password-store"))
        .hexpand(true)
        .valign(gtk4::Align::Center)
        .build();

    let pass_store_dir_browse_button = Button::builder()
        .icon_name("folder-open-symbolic")
        .valign(gtk4::Align::Center)
        .tooltip_text(i18n("Choose password store directory"))
        .build();
    pass_store_dir_browse_button.update_property(&[gtk4::accessible::Property::Label(&i18n(
        "Choose password store directory",
    ))]);

    let pass_dir_box = GtkBox::builder()
        .orientation(Orientation::Horizontal)
        .spacing(6)
        .build();
    pass_dir_box.append(&pass_store_dir_entry);
    pass_dir_box.append(&pass_store_dir_browse_button);

    let pass_dir_row = adw::ActionRow::builder()
        .title(i18n("Store Directory"))
        .subtitle(i18n("Location of password-store (leave empty for default)"))
        .build();
    pass_dir_row.add_suffix(&pass_dir_box);
    pass_group.add(&pass_dir_row);

    // Status label showing initialization status
    let pass_status_label = Label::builder()
        .label(&i18n("Detecting..."))
        .halign(gtk4::Align::End)
        .valign(gtk4::Align::Center)
        .css_classes(["dim-label"])
        .build();

    let pass_status_row = adw::ActionRow::builder()
        .title(i18n("Initialization Status"))
        .subtitle(i18n("Run 'pass init &lt;gpg-id&gt;' to initialize"))
        .build();
    pass_status_row.add_suffix(&pass_status_label);
    pass_group.add(&pass_status_row);

    // Setup browse button for pass store directory
    wire_folder_browse(
        &pass_store_dir_browse_button,
        &pass_store_dir_entry,
        &i18n("Select Password Store Directory"),
    );

    page.add(&pass_group);

    // === KeePass Database Group ===
    let kdbx_group = adw::PreferencesGroup::builder()
        .title(i18n("KeePass Database"))
        .description(i18n(
            "Configure KDBX file integration (works with KeePassXC, GNOME Secrets, etc.)",
        ))
        .build();

    let kdbx_enabled_row = adw::SwitchRow::builder()
        .title(i18n("KDBX Integration"))
        .subtitle(i18n("Enable direct database access"))
        .build();
    kdbx_group.add(&kdbx_enabled_row);

    // Database path with browse button
    let kdbx_path_entry = Entry::builder()
        .placeholder_text(i18n("Select .kdbx file"))
        .hexpand(true)
        .valign(gtk4::Align::Center)
        .build();
    let kdbx_browse_button = Button::builder()
        .icon_name("folder-open-symbolic")
        .valign(gtk4::Align::Center)
        .tooltip_text(i18n("Browse for database file"))
        .build();
    kdbx_browse_button.update_property(&[gtk4::accessible::Property::Label(&i18n(
        "Browse for KeePass database file",
    ))]);
    let kdbx_path_box = GtkBox::builder()
        .orientation(Orientation::Horizontal)
        .spacing(6)
        .valign(gtk4::Align::Center)
        .build();
    kdbx_path_box.append(&kdbx_path_entry);
    kdbx_path_box.append(&kdbx_browse_button);

    let kdbx_path_row = adw::ActionRow::builder()
        .title(i18n("Database File"))
        .build();
    kdbx_path_row.add_suffix(&kdbx_path_box);
    kdbx_group.add(&kdbx_path_row);

    page.add(&kdbx_group);

    // === Authentication Group ===
    let auth_group = adw::PreferencesGroup::builder()
        .title(i18n("Authentication"))
        .description(i18n("Database unlock methods"))
        .build();

    // Use password switch
    let kdbx_use_password_check = Switch::builder()
        .active(true)
        .valign(gtk4::Align::Center)
        .build();
    let use_password_row = adw::ActionRow::builder()
        .title(i18n("Use password"))
        .build();
    use_password_row.add_suffix(&kdbx_use_password_check);
    use_password_row.set_activatable_widget(Some(&kdbx_use_password_check));
    auth_group.add(&use_password_row);

    // Password entry
    let kdbx_password_entry = PasswordEntry::builder()
        .placeholder_text(i18n("Database password"))
        .hexpand(true)
        .show_peek_icon(true)
        .valign(gtk4::Align::Center)
        .build();
    let password_row = adw::ActionRow::builder().title(i18n("Password")).build();
    password_row.add_suffix(&kdbx_password_entry);
    password_row.set_activatable_widget(Some(&kdbx_password_entry));
    auth_group.add(&password_row);

    // Save password checkbox
    let kdbx_status_label = Label::builder()
        .label(i18n("Not connected"))
        .halign(gtk4::Align::End)
        .valign(gtk4::Align::Center)
        .css_classes(["dim-label"])
        .build();

    // 3-state credential storage selector for the KeePassXC database
    // password (replaces the previous pair of CheckButtons + mutual-exclusion
    // logic).
    let kdbx_storage_combo = make_storage_combo(
        &i18n("Save password"),
        secret_tool_available.clone(),
        kdbx_status_label.clone(),
    );
    auth_group.add(&kdbx_storage_combo);

    // Use key file switch
    let kdbx_use_key_file_check = Switch::builder().valign(gtk4::Align::Center).build();
    let use_key_file_row = adw::ActionRow::builder()
        .title(i18n("Use key file"))
        .build();
    use_key_file_row.add_suffix(&kdbx_use_key_file_check);
    use_key_file_row.set_activatable_widget(Some(&kdbx_use_key_file_check));
    auth_group.add(&use_key_file_row);

    // Key file path with browse button
    let kdbx_key_file_entry = Entry::builder()
        .placeholder_text(i18n("Select .keyx or .key file"))
        .hexpand(true)
        .valign(gtk4::Align::Center)
        .build();
    let kdbx_key_file_browse_button = Button::builder()
        .icon_name("folder-open-symbolic")
        .valign(gtk4::Align::Center)
        .tooltip_text(i18n("Browse for key file"))
        .build();
    kdbx_key_file_browse_button.update_property(&[gtk4::accessible::Property::Label(&i18n(
        "Browse for key file",
    ))]);
    let key_file_box = GtkBox::builder()
        .orientation(Orientation::Horizontal)
        .spacing(6)
        .valign(gtk4::Align::Center)
        .build();
    key_file_box.append(&kdbx_key_file_entry);
    key_file_box.append(&kdbx_key_file_browse_button);

    let key_file_row = adw::ActionRow::builder().title(i18n("Key File")).build();
    key_file_row.add_suffix(&key_file_box);
    auth_group.add(&key_file_row);

    page.add(&auth_group);

    // === Status Group ===
    let status_group = adw::PreferencesGroup::builder()
        .title(i18n("KDBX Status"))
        .build();

    // Check connection button
    let kdbx_check_button = Button::builder()
        .label(i18n("Check"))
        .valign(gtk4::Align::Center)
        .tooltip_text(i18n("Test database connection"))
        .build();

    let status_row = build_status_action_row(
        &i18n("Connection Status"),
        None,
        &kdbx_status_label,
        &kdbx_check_button,
    );
    status_group.add(&status_row);

    page.add(&status_group);

    // Setup visibility connections for password fields. The storage combo
    // tracks the password row, hidden when password auth is disabled.
    let password_row_clone = password_row.clone();
    let kdbx_storage_combo_clone = kdbx_storage_combo.clone();
    kdbx_use_password_check.connect_state_set(move |_, state| {
        password_row_clone.set_visible(state);
        kdbx_storage_combo_clone.set_visible(state);
        glib::Propagation::Proceed
    });

    // Setup visibility connections for key file fields
    let key_file_row_clone = key_file_row.clone();
    kdbx_use_key_file_check.connect_state_set(move |_, state| {
        key_file_row_clone.set_visible(state);
        glib::Propagation::Proceed
    });

    // Setup visibility for KeePass sections when integration is enabled/disabled
    let auth_group_clone = auth_group.clone();
    let status_group_clone = status_group.clone();
    kdbx_enabled_row.connect_active_notify(move |row| {
        let state = row.is_active();
        auth_group_clone.set_visible(state);
        status_group_clone.set_visible(state);
    });

    // Setup visibility for Bitwarden, 1Password, Passbolt, and Pass groups based on backend.
    let bitwarden_group_clone = bitwarden_group.clone();
    let onepassword_group_clone = onepassword_group.clone();
    let passbolt_group_clone = passbolt_group.clone();
    let pass_group_clone = pass_group.clone();
    let kdbx_group_clone = kdbx_group.clone();
    let auth_group_clone2 = auth_group.clone();
    let status_group_clone2 = status_group.clone();
    let kdbx_enabled_row_clone = kdbx_enabled_row.clone();
    let version_label_clone = version_label.clone();
    let version_row_clone = version_row.clone();
    let keepassxc_version_clone = keepassxc_version.clone();
    let bitwarden_version_clone = bitwarden_version.clone();
    let onepassword_version_clone = onepassword_version.clone();
    let passbolt_version_clone = passbolt_version.clone();
    let pass_version_clone = pass_version.clone();
    let detection_complete_clone = detection_complete.clone();
    secret_backend_dropdown.connect_selected_notify(move |dropdown| {
        let backend = BackendIndex::from_u32(dropdown.selected());
        bitwarden_group_clone.set_visible(backend == Some(BackendIndex::Bitwarden));
        onepassword_group_clone.set_visible(backend == Some(BackendIndex::OnePassword));
        passbolt_group_clone.set_visible(backend == Some(BackendIndex::Passbolt));
        pass_group_clone.set_visible(backend == Some(BackendIndex::Pass));
        let show_kdbx = backend == Some(BackendIndex::KeePassXc);
        kdbx_group_clone.set_visible(show_kdbx);
        let kdbx_enabled = kdbx_enabled_row_clone.is_active();
        auth_group_clone2.set_visible(show_kdbx && kdbx_enabled);
        status_group_clone2.set_visible(show_kdbx && kdbx_enabled);

        // Helper to set version label text and style
        let detected = *detection_complete_clone.borrow();
        let set_ver = |ver: &Option<String>| {
            version_row_clone.set_visible(true);
            version_label_clone.remove_css_class("error");
            version_label_clone.remove_css_class("success");
            version_label_clone.remove_css_class("dim-label");
            if let Some(ref v) = *ver {
                version_label_clone.set_text(&format!("v{v}"));
                version_label_clone.add_css_class("success");
            } else if detected {
                version_label_clone.set_text(&i18n("Not installed"));
                version_label_clone.add_css_class("error");
            } else {
                version_label_clone.set_text(&i18n("Detecting..."));
                version_label_clone.add_css_class("dim-label");
            }
        };

        match backend {
            Some(BackendIndex::KeePassXc) => set_ver(&keepassxc_version_clone.borrow()),
            Some(BackendIndex::Bitwarden) => set_ver(&bitwarden_version_clone.borrow()),
            Some(BackendIndex::OnePassword) => set_ver(&onepassword_version_clone.borrow()),
            Some(BackendIndex::Passbolt) => set_ver(&passbolt_version_clone.borrow()),
            Some(BackendIndex::Pass) => set_ver(&pass_version_clone.borrow()),
            Some(BackendIndex::LibSecret) | None => version_row_clone.set_visible(false),
        }
    });

    // Initial visibility based on default states (KeePassXC selected by default)
    key_file_row.set_visible(false);
    password_row.set_visible(true);
    kdbx_storage_combo.set_visible(true);
    auth_group.set_visible(false);
    status_group.set_visible(false);
    bitwarden_group.set_visible(false);
    onepassword_group.set_visible(false);
    passbolt_group.set_visible(false);
    pass_group.set_visible(false);

    // Initial version display set above as "Detecting..."

    wire_file_browse(
        &kdbx_browse_button,
        &kdbx_path_entry,
        &i18n("Select KeePass Database"),
        &[(&i18n("KeePass Database (*.kdbx)"), &["*.kdbx"])],
    );

    wire_file_browse(
        &kdbx_key_file_browse_button,
        &kdbx_key_file_entry,
        &i18n("Select Key File"),
        &[
            (&i18n("Key Files (*.keyx, *.key)"), &["*.keyx", "*.key"]),
            (&i18n("All Files"), &["*"]),
        ],
    );

    // Setup check connection button
    let kdbx_path_entry_check = kdbx_path_entry.clone();
    let kdbx_password_entry_check = kdbx_password_entry.clone();
    let kdbx_key_file_entry_check = kdbx_key_file_entry.clone();
    let kdbx_use_password_check_clone = kdbx_use_password_check.clone();
    let kdbx_use_key_file_check_clone = kdbx_use_key_file_check.clone();
    let kdbx_status_label_check = kdbx_status_label.clone();
    kdbx_check_button.connect_clicked(move |_| {
        let path_text = kdbx_path_entry_check.text();
        if path_text.is_empty() {
            update_status_label(
                &kdbx_status_label_check,
                &i18n("No database selected"),
                StatusKind::Warning,
            );
            return;
        }

        let kdbx_path = std::path::Path::new(path_text.as_str());

        let password = if kdbx_use_password_check_clone.is_active() {
            let pwd = kdbx_password_entry_check.text();
            if pwd.is_empty() {
                None
            } else {
                Some(pwd.to_string())
            }
        } else {
            None
        };

        let key_file = if kdbx_use_key_file_check_clone.is_active() {
            let kf = kdbx_key_file_entry_check.text();
            if kf.is_empty() {
                None
            } else {
                Some(std::path::PathBuf::from(kf.as_str()))
            }
        } else {
            None
        };

        let password_secret = password.map(secrecy::SecretString::from);

        let result = rustconn_core::secret::KeePassStatus::verify_kdbx_credentials(
            kdbx_path,
            password_secret.as_ref(),
            key_file.as_deref(),
        );

        match result {
            Ok(()) => {
                update_status_label(
                    &kdbx_status_label_check,
                    &i18n("Connected"),
                    StatusKind::Success,
                );
            }
            Err(e) => {
                update_status_label(&kdbx_status_label_check, &e.to_string(), StatusKind::Error);
            }
        }
    });

    let keepassxc_status_container = GtkBox::new(Orientation::Vertical, 6);

    // Schedule async CLI detection on background thread
    {
        let version_label = version_label.clone();
        let version_row = version_row.clone();
        let bw_status_label = bitwarden_status_label.clone();
        let bw_unlock_btn = bitwarden_unlock_button.clone();
        let bw_cmd_rc = bitwarden_cmd.clone();
        let op_status_label = onepassword_status_label.clone();
        let op_signin_btn = onepassword_signin_button.clone();
        let op_cmd_rc = onepassword_cmd.clone();
        let dropdown = secret_backend_dropdown.clone();
        let pb_status_label = passbolt_status_label.clone();
        let pb_vault_btn = passbolt_open_vault_button.clone();
        let pb_open_button = passbolt_open_vault_button.clone();
        let pb_url_entry = passbolt_server_url_entry.clone();
        let pass_status_label = pass_status_label.clone();
        let kpxc_ver = keepassxc_version.clone();
        let bw_ver = bitwarden_version.clone();
        let op_ver = onepassword_version.clone();
        let pb_ver = passbolt_version.clone();
        let pass_ver = pass_version.clone();
        let det_complete = detection_complete.clone();
        let st_avail = secret_tool_available.clone();

        // Run detection on a real OS thread so the GTK main loop stays idle
        // and can render frames while detection runs in the background.
        // GTK widgets are not Send, so we use a channel to pass results back.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let det = detect_secret_backends();
            let _ = tx.send(det);
        });

        // Poll the channel from the main thread; GTK widgets stay here.
        glib::idle_add_local(move || match rx.try_recv() {
            Ok(det) => {
                // Store detected command paths
                *bw_cmd_rc.borrow_mut() = det.bitwarden_cmd.clone();
                rustconn_core::secret::set_bw_cmd(&det.bitwarden_cmd);
                *op_cmd_rc.borrow_mut() = det.onepassword_cmd;

                // Store versions for dropdown callback
                *kpxc_ver.borrow_mut() = det.keepassxc_version.clone();
                *bw_ver.borrow_mut() = det.bitwarden_version.clone();
                *op_ver.borrow_mut() = det.onepassword_version.clone();
                *pb_ver.borrow_mut() = det.passbolt_version.clone();
                *pass_ver.borrow_mut() = det.pass_version.clone();
                *det_complete.borrow_mut() = true;
                *st_avail.borrow_mut() = Some(det.secret_tool_available);

                // Update version label for currently selected backend
                let backend = BackendIndex::from_u32(dropdown.selected());
                let cur_ver: &Option<String> = match backend {
                    Some(BackendIndex::KeePassXc) => &det.keepassxc_version,
                    Some(BackendIndex::Bitwarden) => &det.bitwarden_version,
                    Some(BackendIndex::OnePassword) => &det.onepassword_version,
                    Some(BackendIndex::Passbolt) => &det.passbolt_version,
                    Some(BackendIndex::Pass) => &det.pass_version,
                    Some(BackendIndex::LibSecret) | None => &None,
                };
                version_label.remove_css_class("dim-label");
                version_label.remove_css_class("error");
                version_label.remove_css_class("success");
                if backend == Some(BackendIndex::LibSecret) {
                    version_row.set_visible(false);
                } else if let Some(v) = cur_ver {
                    version_label.set_text(&format!("v{v}"));
                    version_label.add_css_class("success");
                } else {
                    version_label.set_text(&i18n("Not installed"));
                    version_label.add_css_class("error");
                }

                // Update Bitwarden status
                bw_unlock_btn.set_sensitive(det.bitwarden_installed);
                if let Some(s) = det.bitwarden_status {
                    update_status_label(&bw_status_label, &s.text, s.kind);
                } else {
                    update_status_label(
                        &bw_status_label,
                        &i18n("Not installed"),
                        StatusKind::Error,
                    );
                }

                // Update 1Password status
                op_signin_btn.set_sensitive(det.onepassword_installed);
                if let Some(s) = det.onepassword_status {
                    update_status_label(&op_status_label, &s.text, s.kind);
                } else {
                    update_status_label(
                        &op_status_label,
                        &i18n("Not installed"),
                        StatusKind::Error,
                    );
                }

                // Update Passbolt status
                pb_vault_btn.set_sensitive(det.passbolt_installed);
                if let Some(s) = det.passbolt_status {
                    update_status_label(&pb_status_label, &s.text, s.kind);
                    if det.passbolt_installed {
                        pb_open_button.set_sensitive(true);
                    }
                }

                // Update Pass status label
                if let Some(s) = det.pass_status {
                    update_status_label(&pass_status_label, &s.text, s.kind);
                }

                // Update Passbolt URL from detection if empty
                if pb_url_entry.text().is_empty()
                    && let Some(ref url) = det.passbolt_server_url
                {
                    pb_url_entry.set_text(url);
                }

                glib::ControlFlow::Break
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => glib::ControlFlow::Break,
        });
    }

    SecretsPageWidgets {
        page,
        secret_backend_dropdown,
        enable_fallback,
        bitwarden: BitwardenWidgets {
            group: bitwarden_group,
            status_label: bitwarden_status_label,
            unlock_button: bitwarden_unlock_button,
            password_entry: bitwarden_password_entry,
            storage_combo: bitwarden_storage_combo,
            use_api_key_check: bitwarden_use_api_key_check,
            client_id_entry: bitwarden_client_id_entry,
            client_secret_entry: bitwarden_client_secret_entry,
            cmd: bitwarden_cmd,
        },
        onepassword: OnePasswordWidgets {
            group: onepassword_group,
            status_label: onepassword_status_label,
            signin_button: onepassword_signin_button,
            token_entry: onepassword_token_entry,
            storage_combo: onepassword_storage_combo,
            cmd: onepassword_cmd,
        },
        passbolt: PassboltWidgets {
            group: passbolt_group,
            status_label: passbolt_status_label,
            server_url_entry: passbolt_server_url_entry,
            open_vault_button: passbolt_open_vault_button,
            passphrase_entry: passbolt_passphrase_entry,
            storage_combo: passbolt_storage_combo,
        },
        pass: PassWidgets {
            group: pass_group,
            store_dir_entry: pass_store_dir_entry,
            store_dir_browse_button: pass_store_dir_browse_button,
            status_label: pass_status_label,
        },
        kdbx: KdbxWidgets {
            group: kdbx_group,
            auth_group,
            status_group,
            enabled_row: kdbx_enabled_row,
            path_entry: kdbx_path_entry,
            password_entry: kdbx_password_entry,
            storage_combo: kdbx_storage_combo,
            status_label: kdbx_status_label,
            browse_button: kdbx_browse_button,
            check_button: kdbx_check_button,
            key_file_entry: kdbx_key_file_entry,
            key_file_browse_button: kdbx_key_file_browse_button,
            use_key_file_check: kdbx_use_key_file_check,
            use_password_check: kdbx_use_password_check,
            password_row,
            key_file_row,
            status_container: keepassxc_status_container,
        },
        shared: SharedDetectionState {
            secret_tool_available,
        },
    }
}

/// Checks Bitwarden vault status synchronously
fn check_bitwarden_status_sync(bw_cmd: &str) -> Status {
    let output = std::process::Command::new(bw_cmd).arg("status").output();

    match output {
        Ok(o) if o.status.success() => {
            let status_str = String::from_utf8_lossy(&o.stdout);
            if let Ok(status) = serde_json::from_str::<serde_json::Value>(&status_str)
                && let Some(status_val) = status.get("status").and_then(|v| v.as_str())
            {
                return match status_val {
                    "unlocked" => Status::new(i18n("Unlocked"), StatusKind::Success),
                    "locked" => Status::new(i18n("Locked"), StatusKind::Warning),
                    "unauthenticated" => Status::new(i18n("Not logged in"), StatusKind::Error),
                    _ => Status::new(i18n_f("Status: {}", &[status_val]), StatusKind::Dim),
                };
            }
            Status::new(i18n("Unknown"), StatusKind::Dim)
        }
        _ => Status::new(i18n("Error checking status"), StatusKind::Error),
    }
}

/// Parses the session token from `op signin` stdout.
///
/// `op signin` prints a line of the form:
/// ```text
/// export OP_SESSION_myaccount="t5ei..."
/// ```
/// Returns `(account_shorthand, token)` if such a line is found.
fn parse_op_session_output(output: &str) -> Option<(String, String)> {
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("export OP_SESSION_")
            && let Some(eq) = rest.find('=')
        {
            let shorthand = rest[..eq].to_string();
            let token = rest[eq + 1..].trim_matches('"').to_string();
            if !shorthand.is_empty() && !token.is_empty() {
                return Some((shorthand, token));
            }
        }
    }
    None
}

/// Checks 1Password account status synchronously
fn check_onepassword_status_sync(op_cmd: &str) -> Status {
    let output = std::process::Command::new(op_cmd)
        .args(["whoami", "--format", "json"])
        .output();

    match output {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            if let Ok(whoami) = serde_json::from_str::<serde_json::Value>(&stdout)
                && let Some(email) = whoami.get("email").and_then(|v| v.as_str())
            {
                return Status::new(i18n_f("Signed in: {}", &[email]), StatusKind::Success);
            }
            Status::new(i18n("Signed in"), StatusKind::Success)
        }
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            if stderr.contains("session expired") {
                Status::new(i18n("Session expired"), StatusKind::Warning)
            } else {
                // "not signed in", "sign in", or any other non-recognised stderr.
                Status::new(i18n("Not signed in"), StatusKind::Error)
            }
        }
        Err(_) => Status::new(i18n("Error checking status"), StatusKind::Error),
    }
}

/// Checks Passbolt CLI configuration status synchronously
fn check_passbolt_status_sync() -> Status {
    let output = std::process::Command::new("passbolt")
        .args(["list", "user", "--json"])
        .output();

    match output {
        Ok(o) if o.status.success() => Status::new(i18n("Configured"), StatusKind::Success),
        Ok(o) => {
            let stderr = String::from_utf8_lossy(&o.stderr);
            if stderr.contains("authentication") || stderr.contains("passphrase") {
                Status::new(i18n("Authentication failed"), StatusKind::Warning)
            } else {
                // "no configuration" or any other non-recognised stderr.
                Status::new(i18n("Not configured"), StatusKind::Error)
            }
        }
        Err(_) => Status::new(i18n("Error checking status"), StatusKind::Error),
    }
}

/// Reads the Passbolt server URL from the CLI configuration file (sync)
fn read_passbolt_server_url_sync() -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    let config_path = std::path::PathBuf::from(home)
        .join(".config")
        .join("go-passbolt-cli")
        .join("config.json");

    let content = std::fs::read_to_string(config_path).ok()?;
    let config: serde_json::Value = serde_json::from_str(&content).ok()?;
    config
        .get("serverAddress")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Extracts session key from `bw unlock` output
fn extract_session_key(output: &str) -> Option<String> {
    // Output format: export BW_SESSION="<session_key>"
    // or: $ export BW_SESSION="<session_key>"
    for line in output.lines() {
        if line.contains("BW_SESSION=") {
            // Extract the value between quotes
            if let Some(start) = line.find('"')
                && let Some(end) = line.rfind('"')
                && end > start
            {
                return Some(line[start + 1..end].to_string());
            }
            // Try without quotes (BW_SESSION=value)
            if let Some(pos) = line.find("BW_SESSION=") {
                let value_start = pos + "BW_SESSION=".len();
                let value = line[value_start..].trim().trim_matches('"');
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

/// Severity of a status message shown in the secrets-tab status labels.
///
/// Maps 1-to-1 to the underlying GTK CSS classes ("success" / "warning" /
/// "error" / "dim-label"). Using the enum at call sites instead of raw
/// strings (a) prevents the historical class-name typo footgun and
/// (b) lets comparisons (`kind == StatusKind::Warning`) work safely
/// regardless of locale — i18n-translated status text used to be compared
/// against English literals, breaking under non-English locales.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum StatusKind {
    Success,
    Warning,
    Error,
    Dim,
}

impl StatusKind {
    /// The GTK CSS class corresponding to this severity. The full set of
    /// classes is removed in [`update_status_label`] before this one is
    /// added, so labels never carry stale classes.
    const fn css_class(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Dim => "dim-label",
        }
    }
}

/// Translated status text paired with its severity.
///
/// Used as a return type from `check_*_status_sync` and as a field of
/// [`SecretCliDetection`] so callers carry both the user-facing message
/// and the severity classification through the same value.
#[derive(Debug, Clone)]
struct Status {
    text: String,
    kind: StatusKind,
}

impl Status {
    fn new(text: impl Into<String>, kind: StatusKind) -> Self {
        Self {
            text: text.into(),
            kind,
        }
    }
}

/// Updates the status label with text and CSS class
fn update_status_label(label: &Label, text: &str, kind: StatusKind) {
    label.set_text(text);
    label.remove_css_class("success");
    label.remove_css_class("warning");
    label.remove_css_class("error");
    label.remove_css_class("dim-label");
    label.add_css_class(kind.css_class());
}

#[cfg(test)]
mod status_kind_tests {
    use super::StatusKind;

    #[test]
    fn css_class_maps_all_variants() {
        assert_eq!(StatusKind::Success.css_class(), "success");
        assert_eq!(StatusKind::Warning.css_class(), "warning");
        assert_eq!(StatusKind::Error.css_class(), "error");
        assert_eq!(StatusKind::Dim.css_class(), "dim-label");
    }

    #[test]
    fn equality_is_independent_of_text() {
        // The whole point of StatusKind: comparing severity does not
        // depend on the i18n'd label text. Regression guard for B-002.
        let a = StatusKind::Warning;
        let b = StatusKind::Warning;
        assert_eq!(a, b);
        assert_ne!(StatusKind::Warning, StatusKind::Error);
    }
}

/// Collects an encryptable secret from a UI text field, honouring the
/// chosen [`CredentialStorage`] variant.
///
/// - [`CredentialStorage::EncryptedFile`]: empty entry preserves the
///   prior encrypted blob (no clobber); non-empty entry returns the new
///   plaintext alongside the existing blob (or a placeholder if none
///   yet exists, marking the slot as "encrypted but pending write").
/// - [`CredentialStorage::SystemKeyring`] and [`CredentialStorage::None`]:
///   both clear the encrypted slot. The keyring path writes elsewhere;
///   the no-save path persists nothing.
///
/// Returns `(plaintext, encrypted_marker)` shaped to drop directly into
/// the matching `SecretSettings` fields.
fn collect_secret_field(
    storage: CredentialStorage,
    entry_text: &str,
    existing_encrypted: Option<String>,
    placeholder: &str,
) -> (Option<secrecy::SecretString>, Option<String>) {
    match storage {
        CredentialStorage::EncryptedFile => {
            if entry_text.is_empty() {
                // Keep prior encrypted blob if the user left the field blank.
                (None, existing_encrypted)
            } else {
                let secret = secrecy::SecretString::new(entry_text.to_owned().into());
                let encrypted = existing_encrypted.or_else(|| Some(placeholder.to_owned()));
                (Some(secret), encrypted)
            }
        }
        // For System keyring or None: never write encrypted blob.
        CredentialStorage::SystemKeyring | CredentialStorage::None => (None, None),
    }
}

/// Builds a status row: an `AdwActionRow` whose suffix is a horizontal
/// box containing a status `Label` and an action `Button`. Used by the
/// Bitwarden / 1Password / Passbolt / KeePassXC tabs so each backend
/// has the same visual layout for its connection-status surface.
fn build_status_action_row(
    title: &str,
    subtitle: Option<&str>,
    label: &Label,
    button: &Button,
) -> adw::ActionRow {
    let status_box = GtkBox::builder()
        .orientation(Orientation::Horizontal)
        .spacing(12)
        .valign(gtk4::Align::Center)
        .build();
    status_box.append(label);
    status_box.append(button);

    let builder = adw::ActionRow::builder().title(title);
    let row = match subtitle {
        Some(s) => builder.subtitle(s).build(),
        None => builder.build(),
    };
    row.add_suffix(&status_box);
    row
}

/// Wires a button to open a GTK `FileDialog` (file-picker mode) and
/// write the selected path into `entry`. The first filter is set as
/// the dialog's default. An empty `filters` slice disables filtering.
fn wire_file_browse(button: &Button, entry: &Entry, title: &str, filters: &[(&str, &[&str])]) {
    let title = title.to_string();
    let filters: Vec<(String, Vec<String>)> = filters
        .iter()
        .map(|(label, patterns)| {
            (
                (*label).to_string(),
                patterns.iter().map(|p| (*p).to_string()).collect(),
            )
        })
        .collect();
    let entry = entry.clone();
    button.connect_clicked(move |btn| {
        let dialog = FileDialog::builder().title(&title).modal(true).build();

        if !filters.is_empty() {
            let store = gtk4::gio::ListStore::new::<FileFilter>();
            let mut default_filter: Option<FileFilter> = None;
            for (label, patterns) in &filters {
                let f = FileFilter::new();
                for p in patterns {
                    f.add_pattern(p);
                }
                f.set_name(Some(label));
                if default_filter.is_none() {
                    default_filter = Some(f.clone());
                }
                store.append(&f);
            }
            dialog.set_filters(Some(&store));
            if let Some(ref f) = default_filter {
                dialog.set_default_filter(Some(f));
            }
        }

        let window = btn.root().and_then(|r| r.downcast::<gtk4::Window>().ok());
        let entry = entry.clone();
        dialog.open(
            window.as_ref(),
            gtk4::gio::Cancellable::NONE,
            move |result| {
                if let Ok(file) = result
                    && let Some(path) = file.path()
                {
                    entry.set_text(&path.display().to_string());
                }
            },
        );
    });
}

/// Wires a button to open a GTK `FileDialog` (folder-picker mode) and
/// write the selected directory path into `entry`.
fn wire_folder_browse(button: &Button, entry: &Entry, title: &str) {
    let title = title.to_string();
    let entry = entry.clone();
    button.connect_clicked(move |btn| {
        let dialog = FileDialog::builder().title(&title).modal(true).build();
        let Some(window) = btn.root().and_then(|r| r.downcast::<gtk4::Window>().ok()) else {
            return;
        };
        let entry = entry.clone();
        dialog.select_folder(Some(&window), gtk4::gio::Cancellable::NONE, move |result| {
            if let Ok(file) = result
                && let Some(p) = file.path()
            {
                entry.set_text(&p.to_string_lossy());
            }
        });
    });
}

/// Schedules an async load of `slot` from the keyring; on success, sets
/// the given password entry's text and optionally updates a status
/// label.
///
/// The Bitwarden auto-unlock flow needs additional steps (vault status
/// check, `bw unlock` subprocess, session-key capture) and does not use
/// this helper — it calls [`keyring_load`] directly inside its own
/// async block.
fn wire_keyring_autoload(
    slot: KeyringSlot,
    entry: PasswordEntry,
    success_status: Option<(Label, String)>,
) {
    let name = slot_label(slot);
    tracing::debug!("Scheduling {name} auto-load from keyring (async)");
    glib::spawn_future_local(async move {
        let t = std::time::Instant::now();
        let secret = glib::spawn_future(async move { keyring_load(slot) })
            .await
            .ok()
            .flatten();
        tracing::debug!(
            elapsed_ms = t.elapsed().as_millis(),
            "load_secret_settings — {name} keyring COMPLETED"
        );

        if let Some(secret) = secret {
            use secrecy::ExposeSecret;
            tracing::debug!("{name} loaded from keyring");
            entry.set_text(secret.expose_secret());
            tracing::info!("{name} restored from keyring");
            if let Some((label, msg)) = success_status {
                update_status_label(&label, &msg, StatusKind::Success);
            }
        } else {
            tracing::debug!("No {name} found in keyring");
        }
    });
}

/// Human-readable name for a [`KeyringSlot`], used in tracing messages.
fn slot_label(slot: KeyringSlot) -> &'static str {
    match slot {
        KeyringSlot::BitwardenMaster => "Bitwarden master password",
        KeyringSlot::OnePasswordToken => "1Password token",
        KeyringSlot::PassboltPassphrase => "Passbolt passphrase",
        KeyringSlot::KdbxPassword => "KDBX password",
    }
}

/// Sync wrapper around [`KeyringSlot::store`] for use from GTK signal
/// handlers. Bridges to the shared Tokio runtime via `with_runtime` and
/// swallows errors after logging — the keyring write is best-effort
/// from the UI's perspective.
fn keyring_save(slot: KeyringSlot, value: &str) {
    let label = slot_label(slot);
    let secret = secrecy::SecretString::from(value.to_owned());
    match crate::async_utils::with_runtime(|rt| rt.block_on(slot.store(&secret))) {
        Ok(Ok(())) => tracing::info!("{label} saved to keyring"),
        Ok(Err(e)) => tracing::warn!(%e, "Failed to save {label} to keyring"),
        Err(e) => tracing::warn!(%e, "Runtime error saving {label} to keyring"),
    }
}

/// Sync wrapper around [`KeyringSlot::load`] for use from GTK signal
/// handlers. Returns `None` on any error path (logged at `debug`) — the
/// keyring read is best-effort and the user can always re-enter the
/// credential manually.
fn keyring_load(slot: KeyringSlot) -> Option<secrecy::SecretString> {
    let label = slot_label(slot);
    match crate::async_utils::with_runtime(|rt| rt.block_on(slot.load())) {
        Ok(Ok(Some(secret))) => {
            tracing::debug!("{label} loaded from keyring");
            Some(secret)
        }
        Ok(Ok(None)) => {
            tracing::debug!("No {label} found in keyring");
            None
        }
        Ok(Err(e)) => {
            tracing::debug!(%e, "Failed to load {label} from keyring");
            None
        }
        Err(e) => {
            tracing::debug!(%e, "Runtime error loading {label} from keyring");
            None
        }
    }
}

/// Loads secret settings into UI controls
#[allow(clippy::too_many_arguments)]
pub fn load_secret_settings(widgets: &SecretsPageWidgets, settings: &SecretSettings) {
    let backend = BackendIndex::from_settings(settings.preferred_backend);
    widgets
        .secret_backend_dropdown
        .set_selected(backend.as_u32());
    widgets.enable_fallback.set_active(settings.enable_fallback);
    widgets.kdbx.enabled_row.set_active(settings.kdbx_enabled);

    if let Some(path) = &settings.kdbx_path {
        widgets
            .kdbx
            .path_entry
            .set_text(&path.display().to_string());
    }

    if let Some(key_file) = &settings.kdbx_key_file {
        widgets
            .kdbx
            .key_file_entry
            .set_text(&key_file.display().to_string());
    }

    widgets
        .kdbx
        .use_password_check
        .set_active(settings.kdbx_use_password);
    widgets
        .kdbx
        .use_key_file_check
        .set_active(settings.kdbx_use_key_file);
    set_storage_combo_value(&widgets.kdbx.storage_combo, settings.kdbx_storage());

    // Load Bitwarden storage choice
    set_storage_combo_value(
        &widgets.bitwarden.storage_combo,
        settings.bitwarden_storage(),
    );

    // Load Bitwarden API key setting
    widgets
        .bitwarden
        .use_api_key_check
        .set_active(settings.bitwarden_use_api_key);

    // Load Bitwarden API credentials if available (from encrypted storage)
    if let Some(ref client_id) = settings.bitwarden_client_id {
        use secrecy::ExposeSecret;
        widgets
            .bitwarden
            .client_id_entry
            .set_text(client_id.expose_secret());
    }
    if let Some(ref client_secret) = settings.bitwarden_client_secret {
        use secrecy::ExposeSecret;
        widgets
            .bitwarden
            .client_secret_entry
            .set_text(client_secret.expose_secret());
    }

    // Load Passbolt server URL
    if let Some(ref url) = settings.passbolt_server_url {
        widgets.passbolt.server_url_entry.set_text(url);
    }

    // Load 1Password service account token if available
    if let Some(ref token) = settings.onepassword_service_account_token {
        use secrecy::ExposeSecret;
        widgets
            .onepassword
            .token_entry
            .set_text(token.expose_secret());
    }
    set_storage_combo_value(
        &widgets.onepassword.storage_combo,
        settings.onepassword_storage(),
    );

    // Load Passbolt storage choice
    set_storage_combo_value(&widgets.passbolt.storage_combo, settings.passbolt_storage());

    // Load Pass store directory
    if let Some(ref path) = settings.pass_store_dir {
        widgets
            .pass
            .store_dir_entry
            .set_text(&path.display().to_string());
    }

    // Show/hide groups based on selected backend
    let show_kdbx = backend == BackendIndex::KeePassXc;
    widgets.kdbx.group.set_visible(show_kdbx);
    widgets
        .kdbx
        .auth_group
        .set_visible(show_kdbx && settings.kdbx_enabled);
    widgets
        .kdbx
        .status_group
        .set_visible(show_kdbx && settings.kdbx_enabled);
    widgets
        .bitwarden
        .group
        .set_visible(backend == BackendIndex::Bitwarden);
    widgets
        .onepassword
        .group
        .set_visible(backend == BackendIndex::OnePassword);
    widgets
        .passbolt
        .group
        .set_visible(backend == BackendIndex::Passbolt);
    widgets
        .pass
        .group
        .set_visible(backend == BackendIndex::Pass);
    widgets
        .kdbx
        .password_row
        .set_visible(settings.kdbx_use_password);
    widgets
        .kdbx
        .storage_combo
        .set_visible(settings.kdbx_use_password);
    widgets
        .kdbx
        .key_file_row
        .set_visible(settings.kdbx_use_key_file);

    let (status_text, status_kind) = if settings.kdbx_enabled {
        if settings.kdbx_path.is_some() {
            (i18n("Configured"), StatusKind::Success)
        } else {
            (i18n("Database path required"), StatusKind::Warning)
        }
    } else {
        (i18n("Disabled"), StatusKind::Dim)
    };
    update_status_label(&widgets.kdbx.status_label, &status_text, status_kind);

    // Auto-unlock Bitwarden from keyring if configured
    if settings.bitwarden_save_to_keyring {
        let status_label = widgets.bitwarden.status_label.clone();
        tracing::debug!("Scheduling Bitwarden auto-unlock from keyring (async)");
        glib::spawn_future_local({
            let status_label = status_label.clone();
            async move {
                let t_bw = std::time::Instant::now();
                let result = glib::spawn_future(async move {
                    use secrecy::ExposeSecret;
                    // Use the globally resolved bw command path (set by
                    // detect_secret_backends / resolve_bw_cmd at startup).
                    // The local Rc<RefCell<String>> may still hold the default
                    // "bw" if detection hasn't completed yet.
                    let bw_cmd = rustconn_core::secret::get_bw_cmd();
                    let password = keyring_load(KeyringSlot::BitwardenMaster);
                    let password = if let Some(p) = password {
                        p
                    } else {
                        tracing::debug!("No keyring password found for auto-unlock");
                        return None;
                    };
                    tracing::debug!(
                        bw_cmd = %bw_cmd,
                        "Got keyring password, checking vault status"
                    );
                    let bw_status = check_bitwarden_status_sync(&bw_cmd);
                    // Compare on the typed severity, not the i18n-translated
                    // text — see BUGS.md B-002. In check_bitwarden_status_sync
                    // the Warning severity is uniquely produced by the
                    // "locked" status path.
                    if bw_status.kind != StatusKind::Warning {
                        return Some((bw_status.text, bw_status.kind, None));
                    }
                    let unlock_result = std::process::Command::new(&bw_cmd)
                        .arg("unlock")
                        .arg("--passwordenv")
                        .arg("BW_PASSWORD")
                        .env("BW_PASSWORD", password.expose_secret())
                        .output();
                    if let Ok(output) = unlock_result {
                        if output.status.success() {
                            let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                            if let Some(session_key) = extract_session_key(&stdout) {
                                return Some((
                                    i18n("Unlocked"),
                                    StatusKind::Success,
                                    Some(session_key),
                                ));
                            }
                            tracing::warn!("bw unlock succeeded but no session key");
                        } else {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            tracing::warn!(
                                %stderr,
                                "bw unlock from keyring failed"
                            );
                        }
                    }
                    Some((i18n("Locked"), StatusKind::Warning, None))
                })
                .await
                .ok()
                .flatten();
                tracing::debug!(
                    elapsed_ms = t_bw.elapsed().as_millis(),
                    "load_secret_settings — Bitwarden auto-unlock COMPLETED"
                );

                if let Some((text, css, session_key)) = result {
                    if let Some(key) = session_key {
                        set_session_key(SecretString::from(key));
                        tracing::info!("Bitwarden auto-unlocked from keyring");
                    }
                    update_status_label(&status_label, &text, css);
                }
            }
        });
    }

    if settings.onepassword_save_to_keyring {
        wire_keyring_autoload(
            KeyringSlot::OnePasswordToken,
            widgets.onepassword.token_entry.clone(),
            // Token is passed to `op` CLI via Command::env() in OnePasswordBackend,
            // no need to set a process-wide env var here.
            Some((
                widgets.onepassword.status_label.clone(),
                i18n("Token loaded from keyring"),
            )),
        );
    }

    if settings.passbolt_save_to_keyring {
        wire_keyring_autoload(
            KeyringSlot::PassboltPassphrase,
            widgets.passbolt.passphrase_entry.clone(),
            None,
        );
    }

    if settings.kdbx_save_to_keyring {
        wire_keyring_autoload(
            KeyringSlot::KdbxPassword,
            widgets.kdbx.password_entry.clone(),
            None,
        );
    }
}

/// Collects secret settings from UI controls
pub fn collect_secret_settings(
    widgets: &SecretsPageWidgets,
    settings: &Rc<RefCell<rustconn_core::config::AppSettings>>,
) -> SecretSettings {
    let preferred_backend = BackendIndex::from_u32(widgets.secret_backend_dropdown.selected())
        .map_or_else(SecretBackendType::default, BackendIndex::to_settings);

    let kdbx_path = {
        let path_text = widgets.kdbx.path_entry.text();
        if path_text.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(path_text.as_str()))
        }
    };

    let kdbx_key_file = {
        let key_file_text = widgets.kdbx.key_file_entry.text();
        if key_file_text.is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(key_file_text.as_str()))
        }
    };

    let (kdbx_password, kdbx_password_encrypted) = collect_secret_field(
        storage_combo_value(&widgets.kdbx.storage_combo),
        widgets.kdbx.password_entry.text().as_str(),
        settings.borrow().secrets.kdbx_password_encrypted.clone(),
        "encrypted_password_placeholder",
    );

    let bitwarden_storage = storage_combo_value(&widgets.bitwarden.storage_combo);
    let (bitwarden_password, bitwarden_password_encrypted) = collect_secret_field(
        bitwarden_storage,
        widgets.bitwarden.password_entry.text().as_str(),
        settings
            .borrow()
            .secrets
            .bitwarden_password_encrypted
            .clone(),
        "encrypted_password_placeholder",
    );

    // Collect Bitwarden API key settings
    let bitwarden_use_api_key = widgets.bitwarden.use_api_key_check.is_active();
    let bitwarden_save_to_keyring = bitwarden_storage == CredentialStorage::SystemKeyring;

    let (bitwarden_client_id, bitwarden_client_id_encrypted) = if bitwarden_use_api_key {
        let client_id_text = widgets.bitwarden.client_id_entry.text();
        if client_id_text.is_empty() {
            // Keep existing encrypted value if field is empty
            (
                None,
                settings
                    .borrow()
                    .secrets
                    .bitwarden_client_id_encrypted
                    .clone(),
            )
        } else {
            let client_id = secrecy::SecretString::new(client_id_text.to_string().into());
            let encrypted = settings
                .borrow()
                .secrets
                .bitwarden_client_id_encrypted
                .clone()
                .or_else(|| Some("encrypted_client_id_placeholder".to_string()));
            (Some(client_id), encrypted)
        }
    } else {
        (None, None)
    };

    let (bitwarden_client_secret, bitwarden_client_secret_encrypted) = if bitwarden_use_api_key {
        let client_secret_text = widgets.bitwarden.client_secret_entry.text();
        if client_secret_text.is_empty() {
            // Keep existing encrypted value if field is empty
            (
                None,
                settings
                    .borrow()
                    .secrets
                    .bitwarden_client_secret_encrypted
                    .clone(),
            )
        } else {
            let client_secret = secrecy::SecretString::new(client_secret_text.to_string().into());
            let encrypted = settings
                .borrow()
                .secrets
                .bitwarden_client_secret_encrypted
                .clone()
                .or_else(|| Some("encrypted_client_secret_placeholder".to_string()));
            (Some(client_secret), encrypted)
        }
    } else {
        (None, None)
    };

    let onepassword_storage = storage_combo_value(&widgets.onepassword.storage_combo);
    let (onepassword_service_account_token, onepassword_service_account_token_encrypted) =
        collect_secret_field(
            onepassword_storage,
            widgets.onepassword.token_entry.text().as_str(),
            settings
                .borrow()
                .secrets
                .onepassword_service_account_token_encrypted
                .clone(),
            "encrypted_token_placeholder",
        );

    let passbolt_storage = storage_combo_value(&widgets.passbolt.storage_combo);
    let (passbolt_passphrase, passbolt_passphrase_encrypted) = collect_secret_field(
        passbolt_storage,
        widgets.passbolt.passphrase_entry.text().as_str(),
        settings
            .borrow()
            .secrets
            .passbolt_passphrase_encrypted
            .clone(),
        "encrypted_passphrase_placeholder",
    );

    // Save credentials to keyring when SystemKeyring storage is selected
    let kdbx_storage = storage_combo_value(&widgets.kdbx.storage_combo);
    if bitwarden_storage == CredentialStorage::SystemKeyring {
        let pw = widgets.bitwarden.password_entry.text();
        if !pw.is_empty() {
            keyring_save(KeyringSlot::BitwardenMaster, &pw);
        }
    }
    if onepassword_storage == CredentialStorage::SystemKeyring {
        let token = widgets.onepassword.token_entry.text();
        if !token.is_empty() {
            keyring_save(KeyringSlot::OnePasswordToken, &token);
        }
    }
    if passbolt_storage == CredentialStorage::SystemKeyring {
        let pp = widgets.passbolt.passphrase_entry.text();
        if !pp.is_empty() {
            keyring_save(KeyringSlot::PassboltPassphrase, &pp);
        }
    }
    if kdbx_storage == CredentialStorage::SystemKeyring {
        let pw = widgets.kdbx.password_entry.text();
        if !pw.is_empty() {
            keyring_save(KeyringSlot::KdbxPassword, &pw);
        }
    }

    SecretSettings {
        preferred_backend,
        enable_fallback: widgets.enable_fallback.is_active(),
        kdbx_path,
        kdbx_enabled: widgets.kdbx.enabled_row.is_active(),
        kdbx_password,
        kdbx_password_encrypted,
        kdbx_key_file,
        kdbx_use_key_file: widgets.kdbx.use_key_file_check.is_active(),
        kdbx_use_password: widgets.kdbx.use_password_check.is_active(),
        bitwarden_password,
        bitwarden_password_encrypted,
        bitwarden_use_api_key,
        bitwarden_client_id,
        bitwarden_client_id_encrypted,
        bitwarden_client_secret,
        bitwarden_client_secret_encrypted,
        bitwarden_save_to_keyring,
        kdbx_save_to_keyring: kdbx_storage == CredentialStorage::SystemKeyring,
        onepassword_service_account_token,
        onepassword_service_account_token_encrypted,
        onepassword_save_to_keyring: onepassword_storage == CredentialStorage::SystemKeyring,
        passbolt_passphrase,
        passbolt_passphrase_encrypted,
        passbolt_save_to_keyring: passbolt_storage == CredentialStorage::SystemKeyring,
        passbolt_server_url: {
            let url_text = widgets.passbolt.server_url_entry.text();
            if url_text.is_empty() {
                None
            } else {
                Some(url_text.to_string())
            }
        },
        // Collect Pass store directory
        pass_store_dir: {
            let path_text = widgets.pass.store_dir_entry.text();
            if path_text.is_empty() {
                None
            } else {
                Some(std::path::PathBuf::from(path_text.as_str()))
            }
        },
    }
}

#[cfg(test)]
mod collect_secret_field_tests {
    use super::collect_secret_field;
    use rustconn_core::secret::CredentialStorage;
    use secrecy::ExposeSecret;

    #[test]
    fn none_storage_always_returns_pair_of_none() {
        let (secret, encrypted) = collect_secret_field(
            CredentialStorage::None,
            "ignored",
            Some("prior".to_owned()),
            "placeholder",
        );
        assert!(secret.is_none());
        assert!(encrypted.is_none());
    }

    #[test]
    fn keyring_storage_clears_encrypted_blob() {
        let (secret, encrypted) = collect_secret_field(
            CredentialStorage::SystemKeyring,
            "value",
            Some("prior-blob".to_owned()),
            "placeholder",
        );
        assert!(secret.is_none());
        assert!(encrypted.is_none(), "keyring path must clear the blob");
    }

    #[test]
    fn encrypted_file_empty_entry_preserves_prior_blob() {
        let (secret, encrypted) = collect_secret_field(
            CredentialStorage::EncryptedFile,
            "",
            Some("prior-blob".to_owned()),
            "placeholder",
        );
        assert!(secret.is_none());
        assert_eq!(encrypted.as_deref(), Some("prior-blob"));
    }

    #[test]
    fn encrypted_file_empty_entry_with_no_prior_blob_is_double_none() {
        let (secret, encrypted) =
            collect_secret_field(CredentialStorage::EncryptedFile, "", None, "placeholder");
        assert!(secret.is_none());
        assert!(encrypted.is_none());
    }

    #[test]
    fn encrypted_file_non_empty_entry_keeps_prior_blob() {
        let (secret, encrypted) = collect_secret_field(
            CredentialStorage::EncryptedFile,
            "new-pw",
            Some("prior-blob".to_owned()),
            "placeholder",
        );
        assert_eq!(secret.unwrap().expose_secret(), "new-pw");
        assert_eq!(
            encrypted.as_deref(),
            Some("prior-blob"),
            "non-empty entry must not overwrite an existing blob marker"
        );
    }

    #[test]
    fn encrypted_file_non_empty_entry_uses_placeholder_when_no_prior_blob() {
        let (secret, encrypted) = collect_secret_field(
            CredentialStorage::EncryptedFile,
            "new-pw",
            None,
            "encrypted_password_placeholder",
        );
        assert_eq!(secret.unwrap().expose_secret(), "new-pw");
        assert_eq!(encrypted.as_deref(), Some("encrypted_password_placeholder"));
    }
}
