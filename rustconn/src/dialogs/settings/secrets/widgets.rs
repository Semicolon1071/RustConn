//! Per-backend widget aggregates surfaced by the secrets settings page.
//!
//! Each backend has its own struct so consumers can ask for only what
//! they need (Interface Segregation). All structs derive Clone — each
//! GTK widget inside is a refcounted handle, so cloning is cheap.

use gtk4::{Box as GtkBox, Button, CheckButton, DropDown, Entry, Label, PasswordEntry, Switch};
use libadwaita as adw;
use std::cell::RefCell;
use std::rc::Rc;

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
