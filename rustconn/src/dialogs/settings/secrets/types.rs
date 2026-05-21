//! Shared type definitions for the secrets settings tab.
//!
//! - [`BackendIndex`]: typed wrapper over the secret-backend `DropDown`
//!   position, with bridges to/from [`SecretBackendType`].
//! - [`StatusKind`] + [`Status`] + [`update_status_label`]: typed severity
//!   for status labels. Replaces an earlier `(String, &'static str)` shape
//!   where the CSS class travelled as a raw string and was compared against
//!   i18n-translated labels — see `BUGS.md` B-002.

use gtk4::Label;
use gtk4::prelude::*;
use rustconn_core::config::SecretBackendType;

/// Position of each backend inside the secret-backend `DropDown`'s
/// `StringList` model. The order is part of the widget contract — every
/// `selected_notify` handler and the dropdown model initializer in
/// `create_secrets_page` must agree on this mapping. Adding a variant
/// is a compile-time forcing function for every `match` that consumes a
/// selection.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u32)]
pub(super) enum BackendIndex {
    KeePassXc = 0,
    LibSecret = 1,
    Bitwarden = 2,
    OnePassword = 3,
    Passbolt = 4,
    Pass = 5,
}

impl BackendIndex {
    pub(super) const fn as_u32(self) -> u32 {
        self as u32
    }

    pub(super) const fn from_u32(idx: u32) -> Option<Self> {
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
    pub(super) const fn from_settings(b: SecretBackendType) -> Self {
        match b {
            SecretBackendType::KeePassXc | SecretBackendType::KdbxFile => Self::KeePassXc,
            SecretBackendType::LibSecret | SecretBackendType::MacOsKeychain => Self::LibSecret,
            SecretBackendType::Bitwarden => Self::Bitwarden,
            SecretBackendType::OnePassword => Self::OnePassword,
            SecretBackendType::Passbolt => Self::Passbolt,
            SecretBackendType::Pass => Self::Pass,
        }
    }

    pub(super) const fn to_settings(self) -> SecretBackendType {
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

/// Severity of a status message shown in the secrets-tab status labels.
///
/// Maps 1-to-1 to the underlying GTK CSS classes ("success" / "warning" /
/// "error" / "dim-label"). Using the enum at call sites instead of raw
/// strings (a) prevents the historical class-name typo footgun and
/// (b) lets comparisons (`kind == StatusKind::Warning`) work safely
/// regardless of locale — i18n-translated status text used to be compared
/// against English literals, breaking under non-English locales.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum StatusKind {
    Success,
    Warning,
    Error,
    Dim,
}

impl StatusKind {
    /// The GTK CSS class corresponding to this severity. The full set of
    /// classes is removed in [`update_status_label`] before this one is
    /// added, so labels never carry stale classes.
    pub(super) const fn css_class(self) -> &'static str {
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
/// `SecretCliDetection` so callers carry both the user-facing message
/// and the severity classification through the same value.
#[derive(Debug, Clone)]
pub(super) struct Status {
    pub(super) text: String,
    pub(super) kind: StatusKind,
}

impl Status {
    pub(super) fn new(text: impl Into<String>, kind: StatusKind) -> Self {
        Self {
            text: text.into(),
            kind,
        }
    }
}

/// Updates the status label with text and CSS class.
pub(super) fn update_status_label(label: &Label, text: &str, kind: StatusKind) {
    label.set_text(text);
    label.remove_css_class("success");
    label.remove_css_class("warning");
    label.remove_css_class("error");
    label.remove_css_class("dim-label");
    label.add_css_class(kind.css_class());
}

#[cfg(test)]
mod tests {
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
