//! Shared keyring storage via `secret-tool` (libsecret Secret Service API)
//!
//! Provides generic store/retrieve/delete operations for all secret backends
//! that need system keyring integration (GNOME Keyring, KDE Wallet, etc.).

use secrecy::SecretString;
use std::process::Stdio;
use tokio::process::Command;

use crate::error::{SecretError, SecretResult};

/// Identifies which credential slot in the system keyring to access.
///
/// Each variant dispatches to one of the per-backend `store_X_in_keyring` /
/// `get_X_from_keyring` functions, giving callers a single typed entry point
/// instead of four parallel function sets.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum KeyringSlot {
    /// Bitwarden master password
    BitwardenMaster,
    /// 1Password service account token
    OnePasswordToken,
    /// Passbolt GPG private key passphrase
    PassboltPassphrase,
    /// KeePassXC / KDBX database password
    KdbxPassword,
}

impl KeyringSlot {
    /// Stores the secret in the slot's underlying keyring entry.
    ///
    /// # Errors
    /// Propagates the underlying per-backend store error. Most commonly
    /// [`SecretError::BackendUnavailable`] when `secret-tool` is missing
    /// or [`SecretError::StoreFailed`] when libsecret rejects the write.
    pub async fn store(self, value: &SecretString) -> SecretResult<()> {
        match self {
            Self::BitwardenMaster => {
                super::bitwarden::store_master_password_in_keyring(value).await
            }
            Self::OnePasswordToken => super::onepassword::store_token_in_keyring(value).await,
            Self::PassboltPassphrase => super::passbolt::store_passphrase_in_keyring(value).await,
            Self::KdbxPassword => super::keepassxc::store_kdbx_password_in_keyring(value).await,
        }
    }

    /// Loads the slot's secret from the keyring.
    ///
    /// Returns `Ok(None)` when no entry exists in the slot (e.g. the user
    /// has never saved a credential to it).
    ///
    /// # Errors
    /// Propagates the underlying per-backend lookup error. Notably
    /// [`SecretError::LibSecret`] if `secret-tool` cannot be spawned.
    pub async fn load(self) -> SecretResult<Option<SecretString>> {
        match self {
            Self::BitwardenMaster => super::bitwarden::get_master_password_from_keyring().await,
            Self::OnePasswordToken => super::onepassword::get_token_from_keyring().await,
            Self::PassboltPassphrase => super::passbolt::get_passphrase_from_keyring().await,
            Self::KdbxPassword => super::keepassxc::get_kdbx_password_from_keyring().await,
        }
    }
}

/// Application identifier used as the `application` attribute in keyring entries
const APP_ID: &str = "rustconn";

/// Checks whether `secret-tool` binary is available on the system.
///
/// All keyring operations depend on this tool. If it is missing,
/// callers should fall back to encrypted-settings storage and
/// inform the user to install `libsecret-tools`.
pub async fn is_secret_tool_available() -> bool {
    // secret-tool does not support --version; running it without valid
    // arguments prints usage to stderr and exits with code 1.
    // Use `which` / `command -v` to check binary presence instead.
    Command::new("which")
        .env("PATH", crate::cli_download::get_extended_path())
        .arg("secret-tool")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Stores a value in the system keyring.
///
/// # Errors
/// Returns `SecretError::BackendUnavailable` if `secret-tool` is not installed.
/// Returns `SecretError::LibSecret` if `secret-tool` cannot be spawned
/// or the store command fails.
pub async fn store(key: &str, value: &str, label: &str) -> SecretResult<()> {
    use tokio::io::AsyncWriteExt;

    if !is_secret_tool_available().await {
        return Err(SecretError::BackendUnavailable(
            "secret-tool not found. Install libsecret-tools or use \
             encrypted settings storage."
                .into(),
        ));
    }

    let mut child = Command::new("secret-tool")
        .env("PATH", crate::cli_download::get_extended_path())
        .args(["store", "--label", label, "application", APP_ID, "key", key])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| SecretError::LibSecret(format!("Failed to spawn secret-tool: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(value.as_bytes())
            .await
            .map_err(|e| SecretError::LibSecret(format!("Failed to write secret: {e}")))?;
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| SecretError::LibSecret(format!("Failed to wait for secret-tool: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SecretError::StoreFailed(format!(
            "secret-tool store failed: {stderr}"
        )));
    }

    Ok(())
}

/// Retrieves a value from the system keyring.
///
/// Returns `Ok(None)` when the key does not exist.
///
/// # Errors
/// Returns `SecretError::LibSecret` if `secret-tool` cannot be spawned.
pub async fn lookup(key: &str) -> SecretResult<Option<String>> {
    let output = Command::new("secret-tool")
        .env("PATH", crate::cli_download::get_extended_path())
        .args(["lookup", "application", APP_ID, "key", key])
        .output()
        .await
        .map_err(|e| SecretError::LibSecret(format!("Failed to run secret-tool: {e}")))?;

    if !output.status.success() {
        return Ok(None);
    }

    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(value))
    }
}

/// Deletes a value from the system keyring.
///
/// # Errors
/// Returns `SecretError::DeleteFailed` if the clear command fails.
pub async fn clear(key: &str) -> SecretResult<()> {
    let output = Command::new("secret-tool")
        .env("PATH", crate::cli_download::get_extended_path())
        .args(["clear", "application", APP_ID, "key", key])
        .output()
        .await
        .map_err(|e| SecretError::LibSecret(format!("Failed to run secret-tool: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(SecretError::DeleteFailed(format!(
            "secret-tool clear failed: {stderr}"
        )));
    }

    Ok(())
}

#[cfg(test)]
mod keyring_slot_tests {
    use super::KeyringSlot;

    #[test]
    fn variants_are_pairwise_distinct() {
        let all = [
            KeyringSlot::BitwardenMaster,
            KeyringSlot::OnePasswordToken,
            KeyringSlot::PassboltPassphrase,
            KeyringSlot::KdbxPassword,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn copy_and_debug_impls_compile() {
        // Compile-time check that KeyringSlot is Copy + Debug; the
        // UI tracing macros require both.
        let slot = KeyringSlot::BitwardenMaster;
        let copy = slot;
        assert_eq!(slot, copy);
        assert!(!format!("{slot:?}").is_empty());
    }
}
