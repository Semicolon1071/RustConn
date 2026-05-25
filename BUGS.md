# Known and Suspected Bugs

This file tracks bugs that are known or suspected in the RustConn codebase
but have not yet been investigated, confirmed, or fixed. It is **not** a
substitute for GitHub Issues — it is a lightweight in-repo scratchpad so
that observations made during code review or refactoring are not lost
between contexts.

## How to use this file

- **Adding an entry**: assign the next free `B-NNN` identifier, follow the
  template below, and mark `Status: suspected` unless you have already
  reproduced the issue.
- **Investigating an entry**: update `Status` to `confirmed` (with a
  reproduction note) or `not-a-bug` (with the reason).
- **Fixing an entry**: update `Status: fixed` and link the PR or commit
  that addressed it. Leave the entry in the file for at least one release
  cycle so the history is searchable.

Entries are append-only by convention. Do not renumber.

## Entry template

```
### B-NNN <short title>
- Status: suspected | confirmed | not-a-bug | fixed
- Severity: low | medium | high
- File / line: <path>:<line-range>
- Symptom: <user-visible effect, if any>
- Repro / why suspected: <how to reproduce or what triggered the suspicion>
- Scope: <single-file | cross-cutting | cross-crate>
- Notes: <links to related PRs, steering docs, design decisions>
```

---

## Open entries

### B-001 `set_storage_combo_value` may silently revert `SystemKeyring` to `Don't save` during settings load
- Status: suspected
- Severity: medium
- File / line: `rustconn/src/dialogs/settings/secrets/mod.rs:274-276`
  (the function), `:240-260` (the offending handler).
- Symptom: A user who previously chose **System keyring** for any of the
  storage combos (KeePassXC, Bitwarden, 1Password, Passbolt) may, on the
  next app launch, find the setting silently reset to **Don't save**.
  The encrypted blob is not written because the storage value was
  reverted before `collect_secret_settings` runs.
- Repro / why suspected: The `selected_notify` handler installed by
  `make_storage_combo` (at `:244`) does
  `*secret_tool_available.borrow().as_ref().unwrap_or(&false)`.
  `unwrap_or(&false)` collapses **two distinct states** —
  `None` (background detection has not yet completed) and
  `Some(false)` (detection finished and `secret-tool` is unavailable) —
  into the same revert path. Since `load_secret_settings` is called
  shortly after window construction (and `set_storage_combo_value` at
  `:274` fires the handler), it likely races detection. The doc comment
  on `set_storage_combo_value` at `:272-273` even asserts this cannot
  happen, which suggests the author considered it.
  Suggested investigation: instrument the handler with a `tracing::debug!`
  recording `(new_sel, secret_tool_available.borrow().clone())` at every
  trigger; load a config in which one of the storage combos is set to
  `SystemKeyring`; observe whether the revert path runs before
  detection completes.
- Scope: single-file (UI only).
- Notes: Distinguish the two states (e.g. an `enum DetectionState
  { Pending, Available, Unavailable }`) so the handler only reverts in
  the `Unavailable` case. Type-state encoding would prevent regression.

### B-003 Detection thread has no timeout or hang recovery
- Status: suspected
- Severity: low
- File / line: `rustconn/src/dialogs/settings/secrets/mod.rs:1304-1307`
  (thread spawn), `:1310-1380` (poll). `detect_secret_backends` at
  `:106` delegates to `rustconn_core::secret::detection`, which invokes
  child processes via `tokio::join!` but without per-call deadlines.
- Symptom: If any of the detection subprocesses hang (e.g. a misbehaving
  `bw status` or `op whoami` that blocks indefinitely on network or stdin),
  every version label in the dropdown stays at "Detecting…" forever and
  the unlock / sign-in / open-vault buttons remain `sensitive(false)`.
  A panic on the thread closes the channel and the poll loop terminates,
  but a hang leaves the channel open and the loop running.
- Repro / why suspected: No timeout is set on any `Command` call inside
  the core detection paths. A user with a CLI that requires interactive
  input on `--version` (rare, but possible with certain wrappers /
  sudo-prompt shims) would reproduce.
- Scope: cross-crate (UI thread + `rustconn-core::secret::detection`).
- Notes: Wrap each subprocess call in a deadline — the detection
  functions are already async, so `tokio::time::timeout` is the natural
  fix and can be applied in core without touching the UI.

### B-004 Captured 1Password session token held as plain `String` before `SecretString` wrap
- Status: suspected
- Severity: low
- File / line: `rustconn/src/dialogs/settings/secrets/mod.rs:1493-1505`
  (`parse_op_session_output`), call site at `:695-705` (token passed
  through `Command::env(&env_key, &token)`).
- Symptom: A session token captured from `op signin` stdout lives in
  unprotected process memory as a `std::string::String` between
  `parse_op_session_output` returning it and the `Command::env` call
  that consumes it. Other secrets in this codebase are protected by
  `secrecy::SecretString` (which zeroizes on drop).
- Repro / why suspected: Inconsistency with the rest of the secret
  handling in the same file (e.g. the entry text in `collect_secret_field`
  is wrapped at `:1626`; Bitwarden client_id / client_secret are wrapped
  at `:2142` / `:2168`). The 1Password session-token path is the only
  secret that is not.
- Scope: single-file (UI only); minor cross-crate consideration if a
  `parse_op_session_output` helper is moved into `rustconn-core`.
- Notes: Change `parse_op_session_output` to return
  `Option<(String, SecretString)>` where the first element (the account
  shorthand) is non-sensitive but the token is wrapped. Audit downstream
  callers to keep the `SecretString` wrapper unbroken until
  `Command::env` consumes it via `expose_secret()`.

---

## Closed entries

### B-002 i18n-translated status string compared as English literal
- Status: fixed
- Severity: medium
- Fixed in: `refactor(secrets-tab): replace CSS-class strings with StatusKind enum`
  on branch `secrets-enhancement`.
- File / line (at time of report): `rustconn/src/dialogs/settings/secrets_tab.rs:2159`,
  with translation occurring inside `check_bitwarden_status_sync` which
  returned `(i18n("Locked"), "warning")`.
- Symptom: When the user's locale was not English, Bitwarden auto-unlock
  from keyring (the path guarded by `settings.bitwarden_save_to_keyring`)
  silently skipped the unlock attempt. The status label remained
  "Locked" / "Verrouillé" / "Bloqueado" indefinitely instead of being
  unlocked from the saved keyring credential.
- Resolution: `check_bitwarden_status_sync` now returns a `Status { text,
  kind }` whose `kind` is a `StatusKind` enum. The auto-unlock guard
  compares `bw_status.kind != StatusKind::Warning` instead of comparing
  the user-facing text. Regression guarded by the
  `equality_is_independent_of_text` unit test in the `status_kind_tests`
  module.
