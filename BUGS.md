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
- File / line: `rustconn/src/dialogs/settings/secrets_tab.rs:414-416`
  (the function), `:381-401` (the offending handler).
- Symptom: A user who previously chose **System keyring** for any of the
  storage combos (KeePassXC, Bitwarden, 1Password, Passbolt) may, on the
  next app launch, find the setting silently reset to **Don't save**.
  The encrypted blob is not written because the storage value was
  reverted before `collect_secret_settings` runs.
- Repro / why suspected: The `selected_notify` handler installed by
  `make_storage_combo` does
  `*secret_tool_available.borrow().as_ref().unwrap_or(&false)`.
  `unwrap_or(&false)` collapses **two distinct states** —
  `None` (background detection has not yet completed) and
  `Some(false)` (detection finished and `secret-tool` is unavailable) —
  into the same revert path. Since `load_secret_settings` is called
  shortly after window construction (and `set_storage_combo_value` at
  `:414` fires the handler), it likely races detection. The doc comment
  on `set_storage_combo_value` at `:412-413` even asserts this cannot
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

### B-002 i18n-translated status string compared as English literal
- Status: suspected
- Severity: medium
- File / line: `rustconn/src/dialogs/settings/secrets_tab.rs:2159`.
  Translation occurs at `:1716` inside `check_bitwarden_status_sync`,
  which returns `(i18n("Locked"), "warning")`.
- Symptom: When the user's locale is not English, Bitwarden auto-unlock
  from keyring (the path guarded by `settings.bitwarden_save_to_keyring`)
  silently skips the unlock attempt. The status label remains
  "Locked" / "Verrouillé" / "Bloqueado" indefinitely instead of being
  unlocked from the saved keyring credential.
- Repro / why suspected: Code at `:2159` is
  `if bw_status.0 != "Locked" { return Some((bw_status.0, bw_status.1, None)); }`,
  but `bw_status.0` is whatever `i18n("Locked")` returned. Under any
  non-English locale, `bw_status.0 != "Locked"` is always true, so the
  function returns early without attempting `bw unlock`. Reproduction:
  `LANG=de_DE.UTF-8 cargo run -p rustconn` with a saved keyring
  credential and `bitwarden_save_to_keyring = true`.
- Scope: single-file (UI only).
- Notes: The right fix is to compare on a non-translatable enum value
  (`StatusKind::Warning`) rather than the user-facing text. PR 6 of the
  planned refactor introduces `StatusKind` and mechanically removes
  this footgun.

### B-003 Detection thread has no timeout or hang recovery
- Status: suspected
- Severity: low
- File / line: `rustconn/src/dialogs/settings/secrets_tab.rs:1543-1547`
  (thread spawn), `:1550-1630` (poll). `detect_secret_backends` at
  `:43-258` invokes several child processes synchronously.
- Symptom: If any of the detection subprocesses hang (e.g. a misbehaving
  `bw status` or `op whoami` that blocks indefinitely on network or stdin),
  every version label in the dropdown stays at "Detecting…" forever and
  the unlock / sign-in / open-vault buttons remain `sensitive(false)`.
  A panic on the thread closes the channel and the poll loop terminates,
  but a hang leaves the channel open and the loop running.
- Repro / why suspected: No timeout is set on any `Command::new(...).output()`
  call inside `detect_secret_backends`. A user with a CLI that requires
  interactive input on `--version` (rare, but possible with certain
  wrappers / sudo-prompt shims) would reproduce.
- Scope: single-file (UI only).
- Notes: Wrap each subprocess call in a deadline (e.g. spawn + join with
  timeout, or use the `wait_timeout` crate already in dependency tree).
  Alternative: switch to the async `rustconn_core::secret::detection`
  paths which can be `tokio::time::timeout`'d.

### B-004 Captured 1Password session token held as plain `String` before `SecretString` wrap
- Status: suspected
- Severity: low
- File / line: `rustconn/src/dialogs/settings/secrets_tab.rs:1734-1747`
  (`parse_op_session_output`), call site at `:845-854` (token passed
  through `Command::env(&env_key, &token)`).
- Symptom: A session token captured from `op signin` stdout lives in
  unprotected process memory as a `std::string::String` between
  `parse_op_session_output` returning it and the `Command::env` call
  that consumes it. Other secrets in this codebase are protected by
  `secrecy::SecretString` (which zeroizes on drop).
- Repro / why suspected: Inconsistency with the rest of the secret
  handling in the same file (e.g. `bitwarden_password_entry.text()` is
  immediately wrapped in `SecretString::new(...)` at
  `:2336`/`:2368`/`:2398`). The 1Password path is the only secret that
  is not.
- Scope: single-file (UI only); minor cross-crate consideration if a
  `parse_op_session_output` helper is moved into `rustconn-core`.
- Notes: Change `parse_op_session_output` to return
  `Option<(String, SecretString)>` where the first element (the account
  shorthand) is non-sensitive but the token is wrapped. Audit downstream
  callers to keep the `SecretString` wrapper unbroken until
  `Command::env` consumes it via `expose_secret()`.

---

## Closed entries

_(none yet — entries move here once `Status: fixed` and at least one
release has shipped that includes the fix.)_
