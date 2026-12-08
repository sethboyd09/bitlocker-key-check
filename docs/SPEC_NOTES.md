# Specification notes

Codex (OpenAI), implementation review, 2026-12-07. `SPEC.md` is unchanged.

- **Events with no drive or key fields.** The research lists 830, 831 and 847
  without either field needed to match a backup to a drive or recovery key.
  Proposed clarification: associate backup events only through an explicit drive
  or volume GUID, or an exact protector GUID when there is no drive field. Do not
  treat an unscoped 830 as proof that every key was saved. This implementation
  follows that rule. Event 869 is the documented exception: it names the Windows
  drive implicitly.
- **Failure to collect drives.** There is no finding code for a failed or
  incomplete drive scan. Proposed clarification: return exit 3 when Windows
  cannot enumerate/check every discovered drive, rather than reporting covered
  for an empty or partial list. Individual collection steps still catch failures;
  missing account or GUID information keeps its unknown default, and failed
  event collection uses `EVENT_LOG_UNREADABLE`. A fatal drive collection failure
  returns a short, password-free cannot-run message. No new finding code is added.
- **Unknown non-admin fields.** The schema makes `locked` and `auto_unlock`
  booleans and `percent` a number, but limited collection calls them Unknown.
  Proposed clarification: use JSON `null` for unknown values in those fields.
- **Snapshot export destinations.** Overwrite behavior is unspecified for
  `-ExportSnapshot`. This implementation requires a new file for exports as well
  as key copies, checks both destinations before writing either, and rejects
  identical destinations. Proposed clarification: document these safeguards.
- **What a saved event proves.** A successful event establishes that Windows
  recorded a backup, not that the current user can sign in and retrieve it today.
  Proposed clarification: keep the required verdicts but tell users to verify
  access independently, including after a covered verdict.
- **Conformance save-file exit code.** `save_keys_to_file` expects exit 0 but
  uses the host's temporary directory. On Windows that directory is usually on
  `C:`, a drive whose key the fixture contains. The required
  `KEY_COPY_ON_SAME_DRIVE` warning therefore makes the correct exit code 1 on
  those hosts. Proposed fix: make the fixture's expectation depend on its chosen
  destination, or save to a drive the fixture does not contain. The checker
  keeps the specified same-drive warning for both live and snapshot runs.
  `conformance/` has not been edited.
