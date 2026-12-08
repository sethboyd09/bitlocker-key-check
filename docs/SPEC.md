# BitLocker Key Check — specification v0.1

Owner request (2026-12-08): second of three tools. Spec: Claude (Anthropic). Implementation: Codex (OpenAI). Fixtures and conformance: Claude. Evidence: `docs/RESEARCH.md`.

## Purpose

Tell a Windows home user, **before they are locked out**, whether every encrypted drive on their PC has a recovery key that exists **and** is saved somewhere they can reach (Microsoft account, work/school account, Active Directory, or a copy they keep). Windows 11 turns on Device Encryption by itself; people find out only when a BIOS or firmware update shows the blue recovery screen.

It reads only. It never changes BitLocker settings, never turns encryption on or off, never adds or removes protectors. The single thing it can write is the optional key copy file the user asks for (`-SaveKeysTo`).

## Delivery

One PowerShell script, `BitLockerKeyCheck.ps1`, compatible with **Windows PowerShell 5.1** (built into Windows 10/11) and PowerShell 7. No modules to install. Users download it and run:

```
powershell -ExecutionPolicy Bypass -File .\BitLockerKeyCheck.ps1
```

For the full check it must run elevated ("Run as administrator"). Without admin it runs a limited check and says so.

## Parameters

| Parameter | Meaning |
|---|---|
| (none) | check this PC, print the text report |
| `-Json` | print the JSON report instead |
| `-SaveKeysTo <file>` | admin only: write every recovery password (with drive, Key ID, date) to a new text file the user chose. Refuse if the file exists. Warn (finding `KEY_COPY_ON_SAME_DRIVE`) when the file is on a drive whose key it contains. Never print the passwords |
| `-Snapshot <file>` | read the PC state from a JSON snapshot instead of the system (tests, offline review) |
| `-ExportSnapshot <file>` | write the collected state as a snapshot JSON **without recovery passwords**, then continue with the check (for bug reports) |

## Collected state (= snapshot schema)

```json
{
  "schema": 1,
  "collected": "2026-12-08T10:00:00Z",
  "is_admin": true,
  "computer": {"os": "Windows 11 Home 26200", "account_type": "microsoft|local|domain|entra|unknown",
               "entra_joined": false, "domain_joined": false},
  "volumes": [
    {"mount": "C:", "volume_guid": "{GUID}|null", "type": "OperatingSystem|FixedData|Removable",
     "status": "FullyEncrypted|FullyDecrypted|EncryptionInProgress|DecryptionInProgress|EncryptionPaused|DecryptionPaused|Unknown",
     "protection": "On|Off|Unknown", "percent": 100, "locked": false, "auto_unlock": false,
     "protectors": [{"type": "Tpm|RecoveryPassword|ExternalKey|Password|TpmPin|TpmPinStartupKey|TpmStartupKey|Other",
                     "id": "{GUID}"}]}
  ],
  "events": [{"id": 897, "time": "2026-11-20T03:00:00Z", "volume": "D:", "protector": "{GUID}|null"}],
  "event_log_oldest": "2026-11-01T00:00:00Z",
  "event_log_readable": true
}
```

- Admin: volumes from `Get-BitLockerVolume` (fallback `manage-bde -status` parsing is not required in v0.1).
- Not admin: volumes from the shell property `System.Volume.BitLockerProtection` per fixed drive letter (1 = on, 2 = off, 3 = encrypting, 4 = decrypting, 5 = suspended, 6 = on and locked, others = unknown); `protectors` empty and `status`/`protection` filled as far as known, everything else `Unknown`.
- Events: provider `Microsoft-Windows-BitLocker-API`, log `Microsoft-Windows-BitLocker/BitLocker Management`, IDs listed below. Read `VolumeMountPoint`, `ProtectorGUID` and `VolumeGUID` **by name** from the event XML (field table in RESEARCH.md). Snapshot event `volume` is the mount point, or the volume GUID when only that is present (513–515); `protector` is null when absent. Match a VolumeGUID event to a volume through its `volume_guid`.
- `account_type`: current user via `Get-LocalUser` `PrincipalSource` (MicrosoftAccount → microsoft, Local → local); `dsregcmd /status` for `AzureAdJoined` / `DomainJoined`; failures → `unknown`.

## Event meaning

| Event IDs | Meaning |
|---|---|
| 828, 897 | backup **succeeded** → Microsoft account |
| 830 | already in Microsoft account (counts as succeeded) |
| 829, 898, 831 | backup **failed** → Microsoft account |
| 845 | succeeded → Entra ID (work/school) |
| 846, 847 | failed → Entra ID |
| 513, 784 | succeeded → Active Directory |
| 515, 783 | already in AD (succeeded) |
| 514, 785 | failed → Active Directory |
| 869 | Windows reports the OS drive's recovery key for the signed-in user is **not backed up** |
| 4146 | Device Encryption turned on automatically |
| 4096 | Device Encryption could not start |

## Checks and finding codes (the contract)

Finding: `code`, `severity` (error | warning | info), `volume` (mount or null), `message` (plain English, what to do, no jargon).

| Code | Severity | When |
|---|---|---|
| `NOT_ADMIN` | warning | not elevated: key IDs and backups cannot be checked; say how to run as administrator |
| `NOT_ENCRYPTED` | info | volume fully decrypted, protection off |
| `ENCRYPTING` | info | encryption or decryption in progress/paused (report percent) |
| `WAITING_FOR_ACTIVATION` | warning | encrypted, protection Off, **no protectors**: Windows encrypted it but has not finished (no key exists yet). Explain that signing in with a Microsoft account as an admin finishes it and uploads a key, and that until then the drive is not actually protected |
| `SUSPENDED` | warning | encrypted, protection Off, has protectors (suspended, often during updates). It resumes on reboot; the key questions still apply |
| `NO_RECOVERY_KEY` | error | protection On (or suspended) and no `RecoveryPassword` protector: if Windows ever asks for a recovery key, there is none, and the data is lost. Tell them how to add one: the admin command `manage-bde -protectors -add C: -RecoveryPassword` (with their drive letter), which **they** run, then back it up and rerun this tool |
| `KEY_SAVED` | info | a `RecoveryPassword` protector's GUID appears in a success event; say where (Microsoft account / work or school account / Active Directory) and when |
| `KEY_SAVE_FAILED` | error | for a protector (or, when the event has no protector GUID, for its volume) the newest backup event is a failure and no success exists for it |
| `KEY_NOT_CONFIRMED` | warning | a `RecoveryPassword` protector with no success or failure event. Give the first 8 characters of its Key ID and tell them to look for it at https://account.microsoft.com/devices/recoverykey (or their work/school portal when joined). If `account_type` is `local` and not joined, say Windows could not have saved it to a Microsoft account automatically, and recommend `-SaveKeysTo` or saving it from Control Panel |
| `WINDOWS_SAYS_NOT_BACKED_UP` | error | event 869 newer than any success event for the OS volume |
| `AUTO_ENCRYPTED` | info | event 4146 for the volume: Windows turned encryption on by itself (explains why the user did not know) |
| `DATA_DRIVE_DEPENDS_ON_OS` | warning | a FixedData volume with `auto_unlock` true whose own key is not `KEY_SAVED`: it unlocks only through the Windows drive; if Windows breaks, only its own key opens it |
| `LOCKED` | warning | volume locked now (cannot be checked) |
| `EVENT_LOG_UNREADABLE` | warning | events could not be read: backup status unknown for every key |
| `LOG_STARTS_LATE` | info | when any key is `KEY_NOT_CONFIRMED`: "the event log only goes back to {date}; a backup made before then would not show here" |
| `KEYS_SAVED_TO_FILE` | info | `-SaveKeysTo` wrote N keys to the file (path only) |
| `KEY_COPY_ON_SAME_DRIVE` | warning | the key file is on a drive whose key it contains |

Rules:
- Match GUIDs case-insensitively, braces optional.
- Volume letters compare case-insensitively, colon optional.
- A protector with both success and failure events counts as saved if any success exists; report the newest success.
- Without admin, protectors are unknown: never report `NO_RECOVERY_KEY`, `KEY_NOT_CONFIRMED`, `KEY_SAVED` or `DATA_DRIVE_DEPENDS_ON_OS` from a non-admin collection; `NOT_ADMIN` covers it. Volume-level findings (`WAITING_FOR_ACTIVATION` is not decidable either; `SUSPENDED`, `ENCRYPTING`, `NOT_ENCRYPTED`, `LOCKED`, `AUTO_ENCRYPTED`, `WINDOWS_SAYS_NOT_BACKED_UP`) still apply.
- Test snapshots may give a protector a `password` field (tests only; `-ExportSnapshot` never writes it). `-SaveKeysTo` then works from the snapshot when its `is_admin` is true, so key-file writing and leak checks are testable without a real encrypted drive.
- Recovery passwords are never in findings, the text report, JSON, snapshots, or errors. Only `-SaveKeysTo` writes them.

## Output

Text: header (PC, Windows, account type, admin yes/no), then one block per volume (`C: Windows drive — encrypted, protection on`, protectors list by type with Key ID first 8 chars), then findings error → warning → info, then a verdict line:
- `YOU ARE COVERED` — no errors or warnings,
- `CHECK THESE` — warnings only,
- `ACTION NEEDED` — any error.
End with the 3-line "what to do now" for the most severe finding.

JSON: `{"tool":"bitlocker-key-check","version":"0.1.0","computer":{...},"is_admin":bool,"volumes":[{"mount","type","status","protection","percent","protectors":[{"type","id"}]}],"findings":[...],"verdict":"covered|check|action"}`.

## Exit codes

0 covered · 1 warnings only · 2 any error · 3 cannot run (bad parameters, snapshot unreadable, `-SaveKeysTo` without admin or onto an existing file).

## Non-goals (v0.1)

Signing in to the Microsoft account to confirm a key (needs the user's login: we give the Key ID and link instead); changing anything; BitLocker policy auditing for businesses; non-Windows.

## Packaging

Repo `bitlocker-key-check`: `BitLockerKeyCheck.ps1`, `tests/Run-Tests.ps1` (plain PowerShell, no Pester needed, runs on 5.1 and 7), `tests/snapshots/*.json`, README (search wording: "check your BitLocker recovery key is backed up before you get locked out"), SECURITY.md, MIT license (Copyright (c) 2026 Seth Boyd), GitHub Actions CI on windows-latest running the tests under both `powershell` and `pwsh` plus PSScriptAnalyzer.
