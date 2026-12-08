# BitLocker Key Check

Check your BitLocker recovery key is backed up before you get locked out.

For Windows 10 and 11 home users who want to check their Windows drive, data
drives and attached BitLocker drives before an update or hardware change asks
for a recovery key. Windows can turn on Device Encryption automatically. This
offline tool checks whether a recovery key exists and whether Windows recorded
that it was saved. It reads only; it never changes encryption or adds a key.

A recorded backup cannot prove you can still sign in and retrieve it. Match the
Key ID with a copy you can reach without this PC, even after a covered verdict.

## Download and run

Requires Windows PowerShell 5.1 (included with Windows) or PowerShell 7. There
are no modules to install. Download [BitLockerKeyCheck.ps1](BitLockerKeyCheck.ps1)
to a folder, open PowerShell there, and run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\BitLockerKeyCheck.ps1
```

For a one-line download and run, paste this into PowerShell. It downloads the
v0.1.0 script to the current folder and runs it if the download succeeds. Read
the script first if you like; it is one file. Downloading needs internet;
checking your PC does not.

```powershell
Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/sethboyd09/bitlocker-key-check/v0.1.0/BitLockerKeyCheck.ps1 -OutFile .\BitLockerKeyCheck.ps1; if ($?) { powershell -NoProfile -ExecutionPolicy Bypass -File .\BitLockerKeyCheck.ps1 }
```

The script is also attached to the [v0.1.0 release](https://github.com/sethboyd09/bitlocker-key-check/releases/tag/v0.1.0).

For the full check, open **Start**, type **PowerShell**, right-click it and
choose **Run as administrator**. Accept the Windows prompt, change to the
folder containing the downloaded script, and run the same command. For example,
if you saved it in Downloads:

```powershell
Set-Location "$env:USERPROFILE\Downloads"
powershell -NoProfile -ExecutionPolicy Bypass -File .\BitLockerKeyCheck.ps1
```

Without administrator access, the tool runs a limited check of fixed drives.
It cannot inspect their recovery keys or confirm backups. It tells you to run
again as administrator. Locked drives must be unlocked before they can be checked.

## Usage

```powershell
.\BitLockerKeyCheck.ps1
.\BitLockerKeyCheck.ps1 -Json
.\BitLockerKeyCheck.ps1 -SaveKeysTo 'E:\BitLocker keys.txt'
.\BitLockerKeyCheck.ps1 -ExportSnapshot '.\snapshot.json'
.\BitLockerKeyCheck.ps1 -Snapshot '.\snapshot.json' -Json
```

`-SaveKeysTo` requires an administrator check. It writes a **new plaintext
file** containing each recovery password, full Key ID, drive letter, drive type,
date and instructions for the recovery screen. Existing files are refused
before anything is written. Keep the file private and somewhere you can reach
if this PC will not start. Saving it on a drive whose key it contains produces
a warning. The tool does not upload or move the file for you. An unreadable
recovery password prevents a successful key copy.

`-ExportSnapshot` writes a new JSON snapshot without recovery passwords, then
continues the check. `-Snapshot` reads that state instead of querying Windows;
it describes the PC at the time of collection. Snapshot and key-copy output
paths must be different, and both must be new files. Paths containing spaces
should be quoted.

## What it checks

| Check | What the report tells you |
|---|---|
| Encryption on every detected drive | Not encrypted, encrypting/decrypting with percentage, suspended protection, or waiting for setup to finish |
| Recovery keys exist | Missing keys are an error, with the administrator command you can run to add one |
| Key IDs match recorded backups | Where and when Windows saved a key: Microsoft account, work or school account, or Active Directory |
| Failed or unconfirmed backups | A failed save is an error; missing history is a warning with a Key ID and instructions to check your copy |
| Windows reports a missing backup | A newer Windows notification that the Windows drive's key is not backed up is an error |
| Automatic Device Encryption | Explains when Windows turned encryption on by itself |
| Data drives that unlock through Windows | Warns when their own recovery keys have no confirmed backup |
| Limited or unreadable information | Identifies missing administrator access, locked drives, unreadable history and the oldest retained event |
| Optional key copy | Confirms the file path and warns if a key is saved on its own drive |

Key IDs are identifiers, not recovery passwords. Text shows the first eight
characters, as on the recovery screen. JSON contains full IDs, drive states,
findings, severity and verdict; it writes one UTF-8 document without a BOM.
Recovery passwords are never printed in either format.

The event log can roll over. Missing backup history does not prove a key was
never saved. Any recorded success for the same key counts as saved, even if a
later attempt failed; the newest success is shown. The tool does not sign in
to your account or test a real recovery unlock. It does not detect or verify
paper copies or files you saved earlier.

## Verdicts and exit codes

| Verdict | Exit code | Meaning |
|---|---|---|
| YOU ARE COVERED (`covered`) | 0 | No errors or warnings in this check; information findings are allowed |
| CHECK THESE (`check`) | 1 | At least one warning; follow its instructions before relying on the keys |
| ACTION NEEDED (`action`) | 2 | At least one error, such as a missing recovery key or failed backup |
| Cannot run | 3 | Bad options, unreadable/invalid snapshot, incomplete drive collection, or an unavailable/refused output destination |

If nothing is encrypted, a covered verdict means no BitLocker recovery keys
are needed for the checked drives. Read the drive blocks as well as the verdict.

## Tested with

| Windows | Build | How |
|---|---|---|
| Windows 11 25H2 (x64, Home) | 26200 | Full run as administrator and without, on a PC with two encrypted drives |
| Windows 11 25H2 (ARM64, Enterprise) | 26200 | CI: full test suite and a live run |
| Windows Server 2025 (Windows 11 24H2 base) | 26100 | CI: full test suite and a live run |
| Windows Server 2022 | 20348 | CI: full test suite and a live run |

Each CI run covers Windows PowerShell 5.1 and PowerShell 7. Windows 11 23H2
and Windows 10 22H2 were not run directly. They use the same BitLocker cmdlets
and event IDs, and the test suite covers those event formats.

## Privacy

Checks run offline. There are no uploads, sign-ins or telemetry. The checker is
read-only and never changes BitLocker settings, encryption or key protectors.
Recovery passwords stay in process memory and are never printed, logged or
included in JSON reports, errors or exported snapshots. Only the optional
`-SaveKeysTo` file contains them. `-ExportSnapshot` is a separate, password-free
write you explicitly request.

Reports and snapshots can contain your PC name, Windows version, account type,
drive letters, key identifiers, backup dates and local paths. Review them before
sharing. Key-copy files contain passwords that can unlock your data; do not
attach them to issues or send them with a bug report. See [SECURITY.md](SECURITY.md).

## Development

The single script separates collection, snapshot reading, pure `Analyze(state)`
and rendering. Dot-source it to load the functions without collecting or running
the checker. Tests use synthetic state and child snapshot checks; they do not
require encrypted drives or administrator access.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-Tests.ps1
pwsh -NoProfile -File .\tests\Run-Tests.ps1
python -I conformance/make_cases.py
python -I conformance/run.py powershell
python -I conformance/run.py pwsh
```

CI runs both PowerShell versions, PSScriptAnalyzer error checks, and the
independent conformance suite. Only CI installs PSScriptAnalyzer. Implementation
questions and proposed spec clarifications are in [docs/SPEC_NOTES.md](docs/SPEC_NOTES.md).

Implementation: Codex (OpenAI). Specification, research and independent
conformance suite: Claude (Anthropic). MIT licensed. Copyright (c) 2026 Seth Boyd.
