# BitLocker key check — research notes (Claude, 2026-12-08)

## Evidence on a real Windows 11 laptop (Owner's PC, read-only)
Log `Microsoft-Windows-BitLocker/BitLocker Management` (provider `Microsoft-Windows-BitLocker-API`), last 200 events:
- 4146 "Device Encryption initialized automatically for volume D:" — Windows encrypted a data drive on its own.
- 897 "...recovery information for volume D: was backed up successfully to your Microsoft account." (Protector GUID in data)
- 775 key protector created; 774 resumed; 768 encryption started; 796 software encryption.
- C: backup event not in the last 200 events: the log rolls over, so a missing success event is NOT proof the key was never backed up.

## Event IDs from the provider manifest (`(Get-WinEvent -ListProvider Microsoft-Windows-BitLocker-API).Events`)
| Event | Meaning | Data |
|---|---|---|
| 828, 897 | backed up to Microsoft account | volume %3, Protector GUID %4 |
| 829, 898 | failed to back up to Microsoft account | volume %3, error %4 |
| 830 | already exists in Microsoft account | |
| 831 | failed to save to Microsoft account | error |
| 845 | backed up to Entra ID (work/school) | volume %1, Protector GUID %2 |
| 846, 847 | failed to back up to Entra ID | |
| 513, 784 | backed up to Active Directory | Protector GUID |
| 514, 785 | failed to back up to AD | |
| 515, 783 | already present in AD | |
| 869 | OS volume recovery key for the signed-in user has NOT been backed up | |
| 4096 | Device Encryption could not be initialized | |
| 4146 | Device Encryption initialized automatically (seen on this PC) | volume |

## States that matter (sources: Microsoft "Device encryption in Windows", superuser 1299600, helpdeskgeek 2026-11)
- "Waiting for activation" / clear key: encrypted, key stored unprotected on disk, no protectors. Finishes when an admin signs in with a Microsoft account: Windows uploads a recovery key and adds a TPM protector. A local-account-only PC can stay in this state.
- Data drives encrypted by Device Encryption with auto-unlock depend on the OS drive. Reddit 2026: "Windows 11 silently encrypted my data drives, never uploaded the keys".
- Recovery screen shows the first 8 characters of the Key ID (the RecoveryPassword protector GUID); account.microsoft.com/devices/recoverykey lists keys by Key ID.
- Get-BitLockerVolume and manage-bde need an elevated (admin) shell.

## Event data field names (manifest templates on Windows 11 26200)
Read fields by **name** from the event XML (`<EventData><Data Name="...">`), not by index.
| Event | Fields |
|---|---|
| 513, 515 | ProtectorGUID, VolumeGUID |
| 514 | ProtectorGUID, ErrorCode, VolumeGUID |
| 783, 784, 785 | IdentificationGUID, VolumeName, VolumeMountPoint, ProtectorGUID |
| 828 | IdentificationGUID, VolumeName, VolumeMountPoint, ProtectorGUID |
| 829 | IdentificationGUID, VolumeName, VolumeMountPoint, ErrorCode |
| 830, 869 | (none) |
| 831 | JsonErrorCode, LocalizedJsonError |
| 845 | VolumeMountPoint, ProtectorGUID, TraceGUID |
| 846 | VolumeMountPoint, TraceGUID, ErrorCode |
| 847 | JsonRequestId, JsonTime, JsonErrorCode, JsonSubCode, JsonMessage |
| 897 | IdentificationGUID, VolumeName, VolumeMountPoint, ProtectorGUID, BackendName |
| 898 | IdentificationGUID, VolumeName, VolumeMountPoint, ErrorCode, BackendName |
| 4096 | ErrorCode |
| 4146 | IdentificationGUID, VolumeName, VolumeMountPoint |

Real values on this PC: 897 VolumeMountPoint `D:`, ProtectorGUID without braces, VolumeName `\?\Volume{d4a60831-...}\`, BackendName `PDR`. 513–515 carry only a VolumeGUID, so volumes also need their volume GUID (snapshot field `volume_guid`, e.g. from `Get-Volume`/`Win32_Volume.DeviceID`) to be matched.
