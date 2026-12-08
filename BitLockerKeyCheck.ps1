# BitLocker Key Check 0.1.0 - MIT, Copyright (c) 2026 Seth Boyd
# Implementation: Codex (OpenAI). Contract/research/conformance: Claude (Anthropic).
# Deliberately parse arguments inside Main so usage errors also have exit code 3.
# Dot-source this file to load the pure Analyze function without running a check.
Set-StrictMode -Version Latest

function Get-Field {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
    }
    else {
        $property = $Object.PSObject.Properties[$Name]
        if ($null -ne $property) { return $property.Value }
    }
    return $Default
}

function Normalize-Guid {
    param($Value)
    # Accept bare GUIDs as well as \\?\Volume{GUID}\ device paths.
    $match = [regex]::Match([string]$Value, '(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')
    if ($match.Success) { return $match.Value.ToUpperInvariant() }
    return ''
}

function Normalize-Mount {
    param($Value)
    $mount = ([string]$Value).Trim()
    if ($mount -match '^[a-zA-Z]:?[\\/]?$') {
        return $mount.Substring(0, 1).ToUpperInvariant() + ':'
    }
    return $mount.TrimEnd('\', '/').ToUpperInvariant()
}

function Get-ShortKeyId {
    param($Value)
    $id = Normalize-Guid $Value
    if ($id.Length -ge 8) { return $id.Substring(0, 8) }
    return 'unknown'
}

function Get-EventTime {
    param($Value)
    $parsed = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture,
            [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.UtcDateTime.Ticks
    }
    return [long]0
}

function New-Finding {
    param([string]$Code, [string]$Severity, $Volume, [string]$Message)
    [pscustomobject][ordered]@{ code = $Code; severity = $Severity; volume = $Volume; message = $Message }
}

function Get-TimeText {
    param($Value)
    # PowerShell 7's ConvertFrom-Json turns ISO strings into DateTime; keep snapshot times as ISO text.
    if ($Value -is [DateTime]) { return $Value.ToUniversalTime().ToString('o') }
    if ($null -eq $Value) { return $null }
    return [string]$Value
}

function ConvertTo-CheckState {
    param($InputObject)
    # Explicit field copies keep missing JSON properties safe under StrictMode.
    $computer = Get-Field $InputObject 'computer'
    $volumes = @(
        foreach ($volume in @(Get-Field $InputObject 'volumes' @())) {
            if ($null -eq $volume) { continue }
            $protectors = @(
                foreach ($protector in @(Get-Field $volume 'protectors' @())) {
                    if ($null -eq $protector) { continue }
                    [pscustomobject]@{
                        type = [string](Get-Field $protector 'type' 'Other')
                        id = [string](Get-Field $protector 'id' '')
                        password = [string](Get-Field $protector 'password' '')
                    }
                }
            )
            [pscustomobject]@{
                mount = Normalize-Mount (Get-Field $volume 'mount' '')
                volume_guid = Get-Field $volume 'volume_guid'
                type = [string](Get-Field $volume 'type' 'FixedData')
                status = [string](Get-Field $volume 'status' 'Unknown')
                protection = [string](Get-Field $volume 'protection' 'Unknown')
                percent = Get-Field $volume 'percent'
                locked = Get-Field $volume 'locked'
                auto_unlock = Get-Field $volume 'auto_unlock'
                protectors = $protectors
            }
        }
    )
    $events = @(
        foreach ($eventRecord in @(Get-Field $InputObject 'events' @())) {
            if ($null -eq $eventRecord) { continue }
            [pscustomobject]@{
                id = [int](Get-Field $eventRecord 'id' 0)
                time = [string](Get-TimeText (Get-Field $eventRecord 'time' ''))
                volume = Get-Field $eventRecord 'volume'
                protector = Get-Field $eventRecord 'protector'
            }
        }
    )
    [pscustomobject]@{
        schema = 1
        collected = [string](Get-TimeText (Get-Field $InputObject 'collected' ''))
        is_admin = (Get-Field $InputObject 'is_admin' $false) -eq $true
        computer = [pscustomobject]@{
            os = [string](Get-Field $computer 'os' 'Unknown Windows version')
            account_type = [string](Get-Field $computer 'account_type' 'unknown')
            entra_joined = (Get-Field $computer 'entra_joined' $false) -eq $true
            domain_joined = (Get-Field $computer 'domain_joined' $false) -eq $true
            name = [string](Get-Field $computer 'name' 'Snapshot PC')
        }
        volumes = $volumes
        events = $events
        event_log_oldest = Get-TimeText (Get-Field $InputObject 'event_log_oldest')
        event_log_readable = (Get-Field $InputObject 'event_log_readable' $false) -eq $true
    }
}

function Read-Snapshot {
    param([string]$Path)
    try {
        $body = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        if (-not $body.TrimStart().StartsWith('{')) { throw 'Snapshot must be an object' }
        $raw = $body | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $raw -or $raw -is [array] -or (Get-Field $raw 'schema') -ne 1) { throw 'Invalid schema' }
        foreach ($required in @('is_admin', 'computer', 'volumes', 'events', 'event_log_readable')) {
            if ($null -eq $raw.PSObject.Properties[$required]) { throw 'Missing state field' }
        }
        if ($raw.is_admin -isnot [bool] -or $raw.event_log_readable -isnot [bool] -or
                $null -eq $raw.computer -or $raw.volumes -isnot [array] -or $raw.events -isnot [array]) {
            throw 'Invalid state field'
        }
        foreach ($volume in $raw.volumes) {
            if ([string]::IsNullOrWhiteSpace([string](Get-Field $volume 'mount'))) { throw 'Missing drive' }
        }
        return ConvertTo-CheckState $raw
    }
    catch { throw 'The snapshot could not be read. Choose a readable JSON snapshot with schema 1.' }
}

function Test-EventVolume {
    param($EventRecord, $Volume)
    $eventMount = Normalize-Mount $EventRecord.volume
    if ($eventMount -and $eventMount -eq (Normalize-Mount $Volume.mount)) { return $true }
    $eventGuid = Normalize-Guid $EventRecord.volume
    $volumeGuid = Normalize-Guid $Volume.volume_guid
    return ($eventGuid -ne '' -and $volumeGuid -ne '' -and $eventGuid -eq $volumeGuid)
}

function Analyze {
    param($State)
    # Pure: state in, findings out. No filesystem, clock, environment or Windows calls.
    $state = ConvertTo-CheckState $State
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $successIds = @(828, 897, 830, 845, 513, 784, 515, 783)
    $failureIds = @(829, 898, 831, 846, 847, 514, 785)
    $events = @()
    if ($state.event_log_readable) { $events = @($state.events) }
    if (-not $state.is_admin) {
        $findings.Add((New-Finding 'NOT_ADMIN' 'warning' $null 'This is a limited check. Key IDs and backups cannot be checked. Open Start, search for PowerShell, choose Run as administrator, then run this tool again.'))
    }
    if (-not $state.event_log_readable) {
        $findings.Add((New-Finding 'EVENT_LOG_UNREADABLE' 'warning' $null 'Windows backup history could not be read, so backup status is unknown for every key. Run this tool as administrator and check your saved copies.'))
    }
    foreach ($volume in $state.volumes) {
        $mount = $volume.mount
        $volumeEvents = @($events | Where-Object { Test-EventVolume $_ $volume })
        # Event 869 has no fields and describes the Windows drive, never a data drive.
        if ($volume.type -eq 'OperatingSystem') {
            $notBackedUp = @($events | Where-Object {
                $_.id -eq 869 -and ([string]::IsNullOrWhiteSpace([string]$_.volume) -or (Test-EventVolume $_ $volume))
            } | Sort-Object -Property @{ Expression = { Get-EventTime $_.time }; Descending = $true })
            $osSuccess = @($events | Where-Object {
                $e = $_
                if ($successIds -notcontains $e.id) { return $false }
                if (Test-EventVolume $e $volume) { return $true }
                if (-not [string]::IsNullOrWhiteSpace([string]$e.volume)) { return $false }
                $eventKey = Normalize-Guid $e.protector
                return ($eventKey -ne '' -and @($volume.protectors | Where-Object {
                    (Normalize-Guid $_.id) -eq $eventKey
                }).Count -gt 0)
            } | Sort-Object -Property @{ Expression = { Get-EventTime $_.time }; Descending = $true })
            if ($notBackedUp.Count -gt 0 -and ($osSuccess.Count -eq 0 -or
                    (Get-EventTime $notBackedUp[0].time) -gt (Get-EventTime $osSuccess[0].time))) {
                $findings.Add((New-Finding 'WINDOWS_SAYS_NOT_BACKED_UP' 'error' $mount 'Windows says the recovery key for the signed-in user is not backed up. Save a copy now and check the Key ID in your Microsoft account or with your work or school.'))
            }
        }
        if (@($volumeEvents | Where-Object { $_.id -eq 4146 }).Count -gt 0) {
            $findings.Add((New-Finding 'AUTO_ENCRYPTED' 'info' $mount 'Windows turned encryption on by itself for this drive. That may be why you did not know it was encrypted. Keep its own recovery key somewhere you can reach.'))
        }
        if ($volume.locked -eq $true) {
            $findings.Add((New-Finding 'LOCKED' 'warning' $mount 'This drive is locked now and cannot be checked. Unlock it in File Explorer, then run this tool again.'))
            continue
        }
        if ($volume.status -eq 'FullyDecrypted' -and $volume.protection -eq 'Off') {
            $findings.Add((New-Finding 'NOT_ENCRYPTED' 'info' $mount 'This drive is not encrypted. It does not need a BitLocker recovery key.'))
            continue
        }
        if ($volume.status -in @('EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused')) {
            $percent = 'unknown'
            if ($null -ne $volume.percent) { $percent = [string]$volume.percent }
            $findings.Add((New-Finding 'ENCRYPTING' 'info' $mount ("Encryption or decryption is in progress or paused ({0}% encrypted). Let Windows finish, then check again." -f $percent)))
        }
        $encrypted = $volume.status -in @('FullyEncrypted', 'EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused')
        $waiting = $false
        $suspended = $false
        if ($encrypted -and $volume.protection -eq 'Off') {
            if ($state.is_admin -and $volume.protectors.Count -eq 0) {
                $waiting = $true
                $findings.Add((New-Finding 'WAITING_FOR_ACTIVATION' 'warning' $mount 'Windows encrypted this drive but has not finished setting it up; no recovery key exists yet. Until then the drive is not actually protected. Signing in with a Microsoft account as an administrator finishes setup and uploads a key. Run this tool again afterward.'))
            }
            else {
                $suspended = $true
                $findings.Add((New-Finding 'SUSPENDED' 'warning' $mount 'Protection is suspended, often during an update. It normally resumes on reboot; check again afterward. You still need a recovery key and a saved copy.'))
            }
        }
        if (-not $state.is_admin -or $waiting) { continue }
        $keys = @($volume.protectors | Where-Object { $_.type -eq 'RecoveryPassword' })
        if (($volume.protection -eq 'On' -or $suspended) -and $keys.Count -eq 0) {
            $message = 'There is no recovery key for this drive. If Windows asks for one, there is none to enter and the data is lost. In PowerShell as administrator, run: manage-bde -protectors -add {0} -RecoveryPassword . Then back up the new key and run this tool again. This tool does not run that command.' -f $mount
            $findings.Add((New-Finding 'NO_RECOVERY_KEY' 'error' $mount $message))
        }
        $savedCount = 0
        foreach ($key in $keys) {
            $keyId = Normalize-Guid $key.id
            $keyEvents = @($events | Where-Object {
                $eventKey = Normalize-Guid $_.protector
                $hasProtector = -not [string]::IsNullOrWhiteSpace([string]$_.protector)
                $hasVolume = -not [string]::IsNullOrWhiteSpace([string]$_.volume)
                if ($hasVolume -and -not (Test-EventVolume $_ $volume)) { return $false }
                if ($hasProtector) { return ($keyId -ne '' -and $eventKey -ne '' -and $eventKey -eq $keyId) }
                return ($hasVolume -and (Test-EventVolume $_ $volume))
            })
            $successes = @($keyEvents | Where-Object { $successIds -contains $_.id } |
                Sort-Object -Property @{ Expression = { Get-EventTime $_.time }; Descending = $true })
            $failures = @($keyEvents | Where-Object { $failureIds -contains $_.id } |
                Sort-Object -Property @{ Expression = { Get-EventTime $_.time }; Descending = $true })
            $shortId = Get-ShortKeyId $key.id
            if ($successes.Count -gt 0) {
                $savedCount++
                $latest = $successes[0]
                $where = 'Microsoft account'
                if ($latest.id -eq 845) { $where = 'work or school account' }
                elseif ($latest.id -in @(513, 784, 515, 783)) { $where = 'Active Directory' }
                $findings.Add((New-Finding 'KEY_SAVED' 'info' $mount ("Windows recorded that Key ID {0} was saved to your {1} on {2}. Check that you can sign in and reach the copy." -f $shortId, $where, $latest.time)))
            }
            elseif ($failures.Count -gt 0) {
                $findings.Add((New-Finding 'KEY_SAVE_FAILED' 'error' $mount ("Windows could not save Key ID {0} on {1}, and no successful backup is recorded for it. Save a copy with -SaveKeysTo or from Control Panel, then run this tool again." -f $shortId, $failures[0].time)))
            }
            else {
                $message = "A backup of Key ID $shortId could not be confirmed. Look for this Key ID at https://account.microsoft.com/devices/recoverykey and make sure you can reach the saved copy."
                if ($state.computer.entra_joined -or $state.computer.domain_joined -or $state.computer.account_type -in @('entra', 'domain')) {
                    $message = "A backup of Key ID $shortId could not be confirmed. Look for this Key ID in your work or school recovery-key portal, or ask your IT support to check its saved copy."
                }
                elseif ($state.computer.account_type -eq 'local') {
                    $message += ' With a local account, Windows could not have saved it to a Microsoft account automatically. Use -SaveKeysTo or save it from Control Panel > BitLocker Drive Encryption > Back up your recovery key.'
                }
                $findings.Add((New-Finding 'KEY_NOT_CONFIRMED' 'warning' $mount $message))
            }
        }
        if ($volume.type -eq 'FixedData' -and $volume.auto_unlock -eq $true -and ($keys.Count -eq 0 -or $savedCount -ne $keys.Count)) {
            $findings.Add((New-Finding 'DATA_DRIVE_DEPENDS_ON_OS' 'warning' $mount 'This drive unlocks automatically through your Windows drive. If Windows breaks, only this data drive''s own recovery key opens it. Save its own key somewhere you can reach without this PC.'))
        }
    }
    if (@($findings | Where-Object { $_.code -eq 'KEY_NOT_CONFIRMED' }).Count -gt 0 -and $state.event_log_oldest) {
        $findings.Add((New-Finding 'LOG_STARTS_LATE' 'info' $null ("The event log only goes back to {0}; a backup made before then would not show here. A missing record does not prove the key was never saved." -f $state.event_log_oldest)))
    }
    foreach ($finding in $findings) {
        $finding.message = Protect-OutputText $finding.message $state
        if ($null -ne $finding.volume) { $finding.volume = Protect-OutputText $finding.volume $state }
    }
    return $findings.ToArray()
}

function Collect {
    $state = [pscustomobject]@{
        schema = 1; collected = [DateTime]::UtcNow.ToString('o'); is_admin = $false
        computer = [pscustomobject]@{ os = 'Unknown Windows version'; account_type = 'unknown'; entra_joined = $false; domain_joined = $false; name = 'This PC' }
        volumes = @(); events = @(); event_log_oldest = $null; event_log_readable = $false
        collection_failed = $false
    }
    try {
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
        $state.is_admin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch { $state.is_admin = $false }
    try { $state.computer.name = [Environment]::MachineName } catch { <# Keep default. #> }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $state.computer.os = '{0} {1}' -f $os.Caption, $os.BuildNumber
    }
    catch { <# An unavailable OS caption does not prevent a key check. #> }
    try {
        $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $user = Get-LocalUser -SID $currentSid -ErrorAction Stop
        switch ([string](Get-Field $user 'PrincipalSource')) {
            'MicrosoftAccount' { $state.computer.account_type = 'microsoft' }
            'Local' { $state.computer.account_type = 'local' }
            'ActiveDirectory' { $state.computer.account_type = 'domain' }
            'AzureAD' { $state.computer.account_type = 'entra' }
        }
    }
    catch { <# Domain users and some Windows editions are not returned by Get-LocalUser. #> }
    try {
        $registration = @(& dsregcmd.exe /status 2>$null)
        if ($LASTEXITCODE -eq 0) {
            $registrationText = $registration -join "`n"
            $state.computer.entra_joined = $registrationText -match '(?im)^\s*AzureAdJoined\s*:\s*YES\s*$'
            $state.computer.domain_joined = $registrationText -match '(?im)^\s*DomainJoined\s*:\s*YES\s*$'
            if ($state.computer.entra_joined) { $state.computer.account_type = 'entra' }
            elseif ($state.computer.domain_joined) { $state.computer.account_type = 'domain' }
        }
    }
    catch { <# Leave unknown join information at its defaults. #> }
    $volumeGuids = @{}
    $driveTypes = @{}
    try {
        foreach ($disk in @(Get-CimInstance -ClassName Win32_Volume -ErrorAction Stop)) {
            $letter = Normalize-Mount (Get-Field $disk 'DriveLetter')
            if ($letter) {
                $volumeGuids[$letter] = Get-Field $disk 'DeviceID'
                $driveTypes[$letter] = Get-Field $disk 'DriveType'
            }
        }
    }
    catch { <# Try Get-Volume next. #> }
    try {
        foreach ($disk in @(Get-Volume -ErrorAction Stop)) {
            $letter = Normalize-Mount (Get-Field $disk 'DriveLetter')
            if ($letter -and -not $volumeGuids.ContainsKey($letter)) {
                $volumeGuids[$letter] = Get-Field $disk 'UniqueId' (Get-Field $disk 'Path')
            }
        }
    }
    catch { <# Drive-letter events can still be matched without volume GUIDs. #> }
    if ($state.is_admin) {
        try {
            $rawVolumes = @(Get-BitLockerVolume -ErrorAction Stop)
            $volumes = @(
                foreach ($rawVolume in $rawVolumes) {
                    try {
                        $mount = Normalize-Mount $rawVolume.MountPoint
                        if (-not $mount) { continue }
                        $kind = [string]$rawVolume.VolumeType
                        if ($driveTypes.ContainsKey($mount) -and $driveTypes[$mount] -eq 2) { $kind = 'Removable' }
                        $guid = $null
                        if ($volumeGuids.ContainsKey($mount)) { $guid = $volumeGuids[$mount] }
                        $protectors = @(
                            foreach ($protector in @(Get-Field $rawVolume 'KeyProtector' @())) {
                                if ($null -eq $protector) { continue }
                                [pscustomobject]@{
                                    type = [string](Get-Field $protector 'KeyProtectorType' 'Other')
                                    id = [string](Get-Field $protector 'KeyProtectorId' '')
                                    password = [string](Get-Field $protector 'RecoveryPassword' '')
                                }
                            }
                        )
                        [pscustomobject]@{
                            mount = $mount; volume_guid = $guid; type = $kind
                            status = [string]$rawVolume.VolumeStatus; protection = [string]$rawVolume.ProtectionStatus
                            percent = Get-Field $rawVolume 'EncryptionPercentage'
                            locked = ([string]$rawVolume.LockStatus -eq 'Locked')
                            auto_unlock = (Get-Field $rawVolume 'AutoUnlockEnabled' $false) -eq $true
                            protectors = $protectors
                        }
                    }
                    catch { $state.collection_failed = $true }
                }
            )
            $state.volumes = $volumes
        }
        catch { $state.collection_failed = $true }
    }
    else {
        $shell = $null
        try {
            $shell = New-Object -ComObject Shell.Application -ErrorAction Stop
            $state.volumes = @(
                foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
                    if ($drive.DriveType -ne [System.IO.DriveType]::Fixed) { continue }
                    try {
                        $mount = Normalize-Mount $drive.Name
                        $folder = $shell.Namespace($drive.Name)
                        if ($null -eq $folder) { throw 'Drive unavailable' }
                        $value = $folder.Self.ExtendedProperty('System.Volume.BitLockerProtection')
                        $status = 'Unknown'; $protection = 'Unknown'; $locked = $null; $percent = $null
                        switch ($value) {
                            1 { $status = 'FullyEncrypted'; $protection = 'On'; $locked = $false }
                            2 { $status = 'FullyDecrypted'; $protection = 'Off'; $locked = $false; $percent = 0 }
                            3 { $status = 'EncryptionInProgress'; $protection = 'On'; $locked = $false }
                            4 { $status = 'DecryptionInProgress'; $protection = 'Off'; $locked = $false }
                            5 { $status = 'FullyEncrypted'; $protection = 'Off'; $locked = $false }
                            6 { $status = 'FullyEncrypted'; $protection = 'On'; $locked = $true }
                        }
                        $kind = 'FixedData'
                        if ($mount -eq (Normalize-Mount $env:SystemDrive)) { $kind = 'OperatingSystem' }
                        $guid = $null
                        if ($volumeGuids.ContainsKey($mount)) { $guid = $volumeGuids[$mount] }
                        [pscustomobject]@{
                            mount = $mount; volume_guid = $guid; type = $kind; status = $status
                            protection = $protection; percent = $percent; locked = $locked
                            auto_unlock = $null; protectors = @()
                        }
                    }
                    catch { $state.collection_failed = $true }
                }
            )
        }
        catch { $state.collection_failed = $true }
        finally {
            if ($null -ne $shell) {
                try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) } catch { <# Best effort. #> }
            }
        }
    }
    $logName = 'Microsoft-Windows-BitLocker/BitLocker Management'
    $provider = 'Microsoft-Windows-BitLocker-API'
    try {
        $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
        if (-not $log.IsEnabled) { throw 'History is disabled' }
        $oldest = $null
        try { $oldest = Get-WinEvent -FilterHashtable @{ LogName = $logName } -Oldest -MaxEvents 1 -ErrorAction Stop }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
        if ($null -ne $oldest) { $state.event_log_oldest = $oldest.TimeCreated.ToUniversalTime().ToString('o') }
        $records = @()
        try {
            $records = @(Get-WinEvent -FilterHashtable @{
                LogName = $logName; ProviderName = $provider
                Id = @(828, 897, 830, 829, 898, 831, 845, 846, 847, 513, 784, 515, 783, 514, 785, 869, 4146, 4096)
            } -ErrorAction Stop)
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
        $state.event_log_readable = $true
        $state.events = @(
            foreach ($record in $records) {
                try {
                    [xml]$xml = $record.ToXml()
                    $fields = @{}
                    foreach ($data in $xml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")) {
                        $fields[$data.GetAttribute('Name')] = $data.InnerText
                    }
                    $eventVolume = $null; $protectorId = $null
                    if ($fields.ContainsKey('VolumeMountPoint')) { $eventVolume = $fields['VolumeMountPoint'] }
                    if ([string]::IsNullOrWhiteSpace([string]$eventVolume) -and $fields.ContainsKey('VolumeGUID')) { $eventVolume = $fields['VolumeGUID'] }
                    if ($fields.ContainsKey('ProtectorGUID')) { $protectorId = $fields['ProtectorGUID'] }
                    [pscustomobject]@{
                        id = [int]$record.Id; time = $record.TimeCreated.ToUniversalTime().ToString('o')
                        volume = $eventVolume; protector = $protectorId
                    }
                }
                catch { $state.event_log_readable = $false }
            }
        )
    }
    catch { $state.event_log_readable = $false }
    return $state
}

function Get-PublicVolumes {
    param($State, [switch]$ForSnapshot)
    foreach ($volume in $State.volumes) {
        $public = [ordered]@{
            mount = $volume.mount; type = $volume.type; status = $volume.status
            protection = $volume.protection; percent = $volume.percent
            protectors = @(
                if ($State.is_admin) {
                    foreach ($protector in $volume.protectors) {
                        [pscustomobject]@{ type = $protector.type; id = $protector.id }
                    }
                }
            )
        }
        if ($ForSnapshot) {
            $public['volume_guid'] = $volume.volume_guid
            $public['locked'] = $volume.locked
            $public['auto_unlock'] = $volume.auto_unlock
        }
        [pscustomobject]$public
    }
}

function Protect-OutputText {
    param([string]$Text, $State)
    # Scrub even a secret embedded in an untrusted path, message, ID or OS name.
    foreach ($volume in $State.volumes) {
        foreach ($protector in $volume.protectors) {
            $password = [string]$protector.password
            if ($password) {
                $Text = $Text.Replace($password, '[redacted]')
                $encoded = ConvertTo-Json -InputObject $password -Compress
                $encoded = $encoded.Substring(1, $encoded.Length - 2)
                $Text = $Text.Replace($encoded, '[redacted]')
            }
        }
    }
    return [regex]::Replace($Text, '(?<!\d)(?:\d{6}-){7}\d{6}(?!\d)', '[redacted]')
}

function Save-KeyFile {
    param($State, [string]$Path)
    if (-not $State.is_admin) { throw 'Saving recovery keys needs an administrator check. Run PowerShell as administrator.' }
    if ([System.IO.File]::Exists($Path) -or [System.IO.Directory]::Exists($Path)) {
        throw 'The key file already exists. Choose a new file; existing files are never overwritten.'
    }
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('BitLocker recovery key copy')
    $lines.Add(('Date: {0}' -f [DateTime]::UtcNow.ToString('o')))
    $lines.Add('How to use this: on the blue BitLocker recovery screen, match its Key ID to the full Key ID below, then enter that drive''s 48-digit recovery password.')
    $lines.Add('Keep this file private, somewhere you can reach without this PC. Anyone with a recovery password can unlock that drive.')
    $count = 0
    $copiedMounts = @()
    foreach ($volume in $State.volumes) {
        if ($volume.locked -eq $true) {
            throw 'A drive is locked, so a complete key copy cannot be made. Unlock all drives and try again.'
        }
        foreach ($protector in $volume.protectors) {
            if ($protector.type -ne 'RecoveryPassword') { continue }
            if ([string]::IsNullOrWhiteSpace($protector.password)) {
                throw 'A recovery password could not be read. No key file was written. Unlock all drives and run as administrator, then try again.'
            }
            $lines.Add('')
            $lines.Add(('Drive letter: {0}' -f $volume.mount))
            $lines.Add(('Drive type: {0}' -f $volume.type))
            $lines.Add(('Key ID (full): {0}' -f $protector.id))
            $lines.Add(('Recovery password: {0}' -f $protector.password))
            $count++
            $copiedMounts += $volume.mount
        }
    }
    # CreateNew is the authoritative no-overwrite check, including races.
    $stream = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $bytes = $encoding.GetBytes(($lines -join "`r`n") + "`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
    }
    catch { throw 'The key file could not be saved. Choose a new writable file. If a partial file was created, remove it securely before retrying.' }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
    New-Finding 'KEYS_SAVED_TO_FILE' 'info' $null ("Saved {0} recovery keys to {1}. Keep this file private and reachable without this PC." -f $count, $Path)
    $destination = Normalize-Mount ([System.IO.Path]::GetPathRoot($Path))
    foreach ($mount in @($copiedMounts | Select-Object -Unique)) {
        if ((Normalize-Mount $mount) -eq $destination) {
            New-Finding 'KEY_COPY_ON_SAME_DRIVE' 'warning' $mount 'The key file is on a drive whose key it contains. Copy it to a safe place you can reach if this drive is locked.'
        }
    }
}

function Render-Text {
    param($Report)
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('BitLocker Key Check 0.1.0')
    $adminText = 'no'
    if ($Report.is_admin) { $adminText = 'yes' }
    $lines.Add(('PC: {0} | Windows: {1} | Account: {2} | Administrator: {3}' -f $Report.computer.name, $Report.computer.os, $Report.computer.account_type, $adminText))
    foreach ($volume in $Report.volumes) {
        $label = 'data drive'
        if ($volume.type -eq 'OperatingSystem') { $label = 'Windows drive' }
        elseif ($volume.type -eq 'Removable') { $label = 'removable drive' }
        $status = switch ($volume.status) {
            'FullyEncrypted' { 'encrypted' }
            'FullyDecrypted' { 'not encrypted' }
            'EncryptionInProgress' { 'encryption in progress' }
            'DecryptionInProgress' { 'decryption in progress' }
            'EncryptionPaused' { 'encryption paused' }
            'DecryptionPaused' { 'decryption paused' }
            default { 'encryption state unknown' }
        }
        $lines.Add('')
        $lines.Add(('{0} {1} - {2}, protection {3}' -f $volume.mount, $label, $status, $volume.protection.ToLowerInvariant()))
        foreach ($protector in $volume.protectors) {
            $lines.Add(('  {0}: Key ID {1}' -f $protector.type, (Get-ShortKeyId $protector.id)))
        }
    }
    $lines.Add('')
    foreach ($finding in $Report.findings) {
        $drive = ''
        if ($null -ne $finding.volume) { $drive = ' ' + $finding.volume }
        $lines.Add(('[{0}] {1}{2}: {3}' -f $finding.severity.ToUpperInvariant(), $finding.code, $drive, $finding.message))
    }
    $verdictText = switch ($Report.verdict) {
        'covered' { 'YOU ARE COVERED' }
        'check' { 'CHECK THESE' }
        'action' { 'ACTION NEEDED' }
    }
    $lines.Add('')
    $lines.Add($verdictText)
    $next = 'Keep your saved keys somewhere you can reach without this PC.'
    if ($Report.findings.Count -gt 0) { $next = $Report.findings[0].message }
    $lines.Add('What to do now:')
    $lines.Add(('1. {0}' -f $next))
    $lines.Add('2. Match each recovery Key ID with a saved copy you can open without this PC.')
    $lines.Add('3. Keep that copy safe, then run this check again after any changes.')
    return $lines -join "`r`n"
}

function Main {
    param([object[]]$Arguments)
    $jsonMode = $false
    $snapshotPath = $null; $exportPath = $null; $savePath = $null
    $seen = @{}
    $state = $null
    $failureMessage = 'The check could not run. Use -Json, -Snapshot FILE, -ExportSnapshot FILE or -SaveKeysTo FILE. File options need a path, and each option may be used only once.'
    try {
        for ($i = 0; $i -lt $Arguments.Count; $i++) {
            $arg = [string]$Arguments[$i]
            if ($seen.ContainsKey($arg)) { throw 'Each option may be used only once.' }
            $seen[$arg] = $true
            switch ($arg) {
                '-Json' { $jsonMode = $true }
                { $_ -in @('-Snapshot', '-ExportSnapshot', '-SaveKeysTo') } {
                    if ($i + 1 -ge $Arguments.Count) { throw 'A file option needs a path.' }
                    $i++
                    $value = [string]$Arguments[$i]
                    if ([string]::IsNullOrWhiteSpace($value) -or $value.StartsWith('-')) { throw 'A file option needs a path.' }
                    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($value)
                    switch ($arg) {
                        '-Snapshot' { $snapshotPath = $fullPath }
                        '-ExportSnapshot' { $exportPath = $fullPath }
                        '-SaveKeysTo' { $savePath = $fullPath }
                    }
                }
                default { throw 'Unknown option. Use -Json, -Snapshot FILE, -ExportSnapshot FILE or -SaveKeysTo FILE.' }
            }
        }
        # Check every destination before collection or any write, including exports.
        foreach ($destination in @($savePath, $exportPath)) {
            if ($destination -and ([System.IO.File]::Exists($destination) -or [System.IO.Directory]::Exists($destination))) {
                $failureMessage = 'An output file already exists. Choose a new file; existing files are never overwritten. Nothing was written.'
                throw 'An output file already exists. Choose a new file; existing files are never overwritten.'
            }
        }
        if ($savePath -and $exportPath -and $savePath -eq $exportPath) {
            $failureMessage = 'Choose different new files for the recovery keys and the snapshot. Nothing was written.'
            throw 'Duplicate destinations'
        }
        if ($snapshotPath) {
            $failureMessage = 'The snapshot could not be read. Choose a readable JSON snapshot with schema 1. Nothing was written.'
            $state = Read-Snapshot $snapshotPath
        }
        else {
            $failureMessage = 'Windows could not read all drives for this check. Run PowerShell as administrator and try again. No complete verdict is available.'
            $collected = Collect
            if ($collected.collection_failed -or $collected.volumes.Count -eq 0) {
                throw 'Windows could not read all drives for this check. Run PowerShell as administrator and try again. No complete verdict is available.'
            }
            $state = ConvertTo-CheckState $collected
        }
        if ($savePath -and -not $state.is_admin) {
            $failureMessage = 'Saving keys requires running PowerShell as administrator. Nothing was written.'
            throw 'Administrator needed'
        }
        $failureMessage = 'The drive information could not be checked. Try collecting a new snapshot, or run this tool as administrator.'
        $findings = @(Analyze $state)
        if ($savePath) {
            $failureMessage = 'The recovery keys could not be saved. Unlock all drives, run as administrator, and choose a new writable file. Check for a partial plaintext file before retrying.'
            $findings += @(Save-KeyFile $state $savePath)
        }
        if ($exportPath) {
            $failureMessage = 'The snapshot could not be saved. Choose a new writable file. A requested key copy may already have been saved; check its destination.'
            $publicSnapshot = [ordered]@{
                schema = 1; collected = $state.collected; is_admin = $state.is_admin; computer = $state.computer
                volumes = @(Get-PublicVolumes $state -ForSnapshot); events = @($state.events)
                event_log_oldest = $state.event_log_oldest; event_log_readable = $state.event_log_readable
            }
            $body = Protect-OutputText (ConvertTo-Json -InputObject $publicSnapshot -Depth 8) $state
            $stream = $null
            try {
                $stream = [System.IO.File]::Open($exportPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                $encoding = New-Object System.Text.UTF8Encoding($false)
                $bytes = $encoding.GetBytes($body + "`n")
                $stream.Write($bytes, 0, $bytes.Length)
            }
            finally { if ($null -ne $stream) { $stream.Dispose() } }
        }
        $rank = @{ error = 0; warning = 1; info = 2 }
        $failureMessage = 'The report could not be written. Check the output destination. Requested key or snapshot files may already have been saved.'
        $findings = @($findings | Sort-Object -Property @{ Expression = { $rank[$_.severity] } })
        $verdict = 'covered'; $exitCode = 0
        if (@($findings | Where-Object { $_.severity -eq 'error' }).Count -gt 0) { $verdict = 'action'; $exitCode = 2 }
        elseif (@($findings | Where-Object { $_.severity -eq 'warning' }).Count -gt 0) { $verdict = 'check'; $exitCode = 1 }
        $report = [pscustomobject][ordered]@{
            tool = 'bitlocker-key-check'; version = '0.1.0'; computer = $state.computer
            is_admin = $state.is_admin; volumes = @(Get-PublicVolumes $state)
            findings = @($findings); verdict = $verdict
        }
        if ($jsonMode) { $output = ConvertTo-Json -InputObject $report -Depth 8 }
        else { $output = Render-Text $report }
        $output = Protect-OutputText $output $state
        # Emitted by the caller as a plain string so `> file` works inside a session too.
        [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        $script:ReportOutput = $output
        return $exitCode
    }
    catch {
        # Never display exception text: providers and malformed JSON can echo secrets.
        [Console]::Error.WriteLine($failureMessage)
        return 3
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $script:ReportOutput = $null
    $code = Main -Arguments @($args)
    if ($null -ne $script:ReportOutput) { Write-Output $script:ReportOutput }
    exit $code
}
