# Plain PowerShell tests; no modules, live BitLocker calls or administrator needed.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $root 'BitLockerKeyCheck.ps1'
. $scriptPath
$script:passed = 0
$script:failed = 0
$script:keyA = '{3F2A9C41-7B6E-4D2A-9E11-0C5B8A7D6E21}'
$script:keyB = '{8C1D2E3F-4A5B-4C6D-8E7F-901A2B3C4D5E}'
$script:password = '123456-234567-345678-456789-567890-678901-789012-890123'

function Assert-True {
    param([bool]$Condition, [string]$Message = 'Assertion failed')
    if (-not $Condition) { throw $Message }
}

function Invoke-Test {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:passed++
        [Console]::WriteLine(('pass {0}' -f $Name))
    }
    catch {
        $script:failed++
        [Console]::WriteLine(('FAIL {0}: {1}' -f $Name, $_.Exception.Message))
    }
}

function New-TestState {
    [pscustomobject]@{
        schema = 1; collected = '2026-12-01T00:00:00Z'; is_admin = $true
        computer = [pscustomobject]@{ os = 'Windows test'; account_type = 'microsoft'; entra_joined = $false; domain_joined = $false }
        volumes = @([pscustomobject]@{
            mount = 'C:'; volume_guid = '{D4A60831-30F9-4955-B36A-D159470941C6}'
            type = 'OperatingSystem'; status = 'FullyEncrypted'; protection = 'On'; percent = 100
            locked = $false; auto_unlock = $false
            protectors = @([pscustomobject]@{ type = 'RecoveryPassword'; id = $script:keyA; password = $script:password })
        })
        events = @(); event_log_oldest = '2026-09-01T00:00:00Z'; event_log_readable = $true
    }
}

function New-TestEvent {
    param([int]$Id, $Protector = $script:keyA, $Volume = 'C:', [string]$Time = '2026-10-01T00:00:00Z')
    [pscustomobject]@{ id = $Id; protector = $Protector; volume = $Volume; time = $Time }
}

function Assert-Finding {
    param([object[]]$Findings, [string]$Code, $Volume = $null, [int]$Count = 1)
    $matching = @($Findings | Where-Object { $_.code -eq $Code -and ($null -eq $Volume -or $_.volume -eq $Volume) })
    Assert-True ($matching.Count -eq $Count) ("Expected {0} {1} findings, got {2}" -f $Count, $Code, $matching.Count)
}

function Invoke-Checker {
    param([string[]]$Options)
    $engine = Join-Path $PSHOME 'powershell.exe'
    if ($PSVersionTable.PSVersion.Major -ge 6) { $engine = Join-Path $PSHOME 'pwsh.exe' }
    $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath) + $Options
    # Windows command-line quoting, including quotes and trailing backslashes.
    $quoted = @(
        foreach ($argument in $arguments) {
            '"' + ([regex]::Replace([regex]::Replace($argument, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1')) + '"'
        }
    )
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = $engine
    $start.Arguments = $quoted -join ' '
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $start.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $start
    try {
        [void]$process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) { $process.Kill(); throw 'Checker timed out' }
        [pscustomobject]@{ code = $process.ExitCode; stdout = $stdout.GetAwaiter().GetResult(); stderr = $stderr.GetAwaiter().GetResult() }
    }
    finally { $process.Dispose() }
}

Invoke-Test 'all success IDs and backup destinations' {
    foreach ($id in @(828, 897, 830, 845, 513, 784, 515, 783)) {
        $state = New-TestState
        $state.events = @(New-TestEvent $id)
        $findings = @(Analyze $state)
        Assert-Finding $findings 'KEY_SAVED'
        Assert-True (@($findings | Where-Object { $_.severity -ne 'info' }).Count -eq 0)
        $where = 'Microsoft account'
        if ($id -eq 845) { $where = 'work or school' }
        elseif ($id -in @(513, 784, 515, 783)) { $where = 'Active Directory' }
        Assert-True ($findings[0].message.Contains($where))
    }
}

Invoke-Test 'all failure IDs, including volume-only failures' {
    foreach ($id in @(829, 898, 831, 846, 847, 514, 785)) {
        $state = New-TestState
        $state.events = @(New-TestEvent $id $null)
        $findings = @(Analyze $state)
        Assert-Finding $findings 'KEY_SAVE_FAILED'
        Assert-True ($findings[0].severity -eq 'error')
    }
}

Invoke-Test 'any success wins; newest success and its destination are reported' {
    $state = New-TestState
    $state.events = @(
        (New-TestEvent 898 $null 'C:' '2026-12-01T00:00:00Z'),
        (New-TestEvent 897 $script:keyA 'C:' '2026-10-01T00:00:00Z'),
        (New-TestEvent 845 $script:keyA 'C:' '2026-11-01T00:00:00Z')
    )
    $findings = @(Analyze $state)
    Assert-Finding $findings 'KEY_SAVED'
    Assert-Finding $findings 'KEY_SAVE_FAILED' -Count 0
    Assert-True ($findings[0].message.Contains('2026-11-01'))
    Assert-True ($findings[0].message.Contains('work or school'))
}

Invoke-Test 'case, braces, drive colon and volume device-path matching' {
    foreach ($eventVolume in @('c', 'c:', '\\?\Volume{d4a60831-30f9-4955-b36a-d159470941c6}\', 'd4a60831-30f9-4955-b36a-d159470941c6')) {
        $state = New-TestState
        $state.events = @(New-TestEvent 513 $script:keyA.Trim('{}').ToLowerInvariant() $eventVolume)
        Assert-Finding @(Analyze $state) 'KEY_SAVED' 'C:'
    }
}

Invoke-Test 'wrong drive, wrong protector and unscoped events do not confirm a key' {
    $state = New-TestState
    $state.events = @((New-TestEvent 897 $script:keyB), (New-TestEvent 897 $script:keyA 'D:'), (New-TestEvent 830 $null $null))
    $findings = @(Analyze $state)
    Assert-Finding $findings 'KEY_SAVED' -Count 0
    Assert-Finding $findings 'KEY_NOT_CONFIRMED'
    Assert-Finding $findings 'LOG_STARTS_LATE'
}

Invoke-Test 'a protector-only event matches its exact key' {
    $state = New-TestState
    $state.events = @(New-TestEvent 897 $script:keyA $null)
    Assert-Finding @(Analyze $state) 'KEY_SAVED'
}

Invoke-Test 'local and joined accounts get the appropriate instructions' {
    $state = New-TestState
    $state.computer.account_type = 'local'
    $findings = @(Analyze $state)
    $message = @($findings | Where-Object { $_.code -eq 'KEY_NOT_CONFIRMED' })[0].message
    Assert-True ($message.Contains('3F2A9C41') -and $message.Contains('could not have saved') -and $message.Contains('-SaveKeysTo'))
    $state.computer.entra_joined = $true
    $message = @((Analyze $state) | Where-Object { $_.code -eq 'KEY_NOT_CONFIRMED' })[0].message
    Assert-True ($message.Contains('work or school'))
}

Invoke-Test 'non-admin never makes key or activation claims even with snapshot protectors' {
    $state = New-TestState
    $state.is_admin = $false
    $state.volumes[0].protection = 'Off'
    $state.events = @(New-TestEvent 897)
    $findings = @(Analyze $state)
    Assert-Finding $findings 'NOT_ADMIN'
    Assert-Finding $findings 'SUSPENDED'
    foreach ($code in @('NO_RECOVERY_KEY', 'KEY_NOT_CONFIRMED', 'KEY_SAVED', 'DATA_DRIVE_DEPENDS_ON_OS', 'WAITING_FOR_ACTIVATION')) {
        Assert-Finding $findings $code -Count 0
    }
}

Invoke-Test 'waiting, suspended without recovery key, and fully decrypted are distinct' {
    $state = New-TestState
    $state.volumes[0].protection = 'Off'
    $state.volumes[0].protectors = @()
    $findings = @(Analyze $state)
    Assert-Finding $findings 'WAITING_FOR_ACTIVATION'
    Assert-Finding $findings 'NO_RECOVERY_KEY' -Count 0
    $state.volumes[0].protectors = @([pscustomobject]@{ type = 'Tpm'; id = $script:keyB })
    $findings = @(Analyze $state)
    Assert-Finding $findings 'SUSPENDED'
    Assert-Finding $findings 'NO_RECOVERY_KEY'
    Assert-True (@($findings | Where-Object { $_.code -eq 'NO_RECOVERY_KEY' })[0].message.Contains('manage-bde -protectors -add C: -RecoveryPassword'))
    $state.volumes[0].status = 'FullyDecrypted'
    $findings = @(Analyze $state)
    Assert-Finding $findings 'NOT_ENCRYPTED'
    Assert-Finding $findings 'SUSPENDED' -Count 0
}

Invoke-Test 'progress and paused states include percent' {
    foreach ($status in @('EncryptionInProgress', 'DecryptionInProgress', 'EncryptionPaused', 'DecryptionPaused')) {
        $state = New-TestState
        $state.volumes[0].status = $status
        $state.volumes[0].percent = 45
        $findings = @(Analyze $state)
        Assert-Finding $findings 'ENCRYPTING'
        Assert-True (@($findings | Where-Object { $_.code -eq 'ENCRYPTING' })[0].message.Contains('45'))
    }
}

Invoke-Test '869 applies to Windows and compares dates by actual time' {
    $state = New-TestState
    $state.events = @((New-TestEvent 869 $null $null '2026-10-01T12:00:00+02:00'), (New-TestEvent 897 $script:keyA 'C:' '2026-10-01T10:30:00Z'))
    Assert-Finding @(Analyze $state) 'WINDOWS_SAYS_NOT_BACKED_UP' -Count 0
    $state.events[0].time = '2026-10-01T13:00:00+02:00'
    Assert-Finding @(Analyze $state) 'WINDOWS_SAYS_NOT_BACKED_UP'
}

Invoke-Test 'unreadable history cannot confirm keys from supplied events' {
    $state = New-TestState
    $state.event_log_readable = $false
    $state.event_log_oldest = $null
    $state.events = @(New-TestEvent 897)
    $findings = @(Analyze $state)
    Assert-Finding $findings 'EVENT_LOG_UNREADABLE'
    Assert-Finding $findings 'KEY_NOT_CONFIRMED'
    Assert-Finding $findings 'KEY_SAVED' -Count 0
    Assert-Finding $findings 'LOG_STARTS_LATE' -Count 0
}

Invoke-Test 'locked drives cannot be checked for missing keys' {
    $state = New-TestState
    $state.volumes[0].locked = $true
    $state.volumes[0].protectors = @()
    Assert-Finding @(Analyze $state) 'LOCKED'
    Assert-Finding @(Analyze $state) 'NO_RECOVERY_KEY' -Count 0
}

Invoke-Test 'every auto-unlock data key needs its own confirmation' {
    $state = New-TestState
    $state.volumes[0].mount = 'D:'
    $state.volumes[0].type = 'FixedData'
    $state.volumes[0].auto_unlock = $true
    $state.volumes[0].protectors += [pscustomobject]@{ type = 'RecoveryPassword'; id = $script:keyB }
    $state.events = @((New-TestEvent 897 $script:keyA 'D:'), (New-TestEvent 4146 $null 'D:'))
    $findings = @(Analyze $state)
    Assert-Finding $findings 'AUTO_ENCRYPTED' 'D:'
    Assert-Finding $findings 'DATA_DRIVE_DEPENDS_ON_OS' 'D:'
    $state.events += New-TestEvent 897 $script:keyB 'D:'
    Assert-Finding @(Analyze $state) 'DATA_DRIVE_DEPENDS_ON_OS' -Count 0
}

Invoke-Test 'sparse in-memory states are StrictMode safe and Analyze does not mutate input' {
    $state = @{ is_admin = $true; volumes = @(@{ mount = 'C:'; protection = 'On' }); event_log_readable = $true }
    $before = ConvertTo-Json -InputObject $state -Depth 8
    Assert-Finding @(Analyze $state) 'NO_RECOVERY_KEY'
    Assert-True ($before -eq (ConvertTo-Json -InputObject $state -Depth 8))
}

Invoke-Test 'Analyze redacts secrets embedded in snapshot metadata' {
    $state = New-TestState
    $state.volumes[0].mount = $script:password
    $state.event_log_oldest = $script:password
    $findings = @(Analyze $state)
    Assert-True (-not (ConvertTo-Json -InputObject $findings -Depth 8).Contains($script:password))
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('bitlocker-tests-' + [Guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($temp)
try {
    $covered = Join-Path $PSScriptRoot 'snapshots\covered.json'
    $unconfirmed = Join-Path $PSScriptRoot 'snapshots\unconfirmed.json'
    Invoke-Test 'end-to-end covered JSON has stable arrays and no password' {
        $run = Invoke-Checker @('-Snapshot', $covered, '-Json')
        Assert-True ($run.code -eq 0) ('Expected exit 0, got ' + $run.code)
        Assert-True ($run.stderr -eq '')
        Assert-True (-not $run.stdout.StartsWith([string][char]0xFEFF, [StringComparison]::Ordinal))
        $report = $run.stdout | ConvertFrom-Json
        Assert-True ($report.tool -eq 'bitlocker-key-check' -and $report.verdict -eq 'covered')
        Assert-True ($report.volumes -is [array] -and $report.findings -is [array] -and $report.volumes[0].protectors -is [array])
        Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
        Assert-True ($null -eq $report.volumes[0].protectors[0].PSObject.Properties['password'])
    }
    Invoke-Test 'end-to-end warning text gives verdict and three next steps' {
        $run = Invoke-Checker @('-Snapshot', $unconfirmed)
        Assert-True ($run.code -eq 1)
        Assert-True ($run.stdout.Contains('CHECK THESE') -and $run.stdout.Contains('1. ') -and $run.stdout.Contains('2. ') -and $run.stdout.Contains('3. '))
        Assert-True ($run.stdout -match '(?m)^What to do now:\r?\n1\. [^\r\n]+\r?\n2\. [^\r\n]+\r?\n3\. [^\r\n]+\r?$') 'Heading and each numbered step must be on separate lines'
        Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
    }
    Invoke-Test 'end-to-end error verdict, no module calls from snapshots' {
        $state = New-TestState
        $state.volumes[0].protectors = @()
        $snapshot = Join-Path $temp 'no-key.json'
        [System.IO.File]::WriteAllText($snapshot, (ConvertTo-Json -InputObject $state -Depth 8))
        $run = Invoke-Checker @('-Snapshot', $snapshot, '-Json')
        Assert-True ($run.code -eq 2)
        Assert-True (($run.stdout | ConvertFrom-Json).verdict -eq 'action')
    }
    Invoke-Test 'export strips password and can be read back' {
        $export = Join-Path $temp 'export.json'
        $run = Invoke-Checker @('-Snapshot', $covered, '-ExportSnapshot', $export, '-Json')
        Assert-True ($run.code -eq 0)
        $body = [System.IO.File]::ReadAllText($export)
        Assert-True (-not $body.Contains($script:password) -and -not $body.Contains('"password"'))
        Assert-True (-not $body.StartsWith([string][char]0xFEFF, [StringComparison]::Ordinal))
        Assert-True ((Invoke-Checker @('-Snapshot', $export, '-Json')).code -eq 0)
    }
    Invoke-Test 'save includes full key, date, drive type and use note; warns on same drive' {
        $path = Join-Path $temp 'keys.txt'
        $state = New-TestState
        $state.volumes[0].mount = Normalize-Mount ([System.IO.Path]::GetPathRoot($path))
        $state.events = @(New-TestEvent 897 $script:keyA $state.volumes[0].mount)
        $snapshot = Join-Path $temp 'same-drive.json'
        [System.IO.File]::WriteAllText($snapshot, (ConvertTo-Json -InputObject $state -Depth 8))
        $run = Invoke-Checker @('-Snapshot', $snapshot, '-SaveKeysTo', $path, '-Json')
        Assert-True ($run.code -eq 1)
        $report = $run.stdout | ConvertFrom-Json
        Assert-Finding @($report.findings) 'KEYS_SAVED_TO_FILE'
        Assert-Finding @($report.findings) 'KEY_COPY_ON_SAME_DRIVE'
        $body = [System.IO.File]::ReadAllText($path)
        foreach ($expected in @($script:keyA, $script:password, 'OperatingSystem', 'Date:', 'How to use this:')) {
            Assert-True ($body.Contains($expected)) 'Key file is missing required contents'
        }
        Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
    }
    Invoke-Test 'existing key file blocks export and preserves all contents' {
        $path = Join-Path $temp 'existing.txt'
        $export = Join-Path $temp 'should-not-exist.json'
        [System.IO.File]::WriteAllText($path, 'keep this')
        $run = Invoke-Checker @('-Snapshot', $covered, '-SaveKeysTo', $path, '-ExportSnapshot', $export)
        Assert-True ($run.code -eq 3)
        Assert-True ([System.IO.File]::ReadAllText($path) -eq 'keep this')
        Assert-True (-not [System.IO.File]::Exists($export))
    }
    Invoke-Test 'non-admin saving writes neither keys nor export' {
        $state = New-TestState
        $state.is_admin = $false
        $snapshot = Join-Path $temp 'limited.json'
        [System.IO.File]::WriteAllText($snapshot, (ConvertTo-Json -InputObject $state -Depth 8))
        $path = Join-Path $temp 'no-admin-keys.txt'
        $export = Join-Path $temp 'no-admin-export.json'
        $run = Invoke-Checker @('-Snapshot', $snapshot, '-SaveKeysTo', $path, '-ExportSnapshot', $export, '-Json')
        Assert-True ($run.code -eq 3 -and -not [System.IO.File]::Exists($path) -and -not [System.IO.File]::Exists($export))
        Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
    }
    Invoke-Test 'unreadable recovery password prevents a partial set of keys' {
        $state = New-TestState
        $state.volumes[0].protectors += [pscustomobject]@{ type = 'RecoveryPassword'; id = $script:keyB }
        $snapshot = Join-Path $temp 'unreadable-key.json'
        $path = Join-Path $temp 'no-partial-keys.txt'
        [System.IO.File]::WriteAllText($snapshot, (ConvertTo-Json -InputObject $state -Depth 8))
        $run = Invoke-Checker @('-Snapshot', $snapshot, '-SaveKeysTo', $path)
        Assert-True ($run.code -eq 3 -and -not [System.IO.File]::Exists($path))
        Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
    }
    Invoke-Test 'untrusted metadata and paths cannot leak passwords' {
        $state = New-TestState
        $state.computer.os = 'Windows ' + $script:password
        $state.events = @(New-TestEvent 897)
        $snapshot = Join-Path $temp 'metadata.json'
        $export = Join-Path $temp 'redacted-export.json'
        [System.IO.File]::WriteAllText($snapshot, (ConvertTo-Json -InputObject $state -Depth 8))
        $path = Join-Path $temp ($script:password + '.txt')
        $run = Invoke-Checker @('-Snapshot', $snapshot, '-SaveKeysTo', $path, '-ExportSnapshot', $export, '-Json')
        Assert-True ($run.code -in @(0, 1))
        Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
        Assert-True (-not [System.IO.File]::ReadAllText($export).Contains($script:password))
        [void]($run.stdout | ConvertFrom-Json)
    }
    Invoke-Test 'bad inputs consistently exit 3 without echoing their contents' {
        $bad = Join-Path $temp 'bad.json'
        [System.IO.File]::WriteAllText($bad, ('{"schema":99,"password":"' + $script:password + '"}'))
        foreach ($options in @(
                @('-Snapshot', $bad),
                @('-Snapshot', (Join-Path $temp 'missing.json')),
                @('-Snapshot'),
                @('-Unknown'),
                @('-Json', '-Json'))) {
            $run = Invoke-Checker $options
            Assert-True ($run.code -eq 3)
            Assert-True (-not ($run.stdout + $run.stderr).Contains($script:password))
        }
        [System.IO.File]::WriteAllText($bad, ('{invalid ' + $script:password))
        Assert-True ((Invoke-Checker @('-Snapshot', $bad)).code -eq 3)
    }
}
finally {
    # Only remove this runner's unique, verified temporary directory.
    $resolved = [System.IO.Path]::GetFullPath($temp)
    $parent = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if ($resolved.StartsWith($parent, [StringComparison]::OrdinalIgnoreCase) -and
            [System.IO.Path]::GetFileName($resolved) -like 'bitlocker-tests-*') {
        [System.IO.Directory]::Delete($resolved, $true)
    }
}
[Console]::WriteLine(('{0} passed, {1} failed' -f $script:passed, $script:failed))
if ($script:failed -gt 0) { exit 1 }
exit 0
