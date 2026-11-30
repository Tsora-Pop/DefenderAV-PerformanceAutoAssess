#Requires -Version 5.1
<#
.SYNOPSIS
    Microsoft Defender AV performance assessor, exclusion advisor, and before/after verifier.

.DESCRIPTION
    1. Records Defender scan activity with New-MpPerformanceRecording while sampling
       Total System CPU/Memory (all programs) and the COMBINED CPU/Memory of every Defender process.
    2. Analyzes the trace with Get-MpPerformanceReport (top processes, paths, files, extensions,
       plus the top processes behind each path/file and the top paths behind each process).
    3. Recommends an exclusion ONLY when:
         a) the combined CPU of ALL Defender processes crossed the impact thresholds, AND
         b) a single target accounts for a meaningful share of total scan time, AND
         c) the exclusion can actually be added (a real path / program / extension).
       High-risk targets (drive roots, user-writable folders, script hosts, risky file types)
       are still shown, but rated CRITICAL with a plain-language reason, left unchecked by
       default, and require a second explicit acceptance.
    4. When one program drives most of the scanning on a target, it also offers a lower-risk
       CONTEXTUAL exclusion (path + specific process + real-time scanning only).
    5. Shows plain-language executive risk blurbs, applies only what is approved, confirms the
       exclusions took effect, then re-measures and answers "Is performance better?" based on
       overall system CPU and memory (before vs. after). Offers rollback when it is not.
    6. Writes an audit log of every assessment, approval, verification and rollback.

    NOTE: Keep this file ASCII-only (or save it as UTF-8 WITH BOM). Windows PowerShell 5.1 reads
    BOM-less files as ANSI, and characters such as em dashes or smart quotes break parsing.

.EXAMPLE
    .\Defender-AutoAssess.ps1
.EXAMPLE
    .\Defender-AutoAssess.ps1 -UseUI
.EXAMPLE
    .\Defender-AutoAssess.ps1 -ConsoleOnly -Seconds 60 -MinAvgCpu 10 -MinPeakCpu 25 -KeepTrace
.EXAMPLE
    .\Defender-AutoAssess.ps1 -ShowLog                      # newest audit log
    .\Defender-AutoAssess.ps1 -ShowLog -LogDate 2026-11-25  # a specific day
    .\Defender-AutoAssess.ps1 -ShowLog -AllLogs             # every log, oldest first
#>
[CmdletBinding()]
param(
    [switch]$UseUI,
    [switch]$ConsoleOnly,

    # Recording / sampling window in seconds (same window is used for the "after" run)
    [ValidateRange(10, 900)][int]$Seconds = 30,

    # Gate 1: is the COMBINED CPU of all Defender processes impactful enough to consider ANY exclusion?
    # Values are percent of TOTAL machine CPU (all cores).
    [double]$MinAvgCpu  = 15.0,
    [double]$MinPeakCpu = 30.0,

    # Every Defender AV / Defender for Endpoint process whose CPU and memory are summed together.
    # Processes that are not running are simply ignored.
    [string[]]$DefenderProcessNames = @(
        'MsMpEng', 'MpDefenderCoreService', 'NisSrv', 'MpCmdRun', 'MpCopyAccelerator',
        'MsSense', 'SenseIR', 'SenseNdr', 'SenseCncProxy', 'SenseSampleUploader', 'SenseTVM', 'SenseCE'
    ),

    # Gate 2: is a single target responsible for enough of the scan work?
    [double]$MinScanSharePct = 20.0,
    [double]$MinDurationMs   = 2000.0,

    # Contextual option: one process must drive at least this % of a target's scan time
    [double]$MinContextSharePct = 60.0,

    # "Is performance better?" thresholds (overall system CPU and memory)
    [double]$MinCpuImprovementPts = 5.0,    # absolute drop in avg system CPU (percentage points)
    [double]$MinCpuImprovementPct = 15.0,   # OR relative drop in avg system CPU (%)
    [double]$MaxMemRegressionPts  = 5.0,    # system memory may not rise more than this (points)

    [string]$LogDirectory = "$env:ProgramData\DefenderAutoAssess",
    [switch]$KeepTrace,

    # Print the audit log to the console and exit (no assessment is run).
    # Newest log by default; -LogDate picks a day, -AllLogs prints every log oldest-first.
    [switch]$ShowLog,
    [string]$LogDate,
    [switch]$AllLogs
)

# ------------------------------------------------------------------------------
# 0. -ShowLog: print the audit log to the console and exit (no elevation needed)
# ------------------------------------------------------------------------------
function Get-AuditLogFiles {
    if (-not (Test-Path $LogDirectory)) { return @() }
    return @(Get-ChildItem -Path $LogDirectory -Filter 'DefenderAssess_*.log' -File -ErrorAction SilentlyContinue |
             Sort-Object Name -Descending)
}

function Show-AuditLogConsole {
    $files = Get-AuditLogFiles
    if ($files.Count -eq 0) {
        Write-Host "No audit logs found in $LogDirectory" -ForegroundColor Yellow
        return
    }

    if ($AllLogs) {
        $selected = @($files | Sort-Object Name)                      # oldest first
    } elseif ($LogDate) {
        $parsed = [datetime]::MinValue
        if (-not [datetime]::TryParse($LogDate, [ref]$parsed)) {
            Write-Host "Could not read -LogDate '$LogDate'. Use a date such as 2026-11-25." -ForegroundColor Red
            return
        }
        $name     = "DefenderAssess_{0}.log" -f $parsed.ToString('yyyyMMdd')
        $selected = @($files | Where-Object { $_.Name -eq $name })
        if ($selected.Count -eq 0) {
            Write-Host "No audit log for $($parsed.ToString('yyyy-MM-dd')). Available:" -ForegroundColor Yellow
            $files | ForEach-Object { Write-Host "  $($_.Name)" -ForegroundColor Gray }
            return
        }
    } else {
        $selected = @($files[0])                                      # newest
    }

    foreach ($f in $selected) {
        Write-Host "`n##### $($f.FullName) #####" -ForegroundColor White
        $lines = Get-Content -Path $f.FullName -Encoding UTF8
        foreach ($line in $lines) {
            $color = 'Gray'
            if     ($line -match '^[=\-]{20,}$')                          { $color = 'DarkGray' }
            elseif ($line -match '^\[\d{4}-\d{2}-\d{2} .*ROLLED BACK')    { $color = 'Cyan' }
            elseif ($line -match '^\[\d{4}-\d{2}-\d{2} .*APPLIED')        { $color = 'Yellow' }
            elseif ($line -match '^\[\d{4}-\d{2}-\d{2} ')                 { $color = 'Cyan' }
            elseif ($line -match 'IS PERFORMANCE BETTER.*\bYES\b')        { $color = 'Green' }
            elseif ($line -match 'IS PERFORMANCE BETTER.*\bNO\b')         { $color = 'Red' }
            elseif ($line -match '^(RECOMMENDED|BETTER:)')                { $color = 'Green' }
            elseif ($line -match '^(NOT RECOMMENDED|WORSE:|NO MEANINGFUL)') { $color = 'DarkYellow' }
            elseif ($line -match 'Business Risk:')                        { $color = 'Magenta' }
            Write-Host $line -ForegroundColor $color
        }
    }
}

if ($ShowLog) {
    Show-AuditLogConsole
    exit
}


# ------------------------------------------------------------------------------
# 1. Self-elevate to Administrator (re-passes every parameter the user supplied)
# ------------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    if (-not $PSCommandPath) {
        Write-Error "Save this script to a .ps1 file and run it from there so it can re-launch elevated."
        exit 1
    }
    $inv     = [Globalization.CultureInfo]::InvariantCulture
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        $v = $kv.Value
        if ($v -is [System.Management.Automation.SwitchParameter]) {
            if ($v.IsPresent) { $argList += "-$($kv.Key)" }
        } elseif ($v -is [double]) {
            $argList += "-$($kv.Key)"; $argList += $v.ToString($inv)
        } elseif ($v -is [array]) {
            $argList += "-$($kv.Key)"; $argList += "`"$($v -join ',')`""
        } else {
            $argList += "-$($kv.Key)"; $argList += "`"$v`""
        }
    }
    $hostExe = (Get-Process -Id $PID).Path
    Start-Process -FilePath $hostExe -Verb RunAs -ArgumentList ($argList -join ' ')
    exit
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# ------------------------------------------------------------------------------
# 2. Prerequisites
# ------------------------------------------------------------------------------
$requiredCmds = 'New-MpPerformanceRecording', 'Get-MpPerformanceReport', 'Add-MpPreference', 'Remove-MpPreference', 'Get-MpPreference'
$missingCmds  = @($requiredCmds | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
if ($missingCmds.Count -gt 0) {
    $msg = "Missing Defender cmdlets: $($missingCmds -join ', ').`n`nUpdate the Microsoft Defender platform (4.18.2108.7 or later) and run this in Windows PowerShell 5.1 as Administrator."
    [System.Windows.Forms.MessageBox]::Show($msg, "Defender AV Auto-Assessor", "OK", "Error") | Out-Null
    exit 1
}

# Contextual exclusions need platform 4.18.2205.7+ and engine 1.1.19300.2+
$script:ContextualSupported = $false
try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    $script:ContextualSupported = ([version]$mpStatus.AMProductVersion -ge [version]'4.18.2205.7') -and
                                  ([version]$mpStatus.AMEngineVersion  -ge [version]'1.1.19300.2')
} catch { $script:ContextualSupported = $false }

# ------------------------------------------------------------------------------
# 3. Startup toggle (UI vs. Console)
# ------------------------------------------------------------------------------
if (-not $UseUI -and -not $ConsoleOnly) {
    $choice = [System.Windows.Forms.MessageBox]::Show(
        "Would you like to walk through the Defender AV assessment using the Guided UI?`n`nClick YES for Guided UI, or NO for Console mode.",
        "Defender AV Auto-Assessor",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    $UseUI = ($choice -eq [System.Windows.Forms.DialogResult]::Yes)
}

# Normalize the Defender process list ("a,b" arrives as one string when relaunched with -File)
$DefenderProcessNames = @($DefenderProcessNames |
    ForEach-Object { $_ -split ',' } |
    ForEach-Object { ($_.Trim().Trim('"')) -replace '\.exe$', '' } |
    Where-Object { $_ } | Select-Object -Unique)
# Matches perf-counter / CIM instance names such as "MsMpEng" or "MsSense#1"
$script:DefenderNameRegex = '^(' + (($DefenderProcessNames | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(#\d+)?$'

$ModeStandard   = 'Standard'
$ModeContextual = 'Contextual (lower risk)'

# ------------------------------------------------------------------------------
# 4. Helpers: audit log, property access, durations, device paths
# ------------------------------------------------------------------------------
function Write-AuditLog {
    param([string]$EventTitle, [string]$Body)
    try {
        if (-not (Test-Path $LogDirectory)) { New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null }
        $logFile = Join-Path $LogDirectory ("DefenderAssess_{0}.log" -f (Get-Date -Format "yyyyMMdd"))
        $stamp   = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $entry   = @"
================================================================================
[$stamp] $EventTitle
Machine: $env:COMPUTERNAME | User: $env:USERDOMAIN\$env:USERNAME
--------------------------------------------------------------------------------
$Body
================================================================================

"@
        Add-Content -Path $logFile -Value $entry -Encoding UTF8
        return $logFile
    } catch {
        return $null
    }
}

# Returns the first non-null property value from a list of candidate names.
# (Get-MpPerformanceReport -Raw property names are not formally documented, so be tolerant.)
function Get-PropValue {
    param($Object, [string[]]$Names)
    if ($null -eq $Object) { return $null }
    foreach ($n in $Names) {
        if ($Object -is [System.Collections.IDictionary]) {
            if ($Object.Contains($n) -and $null -ne $Object[$n]) { return ,$Object[$n] }
        } else {
            $p = $Object.PSObject.Properties[$n]
            if ($p -and $null -ne $p.Value) { return ,$p.Value }
        }
    }
    return $null
}

# Get-MpPerformanceReport -Raw reports durations as 100-nanosecond ticks.
function ConvertTo-Milliseconds {
    param($Value)
    if ($null -eq $Value) { return 0.0 }
    if ($Value -is [TimeSpan]) { return [double]$Value.TotalMilliseconds }
    if ($Value -is [string]) {
        $ts = [TimeSpan]::Zero
        if ([TimeSpan]::TryParse($Value, [ref]$ts)) { return [double]$ts.TotalMilliseconds }
        $d = 0.0
        if ([double]::TryParse($Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) {
            return $d / 10000.0
        }
        return 0.0
    }
    $ticks = Get-PropValue $Value @('Ticks')
    if ($null -ne $ticks) { return [double]$ticks / 10000.0 }
    try { return [double]$Value / 10000.0 } catch { return 0.0 }
}

# Map \Device\HarddiskVolumeN\... to C:\... in case the report returns NT device paths
$script:DeviceMap = @{}
try {
    if (-not ('DAA.Native' -as [type])) {
        Add-Type -Namespace DAA -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);
'@
    }
    foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
        $letter = $drv.Name.Substring(0, 2)
        $sb = New-Object System.Text.StringBuilder 1024
        if ([DAA.Native]::QueryDosDevice($letter, $sb, 1024) -gt 0) { $script:DeviceMap[$sb.ToString()] = $letter }
    }
} catch { }

function Resolve-DevicePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
    $Path = $Path.Trim()
    if ($Path.StartsWith('\Device\', [StringComparison]::OrdinalIgnoreCase)) {
        foreach ($k in $script:DeviceMap.Keys) {
            if ($Path.StartsWith($k + '\', [StringComparison]::OrdinalIgnoreCase)) {
                return $script:DeviceMap[$k] + $Path.Substring($k.Length)
            }
        }
    }
    if ($Path.Length -gt 3) { $Path = $Path.TrimEnd('\') }
    return $Path
}

function Format-Delta {
    param([double]$Delta, [string]$Unit)
    $sign = if ($Delta -gt 0) { '+' } else { '' }
    return ("{0}{1:N2}{2}" -f $sign, $Delta, $Unit)
}

# ------------------------------------------------------------------------------
# 5. Risk rating and executive risk blurbs
#    Nothing that CAN be excluded is hidden. Targets on the high-risk lists are still
#    recommended, but flagged CRITICAL with a plain-language reason, left unchecked by
#    default, and require an extra explicit acceptance.
# ------------------------------------------------------------------------------
$script:ScriptHostProcs = @(
    'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe',
    'rundll32.exe', 'regsvr32.exe', 'msbuild.exe', 'installutil.exe', 'certutil.exe', 'bitsadmin.exe', 'wmic.exe',
    'schtasks.exe', 'msiexec.exe'
)
$script:ContentHandlerProcs = @(
    'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msedge.exe', 'chrome.exe', 'firefox.exe',
    'iexplore.exe', 'acrord32.exe', 'acrobat.exe'
)
$script:CoreSystemProcs = @('explorer.exe', 'svchost.exe', 'conhost.exe', 'dllhost.exe', 'taskhostw.exe', 'msmpeng.exe')

$script:RiskyExtensions = @(
    'exe', 'dll', 'sys', 'scr', 'com', 'cpl', 'ocx', 'msi', 'msp', 'ps1', 'psm1', 'psd1', 'bat', 'cmd', 'vbs', 'vbe',
    'js', 'jse', 'wsf', 'wsh', 'hta', 'lnk', 'jar', 'zip', '7z', 'rar', 'iso', 'img', 'vhd', 'vhdx', 'doc', 'docm',
    'xls', 'xlsm', 'ppt', 'pptm', 'rtf', 'pdf', 'htm', 'html', 'one', 'url'
)

$script:RiskyPathRules = @(
    @{ Rx = '^[a-z]:\\?$';
       Why = 'This covers an ENTIRE DRIVE. It effectively turns antivirus off for everything stored on it.' },
    @{ Rx = '^[a-z]:\\windows(\\|$)';
       Why = 'This is the Windows system area. Attackers commonly hide malware among system files because they look legitimate.' },
    @{ Rx = '^[a-z]:\\users\\?$';
       Why = 'This covers EVERY user profile on the computer, including all downloads, email attachments and documents.' },
    @{ Rx = '^[a-z]:\\users\\[^\\]+\\?$';
       Why = "This covers a person's entire profile: their downloads, email attachments, desktop and documents - where most attacks land first." },
    @{ Rx = '\\users\\public(\\|$)';
       Why = 'Any user or program can drop files here without admin rights. It is a common staging spot for malware.' },
    @{ Rx = '^[a-z]:\\program files( \(x86\))?\\?$';
       Why = 'This covers EVERY installed application at once, not just the one causing the slowdown.' },
    @{ Rx = '^[a-z]:\\programdata\\?$';
       Why = 'This covers shared data for every application, an area malware frequently uses to persist.' },
    @{ Rx = '\\appdata\\(local|roaming|locallow)\\?$';
       Why = "This covers all of a user's application data, where malware commonly installs itself without needing admin rights." },
    @{ Rx = '\\appdata\\local\\temp(\\|$)';
       Why = 'Temporary folders are where downloads and email attachments are unpacked and run. This is a top malware landing zone.' },
    @{ Rx = '^[a-z]:\\temp(\\|$)';
       Why = 'Anyone can write to this temporary folder without admin rights. It is a common malware landing zone.' },
    @{ Rx = '\\downloads(\\|$)';
       Why = 'Everything downloaded from the internet lands here. This is one of the most common ways malware arrives.' },
    @{ Rx = '\\desktop(\\|$)';
       Why = 'Users save and open untrusted files here every day, including email attachments.' },
    @{ Rx = '\\\$recycle\.bin';
       Why = 'Malware sometimes hides in the Recycle Bin because people rarely look there.' }
)

# True only for a real, fully qualified program path (C:\...\app.exe or \\server\share\app.exe).
# The report uses placeholders such as "pid:NA" or "pid:1234" when a scan could not be tied to a
# program image - there is nothing to exclude in that case, so those are the ONLY items hidden.
function Test-IsRealProcessPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    return ($Path -match '^[a-zA-Z]:\\.+' -or $Path -match '^\\\\[^\\]+\\.+')
}

# Returns $null for normal risk, or a plain-language (executive-level) reason this exclusion is CRITICAL.
function Get-HighRiskReason {
    param([string]$Type, [string]$Target)
    $t = $Target.Trim().ToLowerInvariant()
    switch ($Type) {
        'Extension' {
            $ext = $t.TrimStart('.')
            if ($script:RiskyExtensions -contains $ext) {
                return "Files ending in .$ext can carry or run malicious code. Attackers routinely deliver malware as this file type."
            }
        }
        'Process' {
            $leaf = [System.IO.Path]::GetFileName($t)
            if ($script:ScriptHostProcs -contains $leaf) {
                return "$leaf can run any script or command it is given. Attackers use it constantly, so excluding it lets them act through it unseen."
            }
            if ($script:ContentHandlerProcs -contains $leaf) {
                return "$leaf opens email, web pages and documents from outside the organization - the most common way malware gets in."
            }
            if ($script:CoreSystemProcs -contains $leaf) {
                return "$leaf is a core Windows program that attackers routinely impersonate or hijack."
            }
            foreach ($rule in $script:RiskyPathRules) {
                if ($t -match $rule.Rx) { return "This program runs from a location where untrusted files can be placed. $($rule.Why)" }
            }
        }
        default {
            foreach ($rule in $script:RiskyPathRules) {
                if ($t -match $rule.Rx) { return $rule.Why }
            }
            if ($Type -eq 'File') {
                $ext = [System.IO.Path]::GetExtension($t).TrimStart('.')
                if ($ext -and ($script:RiskyExtensions -contains $ext)) {
                    return "This file can run code (.$ext). If it is ever replaced with malware, Defender will never check it."
                }
            }
        }
    }
    return $null
}

function Get-HighRiskAddendum {
    param([string]$Reason)
    return "`r`n*** ELEVATED RISK - Business Risk raised to CRITICAL ***`r`n" +
           "Why: $Reason`r`n" +
           "Recommendation: Prefer a narrower or contextual option, or fix the workload, before accepting this exclusion."
}

function Get-ExecutiveRiskBlurb {
    param([string]$Type, [string]$Target)
    switch ($Type) {
        "File" {
            return "FILE EXCLUSION: $Target`r`n" +
                   "Business Risk: Low to Moderate.`r`n" +
                   "What this means: Antivirus will stop checking this single file. This is a narrow exception, but if someone later tampers with or replaces this file with malicious code, Defender will not inspect it."
        }
        "Folder" {
            return "FOLDER EXCLUSION: $Target`r`n" +
                   "Business Risk: Moderate to High.`r`n" +
                   "What this means: Antivirus will create a permanent blind spot for this entire folder and every subfolder inside it. Any file dropped or downloaded here, by any program, will go unchecked."
        }
        "Process" {
            return "PROCESS EXCLUSION: $Target`r`n" +
                   "Business Risk: High.`r`n" +
                   "What this means: Antivirus will stop scanning any file this program opens, anywhere on the computer. If an attacker hijacks or abuses this trusted program, they can read, write, or launch malicious files without Defender noticing."
        }
        "Extension" {
            return "EXTENSION EXCLUSION: $Target`r`n" +
                   "Business Risk: Very High.`r`n" +
                   "What this means: Antivirus will stop scanning EVERY file on this computer ending with this file type, anywhere on disk. An attacker can bypass protection simply by renaming a malicious file to this extension."
        }
    }
}

function Get-ContextualRiskBlurb {
    param([string]$SourceType, [string]$Path, [string]$PathType, [string]$Process)
    $scope = "Only when opened by: $Process`r`nOnly during: real-time (on-access) scanning`r`n"
    if ($SourceType -eq 'Process') {
        return "CONTEXTUAL EXCLUSION - LOWER-RISK ALTERNATIVE TO A PROCESS EXCLUSION`r`n" +
               "Folder: $Path`r`n" + $scope +
               "Business Risk: Low to Moderate (instead of High).`r`n" +
               "What this means: Instead of ignoring everything this program touches anywhere on the computer, Defender only skips files in this one folder, only when this program uses them, and only during live scanning. Everything else the program opens is still scanned, other programs are still checked in this folder, and scheduled or full scans still inspect it. Remaining risk: if this specific program is hijacked, it could place harmful files in this folder that go unchecked until the next scheduled scan."
    }
    if ($PathType -eq 'file') {
        return "CONTEXTUAL FILE EXCLUSION - LOWER-RISK ALTERNATIVE`r`n" +
               "File: $Path`r`n" + $scope +
               "Business Risk: Low.`r`n" +
               "What this means: Defender skips this one file only when this one program uses it during live scanning. If any other program touches the file, or a scheduled or full scan runs, Defender still checks it. This is the narrowest exception available."
    }
    return "CONTEXTUAL FOLDER EXCLUSION - LOWER-RISK ALTERNATIVE`r`n" +
           "Folder: $Path`r`n" + $scope +
           "Business Risk: Low to Moderate (instead of Moderate to High).`r`n" +
           "What this means: Defender skips this folder only when this one program reads or writes to it during live scanning. Files placed here by anything else (a browser download, an email attachment, a script) are still scanned, and scheduled or full scans still check the whole folder. Remaining risk: if this specific program is hijacked, it could place harmful files here that go unchecked until the next scheduled scan."
}

function New-ContextualExclusionString {
    param([string]$Path, [string]$PathType, [string]$Process)
    # Documented syntax:  C:\folder\:{PathType:folder,ScanTrigger:OnAccess,Process:"C:\app\app.exe"}
    $p = $Path.TrimEnd('\')
    return ('{0}\:{{PathType:{1},ScanTrigger:OnAccess,Process:"{2}"}}' -f $p, $PathType, $Process)
}

# Turn a recommendation + chosen mode into the concrete exclusion to apply
function New-ApprovedItem {
    param($Recommendation, [bool]$UseContextual)
    $r = $Recommendation
    if ($UseContextual -and $r.Contextual) {
        return [pscustomobject]@{
            Type      = $r.Type
            Target    = $r.Target
            Mode      = 'Contextual'
            Kind      = 'Path'
            Value     = $r.Contextual.ExclusionValue
            RiskBlurb = $r.Contextual.RiskBlurb
            HighRisk  = [bool]$r.Contextual.HighRisk
        }
    }
    $kind  = switch ($r.Type) { 'Process' { 'Process' } 'Extension' { 'Extension' } default { 'Path' } }
    $value = if ($r.Type -eq 'Extension') { $r.Target.TrimStart('.') } else { $r.Target }
    $blurb = $r.RiskBlurb
    if ($r.Contextual) {
        $blurb += "`r`nNOTE: A lower-risk contextual option was available for this target and was NOT selected."
    }
    return [pscustomobject]@{
        Type      = $r.Type
        Target    = $r.Target
        Mode      = 'Standard'
        Kind      = $kind
        Value     = $value
        RiskBlurb = $blurb
        HighRisk  = [bool]$r.HighRisk
    }
}

# ------------------------------------------------------------------------------
# 6. Performance sampling
#    - Total System CPU and Memory (every program on the machine)
#    - Combined CPU and Memory of ALL Defender processes ($DefenderProcessNames)
#    Defender processes are protected, so Process.TotalProcessorTime is unreliable.
#    Per-instance performance counters are used first, with a CIM fallback.
# ------------------------------------------------------------------------------
function New-PerfSampler {
    $s = @{
        Cores      = [Environment]::ProcessorCount
        TotalRamMB = [math]::Round((Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize / 1024, 1)
        SysCpu     = $null
        Avail      = $null
        ProcCpu    = @{}      # perf-counter instance name -> % Processor Time counter
        ProcMem    = @{}      # perf-counter instance name -> Working Set - Private counter
        UseCim     = $false   # fall back to CIM if Process counters are unavailable (e.g. localized OS)
    }
    try { $s.SysCpu = New-Object System.Diagnostics.PerformanceCounter('Processor', '% Processor Time', '_Total'); [void]$s.SysCpu.NextValue() } catch { $s.SysCpu = $null }
    try { $s.Avail  = New-Object System.Diagnostics.PerformanceCounter('Memory', 'Available MBytes'); [void]$s.Avail.NextValue() } catch { $s.Avail = $null }
    try { Update-DefenderCounters $s } catch { $s.UseCim = $true }
    if (-not $s.UseCim -and $s.ProcCpu.Count -eq 0) { $s.UseCim = $true }
    return $s
}

# Adds counters for Defender processes that started since the last sample
function Update-DefenderCounters {
    param($S)
    $category  = New-Object System.Diagnostics.PerformanceCounterCategory('Process')
    $instances = @($category.GetInstanceNames() | Where-Object { $_ -match $script:DefenderNameRegex })
    foreach ($inst in $instances) {
        if ($S.ProcCpu.ContainsKey($inst)) { continue }
        try {
            $c = New-Object System.Diagnostics.PerformanceCounter('Process', '% Processor Time', $inst, $true)
            [void]$c.NextValue()   # prime: the first reading of a rate counter is always 0
            $S.ProcCpu[$inst] = $c
            $S.ProcMem[$inst] = New-Object System.Diagnostics.PerformanceCounter('Process', 'Working Set - Private', $inst, $true)
        } catch { }
    }
}

function Get-PerfSample {
    param($S)
    $r = @{ SysCpu = $null; SysMemPct = $null; DefCpu = $null; DefMemMB = $null; NonDefCpu = $null; DefPerProc = @{} }

    # ---- Total system CPU (all programs) ----
    if ($S.SysCpu) { try { $r.SysCpu = [double]$S.SysCpu.NextValue() } catch { } }
    if ($null -eq $r.SysCpu) {
        try { $r.SysCpu = [double](Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime } catch { }
    }

    # ---- Total system memory ----
    if ($S.Avail -and $S.TotalRamMB -gt 0) {
        try { $r.SysMemPct = (($S.TotalRamMB - $S.Avail.NextValue()) / $S.TotalRamMB) * 100 } catch { }
    }
    if ($null -eq $r.SysMemPct) {
        try {
            $os = Get-CimInstance Win32_OperatingSystem
            $r.SysMemPct = (($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100
        } catch { }
    }

    # ---- Combined Defender CPU / memory (sum of every Defender process) ----
    $defCpu = 0.0; $defMem = 0.0; $gotDef = $false
    if (-not $S.UseCim) {
        try { Update-DefenderCounters $S } catch { }
        foreach ($inst in @($S.ProcCpu.Keys)) {
            try {
                $cpu  = [double]$S.ProcCpu[$inst].NextValue() / $S.Cores
                $mem  = [double]$S.ProcMem[$inst].NextValue() / 1MB
                $name = $inst -replace '#\d+$', ''
                $r.DefPerProc[$name] = [double]$r.DefPerProc[$name] + $cpu
                $defCpu += $cpu; $defMem += $mem; $gotDef = $true
            } catch {
                # Process exited (or instance was renumbered) - drop its counters
                try { $S.ProcCpu[$inst].Dispose() } catch { }
                try { $S.ProcMem[$inst].Dispose() } catch { }
                $S.ProcCpu.Remove($inst); $S.ProcMem.Remove($inst)
            }
        }
    }
    if (-not $gotDef) {
        try {
            $rows = @(Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -match $script:DefenderNameRegex })
            foreach ($row in $rows) {
                $cpu  = [double]$row.PercentProcessorTime / $S.Cores
                $name = $row.Name -replace '#\d+$', ''
                $r.DefPerProc[$name] = [double]$r.DefPerProc[$name] + $cpu
                $defCpu += $cpu
                $defMem += [double]$row.WorkingSetPrivate / 1MB
            }
            if ($rows.Count -gt 0) { $gotDef = $true }
        } catch { }
    }
    if ($gotDef) { $r.DefCpu = $defCpu; $r.DefMemMB = $defMem }

    foreach ($k in @('SysCpu', 'SysMemPct', 'DefCpu')) {
        if ($null -ne $r[$k]) { $r[$k] = [math]::Round([math]::Min(100, [math]::Max(0, $r[$k])), 2) }
    }
    if ($null -ne $r.DefMemMB) { $r.DefMemMB = [math]::Round($r.DefMemMB, 1) }

    # Everything that is NOT Defender (your applications, Windows, etc.)
    if ($null -ne $r.SysCpu -and $null -ne $r.DefCpu) {
        $r.NonDefCpu = [math]::Round([math]::Max(0, $r.SysCpu - $r.DefCpu), 2)
    }
    return $r
}

function Close-PerfSampler {
    param($S)
    foreach ($k in @('SysCpu', 'Avail')) {
        if ($S[$k]) { try { $S[$k].Dispose() } catch { } }
    }
    foreach ($d in @($S.ProcCpu, $S.ProcMem)) {
        foreach ($c in @($d.Values)) { try { $c.Dispose() } catch { } }
    }
}

function Get-Stats {
    param($List)
    $vals = @($List | Where-Object { $null -ne $_ })
    if ($vals.Count -eq 0) { return @{ Avg = 0; Peak = 0; Count = 0 } }
    $m = $vals | Measure-Object -Average -Maximum
    return @{ Avg = [math]::Round($m.Average, 2); Peak = [math]::Round($m.Maximum, 2); Count = $vals.Count }
}

# ------------------------------------------------------------------------------
# 7. Core assessment engine
# ------------------------------------------------------------------------------
function Invoke-DefenderAssessment {
    param(
        [int]$DurationSec,
        [double]$AvgCpuGate,
        [double]$PeakCpuGate,
        [scriptblock]$StatusCallback,
        [scriptblock]$SampleCallback
    )

    $etlPath = Join-Path $env:TEMP ("DefenderPerf_{0}.etl" -f ([guid]::NewGuid().ToString("N")))
    $sampler = New-PerfSampler
    $recJob  = $null

    try {
        & $StatusCallback "Recording Defender scans for $DurationSec seconds while sampling System and Defender CPU/Memory. Reproduce the slow workload now..."

        $recJob = Start-Job -ScriptBlock {
            param($Path, $Sec)
            New-MpPerformanceRecording -RecordTo $Path -Seconds $Sec
        } -ArgumentList $etlPath, $DurationSec

        $sysCpu = [System.Collections.Generic.List[double]]::new()
        $sysMem = [System.Collections.Generic.List[double]]::new()
        $defCpu = [System.Collections.Generic.List[double]]::new()
        $defMem = [System.Collections.Generic.List[double]]::new()
        $nonDef = [System.Collections.Generic.List[double]]::new()
        $perProcSum = @{}   # Defender process name -> summed CPU across samples

        # Sample once per second for the recording window only (trace finalization is excluded)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($sw.Elapsed.TotalSeconds -lt $DurationSec) {
            Start-Sleep -Milliseconds 1000
            $smp = Get-PerfSample $sampler
            if ($null -ne $smp.SysCpu)    { $sysCpu.Add($smp.SysCpu) }
            if ($null -ne $smp.SysMemPct) { $sysMem.Add($smp.SysMemPct) }
            if ($null -ne $smp.DefCpu)    { $defCpu.Add($smp.DefCpu) }
            if ($null -ne $smp.DefMemMB)  { $defMem.Add($smp.DefMemMB) }
            if ($null -ne $smp.NonDefCpu) { $nonDef.Add($smp.NonDefCpu) }
            foreach ($pn in $smp.DefPerProc.Keys) { $perProcSum[$pn] = [double]$perProcSum[$pn] + $smp.DefPerProc[$pn] }
            if ($SampleCallback) { & $SampleCallback $smp ([int]$sw.Elapsed.TotalSeconds) }
            if ($recJob.State -eq 'Failed') { break }
        }

        & $StatusCallback "Finalizing Defender performance trace..."
        $waitSw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($recJob.State -eq 'Running' -and $waitSw.Elapsed.TotalSeconds -lt 180) {
            Start-Sleep -Milliseconds 500
            & $StatusCallback ("Finalizing Defender performance trace... ({0}s)" -f [int]$waitSw.Elapsed.TotalSeconds)
        }
        $jobErr = $null
        Receive-Job $recJob -ErrorAction SilentlyContinue -ErrorVariable jobErr | Out-Null
        $jobState = $recJob.State

        if (-not (Test-Path $etlPath)) {
            throw "Defender performance recording failed (job state: $jobState). $($jobErr | Out-String)"
        }

        $defCpuStats = Get-Stats $defCpu
        $sysCpuStats = Get-Stats $sysCpu
        $sysMemStats = Get-Stats $sysMem
        $defMemStats = Get-Stats $defMem
        $nonDefStats = Get-Stats $nonDef
        $avgCpu  = $defCpuStats.Avg     # combined CPU of ALL Defender processes
        $peakCpu = $defCpuStats.Peak

        # Which Defender components used the CPU (average over the whole window)
        $sampleN = [math]::Max(1, $defCpuStats.Count)
        $defenderBreakdown = (
            $perProcSum.GetEnumerator() |
            Sort-Object Value -Descending |
            ForEach-Object { "{0} {1}%" -f $_.Key, [math]::Round($_.Value / $sampleN, 2) }
        ) -join ', '
        if (-not $defenderBreakdown) { $defenderBreakdown = 'none sampled' }

        & $StatusCallback "Analyzing trace with Get-MpPerformanceReport..."
        $report = Get-MpPerformanceReport -Path $etlPath `
            -TopProcesses 10 -TopPathsPerProcess 3 `
            -TopPaths 10 -TopProcessesPerPath 3 `
            -TopFiles 10 -TopProcessesPerFile 3 `
            -TopExtensions 10 -Raw

        # ---- Collect candidates (with the dominant child for contextual analysis) ----
        $candidates = [System.Collections.Generic.List[object]]::new()
        $addItems = {
            param($Items, [string]$Type, [string[]]$KeyProps, [string[]]$ChildProps, [string[]]$ChildKeyProps)
            if ($null -eq $Items) { return }
            foreach ($i in @($Items)) {
                if ($null -eq $i) { continue }
                $target = [string](Get-PropValue $i $KeyProps)
                if ($Type -ne 'Extension') { $target = Resolve-DevicePath $target }
                if ([string]::IsNullOrWhiteSpace($target)) { continue }
                if ($Type -eq 'Extension' -and -not $target.StartsWith('.')) { $target = '.' + $target }

                $durMs = ConvertTo-Milliseconds (Get-PropValue $i @('TotalDuration', 'Duration'))
                $count = Get-PropValue $i @('Count', 'ScanCount', 'Scans')
                $count = if ($null -ne $count -and "$count" -match '^\d+$') { [int]$count } else { 0 }

                $topChild = $null; $topChildShare = 0.0
                $rawChildren = if ($ChildProps) { Get-PropValue $i $ChildProps } else { $null }
                if ($null -ne $rawChildren -and $durMs -gt 0) {
                    $best = $null; $bestMs = 0.0
                    foreach ($ch in @($rawChildren)) {
                        if ($null -eq $ch) { continue }
                        $chKey = Resolve-DevicePath ([string](Get-PropValue $ch $ChildKeyProps))
                        $chMs  = ConvertTo-Milliseconds (Get-PropValue $ch @('TotalDuration', 'Duration'))
                        if ($chKey -and $chMs -gt $bestMs) { $best = $chKey; $bestMs = $chMs }
                    }
                    if ($best) { $topChild = $best; $topChildShare = [math]::Round(($bestMs / $durMs) * 100, 1) }
                }

                $candidates.Add([pscustomobject]@{
                    Type          = $Type
                    Target        = $target
                    Count         = $count
                    DurationMs    = [math]::Round($durMs, 1)
                    TopChild      = $topChild
                    TopChildShare = $topChildShare
                })
            }
        }

        & $addItems (Get-PropValue $report @('TopProcesses'))  'Process'   @('ProcessPath', 'Process', 'Path', 'Name') @('Paths', 'TopPaths', 'TopPathsPerProcess') @('Path')
        & $addItems (Get-PropValue $report @('TopPaths'))      'Folder'    @('Path')                                  @('Processes', 'TopProcesses', 'TopProcessesPerPath') @('ProcessPath', 'Process', 'Path')
        & $addItems (Get-PropValue $report @('TopFiles'))      'File'      @('Path', 'File')                          @('Processes', 'TopProcesses', 'TopProcessesPerFile') @('ProcessPath', 'Process', 'Path')
        & $addItems (Get-PropValue $report @('TopExtensions')) 'Extension' @('Extension', 'Ext')                      $null $null

        # Each scan belongs to exactly one process / extension / file, so each top-N sum is a
        # lower bound of total scan time. Use the largest as the denominator.
        $sums = foreach ($t in 'Process', 'Folder', 'File', 'Extension') {
            [double](($candidates | Where-Object Type -eq $t | Measure-Object DurationMs -Sum).Sum)
        }
        $totalScanMs = [double](($sums | Measure-Object -Maximum).Maximum)

        # ---- Gate 1: is Defender CPU impactful enough? ----
        $isImpactful = ($avgCpu -ge $AvgCpuGate) -or ($peakCpu -ge $PeakCpuGate)

        $recommendations = [System.Collections.Generic.List[object]]::new()
        $skipped         = [System.Collections.Generic.List[object]]::new()

        if ($isImpactful -and $totalScanMs -gt 0) {
            foreach ($c in ($candidates | Sort-Object DurationMs -Descending)) {
                $share = [math]::Round(($c.DurationMs / $totalScanMs) * 100, 1)

                # ---- Gate 2: is this ONE target responsible for enough of the scan work? ----
                if ($c.DurationMs -lt $MinDurationMs -or $share -lt $MinScanSharePct) { continue }

                $estCpu = [math]::Round(($share / 100) * $avgCpu, 2)

                # ---- Gate 3a: is there an actual program to exclude? ----
                if ($c.Type -eq 'Process' -and -not (Test-IsRealProcessPath $c.Target)) {
                    $skipped.Add([pscustomobject]@{
                        Type     = $c.Type
                        Target   = $c.Target
                        SharePct = $share
                        Reason   = "No program identified ('$($c.Target)'): these scans were not tied to any executable, usually Defender's own scheduled, background or post-update scanning. There is no binary to exclude; review scan scheduling and ScanAvgCPULoadFactor instead."
                    })
                    continue
                }

                # ---- Risk rating: high-risk targets are still shown, flagged CRITICAL ----
                $highRisk = Get-HighRiskReason -Type $c.Type -Target $c.Target

                # ---- Contextual (lower-risk) option ----
                $ctx = $null
                if ($script:ContextualSupported -and $c.TopChild -and $c.TopChildShare -ge $MinContextSharePct) {
                    if ($c.Type -in @('File', 'Folder')) {
                        $proc = $c.TopChild
                        if (Test-IsRealProcessPath $proc) {
                            $pt = if ($c.Type -eq 'File') { 'file' } else { 'folder' }
                            $ctxRisk = Get-HighRiskReason -Type 'Process' -Target $proc
                            if (-not $ctxRisk) { $ctxRisk = $highRisk }
                            $ctxBlurb = Get-ContextualRiskBlurb -SourceType $c.Type -Path $c.Target -PathType $pt -Process $proc
                            if ($ctxRisk) { $ctxBlurb += Get-HighRiskAddendum $ctxRisk }
                            $ctx = [pscustomobject]@{
                                Path           = $c.Target
                                PathType       = $pt
                                Process        = $proc
                                DominancePct   = $c.TopChildShare
                                ExclusionValue = New-ContextualExclusionString -Path $c.Target -PathType $pt -Process $proc
                                RiskBlurb      = $ctxBlurb
                                HighRisk       = [bool]$ctxRisk
                                HighRiskReason = $ctxRisk
                            }
                        }
                    } elseif ($c.Type -eq 'Process') {
                        $folder = $c.TopChild
                        if ($folder) {
                            $ctxRisk = Get-HighRiskReason -Type 'Folder' -Target $folder
                            if (-not $ctxRisk) { $ctxRisk = $highRisk }
                            $ctxBlurb = Get-ContextualRiskBlurb -SourceType 'Process' -Path $folder -PathType 'folder' -Process $c.Target
                            if ($ctxRisk) { $ctxBlurb += Get-HighRiskAddendum $ctxRisk }
                            $ctx = [pscustomobject]@{
                                Path           = $folder
                                PathType       = 'folder'
                                Process        = $c.Target
                                DominancePct   = $c.TopChildShare
                                ExclusionValue = New-ContextualExclusionString -Path $folder -PathType 'folder' -Process $c.Target
                                RiskBlurb      = $ctxBlurb
                                HighRisk       = [bool]$ctxRisk
                                HighRiskReason = $ctxRisk
                            }
                        }
                    }
                }

                $why = ""
                if ($highRisk) { $why = "CRITICAL RISK - " }
                $why += "$share% of Defender scan time ($($c.DurationMs) ms, $($c.Count) scans). Est. ~$estCpu% of total CPU attributable (Defender avg $avgCpu%, peak $peakCpu%)."
                if ($ctx) { $why += " $($ctx.DominancePct)% of this load came from one source, so a contextual exclusion is possible." }

                $recommendations.Add([pscustomobject]@{
                    Type          = $c.Type
                    Target        = $c.Target
                    ScanCount     = $c.Count
                    DurationMs    = $c.DurationMs
                    SharePct      = $share
                    EstCpuPts     = $estCpu
                    Justification = $why
                    RiskBlurb     = (Get-ExecutiveRiskBlurb -Type $c.Type -Target $c.Target) + $(if ($highRisk) { Get-HighRiskAddendum $highRisk } else { '' })
                    HighRisk      = [bool]$highRisk
                    HighRiskReason = $highRisk
                    Contextual    = $ctx
                })
            }

            # Drop file recommendations already covered by a recommended folder
            # (a CRITICAL folder such as a drive root does not hide the narrower file options under it)
            $folderPrefixes = @($recommendations | Where-Object { $_.Type -eq 'Folder' -and -not $_.HighRisk } | ForEach-Object { $_.Target.TrimEnd('\') + '\' })
            if ($folderPrefixes.Count -gt 0) {
                $kept = [System.Collections.Generic.List[object]]::new()
                foreach ($rec in $recommendations) {
                    $covered = $false
                    if ($rec.Type -eq 'File') {
                        foreach ($fp in $folderPrefixes) {
                            if ($rec.Target.StartsWith($fp, [StringComparison]::OrdinalIgnoreCase)) { $covered = $true; break }
                        }
                    }
                    if (-not $covered) { $kept.Add($rec) }
                }
                $recommendations = $kept
            }
        }

        $summary = if (-not $isImpactful) {
            "No exclusions needed. Combined Defender CPU (all Defender processes - Avg: $avgCpu%, Peak: $peakCpu%) stayed below the impact thresholds (Avg >= $AvgCpuGate% or Peak >= $PeakCpuGate%)."
        } elseif ($recommendations.Count -gt 0) {
            "CPU impact detected (all Defender processes Avg: $avgCpu%, Peak: $peakCpu% | System CPU Avg: $($sysCpuStats.Avg)%, Mem Avg: $($sysMemStats.Avg)%). $($recommendations.Count) targeted exclusion(s) warrant review."
        } elseif ($skipped.Count -gt 0) {
            "CPU impact detected (all Defender processes Avg: $avgCpu%, Peak: $peakCpu%), but the heaviest scan activity is not tied to any program ($($skipped.Count) item(s)), so there is nothing that can be excluded."
        } else {
            "CPU impact detected (all Defender processes Avg: $avgCpu%, Peak: $peakCpu%), but scan load is spread across many targets - no single exclusion is justified."
        }

        if ($defCpuStats.Count -eq 0) {
            $summary += " WARNING: Defender process CPU could not be sampled on this system."
        }

        if ($KeepTrace) {
            try {
                if (-not (Test-Path $LogDirectory)) { New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null }
                Copy-Item $etlPath (Join-Path $LogDirectory ("DefenderPerf_{0}.etl" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))) -Force
            } catch { }
        }

        return [pscustomobject]@{
            Timestamp         = Get-Date
            AvgCpu            = $defCpuStats.Avg
            PeakCpu           = $defCpuStats.Peak
            AvgSystemCpu      = $sysCpuStats.Avg
            PeakSystemCpu     = $sysCpuStats.Peak
            AvgSystemMemPct   = $sysMemStats.Avg
            PeakSystemMemPct  = $sysMemStats.Peak
            AvgDefenderMemMB  = $defMemStats.Avg
            PeakDefenderMemMB = $defMemStats.Peak
            AvgNonDefenderCpu = $nonDefStats.Avg
            PeakNonDefenderCpu = $nonDefStats.Peak
            DefenderBreakdown = $defenderBreakdown
            SampleCount       = $sysCpuStats.Count
            TotalScanMs       = [math]::Round($totalScanMs, 1)
            RawCandidates     = $candidates
            IsImpactful       = $isImpactful
            Summary           = $summary
            Recommendations   = $recommendations
            Skipped           = $skipped
        }
    }
    finally {
        Close-PerfSampler $sampler
        if ($recJob) { Remove-Job $recJob -Force -ErrorAction SilentlyContinue }
        if (Test-Path $etlPath) { Remove-Item $etlPath -Force -ErrorAction SilentlyContinue }
    }
}

function Get-AssessmentLogText {
    param($Res)
    $lines = @(
        $Res.Summary,
        "",
        "Total System CPU : Avg $($Res.AvgSystemCpu)% | Peak $($Res.PeakSystemCpu)%",
        "Total System Mem : Avg $($Res.AvgSystemMemPct)% | Peak $($Res.PeakSystemMemPct)%",
        "Defender CPU     : Avg $($Res.AvgCpu)% | Peak $($Res.PeakCpu)%  (all Defender processes combined)",
        "  Breakdown      : $($Res.DefenderBreakdown)",
        "Non-Defender CPU : Avg $($Res.AvgNonDefenderCpu)% | Peak $($Res.PeakNonDefenderCpu)%",
        "Defender Memory  : Avg $($Res.AvgDefenderMemMB) MB | Peak $($Res.PeakDefenderMemMB) MB",
        "Total scan time  : $($Res.TotalScanMs) ms  ($($Res.SampleCount) samples)",
        ""
    )
    foreach ($r in $Res.Recommendations) {
        $lines += "RECOMMENDED [$($r.Type)] $($r.Target) - $($r.Justification)"
        if ($r.HighRisk) { $lines += "   CRITICAL RISK: $($r.HighRiskReason)" }
        if ($r.Contextual) { $lines += "   Contextual option: $($r.Contextual.ExclusionValue)" }
    }
    foreach ($s in $Res.Skipped) {
        $lines += "NOT RECOMMENDED [$($s.Type)] $($s.Target) ($($s.SharePct)% of scan time) - $($s.Reason)"
    }
    return ($lines -join "`r`n")
}

# ------------------------------------------------------------------------------
# 8. Apply, verify active, compare before/after, rollback
# ------------------------------------------------------------------------------
function Invoke-ApplyExclusions {
    param([object[]]$Items)
    $errors = @()
    foreach ($it in $Items) {
        try {
            switch ($it.Kind) {
                'Path'      { Add-MpPreference -ExclusionPath      $it.Value -ErrorAction Stop }
                'Process'   { Add-MpPreference -ExclusionProcess   $it.Value -ErrorAction Stop }
                'Extension' { Add-MpPreference -ExclusionExtension $it.Value -ErrorAction Stop }
            }
        } catch {
            $errors += "$($it.Kind) $($it.Value): $($_.Exception.Message)"
        }
    }
    return ,$errors
}

function Test-ExclusionsActive {
    param([object[]]$Items)
    Start-Sleep -Seconds 3
    $prefs   = Get-MpPreference
    $missing = @()
    foreach ($it in $Items) {
        $list = switch ($it.Kind) {
            'Path'      { $prefs.ExclusionPath }
            'Process'   { $prefs.ExclusionProcess }
            'Extension' { $prefs.ExclusionExtension }
        }
        $list = @($list | Where-Object { $null -ne $_ })
        if ($list.Count -eq 1 -and "$($list[0])" -like 'N/A*') {
            $missing += "$($it.Kind): $($it.Value)  (exclusion list is hidden by policy - cannot verify)"
            continue
        }
        $found = $false
        foreach ($e in $list) {
            if ("$e".Equals($it.Value, [StringComparison]::OrdinalIgnoreCase)) { $found = $true; break }
        }
        if (-not $found) { $missing += "$($it.Kind): $($it.Value)" }
    }
    return ,$missing
}

function Invoke-RollbackExclusions {
    param([object[]]$Items)
    foreach ($it in $Items) {
        switch ($it.Kind) {
            'Path'      { Remove-MpPreference -ExclusionPath      $it.Value -ErrorAction SilentlyContinue }
            'Process'   { Remove-MpPreference -ExclusionProcess   $it.Value -ErrorAction SilentlyContinue }
            'Extension' { Remove-MpPreference -ExclusionExtension $it.Value -ErrorAction SilentlyContinue }
        }
    }
}

# Answers "Is performance better after making the exclusions?"
# DECISION RULE: only the TOTAL CPU of every program on the machine (and total memory) counts.
# Any exclusion is guaranteed to lower Defender's own CPU because less is being scanned, so the
# Defender drop is reported for context but NEVER counts toward a YES.
function Compare-DefenderPerformance {
    param($Before, $After, [object[]]$AppliedItems)

    $keys = @($AppliedItems | ForEach-Object { "$($_.Type)|$($_.Target.ToLowerInvariant())" })
    $beforeTargetMs = [double](($Before.RawCandidates | Where-Object { $keys -contains "$($_.Type)|$($_.Target.ToLowerInvariant())" } | Measure-Object DurationMs -Sum).Sum)
    $afterTargetMs  = [double](($After.RawCandidates  | Where-Object { $keys -contains "$($_.Type)|$($_.Target.ToLowerInvariant())" } | Measure-Object DurationMs -Sum).Sum)

    $relDrop = {
        param([double]$Old, [double]$New)
        if ($Old -le 0) { return 0.0 }
        return [math]::Round((($Old - $New) / $Old) * 100, 1)
    }

    # Positive "drop" = improvement
    $sysCpuDropPts  = [math]::Round($Before.AvgSystemCpu - $After.AvgSystemCpu, 2)
    $sysCpuDropPct  = & $relDrop $Before.AvgSystemCpu $After.AvgSystemCpu
    $sysMemRisePts  = [math]::Round($After.AvgSystemMemPct - $Before.AvgSystemMemPct, 2)
    $defCpuDropPts  = [math]::Round($Before.AvgCpu - $After.AvgCpu, 2)
    $defCpuDropPct  = & $relDrop $Before.AvgCpu $After.AvgCpu
    $nonDefRisePts  = [math]::Round($After.AvgNonDefenderCpu - $Before.AvgNonDefenderCpu, 2)
    $targetDropPct  = & $relDrop $beforeTargetMs $afterTargetMs
    $scanDropPct    = & $relDrop $Before.TotalScanMs $After.TotalScanMs

    $cpuBetter = ($sysCpuDropPts -ge $MinCpuImprovementPts) -or
                 (($sysCpuDropPct -ge $MinCpuImprovementPct) -and ($sysCpuDropPts -ge 1))
    $cpuWorse  = ($sysCpuDropPts -le (-1 * $MinCpuImprovementPts))
    $memWorse  = ($sysMemRisePts -ge $MaxMemRegressionPts)

    if ($cpuBetter -and -not $memWorse) {
        $isBetter = $true
        $answer   = "YES"
        $verdict  = "BETTER: Total CPU of all programs dropped $sysCpuDropPts points ($sysCpuDropPct%) and total memory did not regress."
    } elseif ($cpuWorse -or $memWorse) {
        $isBetter = $false
        $answer   = "NO"
        $verdict  = "WORSE: Total CPU of all programs or total memory got worse after the exclusions. Rollback recommended."
    } else {
        $isBetter = $false
        $answer   = "NO"
        $verdict  = "NO MEANINGFUL CHANGE: Total CPU of all programs changed by $(-1 * $sysCpuDropPts) points, within normal variation (needs a drop of >= $MinCpuImprovementPts pts or >= $MinCpuImprovementPct%). Rollback recommended."
    }

    # Context only: did the Defender savings simply move to other programs?
    $defNote = "Defender's own CPU changed by $(-1 * $defCpuDropPts) points ($defCpuDropPct% lower) - expected after any exclusion and NOT counted toward the verdict."
    if ($defCpuDropPts -gt 0 -and $nonDefRisePts -gt 0 -and -not $isBetter) {
        $defNote += " Non-Defender CPU rose $nonDefRisePts points, so most of Defender's savings were absorbed by other programs (or the workload was not identical)."
    }

    $evidence = if ($beforeTargetMs -le 0) {
        "Excluded targets were not in the baseline report; cannot confirm the exclusion effect directly."
    } elseif ($targetDropPct -ge 80) {
        "Excluded targets are no longer being scanned (scan time on them fell $targetDropPct%) - the exclusions are working."
    } elseif ($targetDropPct -ge 30) {
        "Scan time on excluded targets fell $targetDropPct% - partially effective (expected for contextual exclusions, since other programs are still scanned)."
    } else {
        "Scan time on excluded targets fell only $targetDropPct% - the exclusion may not be taking effect (policy, Tamper Protection, or path/process mismatch), or the workload was not repeated."
    }

    $fmt = '{0,-26}| {1,14} | {2,14} | {3}'
    $rows = @(
        ($fmt -f 'Metric', 'Before', 'After', 'Change (After - Before)'),
        ('-' * 26 + '+' + '-' * 16 + '+' + '-' * 16 + '+' + '-' * 26),
        ($fmt -f 'Total System CPU (Avg)',  "$($Before.AvgSystemCpu)%",     "$($After.AvgSystemCpu)%",     (Format-Delta ($After.AvgSystemCpu - $Before.AvgSystemCpu) ' pts')),
        ($fmt -f 'Total System CPU (Peak)', "$($Before.PeakSystemCpu)%",    "$($After.PeakSystemCpu)%",    (Format-Delta ($After.PeakSystemCpu - $Before.PeakSystemCpu) ' pts')),
        ($fmt -f 'Total System Mem (Avg)',  "$($Before.AvgSystemMemPct)%",  "$($After.AvgSystemMemPct)%",  (Format-Delta ($After.AvgSystemMemPct - $Before.AvgSystemMemPct) ' pts')),
        ($fmt -f 'Total System Mem (Peak)', "$($Before.PeakSystemMemPct)%", "$($After.PeakSystemMemPct)%", (Format-Delta ($After.PeakSystemMemPct - $Before.PeakSystemMemPct) ' pts')),
        ('-- context only (not used for the verdict) --'),
        ($fmt -f 'All Defender CPU (Avg)',  "$($Before.AvgCpu)%",           "$($After.AvgCpu)%",           (Format-Delta ($After.AvgCpu - $Before.AvgCpu) ' pts')),
        ($fmt -f 'All Defender CPU (Peak)', "$($Before.PeakCpu)%",          "$($After.PeakCpu)%",          (Format-Delta ($After.PeakCpu - $Before.PeakCpu) ' pts')),
        ($fmt -f 'Non-Defender CPU (Avg)',  "$($Before.AvgNonDefenderCpu)%", "$($After.AvgNonDefenderCpu)%", (Format-Delta ($After.AvgNonDefenderCpu - $Before.AvgNonDefenderCpu) ' pts')),
        ($fmt -f 'All Defender Mem (Avg)',  "$($Before.AvgDefenderMemMB) MB", "$($After.AvgDefenderMemMB) MB", (Format-Delta ($After.AvgDefenderMemMB - $Before.AvgDefenderMemMB) ' MB')),
        ($fmt -f 'Total Scan Time',         "$($Before.TotalScanMs) ms",    "$($After.TotalScanMs) ms",    ("{0}% lower" -f $scanDropPct)),
        ($fmt -f 'Excluded Target Scans',   ("{0} ms" -f [math]::Round($beforeTargetMs, 1)), ("{0} ms" -f [math]::Round($afterTargetMs, 1)), ("{0}% lower" -f $targetDropPct))
    )

    $applied = ($AppliedItems | ForEach-Object { "  [$($_.Mode)] $($_.Kind): $($_.Value)" }) -join "`r`n"

    $reportText = @(
        "IS PERFORMANCE BETTER AFTER THE EXCLUSIONS?  $answer",
        $verdict,
        "Rule: YES only if TOTAL CPU of all programs drops >= $MinCpuImprovementPts pts (or >= $MinCpuImprovementPct%) and total memory rises < $MaxMemRegressionPts pts.",
        "",
        ($rows -join "`r`n"),
        "",
        "Defender breakdown before: $($Before.DefenderBreakdown)",
        "Defender breakdown after : $($After.DefenderBreakdown)",
        "",
        "Context: $defNote",
        "Evidence: $evidence",
        "",
        "Exclusions evaluated:",
        $applied,
        "",
        "Note: Results are only valid if the same workload was repeated during both $($Before.SampleCount)-second windows."
    ) -join "`r`n"

    return [pscustomobject]@{
        IsBetter   = $isBetter
        Answer     = $answer
        Verdict    = $verdict
        ReportText = $reportText
    }
}

function Get-RiskAcceptanceText {
    param([object[]]$Items)
    return (($Items | ForEach-Object { $_.RiskBlurb }) -join "`r`n`r`n----------------------------------------`r`n`r`n")
}

# ==============================================================================
# MODE A: GUIDED WINDOWS UI
# ==============================================================================
if ($UseUI) {
    function P([int]$x, [int]$y) { New-Object System.Drawing.Point($x, $y) }
    function S([int]$w, [int]$h) { New-Object System.Drawing.Size($w, $h) }

    $form = New-Object System.Windows.Forms.Form -Property @{
        Text          = "Defender AV Auto-Assessor"
        Size          = (S 960 600)
        StartPosition = "CenterScreen"
        MinimumSize   = (S 800 500)
    }

    $lblSec  = New-Object System.Windows.Forms.Label   -Property @{ Text = "Record (sec):";   Location = (P 15 18);  AutoSize = $true }
    $txtSec  = New-Object System.Windows.Forms.TextBox -Property @{ Text = "$Seconds";       Location = (P 100 15); Width = 45 }
    $lblAvg  = New-Object System.Windows.Forms.Label   -Property @{ Text = "Min Avg CPU %:";  Location = (P 160 18); AutoSize = $true }
    $txtAvg  = New-Object System.Windows.Forms.TextBox -Property @{ Text = "$MinAvgCpu";     Location = (P 255 15); Width = 45 }
    $lblPeak = New-Object System.Windows.Forms.Label   -Property @{ Text = "Min Peak CPU %:"; Location = (P 315 18); AutoSize = $true }
    $txtPeak = New-Object System.Windows.Forms.TextBox -Property @{ Text = "$MinPeakCpu";    Location = (P 415 15); Width = 45 }
    $btnRun  = New-Object System.Windows.Forms.Button  -Property @{ Text = "Run Assessment";  Location = (P 480 12); Size = (S 140 28) }

    $ctxNote = if ($script:ContextualSupported) { "Contextual exclusions: supported" } else { "Contextual exclusions: NOT supported (needs platform 4.18.2205.7+)" }
    $lblCtx  = New-Object System.Windows.Forms.Label -Property @{ Text = $ctxNote; Location = (P 635 18); AutoSize = $true }

    $lblStatus = New-Object System.Windows.Forms.Label -Property @{
        Text     = "Ready. Click Run Assessment, then reproduce the slow workload while it records."
        Location = (P 15 52); Size = (S 910 36); Anchor = "Top,Left,Right"
        Font     = (New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold))
    }
    $lblMetrics = New-Object System.Windows.Forms.Label -Property @{
        Text     = "System CPU: --% | System Mem: --% | Defender CPU (all): --% | Defender Mem (all): -- MB"
        Location = (P 15 90); Size = (S 910 22); Anchor = "Top,Left,Right"
    }

    $grid = New-Object System.Windows.Forms.DataGridView -Property @{
        Location              = (P 15 118)
        Size                  = (S 910 340)
        Anchor                = "Top,Bottom,Left,Right"
        AllowUserToAddRows    = $false
        AllowUserToDeleteRows = $false
        RowHeadersVisible     = $false
        SelectionMode         = "FullRowSelect"
        AutoSizeColumnsMode   = "Fill"
        EditMode              = "EditOnEnter"
    }
    $colApply  = New-Object System.Windows.Forms.DataGridViewCheckBoxColumn -Property @{ Name = "Apply";  HeaderText = "Apply";  FillWeight = 7 }
    $colType   = New-Object System.Windows.Forms.DataGridViewTextBoxColumn  -Property @{ Name = "Type";   HeaderText = "Type";   FillWeight = 9;  ReadOnly = $true }
    $colTarget = New-Object System.Windows.Forms.DataGridViewTextBoxColumn  -Property @{ Name = "Target"; HeaderText = "Target"; FillWeight = 38; ReadOnly = $true }
    $colShare  = New-Object System.Windows.Forms.DataGridViewTextBoxColumn  -Property @{ Name = "Share";  HeaderText = "Scan %"; FillWeight = 8;  ReadOnly = $true }
    $colMode   = New-Object System.Windows.Forms.DataGridViewComboBoxColumn -Property @{ Name = "Mode";   HeaderText = "Exclusion Mode"; FillWeight = 18; FlatStyle = "Flat" }
    [void]$colMode.Items.Add($ModeStandard)
    [void]$colMode.Items.Add($ModeContextual)
    $colWhy    = New-Object System.Windows.Forms.DataGridViewTextBoxColumn  -Property @{ Name = "Why";    HeaderText = "Justification"; FillWeight = 45; ReadOnly = $true }
    $colRisk   = New-Object System.Windows.Forms.DataGridViewTextBoxColumn  -Property @{ Name = "Risk";   HeaderText = "Risk";   FillWeight = 10; ReadOnly = $true }
    foreach ($col in @($colApply, $colType, $colRisk, $colTarget, $colShare, $colMode, $colWhy)) { [void]$grid.Columns.Add($col) }

    $grid.Add_CurrentCellDirtyStateChanged({
        if ($grid.IsCurrentCellDirty) { [void]$grid.CommitEdit([System.Windows.Forms.DataGridViewDataErrorContexts]::Commit) }
    })
    $grid.Add_DataError({ param($s, $e) $e.ThrowException = $false })

    $lblSkipped = New-Object System.Windows.Forms.Label -Property @{
        Text = ""; Location = (P 15 468); Size = (S 520 40); Anchor = "Bottom,Left"; ForeColor = [System.Drawing.Color]::DarkRed
    }
    $btnApply = New-Object System.Windows.Forms.Button -Property @{
        Text = "Review Risk && Apply Selected..."; Location = (P 715 470); Size = (S 210 32); Anchor = "Bottom,Right"; Enabled = $false
    }

    $btnLogs = New-Object System.Windows.Forms.Button -Property @{
        Text = "View Audit Logs..."; Location = (P 545 470); Size = (S 160 32); Anchor = "Bottom,Right"
    }

    $form.Controls.AddRange(@($lblSec, $txtSec, $lblAvg, $txtAvg, $lblPeak, $txtPeak, $btnRun, $lblCtx, $lblStatus, $lblMetrics, $grid, $lblSkipped, $btnLogs, $btnApply))

    # ---- Audit log viewer window ----
    $showLogViewer = {
        $logForm = New-Object System.Windows.Forms.Form -Property @{
            Text = "Defender AV Auto-Assessor - Audit Logs ($LogDirectory)"; Size = (S 1000 650); StartPosition = "CenterParent"
        }
        $lblFile = New-Object System.Windows.Forms.Label -Property @{ Text = "Log file:"; Location = (P 12 15); AutoSize = $true }
        $cboFile = New-Object System.Windows.Forms.ComboBox -Property @{
            Location = (P 75 11); Size = (S 300 24); DropDownStyle = "DropDownList"
        }
        $btnRefresh = New-Object System.Windows.Forms.Button -Property @{ Text = "Refresh"; Location = (P 385 9); Size = (S 90 27) }
        $btnFolder  = New-Object System.Windows.Forms.Button -Property @{ Text = "Open Folder"; Location = (P 485 9); Size = (S 110 27) }
        $btnCopy    = New-Object System.Windows.Forms.Button -Property @{ Text = "Copy All"; Location = (P 605 9); Size = (S 90 27) }
        $txtLog = New-Object System.Windows.Forms.TextBox -Property @{
            Multiline = $true; ReadOnly = $true; ScrollBars = "Both"; WordWrap = $false
            Location = (P 12 45); Size = (S 960 555); Anchor = "Top,Bottom,Left,Right"
            Font = (New-Object System.Drawing.Font("Consolas", 9))
            BackColor = [System.Drawing.Color]::White
        }

        $loadList = {
            $cboFile.Items.Clear()
            $files = Get-AuditLogFiles
            foreach ($f in $files) { [void]$cboFile.Items.Add($f.Name) }
            if ($cboFile.Items.Count -gt 0) {
                $cboFile.SelectedIndex = 0      # newest first; triggers loading the text
            } else {
                $txtLog.Text = "No audit logs found yet in $LogDirectory.`r`nRun an assessment first."
            }
        }
        $loadFile = {
            if ($null -eq $cboFile.SelectedItem) { return }
            $path = Join-Path $LogDirectory ([string]$cboFile.SelectedItem)
            try {
                $txtLog.Text = (Get-Content -Path $path -Encoding UTF8 -Raw) -replace "(?<!\r)\n", "`r`n"
                $txtLog.SelectionStart = $txtLog.TextLength   # jump to the newest entries
                $txtLog.ScrollToCaret()
            } catch {
                $txtLog.Text = "Could not read ${path}: $($_.Exception.Message)"
            }
        }

        $cboFile.Add_SelectedIndexChanged({ & $loadFile })
        $btnRefresh.Add_Click({
            $keep = $cboFile.SelectedItem
            & $loadList
            if ($keep -and $cboFile.Items.Contains($keep)) { $cboFile.SelectedItem = $keep; & $loadFile }
        })
        $btnFolder.Add_Click({
            if (-not (Test-Path $LogDirectory)) { New-Item -Path $LogDirectory -ItemType Directory -Force | Out-Null }
            Start-Process explorer.exe -ArgumentList "`"$LogDirectory`""
        })
        $btnCopy.Add_Click({ if ($txtLog.Text) { [System.Windows.Forms.Clipboard]::SetText($txtLog.Text) } })

        $logForm.Controls.AddRange(@($lblFile, $cboFile, $btnRefresh, $btnFolder, $btnCopy, $txtLog))
        & $loadList
        [void]$logForm.ShowDialog($form)
    }
    $btnLogs.Add_Click({ & $showLogViewer })

    $script:BaselineResult = $null

    $uiStatus = {
        param($msg)
        $lblStatus.Text = $msg
        [System.Windows.Forms.Application]::DoEvents()
    }
    $uiSample = {
        param($smp, $elapsed)
        $lblMetrics.Text = "[{0}s] System CPU: {1}% | System Mem: {2}% | Defender CPU (all): {3}% | Defender Mem (all): {4} MB" -f `
            $elapsed, $smp.SysCpu, ([math]::Round([double]$smp.SysMemPct, 1)), $smp.DefCpu, $smp.DefMemMB
        [System.Windows.Forms.Application]::DoEvents()
    }

    $getUiNumbers = {
        try {
            return @{ Sec = [int]$txtSec.Text; Avg = [double]$txtAvg.Text; Peak = [double]$txtPeak.Text }
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Record seconds and CPU thresholds must be numbers.", "Invalid Input", "OK", "Warning") | Out-Null
            return $null
        }
    }

    $showRiskAndApply = {
        [void]$grid.EndEdit()
        $selected = @()
        foreach ($row in $grid.Rows) {
            if ($row.Cells["Apply"].Value -eq $true) {
                $useCtx = ("$($row.Cells['Mode'].Value)" -eq $ModeContextual)
                $selected += New-ApprovedItem -Recommendation $row.Tag -UseContextual $useCtx
            }
        }
        if ($selected.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("Select at least one recommendation first.", "Nothing Selected") | Out-Null
            return
        }

        $riskText = Get-RiskAcceptanceText -Items $selected

        $riskForm = New-Object System.Windows.Forms.Form -Property @{
            Text = "Executive Risk Acceptance"; Size = (S 680 510); StartPosition = "CenterParent"
        }
        $txtRisk = New-Object System.Windows.Forms.TextBox -Property @{
            Multiline = $true; ReadOnly = $true; ScrollBars = "Vertical"; Location = (P 15 15); Size = (S 635 320); Text = $riskText
            Font = (New-Object System.Drawing.Font("Segoe UI", 9))
        }
        $chkAccept = New-Object System.Windows.Forms.CheckBox -Property @{
            Text = "I understand these risks and approve adding these antivirus exclusions."; Location = (P 15 345); Size = (S 635 24)
        }
        $critCount = @($selected | Where-Object { $_.HighRisk }).Count
        $chkCritical = New-Object System.Windows.Forms.CheckBox -Property @{
            Text      = "I specifically accept the $critCount CRITICAL-risk exclusion(s) above, knowing they create a major blind spot."
            Location  = (P 15 372); Size = (S 635 24); ForeColor = [System.Drawing.Color]::DarkRed
            Visible   = ($critCount -gt 0)
        }
        $btnOk     = New-Object System.Windows.Forms.Button -Property @{ Text = "Yes, Apply Exclusions"; Location = (P 490 415); Size = (S 160 30); Enabled = $false }
        $btnCancel = New-Object System.Windows.Forms.Button -Property @{ Text = "Cancel"; Location = (P 390 415); Size = (S 90 30) }

        $updateOk = { $btnOk.Enabled = $chkAccept.Checked -and (($critCount -eq 0) -or $chkCritical.Checked) }
        $chkAccept.Add_CheckedChanged({ & $updateOk })
        $chkCritical.Add_CheckedChanged({ & $updateOk })
        $btnOk.Add_Click({ $riskForm.DialogResult = [System.Windows.Forms.DialogResult]::OK; $riskForm.Close() })
        $btnCancel.Add_Click({ $riskForm.DialogResult = [System.Windows.Forms.DialogResult]::Cancel; $riskForm.Close() })
        $riskForm.Controls.AddRange(@($txtRisk, $chkAccept, $chkCritical, $btnOk, $btnCancel))

        if ($riskForm.ShowDialog($form) -ne [System.Windows.Forms.DialogResult]::OK) {
            $lblStatus.Text = "Risk not accepted. No exclusions were applied."
            return
        }

        try {
            $applyErrors = Invoke-ApplyExclusions -Items $selected
            $null = Write-AuditLog -EventTitle "EXCLUSIONS APPLIED (RISK ACCEPTED)" -Body ($riskText + "`r`n`r`nApplied values:`r`n" + (($selected | ForEach-Object { "  [$($_.Mode)] $($_.Kind): $($_.Value)" }) -join "`r`n"))
            if ($applyErrors.Count -gt 0) {
                [System.Windows.Forms.MessageBox]::Show("Some exclusions failed to apply:`n" + ($applyErrors -join "`n"), "Apply Errors", "OK", "Warning") | Out-Null
            }

            $missing = Test-ExclusionsActive -Items $selected
            if ($missing.Count -gt 0) {
                $warn = "These exclusions could not be confirmed in Get-MpPreference (possibly blocked by Tamper Protection, Intune/GPO policy, or hidden from local admins):`n`n" + ($missing -join "`n")
                [System.Windows.Forms.MessageBox]::Show($warn, "Policy Warning", "OK", "Warning") | Out-Null
            }

            $nums = & $getUiNumbers
            if (-not $nums) { return }
            $runVerify = [System.Windows.Forms.MessageBox]::Show(
                "Exclusions applied. Measure whether performance is better now?`n`nClick YES, then immediately repeat the exact same slow workload for $($nums.Sec) seconds.",
                "Is Performance Better?", "YesNo", "Information"
            )
            if ($runVerify -ne [System.Windows.Forms.DialogResult]::Yes) {
                $lblStatus.Text = "Applied $($selected.Count) exclusion(s). Verification skipped."
                return
            }

            $btnRun.Enabled = $false; $btnApply.Enabled = $false
            try {
                $afterRes = Invoke-DefenderAssessment -DurationSec $nums.Sec -AvgCpuGate $nums.Avg -PeakCpuGate $nums.Peak `
                    -StatusCallback { param($m) & $uiStatus "[Verification] $m" } -SampleCallback $uiSample
            } finally {
                $btnRun.Enabled = $true; $btnApply.Enabled = $true
            }

            $comparison = Compare-DefenderPerformance -Before $script:BaselineResult -After $afterRes -AppliedItems $selected
            $logPath = Write-AuditLog -EventTitle "BEFORE VS AFTER VERIFICATION" -Body $comparison.ReportText
            $lblStatus.Text = "Is performance better? $($comparison.Answer) - $($comparison.Verdict)"

            # Show the comparison in a resizable monospace window (MessageBox wraps the table)
            $resForm = New-Object System.Windows.Forms.Form -Property @{ Text = "Before vs. After - Is Performance Better? $($comparison.Answer)"; Size = (S 900 560); StartPosition = "CenterParent" }
            $resTxt  = New-Object System.Windows.Forms.TextBox -Property @{
                Multiline = $true; ReadOnly = $true; ScrollBars = "Both"; WordWrap = $false; Dock = "Fill"
                Font = (New-Object System.Drawing.Font("Consolas", 9)); Text = ($comparison.ReportText + "`r`n`r`nAudit log: $logPath")
            }
            $resForm.Controls.Add($resTxt)
            [void]$resForm.ShowDialog($form)

            if (-not $comparison.IsBetter) {
                $rb = [System.Windows.Forms.MessageBox]::Show(
                    "Performance did not measurably improve. Roll back (remove) the exclusions you just added?",
                    "Rollback Recommended", "YesNo", "Warning"
                )
                if ($rb -eq [System.Windows.Forms.DialogResult]::Yes) {
                    Invoke-RollbackExclusions -Items $selected
                    $null = Write-AuditLog -EventTitle "EXCLUSIONS ROLLED BACK" -Body (($selected | ForEach-Object { "[$($_.Mode)] $($_.Kind): $($_.Value)" }) -join "`r`n")
                    $lblStatus.Text = "Exclusions rolled back via Remove-MpPreference."
                }
            }
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Error: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
        }
    }

    $btnRun.Add_Click({
        $nums = & $getUiNumbers
        if (-not $nums) { return }
        $btnRun.Enabled = $false
        $btnApply.Enabled = $false
        $grid.Rows.Clear()
        $lblSkipped.Text = ""
        [System.Windows.Forms.Application]::DoEvents()

        try {
            $res = Invoke-DefenderAssessment -DurationSec $nums.Sec -AvgCpuGate $nums.Avg -PeakCpuGate $nums.Peak `
                -StatusCallback $uiStatus -SampleCallback $uiSample

            $script:BaselineResult = $res
            $logPath = Write-AuditLog -EventTitle "BASELINE ASSESSMENT" -Body (Get-AssessmentLogText $res)
            $lblStatus.Text  = $res.Summary
            $lblMetrics.Text = "Avg over run -> System CPU: $($res.AvgSystemCpu)% (Peak $($res.PeakSystemCpu)%) | System Mem: $($res.AvgSystemMemPct)% | Defender CPU (all): $($res.AvgCpu)% (Peak $($res.PeakCpu)%) | Defender Mem (all): $($res.AvgDefenderMemMB) MB | Breakdown: $($res.DefenderBreakdown)"

            foreach ($r in $res.Recommendations) {
                $idx = $grid.Rows.Add()
                $row = $grid.Rows[$idx]
                $row.Tag = $r
                # CRITICAL items are shown but NOT pre-selected
                $row.Cells["Apply"].Value  = (-not $r.HighRisk)
                $row.Cells["Type"].Value   = $r.Type
                $row.Cells["Risk"].Value   = if ($r.HighRisk) { "CRITICAL" } else {
                    switch ($r.Type) { 'File' { 'Low-Mod' } 'Folder' { 'Mod-High' } 'Process' { 'High' } 'Extension' { 'Very High' } }
                }
                if ($r.HighRisk) {
                    $row.DefaultCellStyle.BackColor = [System.Drawing.Color]::MistyRose
                    $row.Cells["Risk"].Style.ForeColor = [System.Drawing.Color]::DarkRed
                    $row.Cells["Risk"].Style.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
                    $row.Cells["Risk"].ToolTipText = $r.HighRiskReason
                    $row.Cells["Type"].ToolTipText = $r.HighRiskReason
                }
                $row.Cells["Target"].Value = $r.Target
                $row.Cells["Share"].Value  = "$($r.SharePct)%"
                $row.Cells["Why"].Value    = $r.Justification
                if ($r.Contextual) {
                    $row.Cells["Mode"].Value = $ModeContextual     # lower-risk option preselected
                    $row.Cells["Target"].ToolTipText = "Contextual: $($r.Contextual.ExclusionValue)"
                } else {
                    $row.Cells["Mode"].Value    = $ModeStandard
                    $row.Cells["Mode"].ReadOnly = $true
                }
            }

            if ($res.Skipped.Count -gt 0) {
                $lblSkipped.Text = "$($res.Skipped.Count) heavy item(s) hidden - scan activity not tied to any program, nothing to exclude: " +
                    (($res.Skipped | Select-Object -First 3 | ForEach-Object { "$($_.Target)" }) -join "; ") + ". See audit log."
            }

            if ($res.Recommendations.Count -gt 0) {
                $btnApply.Enabled = $true
                $ask = [System.Windows.Forms.MessageBox]::Show(
                    "$($res.Summary)`n`nWould you like to review the executive risk acceptance details now?",
                    "Exclusion Recommendation", "YesNo", "Warning"
                )
                if ($ask -eq [System.Windows.Forms.DialogResult]::Yes) { & $showRiskAndApply }
            } else {
                [System.Windows.Forms.MessageBox]::Show($res.Summary, "Assessment Result", "OK", "Information") | Out-Null
            }
        } catch {
            $lblStatus.Text = "Error: $($_.Exception.Message)"
        } finally {
            $btnRun.Enabled = $true
        }
    })

    $btnApply.Add_Click({ & $showRiskAndApply })
    [void]$form.ShowDialog()
    exit
}

# ==============================================================================
# MODE B: CONSOLE MODE
# ==============================================================================
Write-Host "`nDefender AV Auto-Assessor (console mode)" -ForegroundColor White
Write-Host ("Contextual exclusions supported: {0}" -f $script:ContextualSupported) -ForegroundColor DarkGray
Write-Host "Reproduce the slow workload as soon as recording starts." -ForegroundColor DarkGray
$null = Read-Host "Press Enter to start the $Seconds-second baseline recording"

$consoleStatus = { param($msg) Write-Host "[*] $msg" -ForegroundColor Cyan }
$consoleSample = {
    param($smp, $elapsed)
    Write-Host ("`r    [{0,3}s] SysCPU {1,6}% | SysMem {2,6}% | Defender CPU (all) {3,6}% | Defender Mem (all) {4,8} MB   " -f `
        $elapsed, $smp.SysCpu, ([math]::Round([double]$smp.SysMemPct, 1)), $smp.DefCpu, $smp.DefMemMB) -NoNewline -ForegroundColor DarkGray
}

$baselineRes = Invoke-DefenderAssessment -DurationSec $Seconds -AvgCpuGate $MinAvgCpu -PeakCpuGate $MinPeakCpu `
    -StatusCallback $consoleStatus -SampleCallback $consoleSample
Write-Host ""
$null = Write-AuditLog -EventTitle "BASELINE ASSESSMENT" -Body (Get-AssessmentLogText $baselineRes)

Write-Host "`n=== Baseline Assessment Summary ===" -ForegroundColor Yellow
Write-Host $baselineRes.Summary
Write-Host "Total System CPU : Avg $($baselineRes.AvgSystemCpu)% | Peak $($baselineRes.PeakSystemCpu)%"
Write-Host "Total System Mem : Avg $($baselineRes.AvgSystemMemPct)% | Peak $($baselineRes.PeakSystemMemPct)%"
Write-Host "Defender CPU     : Avg $($baselineRes.AvgCpu)% | Peak $($baselineRes.PeakCpu)%  (all Defender processes combined)"
Write-Host "  Breakdown      : $($baselineRes.DefenderBreakdown)"
Write-Host "Non-Defender CPU : Avg $($baselineRes.AvgNonDefenderCpu)% | Peak $($baselineRes.PeakNonDefenderCpu)%"
Write-Host "Defender Memory  : Avg $($baselineRes.AvgDefenderMemMB) MB | Peak $($baselineRes.PeakDefenderMemMB) MB"

if ($baselineRes.Skipped.Count -gt 0) {
    Write-Host "`nHidden - scan activity not tied to any program (cannot be excluded):" -ForegroundColor DarkRed
    $baselineRes.Skipped | Format-Table Type, Target, SharePct, Reason -AutoSize -Wrap | Out-Host
}

if ($baselineRes.Recommendations.Count -eq 0) { exit }

Write-Host "`nRecommended Exclusions:" -ForegroundColor Green
$baselineRes.Recommendations |
    Select-Object Type, @{ n = 'Risk'; e = { if ($_.HighRisk) { 'CRITICAL' } else { 'Normal' } } }, Target, SharePct, DurationMs, @{ n = 'Contextual'; e = { if ($_.Contextual) { 'Available' } else { '-' } } } |
    Format-Table -AutoSize | Out-Host

$review = Read-Host "Review the executive risk acceptance details for these recommendations? (Y/N)"
if ($review -notmatch '^[Yy]') { exit }

# Per-recommendation decision: Contextual / Standard / Skip
$approved = @()
$n = $baselineRes.Recommendations.Count
$i = 0
foreach ($r in $baselineRes.Recommendations) {
    $i++
    Write-Host "`n================ RECOMMENDATION $i of $n ================" -ForegroundColor Red
    Write-Host "$($r.Type): $($r.Target)" -ForegroundColor White
    if ($r.HighRisk) {
        Write-Host "!!! CRITICAL RISK: $($r.HighRiskReason)" -ForegroundColor Red
    }
    Write-Host "Why: $($r.Justification)" -ForegroundColor Gray

    Write-Host "`n--- OPTION S: STANDARD EXCLUSION ---" -ForegroundColor Yellow
    Write-Host $r.RiskBlurb -ForegroundColor Yellow

    if ($r.Contextual) {
        Write-Host "`n--- OPTION C: CONTEXTUAL EXCLUSION (LOWER RISK, RECOMMENDED) ---" -ForegroundColor Green
        Write-Host $r.Contextual.RiskBlurb -ForegroundColor Green
        Write-Host "Exclusion value: $($r.Contextual.ExclusionValue)" -ForegroundColor DarkGray
        $ans = Read-Host "`nChoose: [C] Contextual (recommended), [S] Standard, [N] Skip"
    } else {
        $ans = Read-Host "`nChoose: [S] Apply standard exclusion, [N] Skip"
    }

    if ($ans -match '^[Cc]' -and $r.Contextual) {
        $approved += New-ApprovedItem -Recommendation $r -UseContextual $true
    } elseif ($ans -match '^[Ss]') {
        $approved += New-ApprovedItem -Recommendation $r -UseContextual $false
    } else {
        Write-Host "Skipped." -ForegroundColor DarkGray
    }
}

if ($approved.Count -eq 0) {
    Write-Host "`n[-] No exclusions were selected. Nothing applied." -ForegroundColor Gray
    exit
}

$riskText = Get-RiskAcceptanceText -Items $approved
Write-Host "`n================ FINAL EXECUTIVE RISK ACCEPTANCE ================" -ForegroundColor Red
Write-Host $riskText -ForegroundColor Yellow

$approve = Read-Host "`nDo you accept these risks and want to apply these $($approved.Count) exclusion(s) now? (Y/N)"
if ($approve -notmatch '^[Yy]') {
    Write-Host "[-] Risk not accepted. No exclusions were applied." -ForegroundColor Gray
    exit
}

$critical = @($approved | Where-Object { $_.HighRisk })
if ($critical.Count -gt 0) {
    Write-Host "`n$($critical.Count) of these exclusion(s) are rated CRITICAL risk:" -ForegroundColor Red
    $critical | ForEach-Object { Write-Host "  [$($_.Mode)] $($_.Kind): $($_.Value)" -ForegroundColor Red }
    $typed = Read-Host "Type ACCEPT to approve the CRITICAL items too, or anything else to drop them and continue with the rest"
    if ($typed -cne 'ACCEPT') {
        $approved = @($approved | Where-Object { -not $_.HighRisk })
        Write-Host "[-] CRITICAL items dropped." -ForegroundColor Gray
        if ($approved.Count -eq 0) {
            Write-Host "[-] Nothing left to apply." -ForegroundColor Gray
            exit
        }
        $riskText = Get-RiskAcceptanceText -Items $approved
    }
}

$applyErrors = Invoke-ApplyExclusions -Items $approved
$null = Write-AuditLog -EventTitle "EXCLUSIONS APPLIED (RISK ACCEPTED)" -Body ($riskText + "`r`n`r`nApplied values:`r`n" + (($approved | ForEach-Object { "  [$($_.Mode)] $($_.Kind): $($_.Value)" }) -join "`r`n"))
if ($applyErrors.Count -gt 0) {
    Write-Warning ("Some exclusions failed to apply:`n" + ($applyErrors -join "`n"))
}
Write-Host "[+] Applied $($approved.Count - $applyErrors.Count) exclusion(s) via Add-MpPreference." -ForegroundColor Green

$missing = Test-ExclusionsActive -Items $approved
if ($missing.Count -gt 0) {
    Write-Warning ("These exclusions could not be confirmed in Get-MpPreference (possibly Tamper Protection, Intune/GPO policy, or hidden from local admins):`n" + ($missing -join "`n"))
}

$runVerify = Read-Host "`nMeasure whether performance is better now? Repeat the exact same workload right after pressing Y (Y/N)"
if ($runVerify -match '^[Yy]') {
    $afterRes = Invoke-DefenderAssessment -DurationSec $Seconds -AvgCpuGate $MinAvgCpu -PeakCpuGate $MinPeakCpu `
        -StatusCallback { param($msg) Write-Host "[Verify] $msg" -ForegroundColor Magenta } -SampleCallback $consoleSample
    Write-Host ""

    $comparison = Compare-DefenderPerformance -Before $baselineRes -After $afterRes -AppliedItems $approved
    $logPath    = Write-AuditLog -EventTitle "BEFORE VS AFTER VERIFICATION" -Body $comparison.ReportText

    Write-Host "`n$($comparison.ReportText)" -ForegroundColor $(if ($comparison.IsBetter) { "Green" } else { "Yellow" })
    if ($logPath) { Write-Host "Audit log saved to: $logPath" -ForegroundColor DarkGray }

    if (-not $comparison.IsBetter) {
        if ((Read-Host "`nPerformance did not measurably improve. Roll back these exclusions now? (Y/N)") -match '^[Yy]') {
            Invoke-RollbackExclusions -Items $approved
            $null = Write-AuditLog -EventTitle "EXCLUSIONS ROLLED BACK" -Body (($approved | ForEach-Object { "[$($_.Mode)] $($_.Kind): $($_.Value)" }) -join "`r`n")
            Write-Host "[+] Exclusions rolled back via Remove-MpPreference." -ForegroundColor Cyan
        }
    }
}
