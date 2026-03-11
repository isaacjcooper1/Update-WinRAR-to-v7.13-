<#
SYNOPSIS
    Updates WinRAR to v7.13+ silently

DESCRIPTION
    This script updates WinRAR to v7.13+ silently, optionally creates an Exchange Online rule
    to quarantine/block external .rar attachments, and hunts for suspicious .lnk and
    executables in Startup/TEMP/LOCALAPPDATA. Can quarantine findings.

AUTHOR
    Isaac Cooper

DATE
    01-29-2026
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [Version]$MinVersion = [Version]'7.13',
    [string]$DownloadUrl64 = 'https://www.rarlab.com/rar/winrar-x64-713.exe',
    [string]$DownloadUrl32 = 'https://www.rarlab.com/rar/wrar713.exe',
    [string]$ExpectedSha256 = '',   
    [switch]$CreateExchangeRule,
    [ValidateSet('Quarantine','Reject')][string]$ExchangeAction = 'Quarantine',
    [string]$ExchangeRuleName = 'Block RAR Attachments from External Senders',
    [switch]$ScanPersistence,
    [int]$DaysBack = 14,
    [switch]$Remediate,
    [string]$LogFolder = 'C:\ProgramData\WinRAR-Mitigation\Logs'
)

# ---------------------------
# Helpers & logging
# ---------------------------
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
$transcript = Join-Path $LogFolder ("WinRAR-Mitigation_{0:yyyyMMdd_HHmmss}.log" -f (Get-Date))
Start-Transcript -Path $transcript -Force | Out-Null

function Write-Info { param([string]$msg) Write-Host "[INFO] $msg" -ForegroundColor Cyan }
function Write-Warn { param([string]$msg) Write-Warning $msg }
function Write-Err  { param([string]$msg) Write-Error $msg }

# ---------------------------
# Version detection
# ---------------------------
function Get-WinRARInfo {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\'
    )
    $result = $null
    foreach ($root in $paths) {
        if (Test-Path $root) {
            Get-ChildItem $root | ForEach-Object {
                $p = Join-Path $root $_.PSChildName
                $props = Get-ItemProperty -Path $p -ErrorAction SilentlyContinue
                if ($props.DisplayName -match '^WinRAR(\s|$)') {
                    $result = [PSCustomObject]@{
                        DisplayName = $props.DisplayName
                        DisplayVersion = $props.DisplayVersion
                        UninstallString = $props.UninstallString
                        Publisher = $props.Publisher
                        InstallLocation = $props.InstallLocation
                        RegistryKey = $p
                    }
                }
            }
        }
    }
    return $result
}

function Test-VersionGe {
    param([Parameter(Mandatory)][Version]$Current,[Parameter(Mandatory)][Version]$Minimum)
    return ($Current -ge $Minimum)
}

# ---------------------------
# Download & validate
# ---------------------------
function Get-Installer {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$OutFile,
        [string]$ExpectedSha256
    )
    Write-Info "Downloading $Url ..."
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 600

    if ($ExpectedSha256) {
        Write-Info "Validating SHA-256 against expected value..."
        $comp = (Get-FileHash -Path $OutFile -Algorithm SHA256).Hash.ToLower()
        if ($comp -ne $ExpectedSha256.ToLower()) {
            throw "SHA-256 mismatch. Expected: $ExpectedSha256, Got: $comp"
        } else {
            Write-Info "SHA-256 OK."
        }
    }

    Write-Info "Checking Authenticode signature..."
    $sig = Get-AuthenticodeSignature -FilePath $OutFile
    if ($sig.Status -ne 'Valid') {
        Write-Warn "Signature status: $($sig.Status). Publisher: $($sig.SignerCertificate.Subject)"
    } else {
        Write-Info "Signature valid. Publisher: $($sig.SignerCertificate.Subject)"
    }
}

# ---------------------------
# Silent install (tries both switches: -s and /S)
# ---------------------------
function Install-WinRAR {
    param(
        [Parameter(Mandatory)][string]$InstallerPath
    )
    Write-Info "Launching silent installer (first try with '-s')..."
    $proc = Start-Process -FilePath $InstallerPath -ArgumentList '-s' -PassThru -Wait -WindowStyle Hidden
    if ($proc.ExitCode -ne 0) {
        Write-Warn "Installer returned code $($proc.ExitCode). Retrying with '/S'..."
        $proc2 = Start-Process -FilePath $InstallerPath -ArgumentList '/S' -PassThru -Wait -WindowStyle Hidden
        if ($proc2.ExitCode -ne 0) {
            throw "Installer failed. ExitCodes: $($proc.ExitCode), $($proc2.ExitCode)"
        }
    }
    Write-Info "Installation completed."
}

# ---------------------------
# Close running WinRAR before update
# ---------------------------
function Stop-WinRARProcesses {
    Get-Process -Name 'WinRAR','Rar','UnRAR' -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Info "Stopping process $($_.Name) (PID $($_.Id))"
        $_ | Stop-Process -Force
    }
}

# ---------------------------
# Exchange Online transport rule
# ---------------------------
function Ensure-ExchangeRule {
    param(
        [Parameter(Mandatory)][string]$RuleName,
        [ValidateSet('Quarantine','Reject')][string]$Action = 'Quarantine'
    )
    Write-Info "Connecting to Exchange Online..."
    try {
        if (-not (Get-Module -Name ExchangeOnlineManagement -ListAvailable)) {
            throw "ExchangeOnlineManagement module not found. Install-Module ExchangeOnlineManagement"
        }
        Import-Module ExchangeOnlineManagement -ErrorAction Stop
        if (-not (Get-ConnectionInformation)) {
            Connect-ExchangeOnline -ShowBanner:$false -ErrorAction Stop
        }
    } catch {
        throw "Failed to connect to Exchange Online: $_"
    }

    $existing = Get-TransportRule -ErrorAction SilentlyContinue | Where-Object {$_.Name -eq $RuleName}
    if ($null -ne $existing) {
        Write-Info "Rule '$RuleName' already exists. Skipping creation."
        return
    }

    $rarFamily = @('rar','r00','r01','r02','r03','r04','r05','r06','r07','r08','r09')
    $params = @{
        Name = $RuleName
        FromScope = 'NotInOrganization'
        AttachmentExtensionMatchesWords = $rarFamily
        Mode = 'Enforce'
        Comments = 'Mitigation: block/quarantine RAR archives from external senders.'
        StopRuleProcessing = $true
    }

    if ($Action -eq 'Quarantine') {
        $params['Quarantine'] = $true
    } else {
        $params['RejectMessageReasonText'] = 'RAR archives from external senders are blocked. Please resend using ZIP.'
    }

    New-TransportRule @params | Out-Null
    Write-Info "Created rule '$RuleName' with action '$Action'."
}

# ---------------------------
# Persistence and TEMP hunts
# ---------------------------
function Expand-KnownFolders {
    [PSCustomObject]@{
        UserStartup   = [IO.Path]::Combine($Env:APPDATA, 'Microsoft\Windows\Start Menu\Programs\Startup')
        CommonStartup = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
        Temp          = $Env:TEMP
        LocalAppData  = $Env:LOCALAPPDATA
    }
}

function Resolve-LnkTarget {
    param([Parameter(Mandatory)][string]$LnkPath)
    $wsh = New-Object -ComObject WScript.Shell
    try {
        $s = $wsh.CreateShortcut($LnkPath)
        [PSCustomObject]@{
            TargetPath = $s.TargetPath
            Arguments  = $s.Arguments
            WorkingDir = $s.WorkingDirectory
            IconPath   = $s.IconLocation
        }
    } finally {
        [System.Runtime.Interopservices.Marshal]::ReleaseComObject($wsh) | Out-Null
    }
}

function Scan-StartupAndTemp {
    param([int]$DaysBack = 14, [switch]$Remediate, [string]$LogFolder)

    $outLnk = Join-Path $LogFolder "suspicious_startup_links.csv"
    $outExe = Join-Path $LogFolder "suspicious_temp_executables.csv"
    $quarantine = "C:\ProgramData\SecurityQuarantine\$(Get-Date -Format yyyyMMdd)"
    if ($Remediate) { New-Item -ItemType Directory -Path $quarantine -Force | Out-Null }

    $folders = Expand-KnownFolders

    # --- Scan Startup (.lnk)
    $lnkFindings = @()
    foreach ($sf in @($folders.UserStartup, $folders.CommonStartup)) {
        if (-not (Test-Path $sf)) { continue }
        Get-ChildItem -Path $sf -Filter *.lnk -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $meta = Resolve-LnkTarget -LnkPath $_.FullName
            $suspicious = $false
            $reason = @()

            if ($meta.TargetPath -match '\\AppData\\Local\\Temp' -or
                $meta.TargetPath -match '\\Temp\\' -or
                $meta.TargetPath -like '\\\\*' -or
                $meta.TargetPath -match '^([A-Z]:\\Users\\[^\\]+\\AppData\\Local)') {
                $suspicious = $true; $reason += 'Target in TEMP/LOCALAPPDATA/UNC'
            }

            if ([IO.Path]::GetFileName($meta.TargetPath) -match '^(cmd|powershell|wscript|cscript)\.exe$' -and
                ($meta.Arguments -match 'AppData|Temp|http|https|\\\.js|\.vbs|\.ps1')) {
                $suspicious = $true; $reason += 'Interpreter with suspicious args'
            }

            if ($suspicious) {
                $lnkFindings += [PSCustomObject]@{
                    When         = Get-Date
                    LnkPath      = $_.FullName
                    TargetPath   = $meta.TargetPath
                    Arguments    = $meta.Arguments
                    Reasons      = ($reason -join '; ')
                }
                if ($Remediate) {
                    $dest = Join-Path $quarantine ([IO.Path]::GetFileName($_.FullName))
                    Move-Item -Path $_.FullName -Destination $dest -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    if ($lnkFindings.Count) { $lnkFindings | Export-Csv -NoTypeInformation -Path $outLnk }

    # --- Scan executables in TEMP and LOCALAPPDATA
    $cutoff = (Get-Date).AddDays(-1 * [Math]::Abs($DaysBack))
    $exeFindings = @()
    foreach ($root in @($folders.Temp, $folders.LocalAppData)) {
        if (-not (Test-Path $root)) { continue }
        Get-ChildItem -Path $root -Recurse -Include *.exe -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -ge $cutoff -or $_.LastWriteTime -ge $cutoff } |
            ForEach-Object {
                $sig = Get-AuthenticodeSignature -FilePath $_.FullName
                $publisher = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
                $isUnsignedOrUnknown = ($sig.Status -ne 'Valid') -or ($publisher -eq '')

                if ($isUnsignedOrUnknown) {
                    $exeFindings += [PSCustomObject]@{
                        When         = Get-Date
                        FilePath     = $_.FullName
                        SizeKB       = [Math]::Round($_.Length/1KB,2)
                        Created      = $_.CreationTime
                        Modified     = $_.LastWriteTime
                        SigStatus    = $sig.Status
                        Publisher    = $publisher
                    }
                    if ($Remediate) {
                        $dest = Join-Path $quarantine (($_.FullName -replace '[:\\\/]','_'))
                        Move-Item -Path $_.FullName -Destination $dest -Force -ErrorAction SilentlyContinue
                    }
                }
            }
    }
    if ($exeFindings.Count) { $exeFindings | Export-Csv -NoTypeInformation -Path $outExe }

    [PSCustomObject]@{
        SuspiciousLinks = $lnkFindings.Count
        SuspiciousExecutables = $exeFindings.Count
        QuarantinePath = if ($Remediate) { $quarantine } else { '' }
        LnkCsv = if (Test-Path $outLnk) { $outLnk } else { '' }
        ExeCsv = if (Test-Path $outExe) { $outExe } else { '' }
    }
}

# ---------------------------
# Main: Update WinRAR
# ---------------------------
try {
    Write-Info "Checking existing WinRAR installation..."
    $info = Get-WinRARInfo
    $needInstall = $true
    if ($info -and $info.DisplayVersion) {
        $current = [Version]$info.DisplayVersion
        if (Test-VersionGe -Current $current -Minimum $MinVersion) {
            Write-Info "WinRAR is present ($current) and meets >= $MinVersion. No update required."
            $needInstall = $false
        } else {
            Write-Info "WinRAR found ($current), needs update to >= $MinVersion."
        }
    } else {
        Write-Info "WinRAR not found—will install."
    }

    if ($needInstall) {
        Stop-WinRARProcesses
        $is64 = $env:PROCESSOR_ARCHITECTURE -eq 'AMD64'
        $url  = if ($is64) { $DownloadUrl64 } else { $DownloadUrl32 }
        $tmp  = Join-Path $env:TEMP ("winrar_installer_{0}.exe" -f ([IO.Path]::GetRandomFileName()))
        Get-Installer -Url $url -OutFile $tmp -ExpectedSha256 $ExpectedSha256
        Install-WinRAR -InstallerPath $tmp
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue

        $post = Get-WinRARInfo
        if ($post.DisplayVersion) {
            Write-Info "WinRAR now at version $($post.DisplayVersion)."
            if ([Version]$post.DisplayVersion -lt $MinVersion) {
                Write-Warn "Installed version is still < $MinVersion. Verify download URL/version."
            }
        } else {
            Write-Warn "Could not verify WinRAR post-install from registry."
        }
    }

    # Optional: Exchange Online mitigation rule
    if ($CreateExchangeRule) {
        Ensure-ExchangeRule -RuleName $ExchangeRuleName -Action $ExchangeAction
    }

    # Optional: IOC sweep
    if ($ScanPersistence) {
        $summary = Scan-StartupAndTemp -DaysBack $DaysBack -Remediate:$Remediate -LogFolder $LogFolder
        Write-Info ("IOC sweep summary: {0}" -f ($summary | ConvertTo-Json -Compress))
    }

} catch {
    Write-Err $_.Exception.Message
    exit 1
} finally {
    Stop-Transcript | Out-Null
}
