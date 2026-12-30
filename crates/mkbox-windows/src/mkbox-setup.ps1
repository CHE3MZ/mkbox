param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'uninstall')]
    [string]$Action,
    [string]$MkboxExe = '',
    [string]$AccountName = 'mkbox-sandbox'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$MkboxExe = $MkboxExe.Trim('"')

$SandboxUser = $AccountName
$SandboxGroup = "$AccountName-users"
$StateKey = 'HKLM:\SOFTWARE\mkbox'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Error 'mkbox setup must run from an elevated PowerShell session.'
        exit 1
    }
}

function New-SandboxPassword {
    $bytes = New-Object byte[] 32
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return [Convert]::ToBase64String($bytes)
}

function Install-Sandbox {
    if (-not (Get-LocalGroup -Name $SandboxGroup -ErrorAction SilentlyContinue)) {
        New-LocalGroup -Name $SandboxGroup -Description 'mkbox sandbox users' | Out-Null
    }

    $password = New-SandboxPassword
    $secure = ConvertTo-SecureString $password -AsPlainText -Force
    if (Get-LocalUser -Name $SandboxUser -ErrorAction SilentlyContinue) {
        Set-LocalUser -Name $SandboxUser -Password $secure
    }
    else {
        New-LocalUser -Name $SandboxUser -Password $secure -PasswordNeverExpires -AccountNeverExpires -UserMayNotChangePassword -Description 'mkbox sandbox account' | Out-Null
    }

    Add-LocalGroupMember -Group 'Users' -Member $SandboxUser -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group $SandboxGroup -Member $SandboxUser -ErrorAction SilentlyContinue

    $special = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    New-Item -Path $special -Force | Out-Null
    New-ItemProperty -Path $special -Name $SandboxUser -Value 0 -PropertyType DWord -Force | Out-Null

    $protected = [Security.Cryptography.ProtectedData]::Protect(
        [Text.Encoding]::UTF8.GetBytes($password),
        $null,
        [Security.Cryptography.DataProtectionScope]::LocalMachine
    )
    New-Item -Path $StateKey -Force | Out-Null
    New-ItemProperty -Path $StateKey -Name 'SandboxUser' -Value $SandboxUser -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $StateKey -Name 'SandboxPassword' -Value ([Convert]::ToBase64String($protected)) -PropertyType String -Force | Out-Null

}

# Windows creates a profile folder on the first logon even when the registry
# hive is never loaded. Remove the folder and its profile record before the
# account goes, taking ownership first so a deleted SID cannot block deletion.
function Remove-SandboxProfile {
    $paths = @(
        Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
            Where-Object { $_.LocalPath -like "*\$SandboxUser" -or $_.LocalPath -like "*\$SandboxUser.*" } |
            ForEach-Object { $_.LocalPath }
        Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq $SandboxUser -or $_.Name -like "$SandboxUser.*" } |
            ForEach-Object { $_.FullName }
    )
    foreach ($path in ($paths | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        try {
            takeown /F $path /R /D Y 2>$null | Out-Null
            icacls $path /grant '*S-1-5-32-544:(OI)(CI)F' /T 2>$null | Out-Null
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
        } catch {
            # Continue with the rest of the uninstall if a profile is in use.
        }
    }
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPath -like "*\$SandboxUser" -or $_.LocalPath -like "*\$SandboxUser.*" } |
        ForEach-Object {
            try {
                Remove-CimInstance -InputObject $_ -ErrorAction Stop
            } catch {
                # Continue if the record is already gone.
            }
        }
}

function Uninstall-Sandbox {
    Remove-SandboxProfile
    if (Get-LocalUser -Name $SandboxUser -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name $SandboxUser
    }
    if (Get-LocalGroup -Name $SandboxGroup -ErrorAction SilentlyContinue) {
        Remove-LocalGroup -Name $SandboxGroup
    }
    Remove-Item -Path $StateKey -Recurse -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -Name $SandboxUser -ErrorAction SilentlyContinue
    # Remove the per-user state: the setup script and the capability SID file.
    Remove-Item -Path (Join-Path $env:LOCALAPPDATA 'mkbox') -Recurse -Force -ErrorAction SilentlyContinue
}

function Revoke-RunnerAccess {
    param([string]$Exe)
    if (-not $Exe) { return }
    icacls $Exe /remove:g $SandboxUser 2>$null | Out-Null
    $dir = Split-Path $Exe -Parent
    while ($dir) {
        icacls $dir /remove:g $SandboxUser 2>$null | Out-Null
        $parent = Split-Path $dir -Parent
        if (-not $parent -or $parent -eq $dir) { break }
        $dir = $parent
    }
}

# The restricted tier starts the runner binary as the sandbox account, which is a
# different user and cannot read the caller's install path by default. Grant the
# account read and execute on the binary and traverse on each ancestor.
function Grant-RunnerAccess {
    param([string]$Exe)
    if (-not $Exe) { return }
    icacls $Exe /grant "${SandboxUser}:(RX)" | Out-Null
    $dir = Split-Path $Exe -Parent
    while ($dir) {
        icacls $dir /grant "${SandboxUser}:(X)" | Out-Null
        $parent = Split-Path $dir -Parent
        if (-not $parent -or $parent -eq $dir) { break }
        $dir = $parent
    }
}

# The elevated account has read parity with the real user by default. A new local
# user cannot read the real user's profile or some system directories, so grant
# inheritable read and execute on the common roots. Deny rules for specific paths
# are stamped on the same account SID and take precedence over these grants.
function Set-ReadAccess {
    param([string]$Mode)
    $roots = @(
        $env:USERPROFILE,
        (Join-Path $env:SystemDrive 'Windows'),
        (Join-Path $env:SystemDrive 'Program Files'),
        (Join-Path $env:SystemDrive 'Program Files (x86)'),
        (Join-Path $env:SystemDrive 'ProgramData')
    )
    # Protected profile subdirectories do not inherit from the profile root, so
    # give them a direct traverse grant as well.
    $traverse = @(
        (Join-Path $env:USERPROFILE 'AppData'),
        (Join-Path $env:LOCALAPPDATA 'Temp')
    )
    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        if ($Mode -eq 'grant') {
            Start-Process -FilePath icacls -WindowStyle Hidden -ArgumentList "`"$root`"",'/grant',"`"${SandboxUser}:(OI)(CI)(RX)`"" | Out-Null
        } else {
            try {
                icacls $root /remove:g $SandboxUser 2>$null | Out-Null
            } catch {
                # Continue removing other roots if one system directory refuses.
            }
        }
    }
    foreach ($path in $traverse) {
        if (-not $path -or -not (Test-Path -LiteralPath $path)) { continue }
        if ($Mode -eq 'grant') {
            Start-Process -FilePath icacls -WindowStyle Hidden -ArgumentList "`"$path`"",'/grant',"`"${SandboxUser}:(X)`"" | Out-Null
        }
    }
}

$SetupVersion = 1
$ReportPath = Join-Path (Join-Path $env:LOCALAPPDATA 'mkbox') 'setup-error.json'

function Write-SetupError {
    param([string]$Code, [string]$Message)
    New-Item -Path (Split-Path $ReportPath -Parent) -Force | Out-Null
    @{ code = $Code; message = $Message } | ConvertTo-Json -Compress | Set-Content -Path $ReportPath -Encoding UTF8
}

try {
    Assert-Administrator

    switch ($Action) {
        'install' {
            Install-Sandbox
            Grant-RunnerAccess $MkboxExe
            Set-ReadAccess 'grant'
            if ($MkboxExe) {
                & $MkboxExe --fence install
                if ($LASTEXITCODE -ne 0) {
                    Write-SetupError 'fence_install_failed' "fence exited with $LASTEXITCODE"
                    throw "mkbox: egress fence install failed ($LASTEXITCODE)."
                }
            }
            New-ItemProperty -Path $StateKey -Name 'SetupVersion' -Value $SetupVersion -PropertyType DWord -Force | Out-Null
        }
        'uninstall' {
            if ($MkboxExe) {
                & $MkboxExe --fence uninstall
                if ($LASTEXITCODE -ne 0) {
                    Write-SetupError 'fence_uninstall_failed' "fence exited with $LASTEXITCODE"
                    throw "mkbox: egress fence uninstall failed ($LASTEXITCODE)."
                }
            }
            Revoke-RunnerAccess $MkboxExe
            Set-ReadAccess 'revoke'
            Uninstall-Sandbox
            Remove-ItemProperty -Path $StateKey -Name 'SetupVersion' -ErrorAction SilentlyContinue
        }
    }
} catch {
    if (-not (Test-Path -LiteralPath $ReportPath)) {
        $code = if ($_.Exception.Message -match 'Administrator|elevated') { 'elevation_required' } else { 'setup_failed' }
        Write-SetupError $code $_.Exception.Message
    }
    throw
}