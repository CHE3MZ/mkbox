param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'uninstall')]
    [string]$Action,
    [string]$MkboxExe = '',
    [string]$AccountName = 'mkbox-sandbox'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security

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

function Uninstall-Sandbox {
    # Remove any profile an older install left behind, before the account goes.
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPath -like "*\$SandboxUser" -or $_.LocalPath -like "*\$SandboxUser.*" } |
        ForEach-Object { Remove-CimInstance -Force -ErrorAction SilentlyContinue }
    Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users') -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $SandboxUser -or $_.Name -like "$SandboxUser.*" } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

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
    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        if ($Mode -eq 'grant') {
            # Start inheritable propagation in the background so setup does not
            # block on large profile trees.
            Start-Job -ScriptBlock {
                param($Path, $User)
                icacls $Path /grant "${User}:(OI)(CI)(RX)" 2>$null | Out-Null
            } -ArgumentList $root, $SandboxUser | Out-Null
        } else {
            icacls $root /remove:g $SandboxUser 2>$null | Out-Null
        }
    }
}

Assert-Administrator

switch ($Action) {
    'install' {
        Install-Sandbox
        Set-ReadAccess 'grant'
        Grant-RunnerAccess $MkboxExe
        if ($MkboxExe) {
            & $MkboxExe --fence install
            if ($LASTEXITCODE -ne 0) { throw "mkbox: egress fence install failed ($LASTEXITCODE)." }
        }
    }
    'uninstall' {
        if ($MkboxExe) {
            & $MkboxExe --fence uninstall
            if ($LASTEXITCODE -ne 0) { throw "mkbox: egress fence uninstall failed ($LASTEXITCODE)." }
        }
        Revoke-RunnerAccess $MkboxExe
        Set-ReadAccess 'revoke'
        Uninstall-Sandbox
    }
}