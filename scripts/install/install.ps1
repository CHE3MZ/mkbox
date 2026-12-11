#!/usr/bin/env pwsh
# Install mkbox from a GitHub release.
# Usage: pwsh install.ps1
#   MKBOX_VERSION       release tag to install (defaults to the latest)
#   MKBOX_INSTALL_DIR   directory to install into (defaults to ~/.local/bin)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
  # Newer PowerShell uses the platform TLS defaults; nothing to do.
}

$repo = 'CHE3MZ/mkbox'
$version = $env:MKBOX_VERSION
if (-not $version) {
  $latest = Invoke-RestMethod "https://api.github.com/repos/$repo/releases/latest"
  $version = $latest.tag_name
}
if (-not $version.StartsWith('v')) {
  $version = "v$version"
}

$arch = try { [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { $env:PROCESSOR_ARCHITECTURE }
$target = switch ($arch) {
  'Arm64' { 'aarch64-pc-windows-msvc' }
  'X64' { 'x86_64-pc-windows-msvc' }
  'AMD64' { 'x86_64-pc-windows-msvc' }
  default { throw "unsupported Windows architecture: $arch" }
}
$asset = "mkbox-$target.zip"
$url = "https://github.com/$repo/releases/download/$version/$asset"

$tmp = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $tmp | Out-Null

try {
  Invoke-WebRequest -Uri $url -OutFile (Join-Path $tmp $asset)
  Invoke-WebRequest -Uri "$url.sha256" -OutFile (Join-Path $tmp "$asset.sha256")

  $expected = (Get-Content (Join-Path $tmp "$asset.sha256") -Raw).Split()[0].ToLower()
  $actual = (Get-FileHash (Join-Path $tmp $asset) -Algorithm SHA256).Hash.ToLower()
  if ($expected -ne $actual) {
    throw "checksum mismatch for $asset"
  }

  Expand-Archive -Path (Join-Path $tmp $asset) -DestinationPath $tmp -Force

  $installDir = if ($env:MKBOX_INSTALL_DIR) { $env:MKBOX_INSTALL_DIR } else { Join-Path $env:USERPROFILE '.local\bin' }
  New-Item -ItemType Directory -Force -Path $installDir | Out-Null
  $dest = Join-Path $installDir 'mkbox.exe'
  Copy-Item (Join-Path $tmp 'mkbox.exe') $dest -Force
  Unblock-File -Path $dest -ErrorAction SilentlyContinue

  Write-Host "Installed mkbox to $dest"
  $userPath = [string][Environment]::GetEnvironmentVariable('Path', 'User')
  if (($userPath -split ';') -notcontains $installDir) {
    Write-Host "Add $installDir to your PATH to use mkbox."
  }
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}