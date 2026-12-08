<#
.SYNOPSIS
  Build the release archives on Windows: the desktop app and node for Windows, and the static
  Linux node for x86_64 and aarch64. Output goes to target\release-files with SHA256SUMS.txt.

.EXAMPLE
  rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl   # once
  .\contrib\release\package.ps1
#>
$ErrorActionPreference = "Continue"   # cargo prints progress on stderr; exit codes are checked
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..") -ErrorAction Stop).Path
$version = (Select-String -Path (Join-Path $repo "Cargo.toml") -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$out = Join-Path $repo "target\release-files"
$stage = Join-Path $repo "target\release-stage"
Remove-Item -Recurse -Force $out, $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $out, $stage -ErrorAction Stop | Out-Null

function Invoke-Cargo([string[]]$CargoArgs) {
    & cargo @CargoArgs --manifest-path (Join-Path $repo "Cargo.toml")
    if ($LASTEXITCODE -ne 0) { throw "cargo $($CargoArgs -join ' ') failed" }
}

# Windows: Nothings Core and the terminal node.
Invoke-Cargo @("build", "--release", "--bin", "nothings-core", "--bin", "nothings")
$win = Join-Path $stage "nothings-$version-windows-x86_64"
New-Item -ItemType Directory -Force $win -ErrorAction Stop | Out-Null
Copy-Item (Join-Path $repo "target\release\nothings-core.exe"), (Join-Path $repo "target\release\nothings.exe"), (Join-Path $repo "LICENSE"), (Join-Path $repo "README.md") $win -ErrorAction Stop
# The fonts built into Nothings Core carry their own licences.
Copy-Item (Join-Path $repo "assets\fonts\OFL-Geist.txt"), (Join-Path $repo "assets\fonts\LICENSE-lucide.txt") $win -ErrorAction Stop
Compress-Archive -Path $win -DestinationPath (Join-Path $out "nothings-$version-windows-x86_64.zip") -ErrorAction Stop

# Linux: the static node, with the service and its installer.
foreach ($arch in "x86_64", "aarch64") {
    $target = "$arch-unknown-linux-musl"
    Invoke-Cargo @("build", "--release", "--no-default-features", "--bin", "nothings", "--target", $target)
    $name = "nothings-$version-linux-$arch"
    $dir = Join-Path $stage $name
    New-Item -ItemType Directory -Force $dir -ErrorAction Stop | Out-Null
    Copy-Item (Join-Path $repo "target\$target\release\nothings"), (Join-Path $repo "contrib\linux\install.sh"), (Join-Path $repo "contrib\linux\nothings.service"), (Join-Path $repo "docs\SERVER.md"), (Join-Path $repo "LICENSE") $dir -ErrorAction Stop
    & tar -czf (Join-Path $out "$name.tar.gz") -C $stage $name
    if ($LASTEXITCODE -ne 0) { throw "tar failed for $name" }
}

$sums = Get-ChildItem $out -File | Sort-Object Name | ForEach-Object { "{0} *{1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $_.Name }
$sums | Set-Content -Encoding ascii (Join-Path $out "SHA256SUMS.txt")
Remove-Item -Recurse -Force $stage
Write-Host "Release files for $version in $out"
Get-ChildItem $out | Format-Table Name, Length -AutoSize
