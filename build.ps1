#Requires -Version 5.1
<#
.SYNOPSIS
  Copy only runtime files from this dev folder into the installed plugin folder, then validate.
.PARAMETER Dest
  Installed plugin folder. Default: $HOME\.gemini\config\plugins\autoclave
.PARAMETER SkipTests
  Skip running the unit tests before deploying.
#>
param(
    [string]$Dest = (Join-Path $HOME '.gemini\config\plugins\autoclave'),
    [switch]$SkipTests
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Runtime allowlist: everything else (tests, dotfiles, build.ps1) stays in dev.
$Runtime = @('plugin.json', 'README.md', 'LICENSE', 'assets', 'lib', 'skills')
$Src = $PSScriptRoot

if (-not (Test-Path -LiteralPath (Join-Path $Dest 'plugin.json'))) { throw "Dest is not a plugin folder (no plugin.json): $Dest" }
# Normalize both paths (resolves relative paths against $PWD, strips trailing separators) before comparing.
$SrcFull = (Resolve-Path -LiteralPath $Src).ProviderPath.TrimEnd('\', '/')
$DestFull = (Resolve-Path -LiteralPath $Dest).ProviderPath.TrimEnd('\', '/')
if ($SrcFull -eq $DestFull -or $DestFull.StartsWith("$SrcFull\", 'OrdinalIgnoreCase') -or $SrcFull.StartsWith("$DestFull\", 'OrdinalIgnoreCase')) {
    throw "Dest overlaps source: Src=$SrcFull Dest=$DestFull"
}
$Dest = $DestFull
foreach ($r in $Runtime) { if (-not (Test-Path -LiteralPath (Join-Path $Src $r))) { throw "Missing runtime item: $r" } }

if (-not $SkipTests) {
    Push-Location (Join-Path $Src 'tests')
    try { python -B -m unittest -q; if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)" } }
    finally { Pop-Location }
}

# Sync in place (never delete the Dest folder itself: running processes may hold handles on it).
# 1) Remove top-level items not on the allowlist.
Get-ChildItem -LiteralPath $Dest -Force | Where-Object { $_.Name -notin $Runtime } | Remove-Item -Recurse -Force
# 2) Mirror each allowlisted item; robocopy /MIR also deletes stale files inside folders.
foreach ($r in $Runtime) {
    $s = Join-Path $Src $r
    if (Test-Path -LiteralPath $s -PathType Container) {
        robocopy $s (Join-Path $Dest $r) /MIR /XD __pycache__ .pytest_cache /XF *.pyc /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy failed for $r ($LASTEXITCODE)" }
    } else {
        Copy-Item -LiteralPath $s -Destination $Dest -Force
    }
}

agy plugin validate --strict $Dest
if ($LASTEXITCODE -ne 0) { throw "agy plugin validate failed ($LASTEXITCODE)" }
Write-Host "Deployed to $Dest"
