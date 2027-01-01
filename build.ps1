#Requires -Version 5.1
<#
.SYNOPSIS
  Validate, test, and copy only runtime files from this dev folder into the installed plugin folder.
.PARAMETER Dest
  Installed plugin folder. Default: $HOME\.gemini\config\plugins\autoclave
.PARAMETER SkipTests
  Skip running the unit tests before deploying.
.PARAMETER SkipNative
  Skip building and staging the optional Rust native prefilter (also removes any stale deployed lib\_native\).
#>
param(
    [string]$Dest = (Join-Path $HOME '.gemini\config\plugins\autoclave'),
    [switch]$SkipTests,
    [switch]$SkipNative
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-StrictValidate {
    param([Parameter(Mandatory)][string]$Target)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = @(& agy plugin validate --strict $Target 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $lines = @($raw | ForEach-Object { [regex]::Replace($_.ToString(), '\x1b\[[0-9;]*[A-Za-z]', '') })
    foreach ($line in $lines) { Write-Host $line }
    if ($code -ne 0) { throw "agy plugin validate --strict failed for $Target ($code)" }
    $countLines = @($lines | Where-Object { $_ -match '\bskills\s+\d+' -and $_ -match '\bmcpServers\s+\d+' })
    if ($countLines.Count -ne 1) {
        throw "Could not parse component counts from agy plugin validate output for $Target"
    }
    $pairs = @([regex]::Matches($countLines[0], '([A-Za-z]+)\s+(\d+)') | ForEach-Object {
        "$($_.Groups[1].Value)=$($_.Groups[2].Value)"
    })
    if ($pairs.Count -eq 0) {
        throw "Empty component counts from agy plugin validate output for $Target"
    }
    return ($pairs -join ', ')
}

function Format-ShippedReadme {
    param([Parameter(Mandatory)][string]$SourcePath)
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $text = [System.IO.File]::ReadAllText($SourcePath, $utf8NoBom)
    $pattern = '(?ms)\r?\nFrom a source checkout \([^\r\n]*\):\r?\n\r?\n```powershell\r?\n.*?```\r?\n?'
    $match = [regex]::Match($text, $pattern)
    if (-not $match.Success) {
        throw "Expected source-checkout block not found in $SourcePath"
    }
    $stripped = $text.Remove($match.Index, $match.Length).TrimEnd("`r", "`n") + "`n"
    if ($stripped -match 'build\.ps1' -or $stripped -match 'discover -s tests') {
        throw "Shipped README still references unshipped source-only commands (build.ps1 or tests/)"
    }
    return $stripped
}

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

# Build optional zero-dep Rust native prefilter when cargo is present and -SkipNative is not set.
$NativeSrcDir = Join-Path $SrcFull 'native'
$NativeStageDir = Join-Path $SrcFull 'lib\_native'
$DeployNative = $false
if (-not $SkipNative -and (Test-Path -LiteralPath (Join-Path $NativeSrcDir 'Cargo.toml'))) {
    $cargoExe = Get-Command cargo -ErrorAction SilentlyContinue
    if ($cargoExe) {
        Push-Location $NativeSrcDir
        try {
            & $cargoExe.Source build --release
            if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed ($LASTEXITCODE)" }
        } finally {
            Pop-Location
        }
        $builtDll = Join-Path $NativeSrcDir 'target\release\autoclave_prefilter.dll'
        if (-not (Test-Path -LiteralPath $builtDll)) {
            throw "Expected native shared library not found: $builtDll"
        }
        New-Item -ItemType Directory -Force -Path $NativeStageDir | Out-Null
        # Stage only the compiled shared library (no *.pdb, *.lib, *.exp).
        @(Get-ChildItem -LiteralPath $NativeStageDir -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'autoclave_prefilter.dll' }) | Remove-Item -Recurse -Force
        Copy-Item -LiteralPath $builtDll -Destination (Join-Path $NativeStageDir 'autoclave_prefilter.dll') -Force
        $DeployNative = $true
    } else {
        Write-Host 'cargo not found in PATH; deploying pure-Python fallback without native prefilter.'
    }
}

# Prepare shipped README (strip source-checkout-only tests/ and build.ps1 block) before touching Dest.
$ShippedReadme = Format-ShippedReadme -SourcePath (Join-Path $Src 'README.md')

# Validate source before deploying and record component counts.
$SrcCounts = Invoke-StrictValidate -Target $SrcFull

if (-not $SkipTests) {
    $prevNoNative = $env:AUTOCLAVE_NO_NATIVE
    Push-Location $SrcFull
    try {
        if (-not $DeployNative) {
            $env:AUTOCLAVE_NO_NATIVE = '1'
        }
        & python -B -m unittest discover -s tests -p 'test_*.py'
        if ($LASTEXITCODE -ne 0) { throw "Tests failed ($LASTEXITCODE)" }
    } finally {
        if (-not $DeployNative) {
            if ($null -eq $prevNoNative) {
                Remove-Item Env:AUTOCLAVE_NO_NATIVE -ErrorAction SilentlyContinue
            } else {
                $env:AUTOCLAVE_NO_NATIVE = $prevNoNative
            }
        }
        Pop-Location
    }
}

# Sync in place (never delete the Dest folder itself: running processes may hold handles on it).
# 1) Remove top-level items not on the allowlist.
@(Get-ChildItem -LiteralPath $Dest -Force | Where-Object { $_.Name -notin $Runtime }) | Remove-Item -Recurse -Force
# 2) Mirror each allowlisted item; robocopy /MIR also deletes stale files inside folders.
foreach ($r in $Runtime) {
    $s = Join-Path $SrcFull $r
    if ($r -eq 'README.md') {
        $destReadme = Join-Path $Dest 'README.md'
        [System.IO.File]::WriteAllText($destReadme, $ShippedReadme, [System.Text.UTF8Encoding]::new($false))
    } elseif (Test-Path -LiteralPath $s -PathType Container) {
        $xdArgs = @('__pycache__', '.pytest_cache')
        if (-not $DeployNative -and $r -eq 'lib') {
            $xdArgs += '_native'
        }
        $rcArgs = @($s, (Join-Path $Dest $r), '/MIR', '/R:2', '/W:1', '/XD') + $xdArgs + @('/XF', '*.pyc', '*.pdb', '*.lib', '*.exp', '/NFL', '/NDL', '/NJH', '/NJS', '/NP')
        & robocopy @rcArgs | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy failed for $r ($LASTEXITCODE)" }
        if (-not $DeployNative -and $r -eq 'lib') {
            $staleNative = Join-Path $Dest 'lib\_native'
            if (Test-Path -LiteralPath $staleNative) {
                Remove-Item -LiteralPath $staleNative -Recurse -Force
            }
        }
    } else {
        Copy-Item -LiteralPath $s -Destination $Dest -Force
    }
}

$DstCounts = Invoke-StrictValidate -Target $Dest
if ($DstCounts -ne $SrcCounts) {
    throw "Component count mismatch after deploy: Src=[$SrcCounts] Dest=[$DstCounts]"
}
Write-Host "Deployed to $Dest ($DstCounts)"
