<#
.SYNOPSIS
  Portable one-time bootstrap & environment check for the global `game-re` skill.
  Safe to run on any Windows machine after cloning or copying `game-re`.
#>
[CmdletBinding()]
param(
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$SkillRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $SkillRoot '.venv\Scripts\python.exe'

Write-Host "=== game-re Bootstrap ===" -ForegroundColor Cyan
Write-Host "Skill Root : $SkillRoot"

$uv = Get-Command uv -ErrorAction SilentlyContinue
if ($uv) {
    Write-Host "uv         : $($uv.Source)"
    $syncArgs = @('sync', '--python', '3.11', '--project', $SkillRoot)
    if ($Offline) { $syncArgs += '--offline' }
    Write-Host "Syncing isolated Python 3.11 venv..." -ForegroundColor Yellow
    & $uv.Source @syncArgs
    if ($LASTEXITCODE -ne 0) {
        throw "uv sync failed (exit $LASTEXITCODE)."
    }
} else {
    # Avoid WindowsApps store stub by verifying the candidate actually runs
    $pyCmd = $null
    foreach ($cand in @('py', 'python', 'python3')) {
        $c = Get-Command $cand -ErrorAction SilentlyContinue
        if ($c -and $c.Source -notlike '*\WindowsApps\*') {
            $pyCmd = $c.Source
            break
        }
    }
    if (-not $pyCmd) {
        throw "Neither 'uv' nor a working Python 3.11+ was found. Install uv first: powershell -ExecutionPolicy ByPass -c 'irm https://astral.sh/uv/install.ps1 | iex'"
    }
    Write-Host "Python     : $pyCmd"
    $venvDir = Join-Path $SkillRoot '.venv'
    if (-not (Test-Path $VenvPython)) {
        if ($pyCmd -like '*\py.exe') { & $pyCmd -3 -m venv $venvDir } else { & $pyCmd -m venv $venvDir }
    }
    & $VenvPython -m pip install --upgrade pip
    & $VenvPython -m pip install "capstone>=5.0.0"
}

if (-not (Test-Path $VenvPython)) {
    throw "Expected venv python not found at $VenvPython"
}

& $VenvPython -c "import capstone, sqlite3; print('Core deps  : OK (capstone=' + capstone.__version__ + ')')"

Write-Host "`n--- Optional External Tools ---" -ForegroundColor Cyan
$java = Get-Command java -ErrorAction SilentlyContinue
Write-Host ("JDK (java) : " + $(if ($java) { $java.Source } else { "not installed (only needed for Ghidra)" }))

$ghidra = $env:GHIDRA_HOME
if (-not $ghidra) {
    $ghidraCmd = Get-Command analyzeHeadless.bat -ErrorAction SilentlyContinue
    if ($ghidraCmd) { $ghidra = $ghidraCmd.Source }
}
Write-Host ("Ghidra     : " + $(if ($ghidra) { $ghidra } else { "not installed (optional C decompiler; see references/tools-setup.md)" }))

Write-Host "`nBootstrap complete! Ready to run game_re.py." -ForegroundColor Green
