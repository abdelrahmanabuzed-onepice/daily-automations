param(
    [string]$PackageRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$PythonExe = "C:\Program Files\Python311\python.exe",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path (Join-Path $PackageRoot "src\daily_automations"))) {
    throw "Invalid PackageRoot: $PackageRoot (missing src\daily_automations)"
}
if (-not (Test-Path $PythonExe)) {
    throw "Python executable not found: $PythonExe"
}

$prevPythonPath = $env:PYTHONPATH
try {
    $env:PYTHONPATH = Join-Path $PackageRoot "src"

    Write-Host "[1/2] Removing DailyAuto R1 & R2 Windows tasks (17:00 sidecar untouched)..." -ForegroundColor Cyan
    $cmdArgs = @("-m", "daily_automations.core.scheduler", "--unregister")
    if ($DryRun) {
        $cmdArgs += "--dry-run"
        Write-Host "(DryRun mode enabled - no live Windows tasks will be deleted)" -ForegroundColor Yellow
    }
    & $PythonExe @cmdArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Task removal failed with exit code $LASTEXITCODE"
    }

    Write-Host "[2/2] Confirming 17:00 sidecar remains intact..." -ForegroundColor Cyan
    & $PythonExe -m daily_automations.core.scheduler --verify-sidecar
    if ($LASTEXITCODE -ne 0) {
        throw "17:00 sidecar integrity check failed!"
    }
    Write-Host "Uninstall check complete." -ForegroundColor Green
}
finally {
    $env:PYTHONPATH = $prevPythonPath
}
