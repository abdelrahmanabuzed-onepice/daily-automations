param(
    [string]$PackageRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$PythonExe = "C:\Program Files\Python311\python.exe",
    [switch]$DryRun,
    [switch]$RunCheck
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

    Write-Host "[1/3] Verifying 17:00 Career & Project Progress sidecar integrity..." -ForegroundColor Cyan
    & $PythonExe -m daily_automations.core.scheduler --verify-sidecar
    if ($LASTEXITCODE -ne 0) {
        throw "17:00 sidecar integrity check failed! Aborting schedule setup."
    }

    Write-Host "[2/3] Registering DailyAuto R1 (09:00) and R2 (20:30) Windows tasks..." -ForegroundColor Cyan
    $cmdArgs = @("-m", "daily_automations.core.scheduler", "--register", "--package-root", $PackageRoot, "--python-exe", $PythonExe)
    if ($DryRun) {
        $cmdArgs += "--dry-run"
        Write-Host "(DryRun mode enabled - no live Windows tasks will be modified)" -ForegroundColor Yellow
    }
    & $PythonExe @cmdArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Task registration failed with exit code $LASTEXITCODE"
    }

    if ($RunCheck -and -not $DryRun) {
        Write-Host "[3/3] Querying registered task status..." -ForegroundColor Cyan
        & $PythonExe -m daily_automations.core.scheduler --status
        if ($LASTEXITCODE -ne 0) {
            throw "Scheduled task status check failed with exit code $LASTEXITCODE"
        }
    } else {
        Write-Host "[3/3] Setup complete." -ForegroundColor Green
    }
}
finally {
    $env:PYTHONPATH = $prevPythonPath
}
