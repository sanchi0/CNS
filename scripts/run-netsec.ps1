[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("backend", "frontend")]
    [string]$Component,
    [switch]$Https
)

$ErrorActionPreference = "Stop"
$projectRoot = Split-Path -Parent $PSScriptRoot

if ($Https -and $Component -ne "frontend") {
    throw "The -Https switch can only be used with -Component frontend."
}

if ($Component -eq "backend") {
    $python = Join-Path $projectRoot ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $python)) {
        throw "Backend virtual environment not found. Create it and install backend\requirements.txt first."
    }
    if (-not $env:NETSEC_DATABASE_URL) {
        Write-Host "NETSEC_DATABASE_URL is not set. Using the local SQLite database at .netsec\netsec.db."
    }

    Push-Location $projectRoot
    try {
        & $python -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
        if ($LASTEXITCODE -ne 0) {
            throw "NETSEC backend exited with code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}
else {
    $frontendPath = Join-Path $projectRoot "frontend"
    if (-not (Test-Path -LiteralPath (Join-Path $frontendPath "node_modules"))) {
        throw "Frontend dependencies are missing. Run npm install in the frontend folder first."
    }
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        throw "npm was not found. Install Node.js and add npm to PATH."
    }

    Push-Location $frontendPath
    $previousFrontendHttps = $env:NETSEC_FRONTEND_HTTPS
    try {
        $env:NETSEC_FRONTEND_HTTPS = if ($Https) { "true" } else { "false" }
        npm run dev -- --host localhost --port 5173
        if ($LASTEXITCODE -ne 0) {
            throw "NETSEC frontend exited with code $LASTEXITCODE."
        }
    }
    finally {
        if ($null -eq $previousFrontendHttps) {
            Remove-Item Env:NETSEC_FRONTEND_HTTPS -ErrorAction SilentlyContinue
        }
        else {
            $env:NETSEC_FRONTEND_HTTPS = $previousFrontendHttps
        }
        Pop-Location
    }
}
