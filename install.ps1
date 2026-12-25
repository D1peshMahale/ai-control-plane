# DHM Intelligence — 1-Command Installer (Windows PowerShell)
$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "===============================================" -ForegroundColor Green
Write-Host "  DHM Intelligence — AI Control Plane Setup" -ForegroundColor Green
Write-Host "===============================================" -ForegroundColor Green
Write-Host ""

if (-not (Test-Path ".env")) {
    Write-Host "No .env file found. Let's configure your private API key (stays 100% local)." -ForegroundColor Cyan
    Write-Host "Choose your primary AI provider:"
    Write-Host "  1) Google Gemini (default)"
    Write-Host "  2) OpenAI"
    Write-Host "  3) Groq"
    Write-Host "  4) Skip for now (edit .env manually later)"
    $choice = Read-Host "Enter 1, 2, 3, or 4 [1]"
    if ([string]::IsNullOrWhiteSpace($choice)) { $choice = "1" }

    $envLines = @("ENFORCEMENT_MODE=monitor")
    if ($choice -eq "1") {
        $key = Read-Host "Paste GEMINI_API_KEY"
        $envLines += "GEMINI_API_KEY=$key"
        $envLines += "DEFAULT_MODEL=gemini/gemini-3.5-flash-lite"
    } elseif ($choice -eq "2") {
        $key = Read-Host "Paste OPENAI_API_KEY"
        $envLines += "OPENAI_API_KEY=$key"
        $envLines += "DEFAULT_MODEL=openai/gpt-4o-mini"
    } elseif ($choice -eq "3") {
        $key = Read-Host "Paste GROQ_API_KEY"
        $envLines += "GROQ_API_KEY=$key"
        $envLines += "DEFAULT_MODEL=groq/llama-3.3-70b-versatile"
    }

    $envLines | Set-Content -Path ".env" -Encoding UTF8
    Write-Host "Created local .env in safe MONITOR mode." -ForegroundColor Green
} else {
    Write-Host "Found existing .env file (keeping your settings)." -ForegroundColor DarkGray
}

$dockerOk = $false
if (Get-Command docker -ErrorAction SilentlyContinue) {
    try {
        docker info *> $null
        if ($LASTEXITCODE -eq 0) { $dockerOk = $true }
    } catch { $dockerOk = $false }
}

if ($dockerOk) {
    docker compose up -d --build
    Write-Host "DHM Intelligence is LIVE at http://localhost:8000/dashboard/" -ForegroundColor Green
    exit 0
}

if (-not (Test-Path ".venv")) {
    python -m venv .venv
}
& .\.venv\Scripts\pip.exe install --quiet --upgrade pip
& .\.venv\Scripts\pip.exe install --quiet -r requirements.txt
& .\.venv\Scripts\uvicorn.exe app.main:app --host 0.0.0.0 --port 8000
