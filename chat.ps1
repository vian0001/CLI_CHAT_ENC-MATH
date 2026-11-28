$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$VenvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $VenvPy)) {
    Write-Host "[SETUP] Pertama kali jalan - menyiapkan environment & dependency..." -ForegroundColor Cyan
    if (Get-Command py -ErrorAction SilentlyContinue) {
        py -m venv .venv
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        python -m venv .venv
    } else {
        Write-Error "Python belum terpasang. Install Python 3.10+ dari https://www.python.org/downloads/"
        exit 1
    }
    & $VenvPy -m pip install --quiet -r requirements.txt
}

& $VenvPy "$PSScriptRoot\run_chat.py" @args
