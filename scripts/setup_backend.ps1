$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$venvDir = Join-Path $root 'backend\.venv'
$venvPy = Join-Path $venvDir 'Scripts\python.exe'

if (-not (Test-Path $venvPy)) {
    Write-Host 'Creating Python virtual environment...'
    python -m venv $venvDir
}

Write-Host 'Installing backend dependencies...'
& $venvPy -m pip install --upgrade pip
& $venvPy -m pip install -r (Join-Path $root 'backend\requirements.txt')
Write-Host 'Backend setup complete.'
