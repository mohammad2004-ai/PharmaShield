param([string]$StoreDir = '')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (Get-NetTCPConnection -LocalPort 8501 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Port 8501 is occupied. Stop the old Streamlit terminal with Ctrl+C, then retry. No process was stopped automatically.'
}
$pythonExe = if (Test-Path '.\.venv\Scripts\python.exe') {
    '.\.venv\Scripts\python.exe'
} elseif (Test-Path '.\.venv\python.exe') {
    '.\.venv\python.exe'
} else {
    throw 'Virtual environment Python not found under .\.venv\Scripts\python.exe or .\.venv\python.exe.'
}
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
if ($StoreDir) {
    & $pythonExe -u 'scripts\recall_demo.py' '--store-dir' $StoreDir
} else {
    & $pythonExe -u 'scripts\recall_demo.py'
}
exit $LASTEXITCODE
