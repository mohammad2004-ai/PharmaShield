param([string]$StoreDir = '')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (Get-NetTCPConnection -LocalPort 8501 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Port 8501 is occupied. Stop the old Streamlit terminal with Ctrl+C, then retry. No process was stopped automatically.'
}
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
if ($StoreDir) {
    & '.\.venv\Scripts\python.exe' -u 'scripts\recall_demo.py' '--store-dir' $StoreDir
} else {
    & '.\.venv\Scripts\python.exe' -u 'scripts\recall_demo.py'
}
exit $LASTEXITCODE
