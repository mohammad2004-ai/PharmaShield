param([string]$DataRoot = 'data/runtime/app')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$pythonExe = if (Test-Path '.\.venv\Scripts\python.exe') {
    '.\.venv\Scripts\python.exe'
} elseif (Test-Path '.\.venv\python.exe') {
    '.\.venv\python.exe'
} else {
    throw 'Virtual environment Python not found under .\.venv\Scripts\python.exe or .\.venv\python.exe.'
}
if (Get-NetTCPConnection -LocalPort 8501 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Port 8501 is occupied. Stop the old Streamlit terminal with Ctrl+C, then retry. No process was stopped automatically.'
}
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
if (!$env:OLLAMA_CHAT_MODEL) { $env:OLLAMA_CHAT_MODEL = 'qwen3:4b-instruct' }
if (!$env:OLLAMA_EMBEDDING_MODEL) { $env:OLLAMA_EMBEDDING_MODEL = 'bge-m3:latest' }
$env:OLLAMA_TIMEOUT_SECONDS = '300'
$env:PHARMASHIELD_APP_DATA = $DataRoot
& $pythonExe -m streamlit run 'src\pharmashield\app\streamlit_app.py' --server.address 127.0.0.1 --server.port 8501 --server.maxUploadSize 25 --server.headless true --browser.gatherUsageStats false
