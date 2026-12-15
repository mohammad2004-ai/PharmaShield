param([ValidateSet('suite','live','live-recall')][string]$Mode = 'suite')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$pythonExe = if (Test-Path '.\.venv\Scripts\python.exe') {
    '.\.venv\Scripts\python.exe'
} elseif (Test-Path '.\.venv\python.exe') {
    '.\.venv\python.exe'
} else {
    throw 'Virtual environment Python not found under .\.venv\Scripts\python.exe or .\.venv\python.exe.'
}
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
if (!$env:OLLAMA_CHAT_MODEL) { $env:OLLAMA_CHAT_MODEL = 'qwen3:4b-instruct' }
if (!$env:OLLAMA_EMBEDDING_MODEL) { $env:OLLAMA_EMBEDDING_MODEL = 'bge-m3:latest' }
$env:OLLAMA_TIMEOUT_SECONDS = '300'
& $pythonExe -u 'scripts\native_acceptance.py' "--$Mode"
exit $LASTEXITCODE
