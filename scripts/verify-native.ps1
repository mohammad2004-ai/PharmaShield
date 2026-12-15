param([ValidateSet('suite','live')][string]$Mode = 'suite')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$env:PYTHONPATH = Join-Path (Get-Location) 'src'
$env:OLLAMA_CHAT_MODEL = 'qwen3:4b-instruct'
$env:OLLAMA_EMBEDDING_MODEL = 'bge-m3:latest'
$env:OLLAMA_TIMEOUT_SECONDS = '300'
& '.\.venv\Scripts\python.exe' -u 'scripts\native_acceptance.py' "--$Mode"
exit $LASTEXITCODE
