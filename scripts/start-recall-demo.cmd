@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-recall-demo.ps1" %*
exit /b %ERRORLEVEL%
