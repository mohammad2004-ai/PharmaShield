@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-demo.ps1" %*
exit /b %ERRORLEVEL%
