@echo off
setlocal EnableExtensions
cd /d "%~dp0"

rem Evil Limiter (Windows) launcher - ASCII only.
rem Real logic lives in launcher.ps1 (UTF-8 with BOM, safe for Chinese text).

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0launcher.ps1" %*
if errorlevel 1 (
    if not defined EVILIMITER_NO_PAUSE pause
)
endlocal