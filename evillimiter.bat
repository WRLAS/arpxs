@echo off
rem ==========================================================================
rem DISCLAIMER: For use only on networks and devices you own or are authorized to manage.
rem Use of this software or its source code is entirely at your own risk; all consequences
rem are your sole responsibility and unrelated to this project.
rem Full terms: LICENSE-EULA.txt and DISCLAIMER.md.
rem ==========================================================================
setlocal EnableExtensions
cd /d "%~dp0"

rem Evil Limiter (Windows) launcher - ASCII only.
rem Real logic lives in launcher.ps1 (UTF-8 with BOM, safe for Chinese text).

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0launcher.ps1" %*
if errorlevel 1 (
    if not defined EVILIMITER_NO_PAUSE pause
)
endlocal