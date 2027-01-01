@echo off
rem ==========================================================================
rem DISCLAIMER: For use only on networks and devices you own or are authorized to manage.
rem Use of this software or its source code is entirely at your own risk; all consequences
rem are your sole responsibility and unrelated to this project.
rem Full terms: LICENSE-EULA.txt and DISCLAIMER.md.
rem ==========================================================================
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

rem ---- Evil Limiter（Windows 版）一次性安装脚本 ----------------------
rem 1) 用 pip 安装 Python 依赖
rem 2) 安装 Npcap（scapy 在 Windows 上收发以太网帧必需的抓包驱动）
rem 需要管理员权限（脚本会自动请求提权）。
rem ---------------------------------------------------------------

net session >nul 2>&1
if errorlevel 1 (
    echo 正在请求管理员权限...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

set "PY=python"
where python >nul 2>&1
if errorlevel 1 (
    where py >nul 2>&1
    if errorlevel 1 (
        echo [错误] 未在 PATH 中找到 Python 3，请先从 https://www.python.org 安装 Python 3.9 及以上版本。
        pause
        exit /b 1
    )
    set "PY=py -3"
)

echo [1/2] 正在安装 Python 依赖...
%PY% -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo [错误] pip 安装失败，请检查网络或代理后重试。
    pause
    exit /b 1
)

echo [2/2] 正在检查 Npcap...
sc query npcap >nul 2>&1
if not errorlevel 1 (
    echo Npcap 已安装。
    goto :done
)
if exist "%SystemRoot%\System32\Npcap\wpcap.dll" (
    echo Npcap 已安装。
    goto :done
)

set "NPCAP_VER=1.90"
set "NPCAP_EXE=%TEMP%\npcap-%NPCAP_VER%.exe"
if exist "%~dp0npcap-%NPCAP_VER%.exe" (
    set "NPCAP_EXE=%~dp0npcap-%NPCAP_VER%.exe"
) else (
    if not exist "%NPCAP_EXE%" (
        echo 正在从 npcap.com 下载 Npcap %NPCAP_VER% ...
        powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri 'https://npcap.com/dist/npcap-%NPCAP_VER%.exe' -OutFile '%NPCAP_EXE%' -UseBasicParsing"
    )
    if not exist "%NPCAP_EXE%" (
        echo [错误] Npcap 下载失败。请到 https://npcap.com 手动下载安装后，再重新运行本脚本。
        pause
        exit /b 1
    )
)

echo.
echo Npcap 免费版没有静默安装参数，接下来会弹出安装窗口，请按提示操作：
echo   - 点击 “I Agree”（同意许可协议）
echo   - 保持默认选项，点击 “Install”（可勾选 WinPcap API 兼容模式）
echo   - 完成后点击 “Finish”
echo.
"%NPCAP_EXE%" /winpcap_mode=yes
if errorlevel 1 (
    echo [错误] Npcap 安装程序返回错误，请手动运行 %NPCAP_EXE%
    pause
    exit /b 1
)

ping -n 3 127.0.0.1 >nul
sc query npcap >nul 2>&1
if errorlevel 1 (
    echo [警告] 安装后未检测到 Npcap 服务，可能需要重启电脑，或安装被取消。
) else (
    echo Npcap 安装成功。
)

:done
echo.
echo 安装完成。请双击 evillimiter.bat（会自动请求管理员权限）启动程序。
pause
endlocal