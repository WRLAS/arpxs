# ==========================================================================
# 【免责声明】本项目仅限在拥有或已获明确授权的网络和设备上使用。
# 在适用法律允许的最大范围内，安装、使用本软件、本项目源代码或衍生作品所产生的
# 一切风险、损失与后果，均由使用者自行承担，与本项目作者、贡献者、维护者及
# 分发者无关。完整条款见 LICENSE-EULA.txt 与 DISCLAIMER.md。
# ==========================================================================
# Evil Limiter（Windows 版）启动器主逻辑
# 由 evillimiter.bat 调用，负责：管理员提权 -> 定位 Python -> 启动中文控制台。
# 注意：本文件必须以 UTF-8 with BOM 保存，否则 Windows PowerShell 5.1 会按 GBK 误读中文。
[CmdletBinding()]
param(
    [switch]$Elevated,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Pause-IfInteractive {
    try {
        if (-not [Console]::IsInputRedirected) {
            Write-Host ''
            [void](Read-Host '按回车键退出')
        }
    } catch { }
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $scriptDir

$extraArgs = @()
if ($null -ne $Rest) { $extraArgs = @($Rest) }

if (-not (Test-Admin)) {
    Write-Host '正在请求管理员权限...'
    # 以管理员身份重新运行本脚本（会弹出 UAC 提示，并在新窗口中打开程序）
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"' + $PSCommandPath + '"'), '-Elevated')
    foreach ($a in $extraArgs) {
        if ($a -match '\s') { $argList += ('"' + $a + '"') } else { $argList += $a }
    }
    try {
        Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs | Out-Null
        exit 0
    } catch {
        Write-Host '[错误] 管理员权限请求失败，或你拒绝了 UAC 授权提示。' -ForegroundColor Red
        Write-Host '       请重新双击 evillimiter.bat，并在弹出的提示中点击“是”。'
        Pause-IfInteractive
        exit 1
    }
}

function Find-Python {
    foreach ($name in @('python', 'python3')) {
        $cmds = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue
        foreach ($c in $cmds) {
            if (-not $c.Source) { continue }
            if ($c.Source -match 'WindowsApps') { continue }  # 跳过 Microsoft Store 占位程序
            try {
                $ver = & $c.Source -c "import sys; print(sys.version_info[0])" 2>$null
                if ($LASTEXITCODE -eq 0 -and ("$ver".Trim() -eq '3')) {
                    return @{ Exe = $c.Source; Prefix = @() }
                }
            } catch { }
        }
    }
    $py = Get-Command 'py' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($py) {
        try {
            $ver = & $py.Source -3 -c "import sys; print(sys.version_info[0])" 2>$null
            if ($LASTEXITCODE -eq 0 -and ("$ver".Trim() -eq '3')) {
                return @{ Exe = $py.Source; Prefix = @('-3') }
            }
        } catch { }
    }
    return $null
}

# ---- 已具备管理员权限：启动程序 ----
try {
    $python = Find-Python
    if ($null -eq $python) {
        Write-Host '[错误] 未找到可用的 Python 3，请先安装 Python 3.9 及以上版本（安装时勾选 Add python.exe to PATH）。' -ForegroundColor Red
        Pause-IfInteractive
        exit 1
    }

    $env:PYTHONIOENCODING = 'utf-8'
    $env:PYTHONUTF8 = '1'

    $pyArgs = @()
    $pyArgs += $python.Prefix
    $pyArgs += @('-m', 'evillimiter.evillimiter')
    $pyArgs += $extraArgs

    & $python.Exe @pyArgs
    $code = $LASTEXITCODE
} catch {
    Write-Host ('[错误] 启动失败：' + $_.Exception.Message) -ForegroundColor Red
    $code = 1
}

if ($code -ne 0) {
    Write-Host ''
    Write-Host ('[错误] 程序异常退出（退出码 ' + $code + '）。请查看上方报错信息。') -ForegroundColor Red
    Pause-IfInteractive
}
exit $code