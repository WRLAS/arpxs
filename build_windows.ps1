param(
    [string]$Python = 'python',
    [string]$Iscc = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $root

$pythonCommand = Get-Command $Python -ErrorAction SilentlyContinue
if ($pythonCommand) { $Python = $pythonCommand.Source }
if (-not (Test-Path -LiteralPath $Python)) { throw "Python not found: $Python" }

if (-not $Iscc) {
    $isccCommand = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($isccCommand) { $Iscc = $isccCommand.Source }
}
if (-not $Iscc) {
    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        'C:\Program Files\Inno Setup 7\ISCC.exe',
        'C:\Program Files (x86)\Inno Setup 7\ISCC.exe',
        'C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
    )
    $Iscc = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
if (-not $Iscc -or -not (Test-Path -LiteralPath $Iscc)) { throw 'Inno Setup compiler not found; install Inno Setup 6/7 or pass -Iscc.' }

& $Python -m PyInstaller `
    --noconfirm --clean --onefile --windowed --uac-admin `
    --name EvilLimiter `
    --icon "$root\assets\app.ico" `
    --paths "$root" `
    --add-data "$root\evillimiter\web;evillimiter\web" `
    --hidden-import webview.platforms.winforms `
    --hidden-import webview.platforms.edgechromium `
    --exclude-module matplotlib `
    "$root\evillimiter\gui_entry.py"
if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }

& $Iscc "$root\installer.iss"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE" }

$exe = Join-Path $root 'dist\EvilLimiter.exe'
$setup = Join-Path $root 'dist\EvilLimiter-1.5.0-Setup.exe'
foreach ($path in @($exe, $setup)) {
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing build output: $path" }
    Get-Item -LiteralPath $path | Select-Object FullName, Length, LastWriteTime
    Get-FileHash -LiteralPath $path -Algorithm SHA256 | Select-Object Hash
}
