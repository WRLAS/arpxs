param(
    [Parameter(Mandatory = $true)]
    [string]$Target,
    [string]$Rate = '5bit',
    [double]$Hold = 10,
    [string]$Json = (Join-Path $env:TEMP 'live-limit-result.json'),
    [string]$Log = (Join-Path $env:TEMP 'live-limit-test.log'),
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location -LiteralPath $root
& $Python "$root\tests\live_limit_test.py" `
    --target $Target --rate $Rate --hold $Hold `
    --baseline 5 --release 5 --json $Json *> $Log
exit $LASTEXITCODE
