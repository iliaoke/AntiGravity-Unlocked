#Requires -Version 5.1
<#
.SYNOPSIS
  Windows 11 all-in-one region unlock status / apply / restore wrapper.
#>

[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Apply,
    [switch]$Restore,
    [switch]$BuildDesktop,
    [switch]$WithRemoteSsh,
    [switch]$CreateShortcut,
    [switch]$SelfSign,
    [Alias("h")]
    [switch]$Help
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path

if ($Help -or ((-not $Status) -and (-not $Apply) -and (-not $Restore) -and (-not $BuildDesktop))) {
    $lines = @(
        "用法: powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 [选项]",
        "",
        "选项:",
        "  -Status           只读查看本机 agy CLI、VSCode 扩展 (~/.gemini/bin/agy.exe) 与桌面解锁副本状态",
        "  -Apply            对本机已安装的 agy CLI 与 VSCode 扩展应用地区解锁补丁（自动备份原文件）",
        "  -BuildDesktop     同时从官方 Antigravity 只读克隆并构建 %LOCALAPPDATA%\Programs\Antigravity-Unlocked",
        "  -WithRemoteSsh    配合 -BuildDesktop：向桌面副本注入 Remote SSH 远端 Linux 自动解锁钩子",
        "  -CreateShortcut   配合 -BuildDesktop：在桌面创建 Antigravity Unlocked 快捷方式",
        "  -SelfSign         配合 -BuildDesktop：对桌面副本执行本机自签名 Authenticode 签名",
        "  -Restore          通过 python\windows-unlock.py 从备份还原已修补的二进制（需安装 Python 3）",
        "  -Help             显示本帮助信息"
    )
    foreach ($line in $lines) {
        Write-Host $line
    }
    exit 0
}

function Resolve-PythonRunner {
    foreach ($name in @("python", "py", "python3")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        $src = $cmd.Source
        if (-not $src) { continue }
        try {
            if ($name -eq "py") {
                & $src -3 -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" *> $null
                if ($LASTEXITCODE -eq 0) {
                    return @{ Exe = $src; Prefix = @("-3") }
                }
            } else {
                & $src -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" *> $null
                if ($LASTEXITCODE -eq 0) {
                    return @{ Exe = $src; Prefix = @() }
                }
            }
        } catch {
            continue
        }
    }
    return $null
}

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
$PyRunner = Resolve-PythonRunner

if ((-not $NodeCmd) -and (-not $PyRunner)) {
    throw "未检测到可用的 Node.js 或 Python 3，请先安装其中任意一个运行环境。"
}

if ($BuildDesktop) {
    $desktopArgs = @{}
    if ($WithRemoteSsh) { $desktopArgs["WithRemoteSsh"] = $true }
    if ($CreateShortcut) { $desktopArgs["CreateShortcut"] = $true }
    if ($SelfSign) { $desktopArgs["SelfSign"] = $true }
    $global:LASTEXITCODE = 0
    & (Join-Path $ScriptDir "build-unlocked-app.ps1") @desktopArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Restore) {
    if (-not $PyRunner) {
        throw "-Restore 需要安装 Python 3 环境运行 python\windows-unlock.py restore；也可从 %LOCALAPPDATA%\antigravity-region-unlock\backups 手动还原 .orig 备份。"
    }
    $pyArgs = @() + $PyRunner.Prefix + @((Join-Path $RootDir "python\windows-unlock.py"), "restore")
    & $PyRunner.Exe @pyArgs
    exit $LASTEXITCODE
}

$AnyFailed = $false

if ($Apply) {
    if ($NodeCmd) {
        Write-Host "==> [agy CLI] 应用地区解锁"
        & $NodeCmd.Source (Join-Path $RootDir "unlock.js") cli --apply
        if ($LASTEXITCODE -ne 0) { $AnyFailed = $true }
        Write-Host "==> [VSCode 扩展后端] 检测并解锁 %USERPROFILE%\.gemini\bin\agy.exe"
        $userHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
        $vsBin = Join-Path $userHome ".gemini\bin\agy.exe"
        if (Test-Path -LiteralPath $vsBin -PathType Leaf) {
            & $NodeCmd.Source (Join-Path $RootDir "unlock.js") vscode --apply
            if ($LASTEXITCODE -ne 0) { $AnyFailed = $true }
        } else {
            Write-Host "    未检测到 $vsBin，跳过 VSCode 扩展后端"
        }
    } else {
        $pyArgs = @() + $PyRunner.Prefix + @((Join-Path $RootDir "python\windows-unlock.py"), "patch")
        & $PyRunner.Exe @pyArgs
        if ($LASTEXITCODE -ne 0) { $AnyFailed = $true }
    }
}

if ($Status -or $Apply -or $BuildDesktop) {
    if ($NodeCmd) {
        & $NodeCmd.Source (Join-Path $RootDir "unlock.js") status
        if ($LASTEXITCODE -ne 0) { $AnyFailed = $true }
    } else {
        $pyArgs = @() + $PyRunner.Prefix + @((Join-Path $RootDir "python\windows-unlock.py"), "status")
        & $PyRunner.Exe @pyArgs
        if (($Status) -and (-not $Apply) -and ($LASTEXITCODE -ne 0)) { $AnyFailed = $true }
    }
}

if ($AnyFailed) {
    exit 1
}
exit 0
