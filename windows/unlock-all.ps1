#Requires -Version 5.1
<#
.SYNOPSIS
  Windows 11 all-in-one region unlock status / apply / restore / task wrapper (Pure Node.js).
#>

[CmdletBinding()]
param(
    [switch]$Status,
    [switch]$Apply,
    [switch]$Restore,
    [switch]$Force,
    [switch]$BuildDesktop,
    [switch]$WithRemoteSsh,
    [switch]$CreateShortcut,
    [switch]$SelfSign,
    [switch]$InstallTask,
    [switch]$UninstallTask,
    [switch]$TaskStatus,
    [int]$IntervalMinutes = 10,
    [Alias("h")]
    [switch]$Help
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path

function Test-IsChineseLocale {
    foreach ($varName in @("AG_LANG", "LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG")) {
        $val = [Environment]::GetEnvironmentVariable($varName)
        if (-not [string]::IsNullOrWhiteSpace($val)) {
            $first = ($val -split ':')[0].Trim()
            if (-not [string]::IsNullOrWhiteSpace($first)) {
                return ($first -match '^(?i)(zh([_.-]|$)|chinese|chs$|cht$)')
            }
        }
    }
    $ui = [System.Globalization.CultureInfo]::CurrentUICulture.Name
    $cu = [System.Globalization.CultureInfo]::CurrentCulture.Name
    return (($ui -match '^(?i)zh') -or ($cu -match '^(?i)zh'))
}

$IsZh = Test-IsChineseLocale

function Select-Msg {
    param([string]$Zh, [string]$En)
    if ($IsZh) { return $Zh }
    return $En
}

$HasAction = $Status -or $Apply -or $Restore -or $BuildDesktop -or $InstallTask -or $UninstallTask -or $TaskStatus

if ($Help -or (-not $HasAction)) {
    if ($IsZh) {
        $lines = @(
            "用法: powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 [选项]",
            "",
            "选项:",
            "  -Status                 只读查看本机 agy CLI、VSCode 扩展 (~/.gemini/bin/agy.exe) 与桌面解锁副本状态",
            "  -Apply                  备份（写入 manifest.json）并解锁本机已安装的客户端目标",
            "  -BuildDesktop           同时从官方 Antigravity 只读克隆并构建 %LOCALAPPDATA%\Programs\Antigravity-Unlocked",
            "  -WithRemoteSsh          配合 -BuildDesktop：向桌面副本注入 Remote SSH 远端 Linux 自动解锁钩子",
            "  -CreateShortcut         配合 -BuildDesktop：在桌面创建 Antigravity Unlocked 快捷方式",
            "  -SelfSign               配合 -BuildDesktop：对桌面副本执行本机自签名 Authenticode 签名",
            "  -Restore                通过 node unlock.js restore 从 manifest.json 备份清单校验并还原已修补的二进制",
            "  -Force                  配合 -Restore：目标文件变化时仍强制从原始备份覆盖还原",
            "  -InstallTask            注册 Windows 计划任务（客户端后台静默更新后自动巡检补打）",
            "  -UninstallTask          移除 Windows 计划任务",
            "  -TaskStatus             查看 Windows 计划任务当前状态",
            "  -IntervalMinutes <N>    配合 -InstallTask 指定巡检间隔分钟数（默认 10）",
            "  -Help                   显示本帮助信息"
        )
    } else {
        $lines = @(
            "Usage: powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 [options]",
            "",
            "Options:",
            "  -Status                 Read-only status check for agy CLI, VSCode Extension (~/.gemini/bin/agy.exe), and cloned Desktop copy",
            "  -Apply                  Back up (recorded in manifest.json) and unlock all installed local client targets",
            "  -BuildDesktop           Clone official Antigravity read-only and build %LOCALAPPDATA%\Programs\Antigravity-Unlocked",
            "  -WithRemoteSsh          With -BuildDesktop: inject Remote SSH Linux auto-unlock hook into cloned Desktop copy",
            "  -CreateShortcut         With -BuildDesktop: create Antigravity Unlocked shortcut on Desktop",
            "  -SelfSign               With -BuildDesktop: apply local self-signed Authenticode signature to cloned Desktop copy",
            "  -Restore                Verify SHA-256 against manifest.json backups and restore patched binaries via node unlock.js restore",
            "  -Force                  With -Restore: force overwrite from original backup even if target file changed since patching",
            "  -InstallTask            Register Windows Scheduled Task (auto-reapply silently after background client updates)",
            "  -UninstallTask          Remove Windows Scheduled Task",
            "  -TaskStatus             Check current Windows Scheduled Task status",
            "  -IntervalMinutes <N>    With -InstallTask: specify check interval in minutes (default 10)",
            "  -Help                   Show this help message"
        )
    }
    foreach ($line in $lines) {
        Write-Host $line
    }
    exit 0
}

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $NodeCmd) {
    throw (Select-Msg "未检测到可用的 Node.js (node >= 18.18.0)，请先安装 Node.js 运行环境。" "Node.js (node >= 18.18.0) was not detected; please install Node.js first.")
}

$UnlockJs = Join-Path $RootDir "unlock.js"

if ($InstallTask) {
    & $NodeCmd.Source $UnlockJs install-task --interval-minutes $IntervalMinutes
    exit $LASTEXITCODE
}
if ($UninstallTask) {
    & $NodeCmd.Source $UnlockJs uninstall-task
    exit $LASTEXITCODE
}
if ($TaskStatus) {
    & $NodeCmd.Source $UnlockJs task-status
    exit $LASTEXITCODE
}

$PrevSuppress = $env:AG_SUPPRESS_POST_PATCH
$PrevMarker = $env:AG_POST_PATCH_MARKER
$PatchMarker = $null
if ($Apply -or $BuildDesktop) {
    $PatchMarker = Join-Path ([System.IO.Path]::GetTempPath()) ("ag-post-patch-" + [System.Guid]::NewGuid().ToString("N") + ".flag")
    $env:AG_SUPPRESS_POST_PATCH = "1"
    $env:AG_POST_PATCH_MARKER = $PatchMarker
}

$AnyFailed = $false

try {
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
        $restoreArgs = @($UnlockJs, "restore")
        if ($Force) { $restoreArgs += "--force" }
        & $NodeCmd.Source @restoreArgs
        exit $LASTEXITCODE
    }

    if ($Apply) {
        & $NodeCmd.Source $UnlockJs patch
        if ($LASTEXITCODE -ne 0) { $AnyFailed = $true }
    }

    if ($Status -or $Apply -or $BuildDesktop) {
        & $NodeCmd.Source $UnlockJs status
        if ($LASTEXITCODE -ne 0) { $AnyFailed = $true }
    }

    if ((-not $AnyFailed) -and $PatchMarker -and (Test-Path -LiteralPath $PatchMarker -PathType Leaf)) {
        $env:AG_SUPPRESS_POST_PATCH = $PrevSuppress
        $env:AG_POST_PATCH_MARKER = $PrevMarker
        & $NodeCmd.Source (Join-Path $RootDir "lib\post-patch.js")
    }
} finally {
    $env:AG_SUPPRESS_POST_PATCH = $PrevSuppress
    $env:AG_POST_PATCH_MARKER = $PrevMarker
    if ($PatchMarker -and (Test-Path -LiteralPath $PatchMarker)) {
        Remove-Item -LiteralPath $PatchMarker -Force -ErrorAction SilentlyContinue
    }
}

if ($AnyFailed) {
    exit 1
}
exit 0
