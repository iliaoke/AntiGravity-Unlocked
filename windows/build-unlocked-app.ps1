#Requires -Version 5.1
<#
.SYNOPSIS
  Windows 11 (x64 & ARM64) Antigravity Desktop isolated region-unlocked copy builder (Pure Node.js).
#>

[CmdletBinding()]
param(
    [string]$From = "",
    [string]$App = "",
    [switch]$WithRemoteSsh,
    [switch]$SelfSign,
    [string]$CertThumbprint = "",
    [switch]$CreateShortcut,
    [switch]$StageOnly,
    [switch]$NoOverwrite,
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

function Show-Usage {
    if ($IsZh) {
        $lines = @(
            "用法: powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 [选项]",
            "",
            "选项:",
            "  -From <path>            指定只读官方源目录（默认自动探测 %LOCALAPPDATA%\Programs\Antigravity 或 %ProgramFiles%\Antigravity）",
            "  -App <path>             指定输出独立目录（默认: %LOCALAPPDATA%\Programs\Antigravity-Unlocked；严禁指向官方安装目录）",
            "  -WithRemoteSsh          可选：向副本 app.asar 注入纯 Node.js Remote SSH 远端 Linux 自动解锁钩子并同步 Antigravity.exe 摘要",
            "  -SelfSign               可选：自动创建或复用当前用户自签名证书执行 Authenticode 签名",
            "  -CertThumbprint <sha1>  可选：使用指定证书指纹执行 Authenticode 签名",
            "  -CreateShortcut         可选：在当前用户桌面创建 Antigravity Unlocked 快捷方式",
            "  -StageOnly              仅在临时目录完成构建与校验，不写入最终目录",
            "  -NoOverwrite            目标目录已存在时不覆盖",
            "  -Help                   显示本帮助信息"
        )
    } else {
        $lines = @(
            "Usage: powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 [options]",
            "",
            "Options:",
            "  -From <path>            Specify read-only official source directory (auto-detects %LOCALAPPDATA%\Programs\Antigravity or %ProgramFiles%\Antigravity)",
            "  -App <path>             Specify isolated output directory (default: %LOCALAPPDATA%\Programs\Antigravity-Unlocked; never point to official directory)",
            "  -WithRemoteSsh          Optional: inject pure Node.js Remote SSH Linux auto-unlock hook into cloned app.asar and sync Antigravity.exe digest",
            "  -SelfSign               Optional: create or reuse current-user self-signed certificate for Authenticode signing",
            "  -CertThumbprint <sha1>  Optional: sign with a specific Authenticode certificate thumbprint",
            "  -CreateShortcut         Optional: create Antigravity Unlocked shortcut on current user Desktop",
            "  -StageOnly              Build and verify in a temporary staging directory only without writing final destination",
            "  -NoOverwrite            Do not overwrite if destination directory already exists",
            "  -Help                   Show this help message"
        )
    }
    foreach ($line in $lines) {
        Write-Host $line
    }
}

if ($Help) {
    Show-Usage
    exit 0
}

function Test-OfficialWindowsInstallPath {
    param([string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($CandidatePath)) { return $false }
    $full = [System.IO.Path]::GetFullPath($CandidatePath).TrimEnd('\', '/').ToLowerInvariant().Replace('\', '/')
    $officialNames = @('antigravity', 'antigravity.orig', 'antigravity ide', 'antigravity ide.orig', 'antigravity-ide', 'antigravity-ide.orig')

    $parts = @($full.Split('/') | Where-Object { $_ -ne '' })
    for ($i = 0; $i -lt $parts.Count; $i++) {
        if (
            ($i + 3 -lt $parts.Count) -and
            ($parts[$i] -eq 'appdata') -and
            ($parts[$i + 1] -eq 'local') -and
            ($parts[$i + 2] -eq 'programs') -and
            ($officialNames -contains $parts[$i + 3])
        ) {
            return $true
        }
        if (
            ($i + 1 -lt $parts.Count) -and
            (($parts[$i] -eq 'program files') -or ($parts[$i] -eq 'program files (x86)')) -and
            ($officialNames -contains $parts[$i + 1])
        ) {
            return $true
        }
    }

    $roots = @()
    if ($env:LOCALAPPDATA) {
        $roots += ([System.IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA "Programs")).TrimEnd('\', '/').ToLowerInvariant().Replace('\', '/'))
    }
    if ($env:ProgramFiles) {
        $roots += ([System.IO.Path]::GetFullPath($env:ProgramFiles).TrimEnd('\', '/').ToLowerInvariant().Replace('\', '/'))
    }
    $pf86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
    if ($pf86) {
        $roots += ([System.IO.Path]::GetFullPath($pf86).TrimEnd('\', '/').ToLowerInvariant().Replace('\', '/'))
    }

    foreach ($r in $roots) {
        foreach ($n in $officialNames) {
            $cand = "$r/$n"
            if (($full -eq $cand) -or $full.StartsWith("$cand/")) {
                return $true
            }
        }
    }
    return $false
}

function Resolve-SourceAppDir {
    param([string]$RequestedFrom)
    if (-not [string]::IsNullOrWhiteSpace($RequestedFrom)) {
        return [System.IO.Path]::GetFullPath($RequestedFrom)
    }
    $dirNames = @(
        "Antigravity.orig",
        "Antigravity",
        "antigravity",
        "Antigravity IDE.orig",
        "Antigravity IDE",
        "antigravity-ide.orig",
        "antigravity-ide"
    )
    $candidates = @()
    if ($env:LOCALAPPDATA) {
        foreach ($n in $dirNames) { $candidates += (Join-Path $env:LOCALAPPDATA "Programs\$n") }
    }
    if ($env:ProgramFiles) {
        foreach ($n in $dirNames) { $candidates += (Join-Path $env:ProgramFiles $n) }
    }
    $pf86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
    if ($pf86) {
        foreach ($n in $dirNames) { $candidates += (Join-Path $pf86 $n) }
    }
    foreach ($c in $candidates) {
        if ((Test-Path -LiteralPath $c -PathType Container) -and (Find-LanguageServerInAppDir -AppDir $c)) {
            return [System.IO.Path]::GetFullPath($c)
        }
    }
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Container) {
            return [System.IO.Path]::GetFullPath($c)
        }
    }
    throw (Select-Msg "未找到官方 Antigravity 桌面安装目录，请通过 -From <path> 手动指定。" "Official Antigravity Desktop installation directory not found; please specify it via -From <path>.")
}

function Find-LanguageServerInAppDir {
    param([string]$AppDir)
    $relCandidates = @(
        "resources\bin\language_server.exe",
        "resources\bin\language_server_windows_x64.exe",
        "resources\bin\language_server_windows_arm64.exe",
        "resources\app\extensions\antigravity\bin\language_server.exe",
        "resources\app\extensions\antigravity\bin\language_server_windows_x64.exe",
        "resources\app\extensions\antigravity\bin\language_server_windows_arm64.exe"
    )
    foreach ($rel in $relCandidates) {
        $p = Join-Path $AppDir $rel
        if (Test-Path -LiteralPath $p -PathType Leaf) {
            return $p
        }
    }
    return $null
}

function Stop-ProcessesUnderDirectory {
    param([string]$TargetDir)
    if (-not (Test-Path -LiteralPath $TargetDir)) { return }
    $prefix = ([System.IO.Path]::GetFullPath($TargetDir).TrimEnd('\') + '\').ToLowerInvariant()
    try {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
            $_.ExecutablePath -and $_.ExecutablePath.ToLowerInvariant().StartsWith($prefix)
        })
        foreach ($proc in $procs) {
            Write-Host (Select-Msg "==> 正在停止旧副本进程: $($proc.Name) (PID $($proc.ProcessId))" "==> Stopping previous copy process: $($proc.Name) (PID $($proc.ProcessId))")
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
        }
        if ($procs.Count -gt 0) { Start-Sleep -Milliseconds 600 }
    } catch {
        # Ignore WMI/CIM permission restrictions
    }
}

function Copy-DirectoryFast {
    param([string]$SourceDir, [string]$DestDir)
    New-Item -ItemType Directory -Path $DestDir -Force | Out-Null
    $robocopyCmd = Get-Command robocopy.exe -ErrorAction SilentlyContinue
    if ($robocopyCmd) {
        & $robocopyCmd.Source $SourceDir $DestDir /E /COPY:DAT /R:2 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
        $rc = $LASTEXITCODE
        $global:LASTEXITCODE = 0
        if ($rc -ge 8) {
            throw (Select-Msg "robocopy 克隆失败 (exit code: $rc)" "robocopy clone failed (exit code: $rc)")
        }
    } else {
        Get-ChildItem -LiteralPath $SourceDir -Force | Copy-Item -Destination $DestDir -Recurse -Force
    }
}

if ([string]::IsNullOrWhiteSpace($App)) {
    $userHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    $localBase = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $userHome "AppData\Local" }
    $App = Join-Path $localBase "Programs\Antigravity-Unlocked"
}
$App = [System.IO.Path]::GetFullPath($App)

if (Test-OfficialWindowsInstallPath -CandidatePath $App) {
    throw (Select-Msg "安全拦截：严禁将输出目录 -App 指向官方 Antigravity 安装目录 ($App)！" "Safety block: output directory -App must never point to official Antigravity install directory ($App)!")
}

$NodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $NodeCmd) {
    throw (Select-Msg "未检测到可用的 Node.js (node >= 18.18.0)，请先安装 Node.js 运行环境。" "Node.js (node >= 18.18.0) was not detected; please install Node.js first.")
}

if ((-not $StageOnly) -and (Test-Path -LiteralPath $App) -and $NoOverwrite) {
    throw (Select-Msg "输出目录已存在: $App （已指定 -NoOverwrite）" "Output directory already exists: $App (-NoOverwrite specified)")
}

$Src = Resolve-SourceAppDir -RequestedFrom $From
if (-not (Test-Path -LiteralPath $Src -PathType Container)) {
    throw (Select-Msg "找不到只读官方源目录: $Src" "Read-only official source directory not found: $Src")
}
$SrcLs = Find-LanguageServerInAppDir -AppDir $Src
if (-not $SrcLs) {
    $ideMarkers = @(
        (Join-Path $Src "Antigravity IDE.exe"),
        (Join-Path $Src "_\Antigravity IDE.exe")
    )
    $isStandaloneIde = $false
    foreach ($m in $ideMarkers) {
        if (Test-Path -LiteralPath $m -PathType Leaf) { $isStandaloneIde = $true; break }
    }
    if ($isStandaloneIde) {
        $delegateArgs = @((Join-Path $RootDir "unlock.js"), "build-desktop", "--from", $Src)
        if ($StageOnly) { $delegateArgs += "--stage-only" }
        & $NodeCmd.Source @delegateArgs
        exit $LASTEXITCODE
    }
    throw (Select-Msg "源目录缺少 resources\bin\language_server.exe: $Src" "Source directory is missing resources\bin\language_server.exe: $Src")
}

$AppParent = Split-Path -Parent $App
if (-not $StageOnly) {
    if ($AppParent -and (-not (Test-Path -LiteralPath $AppParent))) {
        New-Item -ItemType Directory -Path $AppParent -Force | Out-Null
    }
    $StageBase = if ($AppParent) { $AppParent } else { [System.IO.Path]::GetTempPath() }
} else {
    $StageBase = [System.IO.Path]::GetTempPath()
}

$WorkRoot = Join-Path $StageBase (".ag-win-stage-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$StageDir = Join-Path $WorkRoot (Split-Path -Leaf $App)

try {
    Write-Host (Select-Msg "==> 只读克隆 $Src -> $StageDir" "==> Cloning read-only $Src -> $StageDir")
    Copy-DirectoryFast -SourceDir $Src -DestDir $StageDir

    $StageLs = Find-LanguageServerInAppDir -AppDir $StageDir
    if (-not $StageLs) {
        throw (Select-Msg "克隆副本中未找到 language_server.exe" "language_server.exe not found in cloned copy")
    }

    $lsItem = Get-Item -LiteralPath $StageLs -Force
    if ($lsItem.IsReadOnly) { $lsItem.IsReadOnly = $false }

    Write-Host (Select-Msg "==> [1/2] 修补桌面端 language_server.exe 地区限制分支" "==> [1/2] Patching desktop language_server.exe region restriction branch")
    $prevStepSuppress = $env:AG_SUPPRESS_POST_PATCH
    $prevStepMarker = $env:AG_POST_PATCH_MARKER
    $env:AG_SUPPRESS_POST_PATCH = "1"
    $env:AG_POST_PATCH_MARKER = $null
    try {
        & $NodeCmd.Source (Join-Path $RootDir "unlock.js") desktop --apply $StageLs
        $patchStepExit = $LASTEXITCODE
    } finally {
        $env:AG_SUPPRESS_POST_PATCH = $prevStepSuppress
        $env:AG_POST_PATCH_MARKER = $prevStepMarker
    }
    if ($patchStepExit -ne 0) { throw (Select-Msg "Node.js 修补 language_server.exe 失败" "Node.js failed to patch language_server.exe") }

    $StageMainExe = Join-Path $StageDir "Antigravity.exe"
    if ($WithRemoteSsh) {
        $SrcAsar = Join-Path $Src "resources\app.asar"
        $StageAsar = Join-Path $StageDir "resources\app.asar"
        if (-not (Test-Path -LiteralPath $SrcAsar -PathType Leaf)) {
            throw (Select-Msg "未找到源 ASAR 文件: $SrcAsar" "Source ASAR file not found: $SrcAsar")
        }
        Write-Host (Select-Msg "==> [可选] 注入 Remote SSH 远端 Linux 自动地区解锁钩子并同步 Antigravity.exe 摘要" "==> [Optional] Injecting Remote SSH Linux auto-unlock hook and syncing Antigravity.exe digest")
        $asarArgs = @((Join-Path $RootDir "unlock.js"), "ssh-asar", "--src-asar", $SrcAsar, "--dest-asar", $StageAsar)
        if (Test-Path -LiteralPath $StageMainExe -PathType Leaf) {
            $mainItem = Get-Item -LiteralPath $StageMainExe -Force
            if ($mainItem.IsReadOnly) { $mainItem.IsReadOnly = $false }
            $asarArgs += @("--exe", $StageMainExe)
        }
        $asarOut = & $NodeCmd.Source @asarArgs
        if ($LASTEXITCODE -ne 0) { throw (Select-Msg "注入 Remote SSH ASAR 钩子失败" "Failed to inject Remote SSH ASAR hook") }
        $asarHash = ($asarOut | Select-Object -Last 1).ToString().Trim()
        Write-Host "    app.asar header SHA-256: $asarHash"
    }

    if ($SelfSign -or (-not [string]::IsNullOrWhiteSpace($CertThumbprint))) {
        Write-Host (Select-Msg "==> [2/2] 执行本机 Authenticode 代码签名" "==> [2/2] Applying local Authenticode code signature")
        $cert = $null
        if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
            $cert = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
                Where-Object { $_.Thumbprint -eq $CertThumbprint } | Select-Object -First 1
            if (-not $cert) {
                throw (Select-Msg "未在证书库中找到指纹为 $CertThumbprint 的代码签名证书" "Code signing certificate with thumbprint $CertThumbprint not found in certificate store")
            }
        } else {
            $subject = "CN=Antigravity Unlocked Local Code Signing"
            $cert = Get-ChildItem -Path Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
                Where-Object { ($_.Subject -eq $subject) -and ($_.NotAfter -gt (Get-Date)) } | Select-Object -First 1
            if (-not $cert) {
                $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation "Cert:\CurrentUser\My"
                Write-Host (Select-Msg "    已生成当前用户自签名代码签名证书: $($cert.Thumbprint)" "    Created current-user self-signed code signing certificate: $($cert.Thumbprint)")
            }
        }

        $signTargets = @($StageLs)
        if ($WithRemoteSsh -and (Test-Path -LiteralPath $StageMainExe -PathType Leaf)) {
            $signTargets += $StageMainExe
        }
        foreach ($st in $signTargets) {
            $sigRes = Set-AuthenticodeSignature -FilePath $st -Certificate $cert -HashAlgorithm SHA256
            if (@("Valid", "UnknownError") -notcontains $sigRes.Status.ToString()) {
                Write-Warning (Select-Msg "签名状态提示 ($st): $($sigRes.Status) - $($sigRes.StatusMessage)" "Signature status notice ($st): $($sigRes.Status) - $($sigRes.StatusMessage)")
            }
        }
    } else {
        Write-Host (Select-Msg "==> [2/2] 校验修补后的桌面端 PE32+ 状态" "==> [2/2] Verifying patched desktop PE32+ status")
        & $NodeCmd.Source (Join-Path $RootDir "unlock.js") desktop --analyze $StageLs
        if ($LASTEXITCODE -ne 0) { throw (Select-Msg "修补后校验失败" "Post-patch verification failed") }
    }

    if ($StageOnly) {
        Write-Host (Select-Msg "==> 完成 (-StageOnly): $StageDir" "==> Done (-StageOnly): $StageDir")
        exit 0
    }

    if (Test-Path -LiteralPath $App) {
        Stop-ProcessesUnderDirectory -TargetDir $App
        Remove-Item -LiteralPath $App -Recurse -Force
    }

    Move-Item -LiteralPath $StageDir -Destination $App -Force

    if ($CreateShortcut) {
        $FinalExe = Join-Path $App "Antigravity.exe"
        if (-not (Test-Path -LiteralPath $FinalExe -PathType Leaf)) { $FinalExe = Join-Path $App "Antigravity IDE.exe" }
        if (Test-Path -LiteralPath $FinalExe -PathType Leaf) {
            $DesktopDir = [Environment]::GetFolderPath("Desktop")
            $LnkPath = Join-Path $DesktopDir "Antigravity Unlocked.lnk"
            $WshShell = New-Object -ComObject WScript.Shell
            $Shortcut = $WshShell.CreateShortcut($LnkPath)
            $Shortcut.TargetPath = $FinalExe
            $Shortcut.WorkingDirectory = $App
            $Shortcut.IconLocation = "$FinalExe,0"
            $Shortcut.Description = "Antigravity Desktop (Region Unlocked Copy)"
            $Shortcut.Save()
            Write-Host (Select-Msg "==> 已创建桌面快捷方式: $LnkPath" "==> Created Desktop shortcut: $LnkPath")
        }
    }

    Write-Host (Select-Msg "==> 已生成 Windows 11 纯净地区解锁桌面副本: $App" "==> Built clean region-unlocked Windows 11 Desktop copy: $App")
    Write-Host (Select-Msg "    启动入口: $(Join-Path $App 'Antigravity.exe')" "    Entry executable: $(Join-Path $App 'Antigravity.exe')")
    Write-Host (Select-Msg "    原版官方目录保持只读未修改: $Src" "    Official source directory kept read-only and unmodified: $Src")
    & $NodeCmd.Source (Join-Path $RootDir "lib\post-patch.js")
} finally {
    if ((-not $StageOnly) -and (Test-Path -LiteralPath $WorkRoot)) {
        Remove-Item -LiteralPath $WorkRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
