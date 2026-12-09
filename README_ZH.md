# AntiGravity-Unlocked

[English](README.md) | **简体中文**

求Stars！！！

面向 Google Antigravity 全客户端的跨平台国家/地区限制解锁工具，全面覆盖 **桌面端**、**`agy` CLI**、**VSCode 扩展后端** 以及 **Remote SSH / WSL2 服务端**。工具通过自适应二进制指令特征匹配定位并处理地区校验分支（不硬编码版本哈希或固定偏移），在三大桌面操作系统上统一采用“原版只读保护、输出独立副本”的安全机制，且仅依赖 Node.js（`>= 18.18.0`）内置模块或 Python 3 标准库，支持 **Windows 11 (`x86-64` & `ARM64` PE32+)**、**macOS (`ARM64` Mach-O)** 与 **Linux / WSL2 (`x86-64` & `arm64` ELF64)**。

本项目最初分离自 [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) 的地区解锁核心并扩展了全平台适配，仅专注纯净的地区限制处理，不含界面注入、代理修改或其他附加改动。

## 跨平台客户端总览

| 系统平台 | 支持的客户端 | 推荐统一管理入口 | 备份默认目录 |
| :--- | :--- | :--- | :--- |
| Windows 11 (`x64` / `ARM64`) | 桌面端副本、`agy` CLI、VSCode 扩展 | `windows\unlock-all.ps1` / `python\windows-unlock.py` | `%LOCALAPPDATA%\antigravity-region-unlock\backups` |
| macOS (`Apple Silicon ARM64`) | 桌面端副本、`agy` CLI、VSCode 扩展 | `macos/build-unlocked-app.sh` / `unlock.js` | `~/Library/Application Support/antigravity-region-unlock/backups` |
| Linux / WSL2 (`x86-64` / `arm64`) | 桌面端副本、`agy` CLI、VSCode 扩展、Remote SSH / WSL2 `language_server` | `linux/build-unlocked-app.sh` / `python/linux-unlock.py` | `~/.local/state/antigravity-region-unlock/backups` |

## Windows 11 使用指南（修补与还原）

在 Windows 11 上修改或还原 `agy.exe` 与 VSCode 扩展前，请先关闭正在运行的 VSCode 与 `agy` 终端窗口，避免进程占用导致 `.exe` 文件被系统锁定。

### 1. 全客户端一键操作（推荐）

```powershell
# 查看所有客户端当前状态
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Status

# 一键修补全部（构建桌面端独立副本 + 修补 agy CLI + 修补 VSCode 扩展 + 生成桌面快捷方式）
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Apply -BuildDesktop -CreateShortcut

# 纯 Python 3 环境一键修补与一键还原（带 manifest.json 校验）
python .\python\windows-unlock.py patch
python .\python\windows-unlock.py restore

# 可选：注册/移除 Windows 计划任务（防止客户端后台静默更新后覆盖补丁）
python .\python\windows-unlock.py install-task --interval-minutes 10
python .\python\windows-unlock.py uninstall-task
```

### 2. 桌面端 (`%LOCALAPPDATA%\Programs\Antigravity-Unlocked`)

原版官方目录（`%LOCALAPPDATA%\Programs\Antigravity` 或 `%ProgramFiles%\Antigravity`）全程只读保护、不做任何修改，脚本会克隆出独立副本并修补其中的 `resources\bin\language_server.exe`。

- **修补（构建独立解锁副本）**：
  ```powershell
  # PowerShell 构建（自动调用本机 Node.js 或 Python 3，并创建桌面快捷方式）
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -CreateShortcut

  # 可选：同时向副本 app.asar 注入 Remote SSH 远端自动解锁钩子（需 Node.js）并执行本机自签名
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -WithRemoteSsh -SelfSign -CreateShortcut

  # 无 Node 环境纯 Python 3 构建独立副本
  python .\python\windows-unlock.py build-desktop

  # Node.js 单独修补已有克隆目录
  node unlock.js desktop --apply "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked"
  ```
- **还原**：
  原版客户端从未被修改，直接启动官方原版 Antigravity 即可；清理独立副本与桌面快捷方式（兼容 OneDrive 桌面重定向）：
  ```powershell
  Remove-Item "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked" -Recurse -Force
  Remove-Item (Join-Path ([Environment]::GetFolderPath("Desktop")) "Antigravity Unlocked.lnk") -Force -ErrorAction SilentlyContinue
  ```

### 3. `agy` CLI (`%LOCALAPPDATA%\agy\bin\agy.exe`)

- **修补**：
  ```powershell
  # 方式 A：Python 3（自动写入 manifest.json 备份清单，推荐）
  python .\python\windows-unlock.py patch --no-vscode --no-desktop

  # 方式 B：Node.js（自动备份至 backups\cli-unlock\）
  node unlock.js cli --apply
  ```
- **还原**：
  ```powershell
  # 若通过 windows-unlock.py 修补（如注册过计划任务请先执行 uninstall-task）
  python .\python\windows-unlock.py restore --binary "$env:LOCALAPPDATA\agy\bin\agy.exe"

  # 若通过 Node.js 修补，从 backups\cli-unlock 覆盖回原路径
  Get-ChildItem "$env:LOCALAPPDATA\antigravity-region-unlock\backups\cli-unlock\agy.exe_*.orig" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1 |
    Copy-Item -Destination "$env:LOCALAPPDATA\agy\bin\agy.exe" -Force
  ```

### 4. VSCode 扩展后端 (`%USERPROFILE%\.gemini\bin\agy.exe`)

- **修补**（完成后重载 VSCode 窗口生效）：
  ```powershell
  # 方式 A：Python 3（自动写入 manifest.json 备份清单，推荐）
  python .\python\windows-unlock.py patch --no-cli --no-desktop

  # 方式 B：Node.js（自动独立备份至 backups\vscode-unlock\）
  node unlock.js vscode --apply
  ```
- **还原**：
  ```powershell
  # 若通过 windows-unlock.py 修补
  python .\python\windows-unlock.py restore --binary "$env:USERPROFILE\.gemini\bin\agy.exe"

  # 若通过 Node.js 修补，从独立备份目录 backups\vscode-unlock 覆盖回原路径（或直接删除该 agy.exe 后重启 VSCode 自动重下官方原版）
  Get-ChildItem "$env:LOCALAPPDATA\antigravity-region-unlock\backups\vscode-unlock\agy.exe_*.orig" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1 |
    Copy-Item -Destination "$env:USERPROFILE\.gemini\bin\agy.exe" -Force
  ```

## macOS 使用指南（修补与还原）

macOS 仅支持 Apple Silicon（`ARM64` Mach-O）。覆盖还原 Mach-O 可执行文件时，务必使用“先复制到临时文件再 `mv -f` 原子替换”的方式刷新 inode，避免 macOS 内核签名缓存（`cs_blob`）直接覆盖写入触发 `SIGKILL`。

### 1. 桌面端 (`/Applications/Antigravity-Unlocked.app`)

官方 `/Applications/Antigravity.app` 全程受只读保护，脚本会克隆出独立 `.app` 副本、修补 `Contents/Resources/bin/language_server` 并完成 `codesign` 重签名。

- **修补（构建并重签独立副本）**：
  ```bash
  # 构建独立副本 /Applications/Antigravity-Unlocked.app
  bash macos/build-unlocked-app.sh

  # 可选：同时向副本 app.asar 注入 Remote SSH 远端 Linux 自动解锁钩子并同步 Info.plist 摘要
  bash macos/build-unlocked-app.sh --with-remote-ssh

  # 仅检测状态
  node unlock.js status
  ```
- **还原**：
  官方原版 `/Applications/Antigravity.app` 未做任何改动，直接使用原版并删除解锁副本即可：
  ```bash
  rm -rf /Applications/Antigravity-Unlocked.app
  ```

### 2. `agy` CLI（`~/.local/bin/agy` 或 Homebrew Cask `antigravity-cli`）

- **修补**：
  ```bash
  # Node.js（自动解析 Homebrew wrapper、备份原文件并完成 ad-hoc 重签）
  node unlock.js cli --apply

  # 或纯 Python 3（原地修补并调用 codesign 重签，不生成备份目录文件）
  python3 python/agy-patch.py --in-place
  ```
- **还原**：
  ```bash
  # 方式 A：Homebrew Cask 安装可直接重装官方原版
  brew reinstall --cask antigravity-cli

  # 方式 B：从 Node.js 自动备份目录原子恢复（先通过 node unlock.js status 查看真实二进制路径 <TARGET>）
  ls -lt "$HOME/Library/Application Support/antigravity-region-unlock/backups/cli-unlock/"
  cp "$HOME/Library/Application Support/antigravity-region-unlock/backups/cli-unlock/<备份文件名>.orig" "<TARGET>.tmp" && mv -f "<TARGET>.tmp" "<TARGET>"
  ```

### 3. VSCode 扩展后端 (`~/.gemini/bin/agy`)

- **修补**（完成后重载 VSCode 窗口生效）：
  ```bash
  # Node.js（自动独立备份至 backups/vscode-unlock/ 并重签，推荐）
  node unlock.js vscode --apply

  # 或纯 Python 3
  python3 python/agy-patch.py --vscode --in-place
  ```
- **还原**：
  ```bash
  # 从 Node.js 独立备份目录原子替换恢复原版（保留 Google 原始签名并刷新 inode）
  BACKUP="$(ls -t "$HOME/Library/Application Support/antigravity-region-unlock/backups/vscode-unlock"/agy_*.orig | head -n 1)"
  cp "$BACKUP" "$HOME/.gemini/bin/agy.tmp" && mv -f "$HOME/.gemini/bin/agy.tmp" "$HOME/.gemini/bin/agy"

  # 若未留备份，也可删除 ~/.gemini/bin/agy 后重启 VSCode 让扩展自动重新下载原版
  ```

## Linux 与 WSL2 使用指南（修补与还原）

覆盖原生 Linux 图形桌面端（`/opt/Antigravity`、`/usr/share/antigravity` 或 `.tar.gz` 解压目录）、`agy` CLI、VSCode 扩展、Remote SSH 远端服务器（`~/.antigravity-hub-server/bin/*/language_server`）以及 Windows 11 桌面端在 WSL2 发行版内安装的后端（`~/.antigravity-server/bin/*/language_server`）。

### 1. 全客户端一键操作（推荐）

```bash
# 查看本机桌面端副本、agy CLI、VSCode 扩展与 Hub/WSL2 language_server 状态及运行 PID
python3 python/linux-unlock.py status
# 或使用 Node.js：
node unlock.js status

# 构建 Linux 桌面端独立解锁副本 (~/.local/share/Antigravity-Unlocked) 并生成应用菜单图标
bash linux/build-unlocked-app.sh --create-shortcut

# 一键备份并修补全部已发现的目标（CLI / VSCode / 桌面克隆版 / Hub & WSL2）
python3 python/linux-unlock.py patch

# 一键从 manifest.json 备份清单校验还原全部已跟踪目标
python3 python/linux-unlock.py restore

# 可选：安装/卸载 systemd 用户定时器（更新后每 10 分钟自动巡检补打）
python3 python/linux-unlock.py install-timer --interval-minutes 10
python3 python/linux-unlock.py uninstall-timer
```

### 2. 桌面端 (`~/.local/share/Antigravity-Unlocked`)

官方系统安装目录（`/opt/Antigravity`、`/opt/antigravity`、`/usr/share/antigravity`、`/usr/lib/antigravity`）全程只读保护，既无需 `sudo` 权限，也不会与 `apt` / `dnf` 系统包升级产生冲突。构建脚本会自动探测官方目录、克隆到用户空间副本、适配非特权 `userns` 沙箱并修补 `resources/bin/language_server`。

- **修补（构建独立解锁副本）**：
  ```bash
  # Bash 一键构建（自动调用本机 Node.js 或 Python 3，并创建桌面启动器 .desktop）
  bash linux/build-unlocked-app.sh --create-shortcut

  # 可选：从自定义 .tar.gz 解压目录克隆，并向副本 app.asar 注入 Remote SSH 自动解锁钩子（需 Node.js）
  bash linux/build-unlocked-app.sh --from ~/Downloads/Antigravity-x64 --with-remote-ssh --create-shortcut

  # 无 Node 环境纯 Python 3 构建独立副本
  python3 python/linux-unlock.py build-desktop --create-shortcut

  # Node.js 直接检测或修补已有克隆目录 / 自定义解压目录
  node unlock.js desktop --apply ~/.local/share/Antigravity-Unlocked
  ```
- **还原**：
  官方原版安装目录未做任何改动，直接启动原版应用并删除用户目录解锁副本与启动器即可：
  ```bash
  rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/Antigravity-Unlocked"
  rm -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/antigravity-unlocked.desktop"
  ```

### 3. `agy` CLI (`~/.local/bin/agy`)

- **修补**：
  ```bash
  # Python 3（带 manifest.json 备份记录，推荐）
  python3 python/linux-unlock.py patch --no-vscode --no-desktop --no-hub

  # 或 Node.js
  node unlock.js cli --apply
  ```
- **还原**：
  ```bash
  # 若安装过定时器请先执行 uninstall-timer
  python3 python/linux-unlock.py restore --binary ~/.local/bin/agy

  # 若通过 Node.js 修补，从 ~/.local/state/antigravity-region-unlock/backups/cli-unlock/ 覆盖恢复
  cp "$(ls -t "${XDG_STATE_HOME:-$HOME/.local/state}/antigravity-region-unlock/backups/cli-unlock"/agy_*.orig | head -n 1)" ~/.local/bin/agy
  ```

### 4. VSCode 扩展后端 (`~/.gemini/bin/agy`)

- **修补**：
  ```bash
  # Python 3（带 manifest.json 备份记录，推荐）
  python3 python/linux-unlock.py patch --no-cli --no-desktop --no-hub

  # 或 Node.js
  node unlock.js vscode --apply
  ```
- **还原**：
  ```bash
  # 若通过 linux-unlock.py 修补
  python3 python/linux-unlock.py restore --binary ~/.gemini/bin/agy

  # 若通过 Node.js 修补，从 ~/.local/state/antigravity-region-unlock/backups/vscode-unlock/ 覆盖恢复
  cp "$(ls -t "${XDG_STATE_HOME:-$HOME/.local/state}/antigravity-region-unlock/backups/vscode-unlock"/agy_*.orig | head -n 1)" ~/.gemini/bin/agy
  ```

### 5. Remote SSH Hub 与 WSL2 `language_server`

- **修补**（完成后重启会话或重连 SSH / WSL2 生效）：
  ```bash
  # 自动扫描并修补 ~/.antigravity-hub-server 与 ~/.antigravity-server 下的全部版本
  python3 python/linux-unlock.py patch --no-cli --no-vscode --no-desktop

  # 或使用 Node.js 指定单个 ELF64 文件修补：
  node unlock.js elf --apply ~/.antigravity-server/bin/<版本号>/language_server
  ```
- **还原**：
  ```bash
  # 还原全部或指定路径的 language_server
  python3 python/linux-unlock.py restore
  python3 python/linux-unlock.py restore --binary ~/.antigravity-server/bin/<版本号>/language_server
  ```

## 工作原理

```mermaid
flowchart TD
    subgraph S1["1. 客户端入口与原版只读保护"]
        D["桌面端 (Windows 11 / macOS / Linux)"] -->|"原版只读保护，克隆至独立副本"| LS["副本内 language_server / language_server.exe"]
        D -.->|"可选 --with-remote-ssh"| ASAR["向副本 app.asar 注入远端自动解锁钩子"]
        C["agy CLI / VSCode 扩展 / WSL2 与 Remote SSH"] -->|"生成原始 SHA-256 备份 (.orig 与 manifest.json)"| BIN["目标 agy / language_server 二进制"]
    end

    subgraph S2["2. 跨平台容器与 Go 符号表解析"]
        LS --> PARSE["解析 64 位二进制容器: PE32+ / Mach-O / ELF64"]
        BIN --> PARSE
        PARSE --> PCLN["扫描 Go .gopclntab 符号表"]
        PCLN -->|"兼容 PIE / ASLR: 从 firstmoduledata 反推 runtime.text 基址"| FN["精确定位 checkFreeTierEligibility / ValidateAndOnboardAccount"]
    end

    subgraph S3["3. 自适应指令特征识别与单点改写"]
        FN --> SCAN["扫描函数体内 'free-tier' 字符串比较循环 (长度 9 + 字节校验)"]
        SCAN --> ALLOW["allowedTiers 白名单循环 (直接 break 或提前 return nil)"]
        SCAN --> INEL["ineligibleTiers 地区限制循环 (命中地区拦截分支体)"]
        ALLOW -->|"保持原样不动 (若被改动则触发熔断中止)"| GUARD["安全熔断保护"]
        INEL -->|"x86-64: jne 改写为 nop + jmp  |  ARM64: b.ne 改写为 b"| PATCH["单分支无条件跳过地区限制"]
    end

    subgraph S4["4. 内存回读校验与平台完整性收尾"]
        PATCH --> VERIFY["内存二次回读重分析，校验补丁状态与偏移唯一性"]
        VERIFY -->|"Windows 11 PE32+"| FIN_WIN["清理失效 Authenticode 签名表并重算 PE CheckSum"]
        VERIFY -->|"macOS ARM64 Mach-O"| FIN_MAC["临时文件原子 mv 刷新 inode 并执行 codesign 重签"]
        VERIFY -->|"Linux / WSL2 ELF64"| FIN_LIN["适配非特权 userns 沙箱并执行原子替换落盘"]
        ASAR -.->|"同步 Antigravity.exe 内嵌 ElectronAsar 摘要"| FIN_WIN
        ASAR -.->|"同步 Info.plist ElectronAsarIntegrity 摘要"| FIN_MAC
    end
```
