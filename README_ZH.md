# AntiGravity-Unlocked

[English](README.md) | **简体中文**

<p align="center">
  <img src="assets/hero-banner.svg" alt="AntiGravity-Unlocked Hero Banner" width="100%">
</p>

求Stars！！！

面向 Google Antigravity 全客户端的跨平台国家/地区限制解锁工具，全面覆盖 **桌面端**、**`agy` CLI**、**VSCode 扩展后端** 以及 **Remote SSH / WSL2 服务端**。工具通过自适应二进制指令特征匹配定位并处理地区校验分支（不硬编码版本哈希或固定偏移），在三大桌面操作系统上统一采用原版只读保护、输出独立副本，**Node.js（`>= 18.18.0`）内置模块驱动**，支持 **Windows 11 (`x86-64` & `ARM64` PE32+)**、**macOS (`ARM64` / `Intel x86-64` / `Universal2` Mach-O)** 与 **Linux / WSL2 (`x86-64` & `arm64` ELF64)**。

本项目最初分离自 [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) 的地区解锁核心并扩展了全平台适配，仅专注纯净的地区限制处理，不含界面注入、代理修改或其他附加改动。

## 跨平台客户端总览

<p align="center">
  <img src="assets/client-matrix-zh.svg" alt="全平台客户端覆盖与双轨安全架构" width="100%">
</p>

| 系统平台 | 支持的客户端 | 推荐统一管理入口 | 备份与清单默认目录 (`manifest.json`) |
| :--- | :--- | :--- | :--- |
| Windows 11 (`x64` / `ARM64`) | 桌面端副本、`agy` CLI、VSCode 扩展 | `node unlock.js` / `windows\unlock-all.ps1` | `%LOCALAPPDATA%\antigravity-region-unlock\backups` |
| macOS (`ARM64` / `x86-64` / `Universal2`) | 桌面端副本、`agy` CLI、VSCode 扩展 | `node unlock.js` / `macos/build-unlocked-app.sh` | `~/Library/Application Support/antigravity-region-unlock/backups` |
| Linux / WSL2 (`x86-64` / `arm64`) | 桌面端副本、`agy` CLI、VSCode 扩展、Remote SSH / WSL2 `language_server` | `node unlock.js` / `linux/build-unlocked-app.sh` | `~/.local/state/antigravity-region-unlock/backups` |

## 快速开始（准备工作）

在执行下方各平台使用指南中的命令前，请先完成以下准备步骤：

1. **确认 Node.js 环境**：确保本机已安装 [Node.js](https://nodejs.org/)（版本 `>= 18.18.0`；本项目零第三方依赖，**无需**执行 `npm install`）。
2. **下载并解压源代码**：
   - **方式 A（下载压缩包）**：点击本仓库页面右上角的 **Code → Download ZIP** 下载源码压缩包，并将其**解压**到本地任意目录（Windows 下请先完整解压到文件夹，勿直接在压缩包预览窗口中运行）。
   - **方式 B（Git 克隆）**：
     ```bash
     git clone https://github.com/iliaoke/AntiGravity-Unlocked.git
     ```
3. **打开终端并进入项目目录**：
   - **Windows 11**：打开解压后的项目文件夹（包含 `unlock.js` 的目录），在空白处右键选择 **在终端中打开**（打开 PowerShell）；或在已打开的 PowerShell 中执行 `cd` 切换到该目录：
     ```powershell
     cd C:\path\to\AntiGravity-Unlocked
     ```
   - **macOS / Linux / WSL2**：打开系统终端（Terminal），执行 `cd` 进入解压后的项目根目录：
     ```bash
     cd /path/to/AntiGravity-Unlocked
     ```
   - 可运行 `node -v` 确认 Node.js 版本不低于 `v18.18.0`，随后按下方对应系统指南执行命令即可（终端日志会根据系统语言环境自动切换中文或英文输出）。

<p align="center">
  <img src="assets/terminal-preview-zh.svg" alt="antigravity-unlock 终端运行预览" width="100%">
</p>

## Windows 11 使用指南（修补与还原）

<details>
<summary><strong>点击展开 Windows 11 详细步骤（一键操作 / 桌面端 / <code>agy</code> CLI / VSCode 扩展）</strong></summary>

在 Windows 11 上修改或还原 `agy.exe` 与 VSCode 扩展前，请先关闭正在运行的 VSCode 与 `agy` 终端窗口，避免进程占用导致 `.exe` 文件被系统锁定。

<details>
<summary><strong>1. 全客户端一键操作（推荐）</strong></summary>

```powershell
# 查看所有客户端当前状态及运行中 PID
node unlock.js status
# 或使用 PowerShell 包装脚本：
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Status

# 一键修补全部（构建桌面端独立副本 + 修补 agy CLI + 修补 VSCode 扩展 + 生成桌面快捷方式）
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Apply -BuildDesktop -CreateShortcut

# 纯 Node.js CLI 一键修补与一键还原（基于 manifest.json 自动完成 SHA-256 完整性校验）
node unlock.js patch
node unlock.js restore

# 可选：注册/移除 Windows 后台静默计划任务（防止客户端后台更新后覆盖补丁）
node unlock.js install-task --interval-minutes 10
node unlock.js task-status
node unlock.js uninstall-task
```

</details>

<details>
<summary><strong>2. 桌面端 (<code>%LOCALAPPDATA%\Programs\Antigravity-Unlocked</code>)</strong></summary>

原版官方目录（`%LOCALAPPDATA%\Programs\Antigravity` 或 `%ProgramFiles%\Antigravity`）全程只读保护、不做任何修改，脚本会克隆出独立副本并修补其中的 `resources\bin\language_server.exe`。

- **修补（构建独立解锁副本）**：
  ```powershell
  # 方式 A：Node.js 一键克隆构建独立副本并生成桌面快捷方式
  node unlock.js build-desktop --create-shortcut

  # 方式 B：PowerShell 构建（可选注入纯 Node.js Remote SSH 远端自动解锁钩子并执行本机自签名）
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -CreateShortcut
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -WithRemoteSsh -SelfSign -CreateShortcut

  # 单独检测或修补已有克隆目录
  node unlock.js desktop --apply "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked"
  ```
- **还原**：
  原版客户端从未被修改，直接启动官方原版 Antigravity 即可；清理独立副本与桌面快捷方式（兼容 OneDrive 桌面重定向）：
  ```powershell
  Remove-Item "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked" -Recurse -Force
  Remove-Item (Join-Path ([Environment]::GetFolderPath("Desktop")) "Antigravity Unlocked.lnk") -Force -ErrorAction SilentlyContinue
  ```

</details>

<details>
<summary><strong>3. <code>agy</code> CLI (<code>%LOCALAPPDATA%\agy\bin\agy.exe</code>)</strong></summary>

- **修补**：
  ```powershell
  # 自动备份至 backups\cli-unlock\ 并同步记录至 manifest.json
  node unlock.js cli --apply
  # 或通过批量命令仅修补 CLI：
  node unlock.js patch --no-vscode --no-desktop
  ```
- **还原**：
  ```powershell
  # 如注册过计划任务请先执行 node unlock.js uninstall-task
  node unlock.js restore --binary "$env:LOCALAPPDATA\agy\bin\agy.exe"
  ```

</details>

<details>
<summary><strong>4. VSCode 扩展后端 (<code>%USERPROFILE%\.gemini\bin\agy.exe</code>)</strong></summary>

- **修补**（完成后重载 VSCode 窗口生效）：
  ```powershell
  # 自动独立备份至 backups\vscode-unlock\ 并同步记录至 manifest.json
  node unlock.js vscode --apply
  # 或通过批量命令仅修补 VSCode 扩展：
  node unlock.js patch --no-cli --no-desktop
  ```
- **还原**：
  ```powershell
  # 从 manifest.json 校验并原子恢复原版（也可直接删除该 agy.exe 后重启 VSCode 自动重下官方原版）
  node unlock.js restore --binary "$env:USERPROFILE\.gemini\bin\agy.exe"
  ```

</details>

</details>

## macOS 使用指南（修补与还原）

<details>
<summary><strong>点击展开 macOS 详细步骤（桌面端 / <code>agy</code> CLI / VSCode 扩展）</strong></summary>

macOS 支持 Apple Silicon（`ARM64`）、Intel（`x86-64`）与 `Universal2` Mach-O。`node unlock.js restore` 在还原 Mach-O 可执行文件时会自动采用“先写入同目录临时文件再原子 `rename` 替换”的方式分配全新 inode，保留 Google 原始签名的同时避免 macOS 内核签名缓存（`cs_blob`）引发 `SIGKILL`。

<details>
<summary><strong>1. 桌面端 (<code>/Applications/Antigravity-Unlocked.app</code>)</strong></summary>

官方 `/Applications/Antigravity.app` 全程受只读保护，工具会克隆出独立 `.app` 副本、修补 `Contents/Resources/bin/language_server` 并完成 `codesign` 重签名。

- **修补（构建并重签独立副本）**：
  ```bash
  # 构建独立副本 /Applications/Antigravity-Unlocked.app
  bash macos/build-unlocked-app.sh
  # 或直接通过 Node.js 统一命令构建：
  node unlock.js build-desktop

  # 可选：同时向副本 app.asar 注入纯 Node.js Remote SSH 远端 Linux 自动解锁钩子并同步 Info.plist 摘要
  bash macos/build-unlocked-app.sh --with-remote-ssh

  # 只读检测全部客户端状态
  node unlock.js status
  ```
- **还原**：
  官方原版 `/Applications/Antigravity.app` 未做任何改动，直接使用原版并删除解锁副本即可：
  ```bash
  rm -rf /Applications/Antigravity-Unlocked.app
  ```

</details>

<details>
<summary><strong>2. <code>agy</code> CLI（<code>~/.local/bin/agy</code> 或 Homebrew Cask <code>antigravity-cli</code>）</strong></summary>

- **修补**：
  ```bash
  # 自动解析 Homebrew wrapper、备份原文件（写入 manifest.json）并完成 ad-hoc 重签
  node unlock.js cli --apply
  ```
- **还原**：
  ```bash
  # 方式 A：通过 Node.js 从 manifest.json 自动原子替换还原（自动解析 Homebrew wrapper 并刷新 inode）
  node unlock.js restore --binary "$(command -v agy || echo ~/.local/bin/agy)"

  # 方式 B：Homebrew Cask 安装也可直接重装官方原版
  brew reinstall --cask antigravity-cli
  ```

</details>

<details>
<summary><strong>3. VSCode 扩展后端 (<code>~/.gemini/bin/agy</code>)</strong></summary>

- **修补**（完成后重载 VSCode 窗口生效）：
  ```bash
  # 自动独立备份至 backups/vscode-unlock/、记录 manifest.json 并重签
  node unlock.js vscode --apply
  ```
- **还原**：
  ```bash
  # 从备份清单原子替换恢复原版（保留 Google 原始签名并刷新 inode）
  node unlock.js restore --binary ~/.gemini/bin/agy

  # 若未留备份，也可删除 ~/.gemini/bin/agy 后重启 VSCode 让扩展自动重新下载原版
  ```

</details>

</details>

## Linux 与 WSL2 使用指南（修补与还原）

<details>
<summary><strong>点击展开 Linux 与 WSL2 详细步骤（一键操作 / 桌面端 / <code>agy</code> CLI / VSCode 扩展 / Remote SSH &amp; WSL2）</strong></summary>

覆盖原生 Linux 图形桌面端（`/opt/Antigravity`、`/usr/share/antigravity` 或 `.tar.gz` 解压目录）、`agy` CLI、VSCode 扩展、Remote SSH 远端服务器（`~/.antigravity-hub-server/bin/*/language_server`）以及 Windows 11 桌面端在 WSL2 发行版内安装的后端（`~/.antigravity-server/bin/*/language_server`）。

<details>
<summary><strong>1. 全客户端一键操作（推荐）</strong></summary>

```bash
# 查看本机桌面端副本、agy CLI、VSCode 扩展与 Hub/WSL2 language_server 状态及运行 PID
node unlock.js status

# 构建 Linux 桌面端独立解锁副本 (~/.local/share/Antigravity-Unlocked) 并生成应用菜单图标
node unlock.js build-desktop --create-shortcut
# 或使用 Bash 构建脚本：
bash linux/build-unlocked-app.sh --create-shortcut

# 一键备份并修补全部已发现的目标（CLI / VSCode / 桌面克隆版 / Hub & WSL2）
node unlock.js patch

# 一键从 manifest.json 备份清单校验 SHA-256 并还原全部已跟踪目标
node unlock.js restore

# 可选：安装/查看/卸载 systemd 用户定时器（更新后每 10 分钟自动巡检补打）
node unlock.js install-timer --interval-minutes 10
node unlock.js timer-status
node unlock.js uninstall-timer
```

</details>

<details>
<summary><strong>2. 桌面端 (<code>~/.local/share/Antigravity-Unlocked</code>)</strong></summary>

官方系统安装目录（`/opt/Antigravity`、`/opt/antigravity`、`/usr/share/antigravity`、`/usr/lib/antigravity`）全程只读保护，既无需 `sudo` 权限，也不会与 `apt` / `dnf` 系统包升级产生冲突。构建工具会自动探测官方目录、克隆到用户空间副本、适配非特权 `userns` 沙箱并修补 `resources/bin/language_server`。

- **修补（构建独立解锁副本）**：
  ```bash
  # Node.js 一键构建独立副本并创建桌面启动器 (.desktop)
  node unlock.js build-desktop --create-shortcut

  # 可选：从自定义 .tar.gz 解压目录克隆，并向副本 app.asar 注入纯 Node.js Remote SSH 自动解锁钩子
  node unlock.js build-desktop --from ~/Downloads/Antigravity-x64 --with-remote-ssh --create-shortcut
  # 或使用 Bash 脚本：
  bash linux/build-unlocked-app.sh --from ~/Downloads/Antigravity-x64 --with-remote-ssh --create-shortcut

  # 直接检测或修补已有克隆目录 / 自定义解压目录
  node unlock.js desktop --apply ~/.local/share/Antigravity-Unlocked
  ```
- **还原**：
  官方原版安装目录未做任何改动，直接启动原版应用并删除用户目录解锁副本与启动器即可：
  ```bash
  rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/Antigravity-Unlocked"
  rm -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/antigravity-unlocked.desktop"
  ```

</details>

<details>
<summary><strong>3. <code>agy</code> CLI (<code>~/.local/bin/agy</code>)</strong></summary>

- **修补**：
  ```bash
  node unlock.js cli --apply
  # 或通过批量命令仅修补 CLI：
  node unlock.js patch --no-vscode --no-desktop --no-hub
  ```
- **还原**：
  ```bash
  # 若安装过定时器请先执行 node unlock.js uninstall-timer
  node unlock.js restore --binary ~/.local/bin/agy
  ```

</details>

<details>
<summary><strong>4. VSCode 扩展后端 (<code>~/.gemini/bin/agy</code>)</strong></summary>

- **修补**：
  ```bash
  node unlock.js vscode --apply
  # 或通过批量命令仅修补 VSCode 扩展：
  node unlock.js patch --no-cli --no-desktop --no-hub
  ```
- **还原**：
  ```bash
  node unlock.js restore --binary ~/.gemini/bin/agy
  ```

</details>

<details>
<summary><strong>5. Remote SSH Hub 与 WSL2 <code>language_server</code></strong></summary>

- **修补**（完成后重启会话或重连 SSH / WSL2 生效）：
  ```bash
  # 自动扫描并修补 ~/.antigravity-hub-server 与 ~/.antigravity-server 下的全部版本
  node unlock.js patch --no-cli --no-vscode --no-desktop

  # 或指定单个 ELF64 文件直接修补：
  node unlock.js elf --apply ~/.antigravity-server/bin/<版本号>/language_server
  ```
- **还原**：
  ```bash
  # 还原全部或指定路径的 language_server
  node unlock.js restore
  node unlock.js restore --binary ~/.antigravity-server/bin/<版本号>/language_server
  ```

</details>

</details>

## 常用高级调试与校验命令

```bash
# 只读定位目标二进制的 Go .gopclntab 地区校验符号虚拟地址与分支偏移
node unlock.js locate --cli
node unlock.js locate --vscode
node unlock.js locate --binary /path/to/language_server

# 演练模式（仅打印待改写偏移与字节差异，不落盘、不写备份）
node unlock.js patch --dry-run

# 运行零依赖完整单元测试套件
npm test
```

## 工作原理

```mermaid
flowchart TD
    subgraph S1["1. 客户端入口与原版只读保护"]
        D["桌面端 (Windows 11 / macOS / Linux)"] -->|"原版只读保护，克隆至独立副本"| LS["副本内 language_server / language_server.exe"]
        D -.->|"可选 --with-remote-ssh"| ASAR["向副本 app.asar 注入纯 Node.js 远端自动解锁钩子"]
        C["agy CLI / VSCode 扩展 / WSL2 与 Remote SSH"] -->|"生成原始 SHA-256 备份 (.orig 与 manifest.json)"| BIN["目标 agy / language_server 二进制"]
    end

    subgraph S2["2. 跨平台容器与 Go 符号表解析 (Pure Node.js)"]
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
        VERIFY -->|"macOS ARM64 Mach-O"| FIN_MAC["临时文件原子 rename 刷新 inode 并执行 codesign 重签"]
        VERIFY -->|"Linux / WSL2 ELF64"| FIN_LIN["适配非特权 userns 沙箱并执行原子替换落盘"]
        ASAR -.->|"同步 Antigravity.exe 内嵌 ElectronAsar 摘要"| FIN_WIN
        ASAR -.->|"纯 Node.js 同步 Info.plist ElectronAsarIntegrity 摘要"| FIN_MAC
    end
```

## 社区与致谢

感谢 [LINUX DO](https://linux.do) 社区与各位用户的热心反馈、实机测试和建议支持！

- **[LINUX DO](https://linux.do)**：分享使用体验、提交问题反馈与功能建议。
- **[GitHub Issues](https://github.com/iliaoke/AntiGravity-Unlocked/issues)**：反馈问题、提交新版本/客户端适配需求或跟踪开发进度。
