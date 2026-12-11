# AntiGravity-Unlocked

[English](README.md) | **简体中文**

<p align="center">
  <img src="assets/hero-banner.svg" alt="AntiGravity-Unlocked Hero Banner" width="100%">
</p>

求Stars！！！

面向 Google Antigravity 全客户端的跨平台国家/地区限制解锁工具，全面覆盖 **桌面端**、**`agy` CLI**、**VSCode 扩展后端** 以及 **Remote SSH / WSL2 服务端**。工具通过自适应二进制指令特征匹配定位并处理地区校验分支（不硬编码版本哈希或固定偏移），在三大桌面操作系统上**全面统一 CLI 命令入口**——脚本会自动识别当前操作系统（`win32` / `darwin` / `linux`）并分发对应的容器解析、原版只读保护、签名/沙箱收尾、快捷方式与后台计划任务逻辑。**Node.js（`>= 18.18.0`）内置模块驱动**，零第三方依赖，支持 **Windows 11 (`x86-64` & `ARM64` PE32+)**、**macOS (`ARM64` / `Intel x86-64` / `Universal2` Mach-O)** 与 **Linux / WSL2 (`x86-64` & `arm64` ELF64)**。

本项目最初分离自 [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) 的地区解锁核心并扩展了全平台适配，仅专注纯净的地区限制处理，不含界面注入、代理修改或其他附加改动。

## 跨平台统一架构与自动适配矩阵

<p align="center">
  <img src="assets/client-matrix-zh.svg" alt="全平台客户端覆盖与双轨安全架构" width="100%">
</p>

所有平台均使用**完全一致的 `node unlock.js` 命令**，脚本运行时自动按系统执行对应的底层逻辑：

| 系统平台 | 统一入口命令 | 自动处理的二进制与收尾逻辑 | 默认桌面副本路径 | 后台自动巡检机制 (`install-schedule`) | 备份与清单默认目录 (`manifest.json`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Windows 11 (`x64` / `ARM64`) | `node unlock.js` | PE32+ 补丁、清理失效 Authenticode 并重算 PE CheckSum、可选 `--self-sign`、`.lnk` 快捷方式 | `%LOCALAPPDATA%\Programs\Antigravity-Unlocked` | Windows 计划任务 (`schtasks`) | `%LOCALAPPDATA%\antigravity-region-unlock\backups` |
| macOS (`ARM64` / `x86-64` / `Universal2`) | `node unlock.js` | Mach-O 补丁、Homebrew wrapper 穿透、原子替换刷新 inode、`codesign` 重签与去隔离属性 | `/Applications/Antigravity-Unlocked.app` | macOS `launchd` (`LaunchAgents`) | `~/Library/Application Support/antigravity-region-unlock/backups` |
| Linux / WSL2 (`x86-64` / `arm64`) | `node unlock.js` | ELF64 PIE 补丁、非特权 `userns` 沙箱适配、`.desktop` 菜单入口、Remote SSH / WSL2 服务端自动发现 | `~/.local/share/Antigravity-Unlocked` | `systemd --user` 定时器（附 `cron` 降级） | `~/.local/state/antigravity-region-unlock/backups` |

## 快速开始（准备工作）

在执行下方统一命令前，请先完成以下准备步骤：

1. **确认 Node.js 环境**：确保本机已安装 [Node.js](https://nodejs.org/)（版本 `>= 18.18.0`；本项目零第三方依赖，**无需**执行 `npm install`）。
2. **下载并解压源代码**：
   - **方式 A（下载压缩包）**：点击本仓库页面右上角的 **Code → Download ZIP** 下载源码压缩包，并将其**解压**到本地任意目录（Windows 下请先完整解压到文件夹，勿直接在压缩包预览窗口中运行）。
   - **方式 B（Git 克隆）**：
     ```bash
     git clone https://github.com/iliaoke/AntiGravity-Unlocked.git
     ```
3. **打开终端并进入项目根目录**（包含 `unlock.js` 的目录）：
   ```bash
   cd /path/to/AntiGravity-Unlocked
   node -v
   ```
   确认输出不低于 `v18.18.0` 后，即可直接运行下方**全平台通用命令**（终端日志会根据系统语言环境自动切换中文或英文输出，也可通过 `AG_LANG=zh` / `AG_LANG=en` 手动指定）。

<p align="center">
  <img src="assets/terminal-preview-zh.svg" alt="antigravity-unlock 终端运行预览" width="100%">
</p>

## 全平台统一使用指南（Windows 11 / macOS / Linux & WSL2）

> 以下所有命令在 **Windows PowerShell**、**macOS Terminal**、**Linux / WSL2 Shell** 中完全相同，脚本会自动识别当前操作系统并调用对应的平台处理逻辑。

### 1. 一键全客户端操作（推荐）

```bash
# 查看本机所有客户端（桌面端副本 / agy CLI / VSCode 扩展 / Linux & WSL2 Hub）当前状态及运行中 PID
node unlock.js status

# 全平台一键解锁：自动按当前系统构建桌面端独立副本（若已安装）+ 备份并修补全部本地客户端
node unlock.js unlock --create-shortcut

# 仅批量修补已发现的客户端二进制（不新建桌面端副本）
node unlock.js patch

# 一键还原全部已跟踪的就地修补目标（基于 manifest.json 自动完成 SHA-256 完整性校验）
node unlock.js restore

# 一键完全还原：还原所有已修补二进制 + 同步移除当前系统的桌面端独立副本与快捷方式
node unlock.js restore --include-desktop
```

### 2. 按客户端单独操作（三端命令一致）

<details>
<summary><strong>桌面端独立副本（构建与清理）</strong></summary>

官方桌面安装目录在三大系统上全程只读保护、不做任何修改，脚本会自动探测官方目录并克隆出独立副本，再按当前系统完成修补、重签/沙箱适配与快捷方式创建：

```bash
# 构建当前系统的桌面端独立解锁副本，并自动创建对应快捷方式（Windows .lnk / macOS 桌面替身 / Linux .desktop）
node unlock.js build-desktop --create-shortcut

# 可选：同时向副本 app.asar 注入纯 Node.js Remote SSH 远端 Linux 自动解锁钩子
node unlock.js build-desktop --with-remote-ssh --create-shortcut

# 可选：指定自定义官方源目录（如解压后的 .tar.gz / 自定义安装路径）
node unlock.js build-desktop --from /path/to/Antigravity --create-shortcut

# 平台可选签名参数（在其他系统上自动忽略）：
#   Windows 11 本机自签名：node unlock.js build-desktop --self-sign --create-shortcut
#   macOS 指定证书签名：   node unlock.js build-desktop --sign-identity "Developer ID Application: ..."

# 仅检测或修补已存在的桌面端独立副本目录
node unlock.js desktop --apply /path/to/Antigravity-Unlocked

# 还原（安全移除当前系统的桌面端独立副本及快捷方式；官方原版从未被改动，可直接启动）
node unlock.js remove-desktop
```

</details>

<details>
<summary><strong><code>agy</code> CLI 与 VSCode 扩展后端</strong></summary>

```bash
# 单独修补 agy CLI（自动备份至 backups/cli-unlock/ 并记录 manifest.json；macOS 自动穿透 Homebrew wrapper）
node unlock.js cli --apply

# 单独修补 VSCode 扩展后端（~/.gemini/bin/agy 或 %USERPROFILE%\.gemini\bin\agy.exe；完成后重载 VSCode 窗口）
node unlock.js vscode --apply

# 或使用批量过滤器仅处理指定客户端
node unlock.js patch --no-vscode --no-desktop --no-hub   # 仅修补 agy CLI
node unlock.js patch --no-cli --no-desktop --no-hub      # 仅修补 VSCode 扩展
node unlock.js patch --no-cli --no-vscode --no-desktop   # 仅修补 Linux Remote SSH Hub / WSL2 服务端

# 还原指定单个二进制（先卸载自动巡检定时任务，避免后台重新打补丁）
node unlock.js restore --binary /path/to/agy
```

</details>

<details>
<summary><strong>任意单文件二进制（自动识别 PE32+ / Mach-O / ELF64）</strong></summary>

无需再区分 `pe`、`macho` 或 `elf` 子命令，`binary` 会根据文件魔数自动分发到对应格式引擎：

```bash
# 只读检测任意 Windows PE32+、macOS Mach-O 或 Linux ELF64 二进制
node unlock.js binary --analyze /path/to/language_server

# 直接修补任意 PE32+ / Mach-O / ELF64 二进制（如 WSL2 ~/.antigravity-server/bin/<版本号>/language_server）
node unlock.js binary --apply /path/to/language_server
```

</details>

### 3. 后台自动巡检定时任务（三端统一命令）

防止客户端静默更新后覆盖补丁，使用同一组命令即可按当前系统自动配置对应的后台调度器（**Windows 11 → `schtasks` 计划任务**、**macOS → `launchd` LaunchAgent**、**Linux / WSL2 → `systemd --user` 定时器**）：

```bash
# 安装并启用后台静默自动巡检（默认每 10 分钟执行一次 node unlock.js patch --quiet）
node unlock.js install-schedule --interval-minutes 10

# 查看当前系统的定时任务运行状态
node unlock.js schedule-status

# 卸载并清理当前系统的后台定时任务
node unlock.js uninstall-schedule
```

### 4. `npm` 快捷命令（全平台一致）

```bash
npm run status              # 等价于 node unlock.js status
npm run unlock              # 等价于 node unlock.js unlock
npm run patch               # 等价于 node unlock.js patch
npm run restore             # 等价于 node unlock.js restore
npm run build:desktop       # 等价于 node unlock.js build-desktop
npm run remove:desktop      # 等价于 node unlock.js remove-desktop
npm run unlock:cli          # 等价于 node unlock.js cli --apply
npm run unlock:vscode       # 等价于 node unlock.js vscode --apply
npm run schedule:install    # 等价于 node unlock.js install-schedule
npm run schedule:status     # 等价于 node unlock.js schedule-status
npm run schedule:uninstall  # 等价于 node unlock.js uninstall-schedule
```

## 各平台自动适配细节与注意事项

<details>
<summary><strong>点击展开 Windows 11 / macOS / Linux &amp; WSL2 细节说明</strong></summary>

- **Windows 11**：
  - 修改或还原 `agy.exe` 与 VSCode 扩展前，请先关闭正在运行的 VSCode 与 `agy` 终端窗口，避免文件被进程锁定。
  - 官方安装目录（`%LOCALAPPDATA%\Programs\Antigravity` 或 `%ProgramFiles%\Antigravity`）受只读保护；`build-desktop` 自动清理失效 Authenticode 签名表并重算 PE `CheckSum`，传入 `--self-sign` 时会自动调用本机代码签名证书执行 Authenticode 自签名。
- **macOS**：
  - 支持 Apple Silicon（`ARM64`）、Intel（`x86-64`）与 `Universal2` Mach-O。
  - `agy` CLI 自动穿透 Homebrew Cask wrapper；`restore` 与重签均通过同目录临时文件原子 `rename` 刷新 inode，避免 macOS 内核签名缓存（`cs_blob`）导致 `SIGKILL`。
  - `build-desktop` 对独立 `.app` 自动执行内层 `language_server`（带 `--options runtime`）与外层包体（不带 `--deep`）分级重签，并移除 `com.apple.quarantine` 属性。
- **Linux / WSL2**：
  - 覆盖原生 Linux 桌面端（`/opt/Antigravity`、`/usr/share/antigravity`、`.tar.gz` 解压目录）、`agy` CLI、VSCode 扩展、Remote SSH 服务端（`~/.antigravity-hub-server/bin/*/language_server`）以及 WSL2 后端（`~/.antigravity-server/bin/*/language_server`）。
  - `build-desktop` 自动克隆至 `~/.local/share/Antigravity-Unlocked`，无需 `sudo` 且不影响系统包管理升级，并自动适配非特权 `userns` 沙箱。
  - 若 WSL2 / 容器环境未启用 `systemd --user` 总线，`install-schedule` 会自动给出可直接粘贴使用的 `cron` 降级命令。
- **向后兼容**：
  - 旧子命令别名（`pe` / `elf` / `macho`、`install-task`/`uninstall-task`/`task-status`、`install-timer`/`uninstall-timer`/`timer-status`）与 `windows/`、`macos/`、`linux/` 下的独立包装脚本均继续保留兼容。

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
    subgraph S1["1. 全平台统一 CLI 与原版只读保护"]
        CLI["统一命令: node unlock.js unlock / status / patch / restore / install-schedule"] -->|"按 process.platform 自动分发"| D["桌面端 (Windows 11 / macOS / Linux)"]
        D -->|"原版只读保护，克隆至独立副本"| LS["副本内 language_server / language_server.exe"]
        D -.->|"可选 --with-remote-ssh"| ASAR["向副本 app.asar 注入纯 Node.js 远端自动解锁钩子"]
        CLI --> C["agy CLI / VSCode 扩展 / WSL2 与 Remote SSH"]
        C -->|"生成原始 SHA-256 备份 (.orig 与 manifest.json)"| BIN["目标 agy / language_server 二进制"]
    end

    subgraph S2["2. 跨平台容器与 Go 符号表解析 (Pure Node.js)"]
        LS --> PARSE["自动识别 64 位二进制容器: PE32+ / Mach-O / ELF64"]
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
        VERIFY -->|"Windows 11 PE32+"| FIN_WIN["清理失效 Authenticode 签名表、重算 PE CheckSum、可选自签名与 schtasks"]
        VERIFY -->|"macOS Mach-O"| FIN_MAC["临时文件原子 rename 刷新 inode、codesign 重签与 launchd"]
        VERIFY -->|"Linux / WSL2 ELF64"| FIN_LIN["适配非特权 userns 沙箱、原子替换落盘与 systemd --user"]
        ASAR -.->|"同步 Antigravity.exe 内嵌 ElectronAsar 摘要"| FIN_WIN
        ASAR -.->|"纯 Node.js 同步 Info.plist ElectronAsarIntegrity 摘要"| FIN_MAC
    end
```

## 社区与致谢

感谢 [LINUX DO](https://linux.do) 社区与各位用户的热心反馈、实机测试和建议支持！

- **[LINUX DO](https://linux.do)**：分享使用体验、提交问题反馈与功能建议。
- **[GitHub Issues](https://github.com/iliaoke/AntiGravity-Unlocked/issues)**：反馈问题、提交新版本/客户端适配需求或跟踪开发进度。
