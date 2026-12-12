# AntiGravity-Unlocked

[English](README.md) | **简体中文**

<p align="center">
  <img src="assets/hero-banner.svg" alt="AntiGravity-Unlocked Hero Banner" width="100%">
</p>

面向 Google Antigravity 的跨平台地区限制解锁工具，覆盖 **桌面端**、**`agy` CLI**、**VSCode 扩展** 及 **Remote SSH / WSL2 服务端**。基于 **Node.js（`>= 18.18.0`）内置模块**实现，零第三方依赖，三端使用统一命令并自动识别系统环境。

> 分离自 [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) 的地区解锁核心，仅处理地区校验分支，不含界面注入、代理修改或其他附加改动。

## 平台支持

| 平台 | 架构 / 格式 | 默认桌面副本路径 | 后台自动巡检 |
| :--- | :--- | :--- | :--- |
| **Windows 11** | `x64` / `ARM64` (PE32+) | `%LOCALAPPDATA%\Programs\Antigravity-Unlocked` | `schtasks` |
| **macOS** | `ARM64` / `x86-64` / `Universal2` (Mach-O) | `/Applications/Antigravity-Unlocked.app` | `launchd` (`WatchPaths`) |
| **Linux / WSL2** | `x86-64` / `arm64` (ELF64) | `~/.local/share/Antigravity-Unlocked` | `systemd --user` (`.path` / `cron`) |

## 快速开始

确保已安装 [Node.js](https://nodejs.org/)（`>= 18.18.0`，**无需** `npm install`），克隆或下载解压仓库后进入目录执行：

```bash
git clone [https://github.com/iliaoke/AntiGravity-Unlocked.git](https://github.com/iliaoke/AntiGravity-Unlocked.git)
cd AntiGravity-Unlocked

# 一键解锁：构建桌面端独立副本 + 备份并修补全部本地客户端
node unlock.js unlock --create-shortcut
```

> 终端日志自动跟随系统语言，可通过 `AG_LANG=zh` 或 `AG_LANG=en` 手动切换。

## 常用命令

所有命令在 Windows PowerShell、macOS Terminal 和 Linux / WSL2 Shell 中完全一致：

```bash
# 查看所有客户端解锁状态及运行中 PID
node unlock.js status

# 仅批量修补已发现的客户端二进制（不新建桌面副本）
node unlock.js patch

# 还原全部就地修补的二进制（带 SHA-256 校验）
node unlock.js restore

# 完全还原：还原所有二进制 + 移除桌面独立副本与快捷方式
node unlock.js restore --include-desktop
```

### 后台自动巡检（防静默更新覆盖）

启用后会自动将运行脚本固化到系统状态目录的 `runtime/` 下，**后续移动或删除本仓库目录不会影响后台巡检**；macOS 与 Linux 默认采用 OS 原生目录变更触发（`launchd WatchPaths` / `systemd --user .path`），仅在目标目录变化时按需拉起；未启用后台巡检时不会创建任何固化文件。

```bash
node unlock.js install-schedule                         # 安装并启用（Windows / 降级轮询可附加 --interval-minutes 10）
node unlock.js schedule-status                          # 查看状态
node unlock.js uninstall-schedule                       # 卸载后台任务并清理固化副本
```

<details>
<summary><strong>按客户端单独操作与调试命令</strong></summary>

```bash
# 桌面端独立副本（官方原版全程只读，不做修改）
node unlock.js build-desktop --create-shortcut                      # 构建副本并创建快捷方式
node unlock.js build-desktop --with-remote-ssh --create-shortcut    # 额外注入 Remote SSH 自动解锁钩子
node unlock.js build-desktop --from /path/to/Antigravity            # 指定自定义官方源目录
node unlock.js remove-desktop                                       # 移除独立副本与快捷方式
# 签名选项：Windows 可附加 --self-sign；macOS 可附加 --sign-identity "Developer ID Application: ..."

# 单独处理 CLI / VSCode 扩展 / 任意二进制
node unlock.js cli --apply
node unlock.js vscode --apply
node unlock.js binary --analyze /path/to/language_server            # 只读分析（自动识别 PE/Mach-O/ELF）
node unlock.js binary --apply /path/to/language_server              # 直接修补单文件
node unlock.js restore --binary /path/to/agy                        # 还原指定单个文件

# 调试与校验
node unlock.js patch --dry-run                                      # 演练模式（仅打印差异，不落盘）
node unlock.js locate --cli                                         # 只读定位 Go 符号地址与分支偏移
npm test                                                            # 运行零依赖单元测试
```

</details>

<details>
<summary><strong>各平台注意事项与工作原理</strong></summary>

- **Windows 11**：修补或还原 `agy.exe` / VSCode 扩展前请先关闭 VSCode 与 `agy` 终端，避免文件被占用；桌面副本会自动清理失效 Authenticode 并重算 PE CheckSum；后台巡检固化至 `%LOCALAPPDATA%\antigravity-region-unlock\runtime`。
- **macOS**：自动穿透 Homebrew wrapper；修补与还原均使用原子 `rename` 刷新 inode 避免 `cs_blob` 导致 `SIGKILL`，桌面副本自动分级重签并清除 `com.apple.quarantine`；后台巡检优先使用 `launchd WatchPaths`（含 10s 防抖）并固化至 `~/Library/Application Support/antigravity-region-unlock/runtime`。
- **Linux / WSL2**：桌面副本克隆至用户目录，无需 `sudo` 且适配非特权 `userns` 沙箱；后台巡检优先使用 `systemd --user` 的 `.path` 单元（`PathChanged=`）并固化至 `~/.local/state/antigravity-region-unlock/runtime`，不支持 `systemd --user` 的环境（如 WSL2 / 容器）会输出指向固化脚本的 `cron` 降级命令。
- **工作原理**：纯 Node.js 解析 PE32+ / Mach-O / ELF64 容器与 Go `.gopclntab` 符号表，自适应匹配地区校验循环特征并执行单分支改写（不硬编码版本哈希或固定偏移），全程保留白名单逻辑熔断保护与原始 `.orig` / `manifest.json` 备份。

</details>

## 社区与致谢

感谢 [LINUX DO](https://linux.do) 社区与所有参与实机测试和反馈的用户。问题反馈与新版本适配请前往 [GitHub Issues](https://github.com/iliaoke/AntiGravity-Unlocked/issues)。


## Star 趋势

<a href="https://star-history.com/#iliaoke/AntiGravity-Unlocked&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=iliaoke/AntiGravity-Unlocked&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=iliaoke/AntiGravity-Unlocked&type=Date" />
    <img alt="Star 趋势图" src="https://api.star-history.com/svg?repos=iliaoke/AntiGravity-Unlocked&type=Date" />
  </picture>
</a>
