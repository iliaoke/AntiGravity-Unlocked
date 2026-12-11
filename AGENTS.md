# AGENTS.md

本文件面向在本仓库中协作的 AI 编程代理（Coding Agents），说明项目的核心架构约束、目录职责、安全红线、编码规范与测试验证流程。

## 1. 项目定位与核心原则

- **单一纯净职责**：面向 Google Antigravity 全客户端（桌面端独立副本、独立版 Antigravity IDE、`agy` CLI、VSCode 扩展后端、Linux / WSL2 / Remote SSH `language_server`）的跨平台国家/地区限制解锁工具。**严禁**引入 UI 注入、汉化补丁、监控悬浮条、代理劫持或自动更新篡改等无关逻辑。
- **100% 纯 Node.js 零外部依赖**：
  - 运行环境仅依赖 Node.js（`>= 18.18.0`）内置模块，统一采用 CommonJS（`'use strict'`）。
  - `package.json` 中**不得**添加任何 `dependencies` 或 `devDependencies`。
  - **严禁**引入其他脚本语言文件或在仓库任意 `.js` / `.sh` / `.ps1` / `.json` / `.md` 文件中出现历史耦合标识符及外部脚本运行时名称（详见 `test/region-unlock.test.js` 首项零耦合审计测试）。
- **自适应特征匹配**：通过解析 64 位二进制容器（Windows PE32+、macOS Mach-O / Universal2、Linux ELF64）与 Go `.gopclntab` 符号表（兼容 PIE / ASLR `runtime.firstmoduledata` 基址反推）定位目标函数，绝不硬编码客户端版本哈希或固定文件偏移。

## 2. 目录与模块职责

- `unlock.js`：全平台统一 CLI 入口（支持 `unlock`、`status`、`patch`、`restore`、`build-desktop`、`remove-desktop`、`desktop`、`cli`、`vscode`、`binary`、`locate`、`ssh-asar`、`install-schedule`/`uninstall-schedule`/`schedule-status`，并保留 `pe`/`elf`/`macho`、`install-timer`/`uninstall-timer`/`timer-status`、`install-task`/`uninstall-task`/`task-status` 向后兼容别名）。
- `lib/`：
  - `binary-utils.js`：Go `.gopclntab` 扫描器与 `x86-64` / `ARM64` 的 `'free-tier'` 循环指令特征分析（区分 `allowedTiers` 白名单循环与 `ineligibleTiers` 地区限制循环，提供失败即熔断保护）。
  - `pe-unlock.js`：Windows 11 PE32+（`x86-64` & `ARM64`）解析、补丁、失效 Authenticode 签名表剥离、PE `CheckSum` 重算及 `Antigravity.exe` 内嵌 `INTEGRITY/ELECTRONASAR` 摘要同步。
  - `macho-unlock.js`：macOS Mach-O（`ARM64`、`Intel x86-64`、`Universal2` Fat Mach-O，严格排除 `0xCAFEBABE` Java `.class` 文件）分析与补丁。
  - `elf-unlock.js`：Linux / WSL2 ELF64（`x86-64` & `ARM64` PIE）分析、补丁，以及自包含内嵌式 Remote SSH POSIX `sh` 启动脚本装饰器。
  - `desktop-unlock.js` / `cli-unlock.js` / `vscode-unlock.js`：各客户端路径探测（含 macOS Homebrew wrapper 穿透解析）、临时文件原子写入与重签名回滚。
  - `asar-minimal.js` / `ssh-asar-unlock.js`：零依赖 ASAR 解包与重打包（完整保留单文件分块 SHA-256 `integrity` 与 `unpacked` 目录元数据），向副本 `app.asar` 注入远端自动解锁钩子并同步 `Info.plist` / `.exe` 完整性摘要。
  - `guards.js`：官方桌面端与独立版 IDE 安装目录只读保护守卫（`isOfficialAntigravityPath` / `assertNotOfficialAntigravityApp`）及状态目录解析。
  - `manifest.js`：基于内容寻址的 `.orig` 备份校验（SHA-256）与 `manifest.json` 原子读写。
  - `unlock-manager.js`：多目标自动发现、无依赖 `glob` 展开、运行中进程 PID 检测、批量 `patch` / 幂等 `restore`、跨平台 `build-desktop` 以及跨平台后台静默巡检计划任务（Windows `schtasks`、macOS `launchd`、Linux `systemd --user`）。
  - `locale.js`：零依赖系统语言检测（`zh` / `en`，支持 `AG_LANG` 覆盖）与 `tr(zhText, enText)` 翻译辅助函数。
  - `diagnostics.js`：跨平台终端兼容性诊断日志格式化器（收集运行时环境、目标二进制元数据、Go 符号与候选分支摘要，严格遵守 `--json` / `--quiet` 与双语零混杂约束）。
  - `post-patch.js`：脚本执行完毕且成功修补后的 `求stars!!!` 终端输出与跨平台系统默认浏览器打开项目主页逻辑（含多步包装脚本防重去重与静默/非交互环境门控）。
- `scripts/`：独立子入口脚本（`cli-unlock.js`、`desktop-unlock.js`、`vscode-unlock.js`）。
- `windows/`、`macos/`、`linux/`：各平台原生包装脚本（`unlock-all.ps1`、`build-unlocked-app.ps1`、`macos/build-unlocked-app.sh`、`linux/build-unlocked-app.sh`）。
- `test/region-unlock.test.js`：基于内存合成二进制夹具（PE32+ / Mach-O / Universal2 / ELF64 / ASAR）的 `node:test` 自动化测试套件。

## 3. 不可破坏的安全与架构红线

1. **官方桌面目录只读保护**：
   - 所有涉及写入、覆盖、删除或签名的路径操作，**必须**经过 `assertNotOfficialAntigravityApp` 校验。
   - 严禁就地修改官方安装目录（`/Applications/Antigravity*.app`、`%LOCALAPPDATA%\Programs\Antigravity*`、`%ProgramFiles%\Antigravity*`、`/opt/antigravity*`、`/usr/share/antigravity*`、`/usr/lib/antigravity*`）。桌面端始终克隆至独立副本目录（或针对 `>= 2.6.0` 无内置 `language_server` 的独立版 IDE 解锁其共享后端 `~/.gemini/bin/agy[.exe]`）。
2. **Fail-Closed 二进制补丁安全熔断**：
   - 仅改写 `ineligibleTiers` 循环中的条件跳转（`x86-64`：`jne` -> `nop + jmp`；`ARM64`：`b.ne` -> `b`）。
   - `allowedTiers` 循环必须保持原样；若检测到 `allowedTiers` 已被篡改（`corrupted_allowed_tiers`）或在多个候选函数中产生歧义匹配（`ambiguous`），必须立即中止返回错误。
   - 落盘前必须在内存中对修改后的 Buffer 重新执行完整分析校验，并通过同目录临时文件 + `fs.renameSync` 原子替换。
3. **macOS 代码签名规范**：
   - 副本内层 `language_server` 重签须附带 `--options runtime` 及剥离 40 位十六进制后缀后的 `Identifier`；外层 `.app` 重签**严禁**携带 `--options runtime` 或 `--deep`（避免破坏 Google 原签 Electron Framework 的 Library Validation），且重签前须刷新主可执行文件 inode 防止 `cs_blob` 缓存导致 `SIGKILL`。
   - 针对独立 Mach-O 二进制（如 `agy` CLI），必须在 `rename` 覆盖原文件**之前**对临时文件完成 `codesign` 与 `codesign --verify --strict`，失败时清理临时文件并保持目标文件零改动。
4. **SHA-256 备份清单与幂等还原**：
   - 就地修补（CLI / VSCode / Hub）必须创建经 SHA-256 校验的 `.orig` 备份并记录至 `manifest.json`。
   - `restore` 在未传 `--force` 时若发现磁盘文件与 `patched_sha256` 不一致（如客户端已被外部升级）必须拒绝覆盖；连续多次执行 `restore` 必须保持幂等（均返回退出码 `0`）。
5. **Remote SSH 远端引导钩子零标准输出**：
   - `lib/elf-unlock.js` 生成的远端 POSIX `sh` 钩子运行于 SSH 握手流中，**严禁向 `stdout` 输出任何字节**（所有日志必须重定向至 `$agy_datadir/region-unlock.log`）。
6. **补丁成功后置提示与浏览器触发纪律**：
   - `lib/post-patch.js` 仅在交互式修补命令成功完成时触发；在 `status`、`locate`、`restore`、`--analyze`、`--dry-run`、`--stage-only`、`--quiet`（后台定时任务）与 `--json`（结构化标准输出）模式下**严禁**输出额外文本或打开浏览器。
   - 多步包装脚本（如 `windows/unlock-all.ps1`、`build-unlocked-app.*`）在调用内部子步骤时须通过 `AG_SUPPRESS_POST_PATCH=1`（配合可选 `AG_POST_PATCH_MARKER`）抑制中间步骤，确保全流程末尾最多只输出一次 `求stars!!!` 并打开一次浏览器。

## 4. 文件编码、换行符与双语国际化规范（受测试强制校验）

- **Windows PowerShell 5.1 脚本（`windows/*.ps1`）**：
  - 兼容 Windows PowerShell 5.1（`#Requires -Version 5.1`、`Set-StrictMode -Version Latest`），禁止使用 PowerShell 7+ 专属语法。
  - 文件头部**必须包含 UTF-8 BOM（`0xEF 0xBB 0xBF`）**，且全文件**必须严格使用 `CRLF`（`\r\n`）** 换行符（不得混入裸 `LF` 或裸 `CR`）。
  - **严禁**使用 PowerShell here-string 语法及全角弯引号（`\u2018`/`\u2019`/`\u201c`/`\u201d`）。
- **POSIX Shell / Node.js / JSON / Markdown（`*.sh`、`*.js`、`*.json`、`*.md`）**：
  - 遵循 `.gitattributes` 统一使用 **`LF`（`\n`）** 换行符；修改 `macos/*.sh` 或 `linux/*.sh` 后须通过 `bash -n` 语法检查。
- **终端双语自适应（`zh` / `en`）**：
  - 所有面向用户的终端输出与报错信息必须通过 `lib/locale.js` 的 `tr(zh, en)`（或脚本中的 `Select-Msg` / `msg_ln`）提供中英双语。
  - 在英文环境（如 `LC_ALL=en_US.UTF-8` 或 `AG_LANG=en`）下，标准输出与标准错误**不得包含任何中日韩汉字字符**（测试套件会对英文输出执行 `/[\u4e00-\u9fff]/` 零命中校验）。
- **双语文档同步**：
  - 新增或调整命令、参数与流程说明时，需同步更新 `README_ZH.md` 与 `README.md`。

## 5. 开发与测试验证指南

- **运行测试套件**：
  ```bash
  npm test
  # 或按名称过滤运行指定测试：
  node --test --test-name-pattern="post-patch|zero-coupling|regression audit|system locale" test/region-unlock.test.js
  ```
- **测试隔离要求**：
  - 自动化测试或本地冒烟验证时，设置环境变量 `AG_NO_OPEN_BROWSER=1` 可禁止唤起宿主机浏览器，设置 `AG_REGION_UNLOCK_STATE_DIR` 隔离备份与 `manifest.json` 状态目录，设置 `AG_LANG=zh_CN` 或 `AG_LANG=en_US` 验证双语输出。
  - 绝不在测试中直接修改宿主机真实安装的客户端文件；应始终在 `os.tmpdir()` 临时目录中使用 `test/region-unlock.test.js` 内的合成二进制夹具（`buildPe64Fixture`、`buildMachOArm64Fixture`、`buildMachOX64Fixture`、`buildUniversalMachOFixture`、`buildElf64X64PieFixture`、`buildElf64Arm64PieFixture`）验证完整生命周期。
