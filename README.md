# AntiGravity-Unlocked

**English** | [简体中文](README_ZH.md)

<p align="center">
  <img src="assets/hero-banner.svg" alt="AntiGravity-Unlocked Hero Banner" width="100%">
</p>

A zero-dependency, cross-platform country/region restriction unlocker for Google Antigravity across **Desktop**, **`agy` CLI**, **VSCode Extension**, and **Remote SSH / WSL2** backends. It locates and patches client region-eligibility branches via adaptive binary instruction-pattern matching (without hardcoded version hashes or fixed file offsets) and exposes a **single unified CLI across all three operating systems**—the script automatically detects the host OS (`win32` / `darwin` / `linux`) and dispatches the appropriate binary format parser, read-only official-app guard, signing/sandbox finalization, shortcut creation, and background scheduler. Built **100% on Node.js (`>= 18.18.0`) built-in modules with zero external dependencies**, supporting **Windows 11 (`x86-64` & `ARM64` PE32+)**, **macOS (`ARM64` / `Intel x86-64` / `Universal2` Mach-O)**, and **Linux / WSL2 (`x86-64` & `arm64` ELF64)**.

Originally extracted from the region-unlock core of [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) and expanded for full multi-platform support, this project focuses strictly on clean region unlocking with zero UI injection, proxy alteration, or extra runtime overlays.

## Unified Cross-Platform Architecture & Auto-Dispatch Matrix

<p align="center">
  <img src="assets/client-matrix-en.svg" alt="Cross-Platform Client Matrix and Dual-Track Safety Architecture" width="100%">
</p>

Every platform uses the **exact same `node unlock.js` commands**, while the script automatically applies the right OS-specific pipeline at runtime:

| Platform | Unified Entry Point | Auto-Dispatched Binary & Finalization Pipeline | Default Cloned Desktop Path | Background Auto-Repair (`install-schedule`) | Default Backup & Manifest Directory (`manifest.json`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Windows 11 (`x64` / `ARM64`) | `node unlock.js` | PE32+ patching, stale Authenticode strip & PE CheckSum recalc, optional `--self-sign`, `.lnk` shortcut | `%LOCALAPPDATA%\Programs\Antigravity-Unlocked` | Windows Scheduled Task (`schtasks`) | `%LOCALAPPDATA%\antigravity-region-unlock\backups` |
| macOS (`ARM64` / `x86-64` / `Universal2`) | `node unlock.js` | Mach-O patching, Homebrew wrapper resolution, atomic inode refresh, `codesign` re-signing & quarantine removal | `/Applications/Antigravity-Unlocked.app` | macOS `launchd` (`LaunchAgents`) | `~/Library/Application Support/antigravity-region-unlock/backups` |
| Linux / WSL2 (`x86-64` / `arm64`) | `node unlock.js` | ELF64 PIE patching, unprivileged `userns` sandbox adaptation, `.desktop` launcher, Remote SSH / WSL2 auto-discovery | `~/.local/share/Antigravity-Unlocked` | `systemd --user` timer (with `cron` fallback) | `~/.local/state/antigravity-region-unlock/backups` |

## Getting Started (Prerequisites)

Before running the unified commands below, complete these setup steps:

1. **Verify Node.js**: Ensure [Node.js](https://nodejs.org/) (`>= 18.18.0`) is installed (`npm install` is **not** required—this project has zero external dependencies).
2. **Download and Extract the Source Code**:
   - **Option A (Download ZIP)**: Click **Code → Download ZIP** at the top of this repository page and **extract** the archive to a local folder (on Windows, extract all files first rather than running scripts from inside the ZIP preview).
   - **Option B (Git Clone)**:
     ```bash
     git clone https://github.com/iliaoke/AntiGravity-Unlocked.git
     ```
3. **Open a Terminal in the Project Root** (the directory containing `unlock.js`):
   ```bash
   cd /path/to/AntiGravity-Unlocked
   node -v
   ```
   Confirm `v18.18.0` or newer, then run the **unified cross-platform commands** below (terminal logs automatically switch between English and Chinese based on your system locale, or override via `AG_LANG=en` / `AG_LANG=zh`).

<p align="center">
  <img src="assets/terminal-preview-en.svg" alt="antigravity-unlock CLI terminal preview" width="100%">
</p>

## Unified Cross-Platform Usage Guide (Windows 11 / macOS / Linux & WSL2)

> All commands below are **identical** across **Windows PowerShell**, **macOS Terminal**, and **Linux / WSL2 Shells**—the script detects your OS automatically and executes the corresponding platform logic internally.

### 1. All-in-One Operations (Recommended)

```bash
# Inspect status and running PIDs across all installed clients (Desktop clone / agy CLI / VSCode Extension / Linux & WSL2 Hub)
node unlock.js status

# One-command full unlock: builds isolated Desktop copy (if installed) + backs up & patches all local clients
node unlock.js unlock --create-shortcut

# Batch-patch all discovered client binaries only (without building a new Desktop copy)
node unlock.js patch

# Verify SHA-256 against manifest.json backups and idempotently restore all tracked in-place binaries
node unlock.js restore

# Full restore: restore all tracked binaries + remove the isolated Desktop copy and shortcut for the current OS
node unlock.js restore --include-desktop
```

### 2. Per-Client Commands (Identical Across All 3 OSes)

<details>
<summary><strong>Isolated Desktop Copy (Build &amp; Remove)</strong></summary>

Official Desktop installation directories are strictly read-only protected across all three operating systems. The builder auto-detects your official installation, clones an isolated copy, patches its `language_server`, and completes OS-specific signing/sandbox setup and shortcut creation:

```bash
# Build isolated Desktop copy and create an OS-native shortcut (Windows .lnk / macOS Desktop symlink / Linux .desktop)
node unlock.js build-desktop --create-shortcut

# Optional: inject pure Node.js Remote SSH Linux auto-unlock hook into cloned app.asar
node unlock.js build-desktop --with-remote-ssh --create-shortcut

# Optional: specify a custom official source directory (e.g., extracted .tar.gz or custom install path)
node unlock.js build-desktop --from /path/to/Antigravity --create-shortcut

# Optional OS-specific signing flags (safely ignored on other OSes):
#   Windows 11 local self-sign:   node unlock.js build-desktop --self-sign --create-shortcut
#   macOS custom codesign cert:   node unlock.js build-desktop --sign-identity "Developer ID Application: ..."

# Analyze or patch an existing cloned Desktop directory directly
node unlock.js desktop --apply /path/to/Antigravity-Unlocked

# Restore (safely remove the isolated Desktop copy and shortcut; the official app is untouched and ready to launch)
node unlock.js remove-desktop
```

</details>

<details>
<summary><strong><code>agy</code> CLI &amp; VSCode Extension Backend</strong></summary>

```bash
# Patch agy CLI (backs up to backups/cli-unlock/ and records manifest.json; resolves macOS Homebrew wrappers automatically)
node unlock.js cli --apply

# Patch VSCode Extension backend (~/.gemini/bin/agy or %USERPROFILE%\.gemini\bin\agy.exe; reload VSCode afterward)
node unlock.js vscode --apply

# Or target specific client groups via batch filters
node unlock.js patch --no-vscode --no-desktop --no-hub   # agy CLI only
node unlock.js patch --no-cli --no-desktop --no-hub      # VSCode Extension only
node unlock.js patch --no-cli --no-vscode --no-desktop   # Linux Remote SSH Hub / WSL2 servers only

# Restore a specific binary (uninstall background schedule first if enabled)
node unlock.js restore --binary /path/to/agy
```

</details>

<details>
<summary><strong>Any Standalone Binary (Auto-Detects PE32+ / Mach-O / ELF64)</strong></summary>

No need to remember separate `pe`, `macho`, or `elf` subcommands—`binary` inspects file headers automatically and dispatches to the matching format engine:

```bash
# Read-only analysis of any Windows PE32+, macOS Mach-O, or Linux ELF64 binary
node unlock.js binary --analyze /path/to/language_server

# Patch any PE32+ / Mach-O / ELF64 binary directly (e.g., WSL2 ~/.antigravity-server/bin/<version>/language_server)
node unlock.js binary --apply /path/to/language_server
```

</details>

### 3. Background Auto-Repair Scheduler (Unified Across All 3 OSes)

Automatically re-apply patches after silent background client updates using the same commands on every OS (**Windows 11 → `schtasks`**, **macOS → `launchd` LaunchAgent**, **Linux / WSL2 → `systemd --user` timer**):

```bash
# Install and enable silent background auto-repair (runs `node unlock.js patch --quiet` every 10 minutes by default)
node unlock.js install-schedule --interval-minutes 10

# Inspect current background scheduler status
node unlock.js schedule-status

# Remove the background auto-repair schedule
node unlock.js uninstall-schedule
```

### 4. Unified `npm` Scripts (Identical Across All 3 OSes)

```bash
npm run status              # node unlock.js status
npm run unlock              # node unlock.js unlock
npm run patch               # node unlock.js patch
npm run restore             # node unlock.js restore
npm run build:desktop       # node unlock.js build-desktop
npm run remove:desktop      # node unlock.js remove-desktop
npm run unlock:cli          # node unlock.js cli --apply
npm run unlock:vscode       # node unlock.js vscode --apply
npm run schedule:install    # node unlock.js install-schedule
npm run schedule:status     # node unlock.js schedule-status
npm run schedule:uninstall  # node unlock.js uninstall-schedule
```

## Platform-Specific Details & Notes

<details>
<summary><strong>Click to expand Windows 11 / macOS / Linux &amp; WSL2 internal behavior</strong></summary>

- **Windows 11**:
  - Close any running VSCode windows and `agy` terminal sessions before patching or restoring `agy.exe` so Windows does not lock the executables.
  - Official directories (`%LOCALAPPDATA%\Programs\Antigravity` and `%ProgramFiles%\Antigravity`) remain read-only protected. `build-desktop` strips stale Authenticode tables, recalculates PE `CheckSum`, and optionally signs copies with a local self-signed certificate when `--self-sign` is passed.
- **macOS**:
  - Supports Apple Silicon (`ARM64`), Intel (`x86-64`), and `Universal2` Mach-O binaries.
  - `agy` CLI automatically resolves Homebrew Cask wrappers; both patching and `restore` use sibling temp files + atomic `rename` to allocate fresh inodes and prevent kernel `cs_blob` `SIGKILL` crashes.
  - `build-desktop` re-signs the inner `language_server` (with `--options runtime`) and outer `.app` bundle (without `--deep`) and clears `com.apple.quarantine`.
- **Linux / WSL2**:
  - Covers native Linux Desktop installs (`/opt/Antigravity`, `/usr/share/antigravity`, or extracted `.tar.gz` bundles), `agy` CLI, VSCode Extension, Remote SSH Hub (`~/.antigravity-hub-server/bin/*/language_server`), and WSL2 backends (`~/.antigravity-server/bin/*/language_server`).
  - `build-desktop` clones into `~/.local/share/Antigravity-Unlocked` without requiring `sudo` or interfering with `apt`/`dnf` upgrades, and adapts `chrome-sandbox` for unprivileged `userns` sandboxing.
  - If `systemd --user` is unavailable (e.g., WSL2 or containers), `install-schedule` prints a ready-to-use `cron` fallback entry.
- **Backward Compatibility**:
  - Legacy subcommand aliases (`pe` / `elf` / `macho`, `install-task`/`uninstall-task`/`task-status`, `install-timer`/`uninstall-timer`/`timer-status`) and standalone wrapper scripts under `windows/`, `macos/`, and `linux/` remain intact for compatibility.

</details>

## Diagnostics & Verification Commands

```bash
# Read-only Go .gopclntab symbol address and branch offset inspection
node unlock.js locate --cli
node unlock.js locate --vscode
node unlock.js locate --binary /path/to/language_server

# Dry-run analysis (prints byte diffs without writing or creating backups)
node unlock.js patch --dry-run

# Run the zero-dependency automated test suite
npm test
```

## How It Works

```mermaid
flowchart TD
    subgraph S1["1. Unified Cross-Platform CLI and Read-Only Safety"]
        CLI["Unified CLI: node unlock.js unlock / status / patch / restore / install-schedule"] -->|"Auto-dispatched by process.platform"| D["Desktop App (Windows 11 / macOS / Linux)"]
        D -->|"Read-only clone to isolated copy"| LS["Cloned language_server / language_server.exe"]
        D -.->|"Optional --with-remote-ssh"| ASAR["Inject pure Node.js hook into dist/remote/bootstrapScript.js"]
        CLI --> C["agy CLI / VSCode Extension / WSL2 and Remote SSH"]
        C -->|"SHA-256 backup (.orig and manifest.json)"| BIN["Target agy / language_server binary"]
    end

    subgraph S2["2. Binary Container and Go Symbol Resolution (Pure Node.js)"]
        LS --> PARSE["Auto-detect 64-bit Header: PE32+ / Mach-O / ELF64"]
        BIN --> PARSE
        PARSE --> PCLN["Scan Go .gopclntab Symbol Table"]
        PCLN -->|"Resolve PIE / ASLR text base via firstmoduledata"| FN["Locate checkFreeTierEligibility / ValidateAndOnboardAccount"]
    end

    subgraph S3["3. Adaptive Instruction-Pattern Analysis"]
        FN --> SCAN["Match 'free-tier' comparison loops (len == 9 and literal check)"]
        SCAN --> ALLOW["allowedTiers loop (break / early return nil)"]
        SCAN --> INEL["ineligibleTiers loop (region-block match body)"]
        ALLOW -->|"Keep 100% untouched (abort if altered)"| GUARD["Fail-Closed Safety Guard"]
        INEL -->|"x86-64: jne -> nop + jmp  |  ARM64: b.ne -> b"| PATCH["Single-Branch Unconditional Bypass"]
    end

    subgraph S4["4. Verification and Platform Finalization"]
        PATCH --> VERIFY["In-memory re-analysis and branch offset verification"]
        VERIFY -->|"Windows 11 PE32+"| FIN_WIN["Strip stale Authenticode, recalc PE CheckSum, optional self-sign & schtasks"]
        VERIFY -->|"macOS Mach-O"| FIN_MAC["Atomic rename (refresh inode), codesign re-sign & launchd"]
        VERIFY -->|"Linux / WSL2 ELF64"| FIN_LIN["Configure userns sandbox, atomic replacement & systemd --user"]
        ASAR -.->|"Sync ElectronAsar SHA-256"| FIN_WIN
        ASAR -.->|"Pure Node.js Info.plist ElectronAsarIntegrity sync"| FIN_MAC
    end
```

## Community & Acknowledgments

Thanks to the [LINUX DO](https://linux.do) community and all users for your feedback, real-device testing, and suggestions!

- **[LINUX DO](https://linux.do)**: Share your experience, report issues, and suggest new features.
- **[GitHub Issues](https://github.com/iliaoke/AntiGravity-Unlocked/issues)**: Report bugs, request adaptation for new client versions/platforms, or track development progress.
