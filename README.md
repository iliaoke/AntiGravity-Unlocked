# AntiGravity-Unlocked

**English** | [简体中文](README_ZH.md)

<p align="center">
  <img src="assets/hero-banner.svg" alt="AntiGravity-Unlocked Hero Banner" width="100%">
</p>

A zero-dependency, cross-platform country/region restriction unlocker for Google Antigravity across **Desktop**, **`agy` CLI**, **VSCode Extension**, and **Remote SSH / WSL2** backends. It locates and patches client region-eligibility branches via adaptive binary instruction-pattern matching (without hardcoded version hashes or fixed file offsets), keeps official Desktop installations untouched by building isolated unlocked copies across all three desktop operating systems, and runs **100% on built-in Node.js (`>= 18.18.0`) modules with zero external npm dependencies** across **Windows 11 (`x86-64` & `ARM64` PE32+)**, **macOS (`ARM64` / `Intel x86-64` / `Universal2` Mach-O)**, and **Linux / WSL2 (`x86-64` & `arm64` ELF64)**.

Originally extracted from the region-unlock core of [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) and expanded for full multi-platform support, this project focuses strictly on clean region unlocking with zero UI injection, proxy alteration, or extra runtime overlays.

## Cross-Platform Client Overview

<p align="center">
  <img src="assets/client-matrix-en.svg" alt="Cross-Platform Client Matrix and Dual-Track Safety Architecture" width="100%">
</p>

| Platform | Supported Clients | Recommended Entry Point | Default Backup & Manifest Directory (`manifest.json`) |
| :--- | :--- | :--- | :--- |
| Windows 11 (`x64` / `ARM64`) | Cloned Desktop App, `agy` CLI, VSCode Extension | `node unlock.js` / `windows\unlock-all.ps1` | `%LOCALAPPDATA%\antigravity-region-unlock\backups` |
| macOS (`ARM64` / `x86-64` / `Universal2`) | Cloned Desktop App, `agy` CLI, VSCode Extension | `node unlock.js` / `macos/build-unlocked-app.sh` | `~/Library/Application Support/antigravity-region-unlock/backups` |
| Linux / WSL2 (`x86-64` / `arm64`) | Cloned Desktop App, `agy` CLI, VSCode Extension, Remote SSH / WSL2 `language_server` | `node unlock.js` / `linux/build-unlocked-app.sh` | `~/.local/state/antigravity-region-unlock/backups` |

## Getting Started (Prerequisites)

Before running the platform-specific commands below, complete these setup steps:

1. **Verify Node.js**: Ensure [Node.js](https://nodejs.org/) (`>= 18.18.0`) is installed (`npm install` is **not** required—this project has zero external dependencies).
2. **Download and Extract the Source Code**:
   - **Option A (Download ZIP)**: Click **Code → Download ZIP** at the top of this repository page and **extract** the archive to a local folder (on Windows, extract all files first rather than running scripts from inside the ZIP preview).
   - **Option B (Git Clone)**:
     ```bash
     git clone https://github.com/iliaoke/AntiGravity-Unlocked.git
     ```
3. **Open a Terminal in the Project Folder**:
   - **Windows 11**: Open the extracted project folder (the directory containing `unlock.js`), right-click an empty area, and select **Open in Terminal** (launches PowerShell); or `cd` into the folder from an existing PowerShell window:
     ```powershell
     cd C:\path\to\AntiGravity-Unlocked
     ```
   - **macOS / Linux / WSL2**: Open **Terminal** and `cd` into the extracted project directory:
     ```bash
     cd /path/to/AntiGravity-Unlocked
     ```
   - Run `node -v` to confirm `v18.18.0` or newer, then follow the guide for your operating system below (terminal logs automatically switch between English and Chinese based on your system locale).

<p align="center">
  <img src="assets/terminal-preview-en.svg" alt="antigravity-unlock CLI terminal preview" width="100%">
</p>

## Windows 11 Guide (Patch & Restore)

<details>
<summary><strong>Click to expand Windows 11 instructions (All-in-One / Desktop / <code>agy</code> CLI / VSCode Extension)</strong></summary>

Before patching or restoring `agy.exe` or the VSCode extension backend on Windows 11, close any running VSCode windows and `agy` terminal sessions so Windows does not lock the `.exe` files.

<details>
<summary><strong>1. All-in-One Operations (Recommended)</strong></summary>

```powershell
# Read-only status and running PID check across all installed clients
node unlock.js status
# Or via the PowerShell wrapper:
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Status

# Patch all clients (build cloned Desktop copy + patch agy CLI + patch VSCode extension + create Desktop shortcut)
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Apply -BuildDesktop -CreateShortcut

# Unified Node.js batch patch and SHA-256 manifest-verified restore
node unlock.js patch
node unlock.js restore

# Optional: register, inspect, or remove a silent Windows Scheduled Task (auto-reapply after background updates)
node unlock.js install-task --interval-minutes 10
node unlock.js task-status
node unlock.js uninstall-task
```

</details>

<details>
<summary><strong>2. Desktop App (<code>%LOCALAPPDATA%\Programs\Antigravity-Unlocked</code>)</strong></summary>

The official installation directory (`%LOCALAPPDATA%\Programs\Antigravity` or `%ProgramFiles%\Antigravity`) is strictly read-only protected and never modified. The builder clones an isolated copy and patches `resources\bin\language_server.exe` inside the clone.

- **Patch (Build Isolated Unlocked Copy)**:
  ```powershell
  # Option A: Build isolated Desktop copy and create a Desktop shortcut directly via Node.js
  node unlock.js build-desktop --create-shortcut

  # Option B: Build via PowerShell (with optional Remote SSH Linux auto-unlock hook and local Authenticode self-signing)
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -CreateShortcut
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -WithRemoteSsh -SelfSign -CreateShortcut

  # Patch an existing cloned directory directly via Node.js
  node unlock.js desktop --apply "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked"
  ```
- **Restore**:
  The official Desktop installation is untouched—launch the original Antigravity app directly, and delete the cloned directory and shortcut if no longer needed:
  ```powershell
  Remove-Item "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked" -Recurse -Force
  Remove-Item (Join-Path ([Environment]::GetFolderPath("Desktop")) "Antigravity Unlocked.lnk") -Force -ErrorAction SilentlyContinue
  ```

</details>

<details>
<summary><strong>3. <code>agy</code> CLI (<code>%LOCALAPPDATA%\agy\bin\agy.exe</code>)</strong></summary>

- **Patch**:
  ```powershell
  # Saves .orig backup under backups\cli-unlock\ and records SHA-256 entry in manifest.json
  node unlock.js cli --apply
  # Or via batch command targeting CLI only:
  node unlock.js patch --no-vscode --no-desktop
  ```
- **Restore**:
  ```powershell
  # Run `node unlock.js uninstall-task` first if a scheduled task was installed
  node unlock.js restore --binary "$env:LOCALAPPDATA\agy\bin\agy.exe"
  ```

</details>

<details>
<summary><strong>4. VSCode Extension Backend (<code>%USERPROFILE%\.gemini\bin\agy.exe</code>)</strong></summary>

- **Patch** (reload the VSCode window afterward to apply):
  ```powershell
  # Saves .orig backup under backups\vscode-unlock\ and records SHA-256 entry in manifest.json
  node unlock.js vscode --apply
  # Or via batch command targeting VSCode extension only:
  node unlock.js patch --no-cli --no-desktop
  ```
- **Restore**:
  ```powershell
  # Manifest-verified atomic restore (or delete agy.exe and restart VSCode to re-download the official binary)
  node unlock.js restore --binary "$env:USERPROFILE\.gemini\bin\agy.exe"
  ```

</details>

</details>

## macOS Guide (Patch & Restore)

<details>
<summary><strong>Click to expand macOS instructions (Desktop / <code>agy</code> CLI / VSCode Extension)</strong></summary>

macOS support targets Apple Silicon (`ARM64` Mach-O). `node unlock.js restore` writes restored binaries to a temporary sibling file and atomically replaces the target via `rename` so macOS allocates a fresh inode—preserving Google's original signature and avoiding kernel `cs_blob` cache mismatches (`SIGKILL`).

<details>
<summary><strong>1. Desktop App (<code>/Applications/Antigravity-Unlocked.app</code>)</strong></summary>

The official `/Applications/Antigravity.app` bundle is read-only protected. The builder clones an independent `.app` bundle, patches `Contents/Resources/bin/language_server`, and re-signs the copy with `codesign`.

- **Patch (Build & Re-sign Isolated Copy)**:
  ```bash
  # Build /Applications/Antigravity-Unlocked.app
  bash macos/build-unlocked-app.sh
  # Or directly via the unified Node.js CLI:
  node unlock.js build-desktop

  # Optional: inject pure Node.js Remote SSH Linux auto-unlock hook into app.asar and sync Info.plist ElectronAsarIntegrity
  bash macos/build-unlocked-app.sh --with-remote-ssh

  # Read-only status check
  node unlock.js status
  ```
- **Restore**:
  The official `/Applications/Antigravity.app` bundle remains unmodified—launch the original app directly and remove the unlocked copy:
  ```bash
  rm -rf /Applications/Antigravity-Unlocked.app
  ```

</details>

<details>
<summary><strong>2. <code>agy</code> CLI (<code>~/.local/bin/agy</code> or Homebrew Cask <code>antigravity-cli</code>)</strong></summary>

- **Patch**:
  ```bash
  # Resolves Homebrew Cask wrappers, backs up the original binary in manifest.json, and applies ad-hoc codesign
  node unlock.js cli --apply
  ```
- **Restore**:
  ```bash
  # Option A: manifest-verified atomic restore via Node.js (resolves Homebrew Cask wrappers and refreshes inode)
  node unlock.js restore --binary "$(command -v agy || echo ~/.local/bin/agy)"

  # Option B: reinstall official Homebrew Cask binary
  brew reinstall --cask antigravity-cli
  ```

</details>

<details>
<summary><strong>3. VSCode Extension Backend (<code>~/.gemini/bin/agy</code>)</strong></summary>

- **Patch** (reload the VSCode window afterward to apply):
  ```bash
  # Backs up original binary to backups/vscode-unlock/, records manifest.json, and re-signs
  node unlock.js vscode --apply
  ```
- **Restore**:
  ```bash
  # Atomic restore from manifest.json (preserves original Google signature and refreshes inode)
  node unlock.js restore --binary ~/.gemini/bin/agy

  # Alternatively, delete ~/.gemini/bin/agy and restart VSCode to let the extension re-fetch the official binary
  ```

</details>

</details>

## Linux & WSL2 Guide (Patch & Restore)

<details>
<summary><strong>Click to expand Linux &amp; WSL2 instructions (All-in-One / Desktop / <code>agy</code> CLI / VSCode Extension / Remote SSH &amp; WSL2)</strong></summary>

Covers native Linux Desktop installations (`/opt/Antigravity`, `/usr/share/antigravity`, or extracted `.tar.gz` bundles), `agy` CLI, VSCode Extension, Remote SSH servers (`~/.antigravity-hub-server/bin/*/language_server`), and WSL2 headless backends provisioned by the Windows 11 Desktop client (`~/.antigravity-server/bin/*/language_server`).

<details>
<summary><strong>1. All-in-One Operations (Recommended)</strong></summary>

```bash
# Inspect status and running PIDs across Desktop clone, agy CLI, VSCode extension, and Hub/WSL2 language_server
node unlock.js status

# Build isolated Linux Desktop copy (~/.local/share/Antigravity-Unlocked) and application launcher
node unlock.js build-desktop --create-shortcut
# Or via the Bash builder script:
bash linux/build-unlocked-app.sh --create-shortcut

# Back up and patch all discovered CLI, VSCode, Cloned Desktop, and Hub/WSL2 targets
node unlock.js patch

# Verify SHA-256 and atomically restore all tracked targets from manifest.json
node unlock.js restore

# Optional: install, check, or remove a systemd user timer (auto-reapply every 10 minutes after updates)
node unlock.js install-timer --interval-minutes 10
node unlock.js timer-status
node unlock.js uninstall-timer
```

</details>

<details>
<summary><strong>2. Desktop App (<code>~/.local/share/Antigravity-Unlocked</code>)</strong></summary>

Official system package directories (`/opt/Antigravity`, `/opt/antigravity`, `/usr/share/antigravity`, `/usr/lib/antigravity`) are read-only protected so system `apt`/`dnf` packages stay intact and no `sudo` privileges are needed. The builder clones an isolated user-space copy, adjusts `chrome-sandbox` for unprivileged userns sandboxing, and patches `resources/bin/language_server`.

- **Patch (Build Isolated Unlocked Copy)**:
  ```bash
  # Build isolated Desktop copy and create a desktop menu entry directly via Node.js
  node unlock.js build-desktop --create-shortcut

  # Optional: specify a custom .tar.gz extracted directory as source and inject pure Node.js Remote SSH hook
  node unlock.js build-desktop --from ~/Downloads/Antigravity-x64 --with-remote-ssh --create-shortcut
  # Or via the Bash script:
  bash linux/build-unlocked-app.sh --from ~/Downloads/Antigravity-x64 --with-remote-ssh --create-shortcut

  # Patch an existing cloned or custom-extracted directory directly
  node unlock.js desktop --apply ~/.local/share/Antigravity-Unlocked
  ```
- **Restore**:
  The official system installation remains untouched—launch the original app directly and delete the user-space copy and desktop entry:
  ```bash
  rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/Antigravity-Unlocked"
  rm -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/antigravity-unlocked.desktop"
  ```

</details>

<details>
<summary><strong>3. <code>agy</code> CLI (<code>~/.local/bin/agy</code>)</strong></summary>

- **Patch**:
  ```bash
  node unlock.js cli --apply
  # Or via batch command targeting CLI only:
  node unlock.js patch --no-vscode --no-desktop --no-hub
  ```
- **Restore**:
  ```bash
  # Run `node unlock.js uninstall-timer` first if a systemd timer was enabled
  node unlock.js restore --binary ~/.local/bin/agy
  ```

</details>

<details>
<summary><strong>4. VSCode Extension Backend (<code>~/.gemini/bin/agy</code>)</strong></summary>

- **Patch**:
  ```bash
  node unlock.js vscode --apply
  # Or via batch command targeting VSCode extension only:
  node unlock.js patch --no-cli --no-desktop --no-hub
  ```
- **Restore**:
  ```bash
  node unlock.js restore --binary ~/.gemini/bin/agy
  ```

</details>

<details>
<summary><strong>5. Remote SSH Hub &amp; WSL2 <code>language_server</code></strong></summary>

- **Patch** (restart the session or reconnect SSH / WSL2 afterward to apply):
  ```bash
  # Auto-discover and patch all versions under ~/.antigravity-hub-server and ~/.antigravity-server
  node unlock.js patch --no-cli --no-vscode --no-desktop

  # Or patch a specific ELF64 language_server binary directly:
  node unlock.js elf --apply ~/.antigravity-server/bin/<version>/language_server
  ```
- **Restore**:
  ```bash
  # Restore all tracked binaries or a specific language_server path
  node unlock.js restore
  node unlock.js restore --binary ~/.antigravity-server/bin/<version>/language_server
  ```

</details>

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
    subgraph S1["1. Client Surfaces and Read-Only Safety"]
        D["Desktop App (Windows 11 / macOS / Linux)"] -->|"Read-only clone to isolated copy"| LS["Cloned language_server / language_server.exe"]
        D -.->|"Optional --with-remote-ssh"| ASAR["Inject pure Node.js hook into dist/remote/bootstrapScript.js"]
        C["agy CLI / VSCode Extension / WSL2 and Remote SSH"] -->|"SHA-256 backup (.orig and manifest.json)"| BIN["Target agy / language_server binary"]
    end

    subgraph S2["2. Binary Container and Go Symbol Resolution (Pure Node.js)"]
        LS --> PARSE["Parse 64-bit Header: PE32+ / Mach-O / ELF64"]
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
        VERIFY -->|"Windows 11 PE32+"| FIN_WIN["Strip stale Authenticode and recalculate PE CheckSum"]
        VERIFY -->|"macOS ARM64 Mach-O"| FIN_MAC["Atomic rename (refresh inode) and ad-hoc codesign"]
        VERIFY -->|"Linux / WSL2 ELF64"| FIN_LIN["Configure userns sandbox and atomic file replacement"]
        ASAR -.->|"Sync ElectronAsar SHA-256"| FIN_WIN
        ASAR -.->|"Pure Node.js Info.plist ElectronAsarIntegrity sync"| FIN_MAC
    end
```

## Community & Acknowledgments

Thanks to the [LINUX DO](https://linux.do) community and all users for your feedback, real-device testing, and suggestions!

- **[LINUX DO](https://linux.do)**: Share your experience, report issues, and suggest new features.
- **[GitHub Issues](https://github.com/iliaoke/AntiGravity-Unlocked/issues)**: Report bugs, request adaptation for new client versions/platforms, or track development progress.
