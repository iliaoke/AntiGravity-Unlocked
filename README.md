# AntiGravity-Unlocked

**English** | [简体中文](README_ZH.md)

A zero-dependency, cross-platform country/region restriction unlocker for Google Antigravity across **Desktop**, **`agy` CLI**, **VSCode Extension**, and **Remote SSH / WSL2** backends. It locates and patches client region-eligibility branches via adaptive binary instruction-pattern matching (without hardcoded version hashes or fixed file offsets), keeps official Desktop installations untouched by building isolated unlocked copies across all three desktop operating systems, and runs purely on built-in Node.js (`>= 18.18.0`) modules or the Python 3 standard library across **Windows 11 (`x86-64` & `ARM64` PE32+)**, **macOS (`ARM64` Mach-O)**, and **Linux / WSL2 (`x86-64` & `arm64` ELF64)**.

Originally extracted from the region-unlock core of [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) and expanded for full multi-platform support, this project focuses strictly on clean region unlocking with zero UI injection, proxy alteration, or extra runtime overlays.

## Cross-Platform Client Overview

| Platform | Supported Clients | Recommended Entry Point | Default Backup Directory |
| :--- | :--- | :--- | :--- |
| Windows 11 (`x64` / `ARM64`) | Cloned Desktop App, `agy` CLI, VSCode Extension | `windows\unlock-all.ps1` / `python\windows-unlock.py` | `%LOCALAPPDATA%\antigravity-region-unlock\backups` |
| macOS (`Apple Silicon ARM64`) | Cloned Desktop App, `agy` CLI, VSCode Extension | `macos/build-unlocked-app.sh` / `unlock.js` | `~/Library/Application Support/antigravity-region-unlock/backups` |
| Linux / WSL2 (`x86-64` / `arm64`) | Cloned Desktop App, `agy` CLI, VSCode Extension, Remote SSH / WSL2 `language_server` | `linux/build-unlocked-app.sh` / `python/linux-unlock.py` | `~/.local/state/antigravity-region-unlock/backups` |

## Windows 11 Guide (Patch & Restore)

Before patching or restoring `agy.exe` or the VSCode extension backend on Windows 11, close any running VSCode windows and `agy` terminal sessions so Windows does not lock the `.exe` files.

### 1. All-in-One Operations (Recommended)

```powershell
# Read-only status check across all installed clients
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Status

# Patch all clients (build cloned Desktop copy + patch agy CLI + patch VSCode extension + create Desktop shortcut)
powershell -ExecutionPolicy Bypass -File .\windows\unlock-all.ps1 -Apply -BuildDesktop -CreateShortcut

# Pure Python 3 batch patch and manifest-verified restore (no Node.js required)
python .\python\windows-unlock.py patch
python .\python\windows-unlock.py restore

# Optional: register or remove a Windows Scheduled Task (auto-reapply after silent background updates)
python .\python\windows-unlock.py install-task --interval-minutes 10
python .\python\windows-unlock.py uninstall-task
```

### 2. Desktop App (`%LOCALAPPDATA%\Programs\Antigravity-Unlocked`)

The official installation directory (`%LOCALAPPDATA%\Programs\Antigravity` or `%ProgramFiles%\Antigravity`) is strictly read-only protected and never modified. The build script clones an isolated copy and patches `resources\bin\language_server.exe` inside the clone.

- **Patch (Build Isolated Unlocked Copy)**:
  ```powershell
  # Build via PowerShell (uses Node.js or Python 3 automatically and creates a Desktop shortcut)
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -CreateShortcut

  # Optional: inject Remote SSH Linux auto-unlock hook into app.asar (requires Node.js) and self-sign locally
  powershell -ExecutionPolicy Bypass -File .\windows\build-unlocked-app.ps1 -WithRemoteSsh -SelfSign -CreateShortcut

  # Build isolated Desktop copy using pure Python 3 (without Node.js)
  python .\python\windows-unlock.py build-desktop

  # Patch an existing cloned directory directly via Node.js
  node unlock.js desktop --apply "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked"
  ```
- **Restore**:
  The official Desktop installation is untouched—launch the original Antigravity app directly, and delete the cloned directory and shortcut if no longer needed:
  ```powershell
  Remove-Item "$env:LOCALAPPDATA\Programs\Antigravity-Unlocked" -Recurse -Force
  Remove-Item (Join-Path ([Environment]::GetFolderPath("Desktop")) "Antigravity Unlocked.lnk") -Force -ErrorAction SilentlyContinue
  ```

### 3. `agy` CLI (`%LOCALAPPDATA%\agy\bin\agy.exe`)

- **Patch**:
  ```powershell
  # Option A: Python 3 (records backup in manifest.json, recommended)
  python .\python\windows-unlock.py patch --no-vscode --no-desktop

  # Option B: Node.js (saves .orig backup under backups\cli-unlock\)
  node unlock.js cli --apply
  ```
- **Restore**:
  ```powershell
  # If patched via windows-unlock.py (run uninstall-task first if a scheduled task was installed)
  python .\python\windows-unlock.py restore --binary "$env:LOCALAPPDATA\agy\bin\agy.exe"

  # If patched via Node.js, copy the .orig backup from backups\cli-unlock back over the binary
  Get-ChildItem "$env:LOCALAPPDATA\antigravity-region-unlock\backups\cli-unlock\agy.exe_*.orig" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1 |
    Copy-Item -Destination "$env:LOCALAPPDATA\agy\bin\agy.exe" -Force
  ```

### 4. VSCode Extension Backend (`%USERPROFILE%\.gemini\bin\agy.exe`)

- **Patch** (reload the VSCode window afterward to apply):
  ```powershell
  # Option A: Python 3 (records backup in manifest.json, recommended)
  python .\python\windows-unlock.py patch --no-cli --no-desktop

  # Option B: Node.js (saves .orig backup under backups\vscode-unlock\)
  node unlock.js vscode --apply
  ```
- **Restore**:
  ```powershell
  # If patched via windows-unlock.py
  python .\python\windows-unlock.py restore --binary "$env:USERPROFILE\.gemini\bin\agy.exe"

  # If patched via Node.js, restore from backups\vscode-unlock (or delete agy.exe and restart VSCode to re-download)
  Get-ChildItem "$env:LOCALAPPDATA\antigravity-region-unlock\backups\vscode-unlock\agy.exe_*.orig" |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1 |
    Copy-Item -Destination "$env:USERPROFILE\.gemini\bin\agy.exe" -Force
  ```

## macOS Guide (Patch & Restore)

macOS support targets Apple Silicon (`ARM64` Mach-O). When restoring a Mach-O executable manually, always copy to a temporary file first and replace atomically with `mv -f` so a fresh inode is allocated—overwriting a signed binary in place on macOS can trigger a kernel `cs_blob` cache mismatch (`SIGKILL`).

### 1. Desktop App (`/Applications/Antigravity-Unlocked.app`)

The official `/Applications/Antigravity.app` bundle is read-only protected. The script clones an independent `.app` bundle, patches `Contents/Resources/bin/language_server`, and re-signs the copy with `codesign`.

- **Patch (Build & Re-sign Isolated Copy)**:
  ```bash
  # Build /Applications/Antigravity-Unlocked.app
  bash macos/build-unlocked-app.sh

  # Optional: inject Remote SSH Linux auto-unlock hook into app.asar and sync Info.plist ElectronAsarIntegrity
  bash macos/build-unlocked-app.sh --with-remote-ssh

  # Read-only status check
  node unlock.js status
  ```
- **Restore**:
  The official `/Applications/Antigravity.app` bundle remains unmodified—launch the original app directly and remove the unlocked copy:
  ```bash
  rm -rf /Applications/Antigravity-Unlocked.app
  ```

### 2. `agy` CLI (`~/.local/bin/agy` or Homebrew Cask `antigravity-cli`)

- **Patch**:
  ```bash
  # Node.js (resolves Homebrew Cask wrappers, backs up the original binary, and applies ad-hoc codesign)
  node unlock.js cli --apply

  # Or pure Python 3 (in-place patch + ad-hoc codesign without state-dir backup)
  python3 python/agy-patch.py --in-place
  ```
- **Restore**:
  ```bash
  # Option A: reinstall official Homebrew Cask binary
  brew reinstall --cask antigravity-cli

  # Option B: atomic restore from Node.js backup directory (check real target path <TARGET> via `node unlock.js status`)
  ls -lt "$HOME/Library/Application Support/antigravity-region-unlock/backups/cli-unlock/"
  cp "$HOME/Library/Application Support/antigravity-region-unlock/backups/cli-unlock/<backup_file>.orig" "<TARGET>.tmp" && mv -f "<TARGET>.tmp" "<TARGET>"
  ```

### 3. VSCode Extension Backend (`~/.gemini/bin/agy`)

- **Patch** (reload the VSCode window afterward to apply):
  ```bash
  # Node.js (backs up original binary to backups/vscode-unlock/ and re-signs, recommended)
  node unlock.js vscode --apply

  # Or pure Python 3
  python3 python/agy-patch.py --vscode --in-place
  ```
- **Restore**:
  ```bash
  # Atomic restore from Node.js backup (preserves original Google signature and refreshes inode)
  BACKUP="$(ls -t "$HOME/Library/Application Support/antigravity-region-unlock/backups/vscode-unlock"/agy_*.orig | head -n 1)"
  cp "$BACKUP" "$HOME/.gemini/bin/agy.tmp" && mv -f "$HOME/.gemini/bin/agy.tmp" "$HOME/.gemini/bin/agy"

  # Alternatively, delete ~/.gemini/bin/agy and restart VSCode to let the extension re-fetch the official binary
  ```

## Linux & WSL2 Guide (Patch & Restore)

Covers native Linux Desktop installations (`/opt/Antigravity`, `/usr/share/antigravity`, or extracted `.tar.gz` bundles), `agy` CLI, VSCode Extension, Remote SSH servers (`~/.antigravity-hub-server/bin/*/language_server`), and WSL2 headless backends provisioned by the Windows 11 Desktop client (`~/.antigravity-server/bin/*/language_server`).

### 1. All-in-One Operations (Recommended)

```bash
# Inspect status and running PIDs across Desktop clone, agy CLI, VSCode extension, and Hub/WSL2 language_server
python3 python/linux-unlock.py status
# Or via Node.js:
node unlock.js status

# Build isolated Linux Desktop copy (~/.local/share/Antigravity-Unlocked) and application launcher
bash linux/build-unlocked-app.sh --create-shortcut

# Back up and patch all discovered CLI, VSCode, Cloned Desktop, and Hub/WSL2 targets
python3 python/linux-unlock.py patch

# Verify SHA-256 and restore all tracked targets from manifest.json
python3 python/linux-unlock.py restore

# Optional: install or remove a systemd user timer (auto-reapply every 10 minutes after updates)
python3 python/linux-unlock.py install-timer --interval-minutes 10
python3 python/linux-unlock.py uninstall-timer
```

### 2. Desktop App (`~/.local/share/Antigravity-Unlocked`)

Official system package directories (`/opt/Antigravity`, `/opt/antigravity`, `/usr/share/antigravity`, `/usr/lib/antigravity`) are read-only protected so system `apt`/`dnf` packages stay intact and no `sudo` privileges are needed. The builder clones an isolated user-space copy, adjusts `chrome-sandbox` for unprivileged userns sandboxing, and patches `resources/bin/language_server`.

- **Patch (Build Isolated Unlocked Copy)**:
  ```bash
  # Build via Bash (uses Node.js or Python 3 automatically and creates a desktop menu entry)
  bash linux/build-unlocked-app.sh --create-shortcut

  # Optional: specify a custom .tar.gz extracted directory as source and inject Remote SSH hook (requires Node.js)
  bash linux/build-unlocked-app.sh --from ~/Downloads/Antigravity-x64 --with-remote-ssh --create-shortcut

  # Pure Python 3 isolated Desktop copy builder (no Node.js required)
  python3 python/linux-unlock.py build-desktop --create-shortcut

  # Patch an existing cloned or custom-extracted directory directly via Node.js
  node unlock.js desktop --apply ~/.local/share/Antigravity-Unlocked
  ```
- **Restore**:
  The official system installation remains untouched—launch the original app directly and delete the user-space copy and desktop entry:
  ```bash
  rm -rf "${XDG_DATA_HOME:-$HOME/.local/share}/Antigravity-Unlocked"
  rm -f "${XDG_DATA_HOME:-$HOME/.local/share}/applications/antigravity-unlocked.desktop"
  ```

### 3. `agy` CLI (`~/.local/bin/agy`)

- **Patch**:
  ```bash
  # Python 3 (records backup in manifest.json, recommended)
  python3 python/linux-unlock.py patch --no-vscode --no-desktop --no-hub

  # Or Node.js
  node unlock.js cli --apply
  ```
- **Restore**:
  ```bash
  # Run uninstall-timer first if a systemd timer was enabled
  python3 python/linux-unlock.py restore --binary ~/.local/bin/agy

  # If patched via Node.js, restore from ~/.local/state/antigravity-region-unlock/backups/cli-unlock/
  cp "$(ls -t "${XDG_STATE_HOME:-$HOME/.local/state}/antigravity-region-unlock/backups/cli-unlock"/agy_*.orig | head -n 1)" ~/.local/bin/agy
  ```

### 4. VSCode Extension Backend (`~/.gemini/bin/agy`)

- **Patch**:
  ```bash
  # Python 3 (records backup in manifest.json, recommended)
  python3 python/linux-unlock.py patch --no-cli --no-desktop --no-hub

  # Or Node.js
  node unlock.js vscode --apply
  ```
- **Restore**:
  ```bash
  # If patched via linux-unlock.py
  python3 python/linux-unlock.py restore --binary ~/.gemini/bin/agy

  # If patched via Node.js, restore from ~/.local/state/antigravity-region-unlock/backups/vscode-unlock/
  cp "$(ls -t "${XDG_STATE_HOME:-$HOME/.local/state}/antigravity-region-unlock/backups/vscode-unlock"/agy_*.orig | head -n 1)" ~/.gemini/bin/agy
  ```

### 5. Remote SSH Hub & WSL2 `language_server`

- **Patch** (restart the session or reconnect SSH / WSL2 afterward to apply):
  ```bash
  # Auto-discover and patch all versions under ~/.antigravity-hub-server and ~/.antigravity-server
  python3 python/linux-unlock.py patch --no-cli --no-vscode --no-desktop

  # Or patch a specific ELF64 language_server binary directly via Node.js:
  node unlock.js elf --apply ~/.antigravity-server/bin/<version>/language_server
  ```
- **Restore**:
  ```bash
  # Restore all tracked binaries or a specific language_server path
  python3 python/linux-unlock.py restore
  python3 python/linux-unlock.py restore --binary ~/.antigravity-server/bin/<version>/language_server
  ```

## How It Works

```mermaid
flowchart TD
    subgraph S1["1. Client Surfaces and Read-Only Safety"]
        D["Desktop App (Windows 11 / macOS / Linux)"] -->|"Read-only clone to isolated copy"| LS["Cloned language_server / language_server.exe"]
        D -.->|"Optional --with-remote-ssh"| ASAR["Inject hook into dist/remote/bootstrapScript.js"]
        C["agy CLI / VSCode Extension / WSL2 and Remote SSH"] -->|"SHA-256 backup (.orig and manifest.json)"| BIN["Target agy / language_server binary"]
    end

    subgraph S2["2. Binary Container and Go Symbol Resolution"]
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
        VERIFY -->|"macOS ARM64 Mach-O"| FIN_MAC["Atomic mv (refresh inode) and ad-hoc codesign"]
        VERIFY -->|"Linux / WSL2 ELF64"| FIN_LIN["Configure userns sandbox and atomic file replacement"]
        ASAR -.->|"Sync ElectronAsar SHA-256"| FIN_WIN
        ASAR -.->|"Sync Info.plist ElectronAsarIntegrity"| FIN_MAC
    end
```
