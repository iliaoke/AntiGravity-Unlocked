# AntiGravity-Unlocked

**English** | [简体中文](README_ZH.md)

<p align="center">
  <img src="assets/hero-banner.svg" alt="AntiGravity-Unlocked Hero Banner" width="100%">
</p>

A zero-dependency, cross-platform region restriction unlocker for Google Antigravity across **Desktop**, **`agy` CLI**, **VSCode Extension**, and **Remote SSH / WSL2** backends. Built strictly on **Node.js (`>= 18.18.0`) built-in modules**, it exposes a single unified CLI that automatically detects your OS and runs the right platform pipeline.

> Originally extracted from the region-unlock core of [cli117/antigravity-hakimi](https://github.com/cli117/antigravity-hakimi) and expanded for multi-platform support. Strictly handles region-eligibility checks with zero UI injection, proxy alteration, or runtime overlays.

## Platform Support

| Platform | Architecture / Format | Default Cloned Desktop Path | Background Auto-Repair |
| :--- | :--- | :--- | :--- |
| **Windows 11** | `x64` / `ARM64` (PE32+) | `%LOCALAPPDATA%\Programs\Antigravity-Unlocked` | `schtasks` |
| **macOS** | `ARM64` / `x86-64` / `Universal2` (Mach-O) | `/Applications/Antigravity-Unlocked.app` | `launchd` (`WatchPaths`) |
| **Linux / WSL2** | `x86-64` / `arm64` (ELF64) | `~/.local/share/Antigravity-Unlocked` | `systemd --user` (`.path` / `cron`) |

## Quick Start

Make sure [Node.js](https://nodejs.org/) (`>= 18.18.0`) is installed (**no** `npm install` needed), then clone or extract the repository and run:

```bash
git clone [https://github.com/iliaoke/AntiGravity-Unlocked.git](https://github.com/iliaoke/AntiGravity-Unlocked.git)
cd AntiGravity-Unlocked

# One-command full unlock: builds isolated Desktop copy + backs up & patches all local clients
node unlock.js unlock --create-shortcut
```

> Terminal logs follow your system locale automatically; override with `AG_LANG=en` or `AG_LANG=zh`.

## Common Commands

All commands are identical across Windows PowerShell, macOS Terminal, and Linux / WSL2 shells:

```bash
# Inspect status and running PIDs across all installed clients
node unlock.js status

# Batch-patch all discovered client binaries only (without building a Desktop copy)
node unlock.js patch

# Restore all tracked in-place binaries (with SHA-256 verification)
node unlock.js restore

# Full restore: restore all binaries + remove isolated Desktop copy and shortcut
node unlock.js restore --include-desktop
```

### Background Auto-Repair (Survive Silent Updates)

When enabled, `install-schedule` stages a self-contained runtime copy (`unlock.js` + `lib/` + `scripts/`) into your OS state directory under `runtime/`, so **moving or deleting the cloned repo afterward will not break background auto-repair**. macOS and Linux default to OS-native path triggers (`launchd WatchPaths` / `systemd --user .path`) and only invoke the patcher when watched directories change; nothing is staged if you never enable scheduling.

```bash
node unlock.js install-schedule                         # Install & enable (Windows / polling fallback accepts --interval-minutes 10)
node unlock.js schedule-status                          # Check scheduler status
node unlock.js uninstall-schedule                       # Remove schedule and clean up staged runtime
```

<details>
<summary><strong>Per-Client &amp; Diagnostics Commands</strong></summary>

```bash
# Isolated Desktop copy (official install stays strictly read-only)
node unlock.js build-desktop --create-shortcut                      # Build clone & create shortcut
node unlock.js build-desktop --with-remote-ssh --create-shortcut    # Inject pure Node.js Remote SSH hook
node unlock.js build-desktop --from /path/to/Antigravity            # Specify custom official source path
node unlock.js remove-desktop                                       # Remove clone & shortcut
# Optional signing flags: Windows --self-sign | macOS --sign-identity "Developer ID Application: ..."

# Target CLI / VSCode Extension / standalone binaries
node unlock.js cli --apply
node unlock.js vscode --apply
node unlock.js binary --analyze /path/to/language_server            # Read-only analysis (PE/Mach-O/ELF)
node unlock.js binary --apply /path/to/language_server              # Patch any standalone binary
node unlock.js restore --binary /path/to/agy                        # Restore a specific binary

# Diagnostics & verification
node unlock.js patch --dry-run                                      # Print byte diffs without writing
node unlock.js locate --cli                                         # Inspect Go symbol & branch offsets
npm test                                                            # Run zero-dependency test suite
```

</details>

<details>
<summary><strong>Platform Notes &amp; How It Works</strong></summary>

- **Windows 11**: Close running VSCode windows and `agy` sessions before patching or restoring `agy.exe` to avoid file locks. `build-desktop` strips stale Authenticode tables and recalculates PE `CheckSum`.
- **macOS**: Automatically resolves Homebrew Cask wrappers; patching and `restore` use atomic `rename` to refresh inodes and prevent kernel `cs_blob` `SIGKILL` crashes. `build-desktop` re-signs inner/outer bundles and clears `com.apple.quarantine`. Background repair defaults to `launchd WatchPaths` (10s throttle) staged under `~/Library/Application Support/antigravity-region-unlock/runtime`.
- **Linux / WSL2**: Clones Desktop copies into user space without `sudo` and adapts `chrome-sandbox` for unprivileged `userns`. Background repair defaults to a `systemd --user` `.path` unit (`PathChanged=`) staged under `~/.local/state/antigravity-region-unlock/runtime`, and prints a `cron` fallback pointing to the staged script when `systemd --user` is unavailable.
- **How It Works**: Pure Node.js parses PE32+ / Mach-O / ELF64 containers and Go `.gopclntab` symbol tables, adaptively matches region-check loops without hardcoded version hashes or offsets, applies a single-branch bypass with a fail-closed guard on allowlist logic, and preserves original `.orig` / `manifest.json` backups.

</details>

## Community & Acknowledgments

Thanks to the [LINUX DO](https://linux.do) community and all users for feedback and real-device testing. For bug reports or new client/platform support, open a [GitHub Issue](https://github.com/iliaoke/AntiGravity-Unlocked/issues).

## Star History

<a href="https://star-history.com/#iliaoke/AntiGravity-Unlocked&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=iliaoke/AntiGravity-Unlocked&type=Date&theme=dark" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=iliaoke/AntiGravity-Unlocked&type=Date" />
    <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=iliaoke/AntiGravity-Unlocked&type=Date" />
  </picture>
</a>
