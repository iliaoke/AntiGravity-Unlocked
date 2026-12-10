'use strict';
/**
 * Cross-platform Desktop `language_server` / `language_server.exe` region unlock dispatcher.
 * Automatically routes:
 *   - macOS `.app` bundles / Mach-O (ARM64, Intel x86-64, Universal2) binaries -> `macho-unlock`
 *   - Windows 11 cloned Desktop directories / PE32+ (x86-64 & ARM64) binaries -> `pe-unlock`
 *   - Linux cloned / extracted Desktop directories / ELF64 (x86-64 & ARM64) binaries -> `elf-unlock`
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { assertNotOfficialAntigravityApp } = require('./guards');
const { tr } = require('./locale');
const machoUnlock = require('./macho-unlock');
const peUnlock = require('./pe-unlock');
const elfUnlock = require('./elf-unlock');

const MH_MAGIC_64 = 0xfeedfacf;
const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const ELF_MAGIC = 0x464c457f; // "\x7fELF" LE
const IMAGE_DOS_SIGNATURE = 0x5a4d;

function getDefaultClonedWindowsAppDir(options = {}) {
  const home = options.homeDir || os.homedir();
  const localAppData = options.localAppData || process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  return path.join(localAppData, 'Programs', 'Antigravity-Unlocked');
}

function getDefaultClonedLinuxAppDir(options = {}) {
  const home = options.homeDir || os.homedir();
  const xdgDataHome =
    options.xdgDataHome ||
    (options.homeDir ? path.join(home, '.local', 'share') : process.env.XDG_DATA_HOME || path.join(home, '.local', 'share'));
  return path.join(xdgDataHome, 'Antigravity-Unlocked');
}

function sniffBinaryKind(filePath) {
  let fd = null;
  try {
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size < 4) return null;
    fd = fs.openSync(filePath, 'r');
    const hdr = Buffer.alloc(Math.min(st.size, 264));
    const n = fs.readSync(fd, hdr, 0, hdr.length, 0);
    if (n >= 4 && hdr.readUInt32LE(0) === MH_MAGIC_64) return 'macho';
    if (n >= 32 && (hdr.readUInt32BE(0) === FAT_MAGIC || hdr.readUInt32BE(0) === FAT_MAGIC_64)) {
      const nfat = hdr.readUInt32BE(4);
      if (nfat >= 1 && nfat <= 8) return 'macho';
    }
    if (n >= 4 && hdr.readUInt32LE(0) === ELF_MAGIC) return 'elf';
    if (n >= 2 && hdr.readUInt16LE(0) === IMAGE_DOS_SIGNATURE) return 'pe';
  } catch {
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
  }
  return null;
}

function resolveAnyDesktopTarget(inputPath) {
  if (!inputPath || typeof inputPath !== 'string') {
    return { kind: 'unknown', targetPath: '' };
  }
  const raw = String(inputPath);
  const resolved = path.resolve(raw);

  if (resolved.toLowerCase().endsWith('.app')) {
    return {
      kind: 'macho',
      targetPath: machoUnlock.resolveDesktopLanguageServerPath(resolved),
    };
  }
  if (resolved.toLowerCase().endsWith('.exe')) {
    return {
      kind: 'pe',
      targetPath: resolved,
    };
  }

  if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
    const macLs = machoUnlock.resolveDesktopLanguageServerPath(resolved);
    if (fs.existsSync(macLs)) {
      return { kind: 'macho', targetPath: macLs };
    }
    const winLs = peUnlock.resolveWindowsDesktopLanguageServerPath(resolved);
    if (fs.existsSync(winLs)) {
      return { kind: 'pe', targetPath: winLs };
    }
    const linLs = elfUnlock.resolveLinuxDesktopLanguageServerPath(resolved);
    if (fs.existsSync(linLs)) {
      return { kind: 'elf', targetPath: linLs };
    }
    if (
      fs.existsSync(path.join(resolved, 'Antigravity.exe')) ||
      fs.existsSync(path.join(resolved, 'Antigravity IDE.exe')) ||
      process.platform === 'win32'
    ) {
      return { kind: 'pe', targetPath: winLs };
    }
    if (fs.existsSync(path.join(resolved, 'antigravity')) || process.platform === 'linux') {
      return { kind: 'elf', targetPath: linLs };
    }
    return { kind: 'macho', targetPath: macLs };
  }

  if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
    const sniffed = sniffBinaryKind(resolved);
    if (sniffed) {
      return { kind: sniffed, targetPath: resolved };
    }
  }

  const fallbackKind =
    process.platform === 'win32' ? 'pe' : process.platform === 'linux' ? 'elf' : 'macho';
  return {
    kind: fallbackKind,
    targetPath: resolved,
  };
}

function analyzeDesktopRegionUnlock(filePathOrBuf) {
  if (Buffer.isBuffer(filePathOrBuf)) {
    if (
      (filePathOrBuf.length >= 4 && filePathOrBuf.readUInt32LE(0) === MH_MAGIC_64) ||
      machoUnlock.isMachOBuffer(filePathOrBuf)
    ) {
      return machoUnlock.analyzeRegionUnlock(filePathOrBuf);
    }
    if (filePathOrBuf.length >= 4 && filePathOrBuf.readUInt32LE(0) === ELF_MAGIC) {
      return elfUnlock.analyzeElfRegionUnlock(filePathOrBuf);
    }
    if (filePathOrBuf.length >= 2 && filePathOrBuf.readUInt16LE(0) === IMAGE_DOS_SIGNATURE) {
      return peUnlock.analyzePeRegionUnlock(filePathOrBuf);
    }
    return {
      ok: false,
      status: 'unsupported',
      code: 'UNSUPPORTED_DESKTOP_BINARY',
      error: tr(
        '桌面端仅支持 Windows 11 PE32+、macOS Mach-O (arm64 / x86-64 / Universal2) 或 Linux ELF64 (x86-64 / arm64) language_server',
        'Desktop unlock only supports Windows 11 PE32+, macOS Mach-O (arm64 / x86-64 / Universal2), or Linux ELF64 (x86-64 / arm64) language_server'
      ),
    };
  }

  const { kind, targetPath } = resolveAnyDesktopTarget(filePathOrBuf);
  if (kind === 'pe') {
    return peUnlock.analyzePeRegionUnlock(targetPath);
  }
  if (kind === 'elf') {
    return elfUnlock.analyzeElfRegionUnlock(targetPath);
  }
  return machoUnlock.analyzeRegionUnlock(targetPath);
}

function applyDesktopRegionUnlock(inputPath, options = {}) {
  assertNotOfficialAntigravityApp(inputPath, 'apply region unlock');
  const { kind, targetPath } = resolveAnyDesktopTarget(inputPath);
  assertNotOfficialAntigravityApp(targetPath, 'apply region unlock');
  if (kind === 'pe') {
    return peUnlock.patchPeBinaryFile(targetPath, options);
  }
  if (kind === 'elf') {
    return elfUnlock.patchElfBinaryFile(targetPath);
  }
  return machoUnlock.applyRegionUnlock(targetPath);
}

module.exports = {
  getDefaultClonedWindowsAppDir,
  getDefaultClonedLinuxAppDir,
  resolveAnyDesktopTarget,
  analyzeDesktopRegionUnlock,
  applyDesktopRegionUnlock,
};
