'use strict';
/**
 * Standalone `agy` CLI region unlock engine for:
 *   - Windows 11 (PE32+ x86-64 / arm64, `%LOCALAPPDATA%\agy\bin\agy.exe`)
 *   - macOS (Mach-O ARM64 / Intel x86-64 / Universal2, including Homebrew Cask wrappers)
 *   - Linux (ELF64 x86-64 / arm64, PIE & non-PIE)
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  getUnlockStateDir,
  assertNotOfficialAntigravityApp,
  isOfficialAntigravityPath,
} = require('./guards');
const {
  recordManifestEntry,
  loadBackupManifest,
  createVerifiedBackup,
  withManifestLock,
} = require('./manifest');
const { tr } = require('./locale');
const {
  REGION_FUNC_CANDIDATES,
  sha256Buffer,
  scanGopclntabBySuffix,
} = require('./binary-utils');
const {
  isMachOBuffer,
  parseMachOTextSection,
  analyzeRegionUnlock,
  patchMachOBuffer,
} = require('./macho-unlock');
const {
  parseElf64,
  findElfGoFunctions,
  analyzeElfRegionUnlock,
} = require('./elf-unlock');
const {
  parsePe64,
  findPeGoFunctions,
  analyzePeRegionUnlock,
  patchPeBuffer,
} = require('./pe-unlock');

const MH_MAGIC_64 = 0xfeedfacf;
const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM64 = 0x0100000c;
const IMAGE_DOS_SIGNATURE = 0x5a4d;
const IMAGE_NT_SIGNATURE = 0x00004550;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020b;
const FUNC_REGION = 'authclient.ValidateAndOnboardAccount';

function isSupportedPe64Header(fd, fileSize) {
  if (fileSize < 0x100) return false;
  const dosHdr = Buffer.alloc(64);
  if (fs.readSync(fd, dosHdr, 0, 64, 0) < 64) return false;
  if (dosHdr.readUInt16LE(0) !== IMAGE_DOS_SIGNATURE) return false;
  const peOff = dosHdr.readUInt32LE(0x3c);
  if (peOff < 0x40 || peOff + 26 > fileSize) return false;
  const ntHdr = Buffer.alloc(26);
  if (fs.readSync(fd, ntHdr, 0, 26, peOff) < 26) return false;
  if (ntHdr.readUInt32LE(0) !== IMAGE_NT_SIGNATURE) return false;
  const machine = ntHdr.readUInt16LE(4);
  if (machine !== 0x8664 && machine !== 0xaa64) return false;
  const optMagic = ntHdr.readUInt16LE(24);
  return optMagic === IMAGE_NT_OPTIONAL_HDR64_MAGIC;
}

function isSupportedMachOHeader(fd, fileSize) {
  if (fileSize < 64) return false;
  const hdr = Buffer.alloc(Math.min(fileSize, 264));
  if (fs.readSync(fd, hdr, 0, hdr.length, 0) < 32) return false;
  if (hdr.readUInt32LE(0) === MH_MAGIC_64) {
    const cpu = hdr.readUInt32LE(4);
    return cpu === CPU_TYPE_ARM64 || cpu === CPU_TYPE_X86_64;
  }
  const beMagic = hdr.readUInt32BE(0);
  if (beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64) {
    const nfat = hdr.readUInt32BE(4);
    const entrySize = beMagic === FAT_MAGIC_64 ? 32 : 20;
    if (nfat < 1 || nfat > 8 || 8 + nfat * entrySize > hdr.length) return false;
    const sliceHdr = Buffer.alloc(8);
    for (let i = 0; i < nfat; i++) {
      const off = 8 + i * entrySize;
      const cpu = hdr.readUInt32BE(off);
      const sliceOff =
        beMagic === FAT_MAGIC_64 ? Number(hdr.readBigUInt64BE(off + 8)) : hdr.readUInt32BE(off + 8);
      if (sliceOff < 8 + nfat * entrySize || sliceOff + 8 > fileSize) return false;
      if (cpu === CPU_TYPE_ARM64 || cpu === CPU_TYPE_X86_64) {
        if (fs.readSync(fd, sliceHdr, 0, 8, sliceOff) === 8 && sliceHdr.readUInt32LE(0) === MH_MAGIC_64) {
          return true;
        }
      }
    }
  }
  return false;
}

function isSupportedCliExecutable(filePath) {
  let fd = null;
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size < 64) return false;
    fd = fs.openSync(filePath, 'r');
    const hdr = Buffer.alloc(8);
    const bytesRead = fs.readSync(fd, hdr, 0, 8, 0);
    if (bytesRead < 6) return false;
    if (
      hdr.readUInt32LE(0) === MH_MAGIC_64 ||
      hdr.readUInt32BE(0) === FAT_MAGIC ||
      hdr.readUInt32BE(0) === FAT_MAGIC_64
    ) {
      return isSupportedMachOHeader(fd, stat.size);
    }
    // 64-bit little-endian ELF (\x7fELF, EI_CLASS=2, EI_DATA=1)
    if (hdr[0] === 0x7f && hdr[1] === 0x45 && hdr[2] === 0x4c && hdr[3] === 0x46 && hdr[4] === 2 && hdr[5] === 1) {
      return true;
    }
    // 64-bit Windows PE32+ (MZ ... PE\0\0, x86-64 / arm64)
    if (hdr.readUInt16LE(0) === IMAGE_DOS_SIGNATURE && isSupportedPe64Header(fd, stat.size)) {
      return true;
    }
    return false;
  } catch {
    return false;
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

// Homebrew casks expose an agy shell wrapper instead of linking the binary directly.
// Parse only the known, bounded wrapper format; never run or source shell code.
function resolveHomebrewAgyWrapper(wrapperPath) {
  const wrapperDir = path.dirname(wrapperPath);
  const versionDir = path.dirname(wrapperDir);
  const caskDir = path.dirname(versionDir);
  if (
    path.basename(wrapperPath) !== 'agy' ||
    path.basename(wrapperDir) !== '.homebrew-command-wrappers' ||
    path.basename(caskDir) !== 'antigravity-cli' ||
    path.basename(path.dirname(caskDir)) !== 'Caskroom'
  ) {
    return null;
  }
  try {
    const stat = fs.statSync(wrapperPath);
    if (!stat.isFile() || stat.size > 4096) return null;
    const source = fs.readFileSync(wrapperPath, 'utf8').replace(/\r\n/g, '\n').trim();
    const match =
      /^#!\/bin\/(?:bash|sh)\n(?:AGY_CLI_DISABLE_AUTO_UPDATE=(?:"true"|'true'|true)[ \t]+)?exec[ \t]+(?:"([^"$`\\\r\n]+)"|'([^'\r\n]+)')[ \t]+"\$@"[ \t]*$/.exec(
        source
      );
    if (!match) return null;
    const target = match[1] || match[2];
    if (
      !path.isAbsolute(target) ||
      path.basename(target) !== 'antigravity' ||
      fs.realpathSync(path.dirname(target)) !== versionDir
    ) {
      return null;
    }
    return fs.realpathSync(target);
  } catch {
    return null;
  }
}

/**
 * Detect host `agy` CLI PE32+ (Windows 11), Mach-O (macOS), or ELF64 (Linux) binary
 * while tracking broken symlinks and ignoring any path inside official Antigravity Desktop installs.
 */
function detectAgyCliBinary(options = {}) {
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const home = options.homeDir || os.homedir();
  const localAppData =
    options.localAppData ||
    (options.homeDir ? path.join(home, 'AppData', 'Local') : process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'));

  const candidates = [];
  const pushCandidate = (p) => {
    if (!p || typeof p !== 'string') return;
    const resolved = path.resolve(p);
    if (!candidates.includes(resolved)) candidates.push(resolved);
  };

  if (options.binaryPath) {
    pushCandidate(options.binaryPath);
  } else if (Array.isArray(options.searchPaths)) {
    for (const sp of options.searchPaths) pushCandidate(sp);
  } else {
    if (process.env.AGY_CLI_BIN) pushCandidate(process.env.AGY_CLI_BIN);
    if (isWin) {
      pushCandidate(path.join(localAppData, 'agy', 'bin', 'agy.exe'));
      pushCandidate(path.join(localAppData, 'Programs', 'agy', 'bin', 'agy.exe'));
      pushCandidate(path.join(localAppData, 'antigravity', 'bin', 'agy.exe'));
      pushCandidate(path.join(home, '.local', 'bin', 'agy.exe'));
      pushCandidate(path.join(home, '.antigravity', 'antigravity', 'bin', 'agy.exe'));
      pushCandidate(path.join(home, '.antigravity', 'bin', 'agy.exe'));
      pushCandidate(path.join(home, 'bin', 'agy.exe'));
    } else {
      pushCandidate(path.join(home, '.local', 'bin', 'agy'));
      pushCandidate(path.join(home, '.local', 'bin', 'agy.real'));
      pushCandidate(path.join(home, '.antigravity', 'antigravity', 'bin', 'agy'));
      pushCandidate(path.join(home, '.antigravity', 'bin', 'agy'));
      pushCandidate(path.join(home, 'bin', 'agy'));
      if (options.localAppData) {
        pushCandidate(path.join(localAppData, 'agy', 'bin', 'agy.exe'));
      }
    }

    if (!options.homeDir) {
      if (platform === 'darwin') {
        pushCandidate('/opt/homebrew/bin/agy');
      }
      if (!isWin) {
        pushCandidate('/usr/local/bin/agy');
        pushCandidate('/usr/bin/agy');
      }
      const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
      for (const dir of pathDirs) {
        if (isWin) {
          pushCandidate(path.join(dir, 'agy.exe'));
        } else {
          pushCandidate(path.join(dir, 'agy'));
        }
      }
    }
  }

  const brokenSymlinks = [];
  let binaryPath = null;
  let realPath = null;

  for (const cand of candidates) {
    let lst = null;
    try {
      lst = fs.lstatSync(cand);
    } catch {
      continue;
    }

    if (lst.isSymbolicLink() && !fs.existsSync(cand)) {
      let target = null;
      try { target = fs.readlinkSync(cand); } catch {}
      brokenSymlinks.push({ path: cand, target });
      continue;
    }

    if (!fs.existsSync(cand)) continue;
    let resolvedReal;
    try {
      resolvedReal = fs.realpathSync(cand);
    } catch {
      continue;
    }
    resolvedReal = resolveHomebrewAgyWrapper(resolvedReal) || resolvedReal;

    if (isOfficialAntigravityPath(resolvedReal)) {
      if (!options.binaryPath) continue;
      binaryPath = cand;
      realPath = resolvedReal;
      break;
    }

    if (!isSupportedCliExecutable(resolvedReal)) continue;

    binaryPath = cand;
    realPath = resolvedReal;
    break;
  }

  return {
    found: Boolean(binaryPath),
    binaryPath,
    realPath,
    candidatePaths: candidates,
    brokenSymlinks,
  };
}

function inspectCliBinaryLayout(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    return { ok: false, reason: tr('目标文件过小，非有效可执行文件', 'Target file is too small to be a valid executable') };
  }

  // Windows 11 PE32+ LE (x86-64 / arm64, including Go 1.26+ firstmoduledata in .data)
  if (buf.readUInt16LE(0) === IMAGE_DOS_SIGNATURE) {
    let pe;
    try {
      pe = parsePe64(buf);
    } catch (e) {
      return { ok: false, format: 'PE', reason: e.message };
    }
    const goInfo = findPeGoFunctions(buf, pe, REGION_FUNC_CANDIDATES);
    if (!goInfo.foundPcln) {
      return {
        ok: false,
        format: 'PE',
        arch: pe.arch,
        reason: tr(
          '未在 Windows PE 二进制中检测到 Go .gopclntab 符号表',
          'Go .gopclntab symbol table not detected in Windows PE binary'
        ),
      };
    }
    return {
      ok: true,
      container: {
        format: 'PE',
        arch: pe.arch,
        goTextVA: goInfo.goTextVA,
        goTextOff: goInfo.goTextOff,
        goTextSource: goInfo.goTextSource,
      },
      funcs: goInfo.funcs,
      totalSymbols: goInfo.nfunc,
    };
  }

  // Linux ELF64 LE (x86-64 / arm64, including PIE binaries with .rela.dyn firstmoduledata)
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    let elf;
    try {
      elf = parseElf64(buf);
    } catch (e) {
      return { ok: false, format: 'ELF', reason: e.message };
    }
    const goInfo = findElfGoFunctions(buf, elf, REGION_FUNC_CANDIDATES);
    if (!goInfo.foundPcln) {
      return {
        ok: false,
        format: 'ELF64',
        arch: elf.arch,
        reason: tr(
          '未在 ELF 二进制中检测到 Go .gopclntab 符号表（可能已被深度 strip 或非 Go 编译）',
          'Go .gopclntab symbol table not detected in ELF binary (may be stripped or not compiled with Go)'
        ),
      };
    }
    return {
      ok: true,
      container: {
        format: 'ELF64',
        arch: elf.arch,
        goTextVA: goInfo.goTextVA,
        goTextOff: goInfo.goTextOff,
        goTextSource: goInfo.goTextSource,
      },
      funcs: goInfo.funcs,
      totalSymbols: goInfo.nfunc,
    };
  }

  // macOS Mach-O 64-bit (ARM64, Intel x86-64, or Universal2 Fat Mach-O)
  if (
    buf.readUInt32LE(0) === MH_MAGIC_64 ||
    isMachOBuffer(buf)
  ) {
    let macho;
    try {
      macho = parseMachOTextSection(buf);
    } catch (e) {
      return { ok: false, format: 'Mach-O', reason: e.message };
    }
    const goInfo = scanGopclntabBySuffix(buf, REGION_FUNC_CANDIDATES, {
      minLC: macho.minLC,
      textOff: macho.textOff,
      textVA: macho.textVA,
    });
    if (!goInfo.foundPcln) {
      return {
        ok: false,
        format: 'Mach-O',
        arch: macho.arch,
        reason: tr(
          '未在 Mach-O 二进制中检测到 Go .gopclntab 符号表',
          'Go .gopclntab symbol table not detected in Mach-O binary'
        ),
      };
    }
    return {
      ok: true,
      container: {
        format: 'Mach-O',
        arch: macho.arch,
        goTextVA: macho.textVA,
        goTextOff: macho.textOff,
        goTextSource: 'text_section_start',
      },
      funcs: goInfo.funcs,
      totalSymbols: goInfo.nfunc || 0,
    };
  }

  return {
    ok: false,
    reason: tr(
      '仅支持 Windows PE32+ (x86-64 / arm64)、macOS Mach-O (arm64 / x86-64 / Universal2) 或 Linux ELF64 (x86-64 / arm64) 可执行文件',
      'Only Windows PE32+ (x86-64 / arm64), macOS Mach-O (arm64 / x86-64 / Universal2), or Linux ELF64 (x86-64 / arm64) executables are supported'
    ),
  };
}

function analyzeAgyCli(binaryPathOrOpts = null, maybeOpts = {}) {
  let binaryPath = binaryPathOrOpts;
  let options = maybeOpts;
  if (binaryPathOrOpts && typeof binaryPathOrOpts === 'object' && !Buffer.isBuffer(binaryPathOrOpts)) {
    options = binaryPathOrOpts;
    binaryPath = options.binaryPath || null;
  }

  const detected = binaryPath
    ? detectAgyCliBinary({ ...options, binaryPath })
    : detectAgyCliBinary(options);

  if (!detected.found || !detected.realPath) {
    return {
      ok: true,
      found: false,
      status: 'not_found',
      binaryPath: binaryPath || null,
      brokenSymlinks: detected.brokenSymlinks,
      candidatePaths: detected.candidatePaths,
      message:
        detected.brokenSymlinks.length > 0
          ? tr(
              `检测到 ${detected.brokenSymlinks.length} 个失效的 agy 软链接，未找到可用的 agy CLI 二进制`,
              `Detected ${detected.brokenSymlinks.length} broken agy symlink(s); no usable agy CLI binary found`
            )
          : tr('未检测到本机 agy CLI 二进制', 'Local agy CLI binary not detected'),
    };
  }

  const realTarget = detected.realPath;
  if (isOfficialAntigravityPath(realTarget)) {
    return {
      ok: true,
      found: true,
      isOfficialProtected: true,
      status: 'unsupported',
      binaryPath: detected.binaryPath,
      realPath: realTarget,
      brokenSymlinks: detected.brokenSymlinks,
      reason: tr(
        `目标位于官方 Antigravity 受保护目录: ${realTarget}`,
        `Target resides inside protected official Antigravity directory: ${realTarget}`
      ),
    };
  }

  const buf = fs.readFileSync(realTarget);
  const layout = inspectCliBinaryLayout(buf);
  if (!layout.ok) {
    return {
      ok: true,
      found: true,
      status: 'unsupported',
      format: layout.format || null,
      arch: layout.arch || null,
      binaryPath: detected.binaryPath,
      realPath: realTarget,
      brokenSymlinks: detected.brokenSymlinks,
      reason: layout.reason,
    };
  }

  const { container, funcs, totalSymbols } = layout;

  let regionUnlock = null;
  const hasRegionCandidate = REGION_FUNC_CANDIDATES.some((sym) => Boolean(funcs[sym]));
  if (hasRegionCandidate) {
    try {
      if (container.format === 'PE') {
        regionUnlock = analyzePeRegionUnlock(buf);
      } else if (container.format === 'ELF64') {
        regionUnlock = analyzeElfRegionUnlock(buf);
      } else {
        regionUnlock = analyzeRegionUnlock(buf);
      }
    } catch (e) {
      regionUnlock = { ok: false, status: 'error', reason: e.message };
    }
  }

  let status = 'unsupported';
  let reason = null;
  if (!regionUnlock) {
    status = 'unsupported';
    reason = tr(
      `目标 agy CLI 缺少 ${REGION_FUNC_CANDIDATES.join(' / ')} 符号`,
      `Target agy CLI is missing ${REGION_FUNC_CANDIDATES.join(' / ')} symbols`
    );
  } else if (regionUnlock.status === 'patched') {
    status = 'patched';
  } else if (regionUnlock.status === 'unpatched') {
    status = 'unpatched';
  } else {
    status = 'unknown';
    reason = regionUnlock.error || regionUnlock.reason || null;
  }

  return {
    ok: true,
    found: true,
    status,
    ...(reason ? { reason } : {}),
    format: container.format,
    arch: regionUnlock?.arch || container.arch,
    goTextSource: container.goTextSource || null,
    binaryPath: detected.binaryPath,
    realPath: realTarget,
    sha256: sha256Buffer(buf),
    totalSymbols,
    regionUnlock,
    brokenSymlinks: detected.brokenSymlinks,
  };
}

function getCliBackupDir(options = {}) {
  if (options.backupDir) {
    if (!fs.existsSync(options.backupDir)) fs.mkdirSync(options.backupDir, { recursive: true });
    return options.backupDir;
  }
  const baseDir = options.stateDir || getUnlockStateDir(options);
  const dir = path.join(baseDir, 'backups', 'cli-unlock');
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function structuredManifestFailure(err) {
  if (err && err.code === 'MANIFEST_CORRUPT') {
    return {
      ok: false,
      code: 'MANIFEST_CORRUPT',
      ...(err.quarantinePath ? { quarantinePath: err.quarantinePath } : {}),
      error: err.message || String(err),
    };
  }
  if (err && err.code === 'MANIFEST_LOCK_TIMEOUT') {
    return {
      ok: false,
      code: 'MANIFEST_LOCK_TIMEOUT',
      ...(err.lockPath ? { lockPath: err.lockPath } : {}),
      error: err.message || String(err),
    };
  }
  return null;
}

// `createVerifiedBackup` reports both a pre-existing mismatched backup and a
// failed post-write verification through the same generic error. Classify them
// by inspecting the deterministic destination path (locale-independent) and, as
// a fallback, the bilingual message text.
function classifyBackupFailure(err, backupDir, realTarget, originalSha) {
  const dest = path.join(backupDir, `${path.basename(realTarget)}_${String(originalSha).slice(0, 12)}.orig`);
  try {
    if (fs.existsSync(dest) && sha256Buffer(fs.readFileSync(dest)) !== originalSha) {
      return 'BACKUP_HASH_MISMATCH';
    }
  } catch {}
  const msg = String(err && err.message ? err.message : err);
  if (/already exists|已存在|不匹配|mismatch/i.test(msg)) return 'BACKUP_HASH_MISMATCH';
  return 'BACKUP_VERIFY_FAILED';
}

function normalizeCodeSignIdentifier(rawIdentifier, fallbackIdentifier = null) {
  const trimmed = String(rawIdentifier || '').trim();
  if (!trimmed) return fallbackIdentifier || null;
  const stripped = trimmed.replace(/-[0-9a-fA-F]{40}$/, '');
  return stripped || fallbackIdentifier || null;
}

function extractCodeSignIdentifier(targetPath, fallbackIdentifier = null, spawnImpl = spawnSync) {
  try {
    const r = spawnImpl('codesign', ['-dv', targetPath], { encoding: 'utf8' });
    const out = `${r?.stdout || ''}\n${r?.stderr || ''}`;
    const m = out.match(/^Identifier=(.+)$/m);
    if (m && m[1]) {
      return normalizeCodeSignIdentifier(m[1], fallbackIdentifier);
    }
  } catch {}
  return fallbackIdentifier || null;
}

function extractCodeSignEntitlementsXml(targetPath, spawnImpl = spawnSync) {
  try {
    const r = spawnImpl('codesign', ['-d', '--entitlements', '-', '--xml', targetPath], { encoding: 'utf8' });
    const xml = String(r?.stdout || '').trim();
    if (r && r.status === 0 && xml.startsWith('<?xml') && xml.includes('<plist')) {
      return xml + '\n';
    }
  } catch {}
  return null;
}

/**
 * Atomically write and (on macOS Mach-O) ad-hoc re-sign + strictly verify `tmpPath`
 * BEFORE renaming over `targetPath`, so a `codesign` failure never leaves a broken
 * or unrecorded binary on disk.
 */
function atomicWriteCliBinary(targetPath, dataBuf, options = {}) {
  assertNotOfficialAntigravityApp(targetPath, 'write agy CLI binary');
  const runtimePlatform = options.platform || process.platform;
  const spawnImpl = options.spawnSync || spawnSync;
  const shouldSign = options.codesign === true && options.skipCodesign !== true && runtimePlatform === 'darwin';
  const signSource = options.signMetadataSource || targetPath;
  const signId = shouldSign
    ? extractCodeSignIdentifier(signSource, path.basename(targetPath), spawnImpl)
    : null;
  const entXml = shouldSign ? extractCodeSignEntitlementsXml(signSource, spawnImpl) : null;

  const existingStat = fs.existsSync(targetPath) ? fs.statSync(targetPath) : null;
  if (existingStat && (existingStat.mode & 0o200) === 0) {
    try {
      fs.chmodSync(targetPath, existingStat.mode | 0o200);
    } catch {}
  }

  const tmpPath = `${targetPath}.region_cli_tmp_${process.pid}`;
  let entTmpPath = null;
  try {
    fs.writeFileSync(tmpPath, dataBuf);
    if (runtimePlatform !== 'win32') {
      fs.chmodSync(tmpPath, existingStat ? (existingStat.mode & 0o777) || 0o755 : 0o755);
    }

    let signed = false;
    if (shouldSign) {
      const signArgs = ['--force', '--sign', '-'];
      if (signId) signArgs.push('--identifier', signId);
      signArgs.push('--options', 'runtime');
      if (entXml) {
        entTmpPath = path.join(os.tmpdir(), `.ag_cli_ent_${process.pid}_${Date.now()}.plist`);
        fs.writeFileSync(entTmpPath, entXml, 'utf8');
        signArgs.push('--entitlements', entTmpPath);
      }
      signArgs.push(tmpPath);

      const sRes = spawnImpl('codesign', signArgs, { encoding: 'utf8' });
      if (!sRes || sRes.status !== 0) {
        const msg = String(sRes?.stderr || sRes?.stdout || sRes?.error?.message || 'codesign failed').trim();
        throw new Error(`codesign failed: ${msg}`);
      }
      const vRes = spawnImpl('codesign', ['--verify', '--strict', tmpPath], { encoding: 'utf8' });
      if (!vRes || vRes.status !== 0) {
        const msg = String(vRes?.stderr || vRes?.stdout || vRes?.error?.message || 'codesign verify failed').trim();
        throw new Error(`codesign verification failed: ${msg}`);
      }
      signed = true;
    }

    fs.renameSync(tmpPath, targetPath);
    return { ok: true, signed };
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    if (runtimePlatform === 'win32' && err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES')) {
      return {
        ok: false,
        error: tr(
          `${err.message} (Windows 文件被占用锁定，请先关闭正在运行的 agy.exe / VSCode 后重试)`,
          `${err.message} (file is locked by Windows; close running agy.exe / VSCode processes and retry)`
        ),
      };
    }
    return { ok: false, error: err.message || String(err) };
  } finally {
    if (entTmpPath && fs.existsSync(entTmpPath)) {
      try { fs.unlinkSync(entTmpPath); } catch {}
    }
  }
}

function applyAgyCliUnlock(options = {}) {
  if (options.binaryPath) {
    try {
      assertNotOfficialAntigravityApp(options.binaryPath, 'patch agy CLI');
    } catch (e) {
      return { ok: false, code: 'OFFICIAL_APP_FORBIDDEN', error: e.message };
    }
  }

  const pre = analyzeAgyCli(options.binaryPath || null, options);
  if (!pre.found) {
    if (options.strict) {
      return {
        ok: false,
        code: 'CLI_NOT_FOUND',
        error: pre.message,
        brokenSymlinks: pre.brokenSymlinks,
      };
    }
    return {
      ok: true,
      found: false,
      skippedBinary: true,
      brokenSymlinks: pre.brokenSymlinks,
      message: pre.message,
    };
  }

  const realTarget = pre.realPath;
  try {
    assertNotOfficialAntigravityApp(realTarget, 'patch agy CLI');
  } catch (e) {
    return { ok: false, code: 'OFFICIAL_APP_FORBIDDEN', error: e.message };
  }

  if (pre.status === 'unsupported') {
    return {
      ok: false,
      code: 'UNSUPPORTED_CLI_BINARY',
      error:
        pre.reason ||
        tr(
          '目标 agy CLI 二进制缺少必要符号或架构不兼容',
          'Target agy CLI binary is missing required symbols or has an incompatible architecture'
        ),
      analysis: pre,
    };
  }

  if (!pre.regionUnlock || !pre.regionUnlock.ok) {
    return {
      ok: false,
      code: pre.regionUnlock?.code || 'REGION_ANALYSIS_FAILED',
      error:
        pre.regionUnlock?.error ||
        pre.regionUnlock?.reason ||
        tr('CLI 地区检查无法安全匹配', 'CLI region check could not be matched safely'),
      analysis: pre,
    };
  }

  let buf = Buffer.from(fs.readFileSync(realTarget));
  const beforeSha = sha256Buffer(buf);
  const shouldBackup = options.skipBackup !== true && pre.status !== 'patched';
  let backupPath = null;

  const patchedHooks = [];

  if (pre.regionUnlock.status === 'unpatched') {
    if (pre.format === 'PE') {
      const peRes = patchPeBuffer(buf, { keepAuthenticode: options.keepAuthenticode === true });
      if (!peRes.ok) {
        return {
          ok: false,
          code: peRes.region?.code || 'REGION_VERIFY_FAILED',
          error:
            peRes.region?.error ||
            tr('Windows PE CLI 地区补丁校验失败，停止处理', 'Windows PE CLI region patch verification failed; aborting'),
        };
      }
      buf = peRes.buffer;
      const hookName = String(pre.regionUnlock.fnName || FUNC_REGION).split('.').pop();
      patchedHooks.push(hookName);
    } else if (pre.format === 'ELF64') {
      const { branchOffset, currentBytes, patchedBytes } = pre.regionUnlock;
      if (
        !Number.isInteger(branchOffset) ||
        branchOffset < 0 ||
        !Buffer.isBuffer(currentBytes) ||
        !Buffer.isBuffer(patchedBytes) ||
        currentBytes.length !== patchedBytes.length ||
        branchOffset + patchedBytes.length > buf.length ||
        !buf.subarray(branchOffset, branchOffset + currentBytes.length).equals(currentBytes)
      ) {
        return {
          ok: false,
          code: 'REGION_SITE_CHANGED',
          error: tr('CLI 地区分支与分析结果不一致，停止处理', 'CLI region branch bytes differ from analysis result; aborting'),
        };
      }
      patchedBytes.copy(buf, branchOffset);
      const verified = analyzeElfRegionUnlock(buf);
      if (!verified.ok || verified.status !== 'patched' || verified.branchOffset !== branchOffset) {
        return {
          ok: false,
          code: 'REGION_VERIFY_FAILED',
          error: tr('CLI 地区补丁内存校验失败，停止处理', 'CLI region patch in-memory verification failed; aborting'),
        };
      }
      const hookName = String(pre.regionUnlock.fnName || FUNC_REGION).split('.').pop();
      patchedHooks.push(hookName);
    } else {
      const machoRes = patchMachOBuffer(buf);
      if (!machoRes.ok) {
        return {
          ok: false,
          code: machoRes.region?.code || 'REGION_VERIFY_FAILED',
          error:
            machoRes.region?.error ||
            tr('CLI 地区补丁内存校验失败，停止处理', 'CLI region patch in-memory verification failed; aborting'),
        };
      }
      buf = machoRes.buffer;
      const hookName = String(pre.regionUnlock.fnName || FUNC_REGION).split('.').pop();
      patchedHooks.push(hookName);
    }
  }

  let afterSha = sha256Buffer(buf);
  let signed = false;
  const changed = afterSha !== beforeSha;
  const writeOptions = {
    platform: options.platform,
    spawnSync: options.spawnSync,
    skipCodesign: options.skipCodesign,
    codesign: pre.format === 'Mach-O',
  };

  if (changed && shouldBackup) {
    // Backups on in-place clients must share the manifest critical section used
    // by `patch` / `restore`: preflight the manifest, write the verified `.orig`,
    // atomically overwrite the binary, then record the entry under the same lock.
    const backupDir = getCliBackupDir(options);
    try {
      const written = withManifestLock(options, () => {
        // In-lock preflight: a corrupt manifest is quarantined and reported as
        // MANIFEST_CORRUPT, and a live lock reports MANIFEST_LOCK_TIMEOUT on
        // acquire — both before any `.orig` or binary write.
        loadBackupManifest(options);

        let backup;
        try {
          backup = createVerifiedBackup(realTarget, beforeSha, {
            ...options,
            backupDir,
            separator: '_',
          });
        } catch (err) {
          const code = classifyBackupFailure(err, backupDir, realTarget, beforeSha);
          const classified = new Error(err && err.message ? err.message : String(err));
          classified.code = code;
          throw classified;
        }

        const writeRes = atomicWriteCliBinary(realTarget, buf, writeOptions);
        if (!writeRes.ok) {
          const failed = new Error(writeRes.error || tr('原子写入失败', 'Atomic write failed'));
          failed.code = 'WRITE_FAILED';
          throw failed;
        }
        const wasSigned = Boolean(writeRes.signed);
        const finalSha = wasSigned ? sha256Buffer(fs.readFileSync(realTarget)) : sha256Buffer(buf);
        recordManifestEntry(
          {
            targetPath: realTarget,
            kind: options.manifestKind || 'agy',
            backupPath: backup,
            originalSha256: beforeSha,
            patchedSha256: finalSha,
            format: pre.format,
            arch: pre.arch,
            fnName: pre.regionUnlock.fnName || null,
          },
          { ...options, manifestLockHeld: true }
        );
        return { backupPath: backup, afterSha: finalSha, signed: wasSigned };
      });
      backupPath = written.backupPath;
      afterSha = written.afterSha;
      signed = written.signed;
    } catch (err) {
      const manifestFailure = structuredManifestFailure(err);
      if (manifestFailure) return manifestFailure;
      if (err && (err.code === 'BACKUP_HASH_MISMATCH' || err.code === 'BACKUP_VERIFY_FAILED')) {
        return { ok: false, code: err.code, error: err.message || String(err) };
      }
      return { ok: false, error: (err && err.message) || String(err) };
    }
  } else if (changed) {
    // skipBackup === true: no manifest interaction, no lock — preserve prior shape.
    const writeRes = atomicWriteCliBinary(realTarget, buf, writeOptions);
    if (!writeRes.ok) {
      return { ok: false, error: writeRes.error };
    }
    signed = Boolean(writeRes.signed);
    if (signed) {
      afterSha = sha256Buffer(fs.readFileSync(realTarget));
    }
  }

  const afterAnalysis = analyzeAgyCli(realTarget, options);

  return {
    ok: true,
    found: true,
    format: pre.format,
    arch: pre.arch,
    targetPath: realTarget,
    binaryPath: pre.binaryPath,
    changed,
    alreadyPatched: !changed && afterAnalysis.status === 'patched',
    signed,
    backupPath,
    patchedHooks,
    beforeSha256: beforeSha,
    afterSha256: afterSha,
    analysis: afterAnalysis,
    message: changed
      ? tr(
          `已完成 agy CLI (${pre.format} ${pre.arch}) 地区解锁 (${patchedHooks.join(', ')})`,
          `Completed agy CLI (${pre.format} ${pre.arch}) region unlock (${patchedHooks.join(', ')})`
        )
      : tr(
          `agy CLI (${pre.format} ${pre.arch}) 已处于地区解锁状态`,
          `agy CLI (${pre.format} ${pre.arch}) is already region-unlocked`
        ),
  };
}

module.exports = {
  FUNC_REGION,
  isSupportedCliExecutable,
  inspectCliBinaryLayout,
  resolveHomebrewAgyWrapper,
  normalizeCodeSignIdentifier,
  extractCodeSignIdentifier,
  extractCodeSignEntitlementsXml,
  atomicWriteCliBinary,
  detectAgyCliBinary,
  analyzeAgyCli,
  applyAgyCliUnlock,
};
