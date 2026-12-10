'use strict';
/**
 * Standalone Windows 11 PE32+ (x86-64 & ARM64, ASLR/PIE & non-PIE) Region Unlock Engine
 * for cloned Windows Desktop `language_server.exe`, `agy.exe` CLI, and VSCode `~/.gemini/bin/agy.exe`.
 *
 * Includes:
 *   - Go `.gopclntab` + `.data` `runtime.firstmoduledata` adaptive base resolver (handles `pcHeader.textStart == 0`
 *     and dynamic struct field shifts across Go releases)
 *   - Stale Authenticode certificate table stripping & Microsoft PE CheckSum recalculation
 *   - Windows Electron `Antigravity.exe` `INTEGRITY/ELECTRONASAR` bidirectional SHA-256 sync (optional Remote SSH)
 */

const fs = require('fs');
const path = require('path');
const { assertNotOfficialAntigravityApp } = require('./guards');
const { tr } = require('./locale');
const {
  REGION_FUNC_CANDIDATES,
  sha256Buffer,
  scanGopclntabBySuffix,
  analyzeArm64RegionInRange,
  analyzeX64RegionInRange,
  selectRegionUnlockCandidate,
} = require('./binary-utils');

const IMAGE_DOS_SIGNATURE = 0x5a4d; // "MZ"
const IMAGE_NT_SIGNATURE = 0x00004550; // "PE\0\0"
const IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020b; // PE32+
const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
const IMAGE_FILE_MACHINE_ARM64 = 0xaa64;
const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080;

const WINDOWS_LS_BINARY_CANDIDATES = [
  ['resources', 'bin', 'language_server.exe'],
  ['resources', 'bin', 'language_server_windows_x64.exe'],
  ['resources', 'bin', 'language_server_windows_arm64.exe'],
  ['resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server.exe'],
  ['resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_windows_x64.exe'],
  ['resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_windows_arm64.exe'],
];

/**
 * Resolve either a Windows Desktop directory (e.g. `%LOCALAPPDATA%\Programs\Antigravity-Unlocked`)
 * or a direct `language_server.exe` path.
 */
function resolveWindowsDesktopLanguageServerPath(inputPath) {
  if (!inputPath || typeof inputPath !== 'string') return '';
  const resolved = path.resolve(inputPath);
  if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
    for (const relParts of WINDOWS_LS_BINARY_CANDIDATES) {
      const cand = path.join(resolved, ...relParts);
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    }
    return path.join(resolved, 'resources', 'bin', 'language_server.exe');
  }
  return resolved;
}

/**
 * Parse 64-bit PE32+ executable headers, section table, CheckSum offset, and Authenticode directory.
 */
function parsePe64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 0x100) {
    throw new Error(tr('目标文件过小，非有效 PE32+ 可执行文件', 'Target file is too small to be a valid PE32+ executable'));
  }
  if (buf.readUInt16LE(0) !== IMAGE_DOS_SIGNATURE) {
    throw new Error(tr('非 PE (MZ) 二进制文件', 'Not a PE (MZ) binary file'));
  }
  const peOff = buf.readUInt32LE(0x3c);
  if (peOff < 0x40 || peOff + 24 + 112 > buf.length) {
    throw new Error(tr('PE e_lfanew 偏移越界', 'PE e_lfanew offset exceeds file bounds'));
  }
  if (buf.readUInt32LE(peOff) !== IMAGE_NT_SIGNATURE) {
    throw new Error(tr('无效的 PE NT 头签名', 'Invalid PE NT header signature'));
  }

  const machine = buf.readUInt16LE(peOff + 4);
  const arch =
    machine === IMAGE_FILE_MACHINE_AMD64
      ? 'x86-64'
      : machine === IMAGE_FILE_MACHINE_ARM64
        ? 'arm64'
        : null;
  if (!arch) {
    throw new Error(tr(`不支持的 PE 架构 Machine=0x${machine.toString(16)}`, `Unsupported PE architecture Machine=0x${machine.toString(16)}`));
  }

  const numSections = buf.readUInt16LE(peOff + 6);
  const optSize = buf.readUInt16LE(peOff + 20);
  const optOff = peOff + 24;
  if (optSize < 112 || optOff + optSize > buf.length) {
    throw new Error(tr('PE Optional Header 长度不足或越界', 'PE Optional Header is too short or exceeds file bounds'));
  }

  const optMagic = buf.readUInt16LE(optOff);
  if (optMagic !== IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    throw new Error(tr(`仅支持 64-bit PE32+ 可执行文件 (magic=0x${optMagic.toString(16)})`, `Only 64-bit PE32+ executables are supported (magic=0x${optMagic.toString(16)})`));
  }

  const imageBase = Number(buf.readBigUInt64LE(optOff + 24));
  const checksumOffset = optOff + 64;
  const checksum = buf.readUInt32LE(checksumOffset);
  const dllCharacteristicsOffset = optOff + 70;
  const dllCharacteristics = buf.readUInt16LE(dllCharacteristicsOffset);
  const numRvaAndSizes = buf.readUInt32LE(optOff + 108);

  let securityDirOffset = null;
  let certOffset = 0;
  let certSize = 0;
  if (numRvaAndSizes > 4 && optOff + 112 + 40 <= optOff + optSize) {
    securityDirOffset = optOff + 112 + 4 * 8;
    certOffset = buf.readUInt32LE(securityDirOffset);
    certSize = buf.readUInt32LE(securityDirOffset + 4);
  }

  const sectTableOff = optOff + optSize;
  if (sectTableOff + numSections * 40 > buf.length) {
    throw new Error(tr('PE Section Header 表越界', 'PE Section Header table exceeds file bounds'));
  }

  const sections = [];
  const byName = Object.create(null);
  let maxSectionRawEnd = 0;

  for (let i = 0; i < numSections; i++) {
    const sh = sectTableOff + i * 40;
    const name = Buffer.from(buf.subarray(sh, sh + 8)).toString('ascii').replace(/\0.*$/, '');
    const virtualSize = buf.readUInt32LE(sh + 8);
    const virtualAddr = buf.readUInt32LE(sh + 12);
    const rawSize = buf.readUInt32LE(sh + 16);
    const rawPtr = buf.readUInt32LE(sh + 20);
    const characteristics = buf.readUInt32LE(sh + 36);
    const sec = {
      name,
      virtualSize,
      virtualAddr,
      va: imageBase + virtualAddr,
      rawSize,
      rawPtr,
      characteristics,
    };
    sections.push(sec);
    if (name && !byName[name]) byName[name] = sec;
    if (rawPtr > 0 && rawSize > 0) {
      maxSectionRawEnd = Math.max(maxSectionRawEnd, rawPtr + rawSize);
    }
  }

  const textSec = byName['.text'];
  if (!textSec || (textSec.virtualSize <= 0 && textSec.rawSize <= 0)) {
    throw new Error(tr('PE 中未找到有效的 .text 段', 'Valid .text section not found in PE'));
  }

  return {
    format: 'PE',
    arch,
    peOff,
    optOff,
    imageBase,
    textVA: textSec.va,
    textOff: textSec.rawPtr,
    textSize: textSec.virtualSize || textSec.rawSize,
    textRawSize: textSec.rawSize,
    checksumOffset,
    checksum,
    dllCharacteristicsOffset,
    dllCharacteristics,
    securityDirOffset,
    certOffset,
    certSize,
    maxSectionRawEnd,
    sections,
    byName,
  };
}

function fileOffToVA(pe, fileOff) {
  for (const sec of pe.sections) {
    const span = Math.max(sec.rawSize, sec.virtualSize);
    if (sec.rawPtr > 0 && span > 0 && fileOff >= sec.rawPtr && fileOff < sec.rawPtr + sec.rawSize) {
      return sec.va + (fileOff - sec.rawPtr);
    }
  }
  return pe.textVA - pe.textOff + fileOff;
}

/**
 * Resolve Go `runtime.text` base for PE32+ binaries.
 * Go 1.26+ / cgo PIE Windows binaries leave `pcHeader.textStart == 0` and store
 * the relocated `text` virtual address inside `runtime.firstmoduledata` in `.data`.
 * Supports both exact Go 1.21-1.26 struct offsets and adaptive window scanning if
 * `runtime.moduledata` adds or shifts fields in newer Go releases.
 */
function resolvePeGoTextBase(buf, pe, pclnOff, textStartFromHeader, pclnMeta = {}) {
  const { textVA, textOff, textSize } = pe;
  if (
    Number.isFinite(textStartFromHeader) &&
    textStartFromHeader >= textVA &&
    textStartFromHeader < textVA + textSize
  ) {
    return {
      goTextVA: textStartFromHeader,
      goTextOff: textOff + (textStartFromHeader - textVA),
      source: 'pclntab_header',
    };
  }

  const pclnVA = fileOffToVA(pe, pclnOff);
  const ftabRel = pclnMeta.pclnOff ?? Number(buf.readBigUInt64LE(pclnOff + 64));
  const expectedFtabVA = pclnVA + ftabRel;
  const expectedNfunc = pclnMeta.nfunc || 0;
  const needle = Buffer.alloc(8);
  needle.writeBigUInt64LE(BigInt(pclnVA), 0);

  const isValidTextQuad = (minpc, maxpc, modText) =>
    modText >= textVA &&
    modText < textVA + textSize &&
    minpc >= modText &&
    minpc < textVA + textSize &&
    maxpc > minpc &&
    maxpc <= textVA + textSize + 0x1000;

  const searchRanges = [];
  for (const sec of pe.sections) {
    if (sec.name !== '.text' && sec.rawPtr > 0 && sec.rawSize >= 0xb0) {
      if (sec.name === '.data') {
        searchRanges.unshift([sec.rawPtr, Math.min(buf.length, sec.rawPtr + sec.rawSize)]);
      } else {
        searchRanges.push([sec.rawPtr, Math.min(buf.length, sec.rawPtr + sec.rawSize)]);
      }
    }
  }

  for (const [rangeStart, rangeEnd] of searchRanges) {
    let pos = rangeStart;
    while (pos + 0xa0 <= rangeEnd) {
      const hit = buf.indexOf(needle, pos);
      if (hit < 0 || hit + 0xa0 > rangeEnd) break;
      pos = hit + 8;

      // Fast path: Go 1.21-1.26 standard runtime.moduledata layout (ftab @ +0x80, minpc @ +0xa0, text @ +0xb0)
      if (hit + 0xc0 <= rangeEnd && Number(buf.readBigUInt64LE(hit + 0x80)) === expectedFtabVA) {
        const minpc = Number(buf.readBigUInt64LE(hit + 0xa0));
        const maxpc = Number(buf.readBigUInt64LE(hit + 0xa8));
        const modText = Number(buf.readBigUInt64LE(hit + 0xb0));
        if (isValidTextQuad(minpc, maxpc, modText)) {
          return {
            goTextVA: modText,
            goTextOff: textOff + (modText - textVA),
            source: 'pe_firstmoduledata',
          };
        }
      }

      // Adaptive path: dynamically locate ftab slice header { array: expectedFtabVA, len >= nfunc }
      // within [hit + 0x38, hit + 0x160), then scan nearby { minpc, maxpc, text, etext } fields.
      const ftabScanEnd = Math.min(rangeEnd - 0x38, hit + 0x160);
      for (let fOff = hit + 0x38; fOff <= ftabScanEnd; fOff += 8) {
        if (Number(buf.readBigUInt64LE(fOff)) !== expectedFtabVA) continue;
        const ftabLen = Number(buf.readBigUInt64LE(fOff + 8));
        if (expectedNfunc > 0 && (ftabLen < expectedNfunc || ftabLen > expectedNfunc + 64)) continue;

        const pcScanEnd = Math.min(rangeEnd - 24, fOff + 0x68);
        for (let pOff = fOff + 0x18; pOff <= pcScanEnd; pOff += 8) {
          const minpc = Number(buf.readBigUInt64LE(pOff));
          const maxpc = Number(buf.readBigUInt64LE(pOff + 8));
          const modText = Number(buf.readBigUInt64LE(pOff + 16));
          if (isValidTextQuad(minpc, maxpc, modText)) {
            return {
              goTextVA: modText,
              goTextOff: textOff + (modText - textVA),
              source: 'pe_firstmoduledata',
            };
          }
        }
      }
    }
  }

  return {
    goTextVA: textVA,
    goTextOff: textOff,
    source: 'text_section_start',
  };
}

function findPeGoFunctions(buf, pe, targetSuffixes, options = {}) {
  const minLC = pe.arch === 'arm64' ? 0x04 : 0x01;
  return scanGopclntabBySuffix(buf, targetSuffixes, {
    minLC,
    maxNfunc: options.maxNfunc ?? 5000000,
    resolveBase: (pclnOff, textStart, meta) => resolvePeGoTextBase(buf, pe, pclnOff, textStart, meta),
  });
}

/**
 * Compute standard Microsoft PE OptionalHeader.CheckSum (`MapFileAndCheckSum` algorithm).
 */
function computePeChecksum(buf, checksumOffset) {
  const len = buf.length;
  const evenLen = len & ~1;
  let sum = 0;

  if ((buf.byteOffset & 1) === 0 && (checksumOffset & 1) === 0) {
    const u16 = new Uint16Array(buf.buffer, buf.byteOffset, evenLen >>> 1);
    const skip0 = checksumOffset >>> 1;
    const skip1 = skip0 + 1;
    for (let i = 0; i < u16.length; i++) {
      if (i === skip0 || i === skip1) continue;
      sum += u16[i];
    }
  } else {
    for (let off = 0; off < evenLen; off += 2) {
      if (off === checksumOffset || off === checksumOffset + 2) continue;
      sum += buf.readUInt16LE(off);
    }
  }

  if (len & 1) {
    sum += buf[len - 1];
  }

  while (sum > 0xffff) {
    sum = (sum & 0xffff) + Math.floor(sum / 0x10000);
  }
  return (sum + len) >>> 0;
}

/**
 * Strip invalidated Authenticode certificate table (when located at EOF after all sections)
 * so Windows does not see a tampered `HashMismatch` signature block, clear `FORCE_INTEGRITY`
 * if present, and recompute `OptionalHeader.CheckSum`.
 */
function finalizePatchedPeBuffer(inputBuf, options = {}) {
  let buf = Buffer.isBuffer(inputBuf) ? inputBuf : Buffer.from(inputBuf);
  const pe = parsePe64(buf);
  let strippedAuthenticode = false;

  if (options.keepAuthenticode !== true && pe.securityDirOffset !== null && pe.certOffset > 0 && pe.certSize > 0) {
    const certEnd = pe.certOffset + pe.certSize;
    if (pe.certOffset >= pe.maxSectionRawEnd && certEnd <= buf.length && buf.length - certEnd < 16) {
      let trailingZero = true;
      for (let i = certEnd; i < buf.length; i++) {
        if (buf[i] !== 0) {
          trailingZero = false;
          break;
        }
      }
      if (trailingZero) {
        buf = buf.subarray(0, pe.certOffset);
      }
    }
    buf.writeUInt32LE(0, pe.securityDirOffset);
    buf.writeUInt32LE(0, pe.securityDirOffset + 4);
    strippedAuthenticode = true;
  }

  if ((pe.dllCharacteristics & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY) !== 0) {
    buf.writeUInt16LE(
      pe.dllCharacteristics & ~IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY,
      pe.dllCharacteristicsOffset
    );
  }

  const newChecksum = computePeChecksum(buf, pe.checksumOffset);
  buf.writeUInt32LE(newChecksum, pe.checksumOffset);

  return {
    buffer: buf,
    checksum: newChecksum,
    strippedAuthenticode,
  };
}

function analyzePeRegionUnlock(filePathOrBuf) {
  let buf;
  let targetPath = null;
  if (Buffer.isBuffer(filePathOrBuf)) {
    buf = filePathOrBuf;
  } else {
    targetPath = resolveWindowsDesktopLanguageServerPath(String(filePathOrBuf || ''));
    if (!targetPath || !fs.existsSync(targetPath)) {
      return {
        ok: false,
        status: 'missing_file',
        code: 'FILE_NOT_FOUND',
        targetPath,
        error: tr(`找不到目标 PE 文件: ${targetPath || filePathOrBuf}`, `Target PE file not found: ${targetPath || filePathOrBuf}`),
      };
    }
    buf = fs.readFileSync(targetPath);
  }

  const sha256 = sha256Buffer(buf);
  let pe;
  try {
    pe = parsePe64(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_PE', targetPath, sha256, error: e.message };
  }

  const goInfo = findPeGoFunctions(buf, pe, REGION_FUNC_CANDIDATES);
  if (!goInfo.foundPcln) {
    return {
      ok: false,
      status: 'pclntab_missing',
      code: 'PCLNTAB_NOT_FOUND',
      targetPath,
      arch: pe.arch,
      sha256,
      error: tr('找不到 Go .gopclntab 符号表', 'Go .gopclntab symbol table not found'),
    };
  }

  const candidateFns = REGION_FUNC_CANDIDATES
    .filter((suffix) => Boolean(goInfo.funcs[suffix]))
    .map((suffix) => ({ suffix, fn: goInfo.funcs[suffix] }));

  if (candidateFns.length === 0) {
    return {
      ok: false,
      status: 'symbol_missing',
      code: 'SYMBOL_NOT_FOUND',
      targetPath,
      arch: pe.arch,
      sha256,
      error: tr(`函数表中找不到 ${REGION_FUNC_CANDIDATES.join(' / ')}`, `Could not find ${REGION_FUNC_CANDIDATES.join(' / ')} in symbol table`),
    };
  }

  const textFileEnd = Math.min(buf.length, pe.textOff + Math.max(pe.textSize, pe.textRawSize));
  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(pe.textOff, fn.fnStart);
    const fnEnd = Math.min(textFileEnd, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return {
        suffix,
        result: {
          ok: false,
          status: 'pattern_missing',
          code: 'FUNCTION_TOO_SMALL',
          fnName: fn.name,
          error: tr('函数体过短', 'Function body is too short'),
        },
      };
    }
    const res =
      pe.arch === 'arm64'
        ? analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name)
        : analyzeX64RegionInRange(buf, fnStart, fnEnd, fn.name);
    return { suffix, result: res };
  });

  const res = selectRegionUnlockCandidate(candidateResults);
  return {
    ...res,
    format: 'PE',
    arch: pe.arch,
    targetPath,
    goTextSource: goInfo.goTextSource,
    checksum: pe.checksum,
    hasAuthenticode: pe.certOffset > 0 && pe.certSize > 0,
    sha256,
  };
}

function patchPeBuffer(inputBuf, options = {}) {
  let buf = Buffer.from(inputBuf);
  const reg = analyzePeRegionUnlock(buf);
  let regionResult = reg;
  let modified = false;
  let checksum = reg.checksum || 0;
  let strippedAuthenticode = false;

  if (reg.ok && reg.status === 'unpatched') {
    reg.patchedBytes.copy(buf, reg.branchOffset);
    const finalized = finalizePatchedPeBuffer(buf, options);
    buf = finalized.buffer;
    checksum = finalized.checksum;
    strippedAuthenticode = finalized.strippedAuthenticode;

    const verified = analyzePeRegionUnlock(buf);
    if (!verified.ok || verified.status !== 'patched' || verified.branchOffset !== reg.branchOffset) {
      return {
        ok: false,
        modified: false,
        buffer: Buffer.from(inputBuf),
        region: { ok: false, code: 'REGION_VERIFY_FAILED', error: tr('PE 地区补丁内存校验失败', 'PE region patch in-memory verification failed') },
      };
    }
    regionResult = {
      ...reg,
      status: 'patched',
      changed: true,
      checksum,
      strippedAuthenticode,
    };
    modified = true;
  } else if (reg.ok) {
    regionResult = { ...reg, changed: false };
  }

  return {
    ok: Boolean(regionResult?.ok),
    modified,
    buffer: buf,
    checksum,
    strippedAuthenticode,
    region: regionResult,
  };
}

function writeAtomicPeFile(targetPath, dataBuf) {
  assertNotOfficialAntigravityApp(targetPath, 'write PE binary');
  const stat = fs.existsSync(targetPath) ? fs.statSync(targetPath) : null;
  if (stat && (stat.mode & 0o200) === 0) {
    try {
      fs.chmodSync(targetPath, stat.mode | 0o200);
    } catch {}
  }
  const tmpPath = `${targetPath}.region_tmp.${process.pid}`;
  try {
    fs.writeFileSync(tmpPath, dataBuf);
    if (stat && process.platform !== 'win32') {
      fs.chmodSync(tmpPath, (stat.mode & 0o777) || 0o755);
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    if (process.platform === 'win32' && err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES')) {
      throw new Error(
        tr(
          `无法写入 ${targetPath} (${err.code})：目标程序可能正在运行并被 Windows 锁定，请先退出 Antigravity / VSCode / agy 进程后重试`,
          `Cannot write ${targetPath} (${err.code}): target executable may be running and locked by Windows; close Antigravity / VSCode / agy processes and retry`
        )
      );
    }
    throw err;
  }
}

function patchPeBinaryFile(inputPath, options = {}) {
  const target = resolveWindowsDesktopLanguageServerPath(String(inputPath || ''));
  assertNotOfficialAntigravityApp(target, 'patch PE binary');
  if (!target || !fs.existsSync(target)) {
    return {
      ok: false,
      status: 'missing_file',
      code: 'FILE_NOT_FOUND',
      targetPath: target,
      error: tr(`找不到目标 PE 文件: ${target || inputPath}`, `Target PE file not found: ${target || inputPath}`),
    };
  }
  const input = fs.readFileSync(target);
  const res = patchPeBuffer(input, options);
  if (!res.ok) {
    return {
      ...res.region,
      ok: false,
      modified: false,
      targetPath: target,
    };
  }
  if (res.modified) {
    writeAtomicPeFile(target, res.buffer);
  }
  return {
    ...res.region,
    ok: true,
    format: 'PE',
    modified: res.modified,
    alreadyPatched: !res.modified,
    targetPath: target,
    afterSha256: sha256Buffer(res.buffer),
    region: res.region,
  };
}

/**
 * Update the embedded `INTEGRITY/ELECTRONASAR` JSON resource inside a cloned Windows
 * `Antigravity.exe` in-place (64-byte ASCII SHA-256 hex replacement + PE CheckSum refresh).
 * Scans a bidirectional window around `app.asar` so JSON key order (`value` before or after `file`)
 * is handled reliably, and fails closed if an `app.asar` SHA256 integrity record exists with an unexpected digest.
 */
function syncWindowsExeAsarIntegrity(exePath, oldHash, newHash, options = {}) {
  const target = path.resolve(String(exePath || ''));
  assertNotOfficialAntigravityApp(target, 'update Windows ElectronAsar integrity');
  if (!fs.existsSync(target)) {
    return { ok: false, error: tr(`找不到目标可执行文件: ${target}`, `Target executable not found: ${target}`) };
  }
  const oldHex = String(oldHash || '').trim().toLowerCase();
  const newHex = String(newHash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(oldHex) || !/^[0-9a-f]{64}$/.test(newHex)) {
    return {
      ok: false,
      error: tr(
        'ASAR 头部 SHA-256 摘要格式非法（需为 64 位十六进制字符串）',
        'Invalid ASAR header SHA-256 hash format (must be a 64-character hex string)'
      ),
    };
  }
  if (oldHex === newHex) {
    return { ok: true, updated: false, alreadySynced: true, targetPath: target };
  }

  let buf = Buffer.from(fs.readFileSync(target));
  parsePe64(buf); // verify valid PE32+

  const appAsarNeedle = Buffer.from('app.asar', 'ascii');
  const oldBuf = Buffer.from(oldHex, 'ascii');
  const oldBufUpper = Buffer.from(oldHex.toUpperCase(), 'ascii');
  const newBuf = Buffer.from(newHex, 'ascii');
  const newBufUpper = Buffer.from(newHex.toUpperCase(), 'ascii');

  let pos = 0;
  let replacedCount = 0;
  let alreadyNewCount = 0;
  let integrityMarkerSeen = false;

  while (pos < buf.length) {
    const marker = buf.indexOf(appAsarNeedle, pos);
    if (marker < 0) break;
    pos = marker + appAsarNeedle.length;

    // Exclude `default_app.asar` matches
    if (marker >= 8 && buf.subarray(marker - 8, marker).toString('ascii').toLowerCase() === 'default_') {
      continue;
    }

    const winStart = Math.max(0, marker - 160);
    const winEnd = Math.min(buf.length, marker + 160);
    const windowSlice = buf.subarray(winStart, winEnd);
    const windowText = windowSlice.toString('ascii');
    if (/sha256/i.test(windowText) && /[0-9a-fA-F]{64}/.test(windowText)) {
      integrityMarkerSeen = true;
    }

    let relOld = windowSlice.indexOf(oldBuf);
    let preserveUpper = false;
    if (relOld < 0) {
      relOld = windowSlice.indexOf(oldBufUpper);
      preserveUpper = relOld >= 0;
    }
    if (relOld >= 0) {
      (preserveUpper ? newBufUpper : newBuf).copy(buf, winStart + relOld);
      replacedCount++;
      continue;
    }
    if (windowSlice.indexOf(newBuf) >= 0 || windowSlice.indexOf(newBufUpper) >= 0) {
      alreadyNewCount++;
    }
  }

  if (replacedCount === 0) {
    if (alreadyNewCount === 0 && integrityMarkerSeen) {
      return {
        ok: false,
        error: tr(
          `在 ${target} 中检测到 app.asar 完整性资源，但未匹配预期的源 ASAR 摘要 (${oldHex.slice(0, 12)}...)`,
          `Detected app.asar integrity resource in ${target}, but expected source ASAR digest (${oldHex.slice(0, 12)}...) did not match`
        ),
        targetPath: target,
      };
    }
    return {
      ok: true,
      updated: false,
      alreadySynced: alreadyNewCount > 0,
      skipped: alreadyNewCount === 0,
      targetPath: target,
    };
  }

  const finalized = finalizePatchedPeBuffer(buf, options);
  writeAtomicPeFile(target, finalized.buffer);
  return {
    ok: true,
    updated: true,
    replacedCount,
    checksum: finalized.checksum,
    strippedAuthenticode: finalized.strippedAuthenticode,
    targetPath: target,
  };
}

module.exports = {
  TARGET_REGION_FUNCS: REGION_FUNC_CANDIDATES,
  WINDOWS_LS_BINARY_CANDIDATES,
  resolveWindowsDesktopLanguageServerPath,
  parsePe64,
  fileOffToVA,
  resolvePeGoTextBase,
  findPeGoFunctions,
  computePeChecksum,
  finalizePatchedPeBuffer,
  analyzePeRegionUnlock,
  patchPeBuffer,
  patchPeBinaryFile,
  syncWindowsExeAsarIntegrity,
};
