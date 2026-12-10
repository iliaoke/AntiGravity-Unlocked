'use strict';
/**
 * macOS Mach-O (Apple Silicon ARM64, Intel x86-64, and Universal2 Fat Mach-O)
 * region unlock analyzer and patcher for cloned desktop `language_server` and `agy` binaries.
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

const MH_MAGIC_64 = 0xfeedfacf;
const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM64 = 0x0100000c;
const LC_SEGMENT_64 = 0x19;
const LC_UUID = 0x1b;

const TARGET_FUNC_SUFFIX = 'authclient.ValidateAndOnboardAccount';

const MAC_LS_BINARY_CANDIDATES = [
  ['Contents', 'Resources', 'bin', 'language_server'],
  ['Contents', 'Resources', 'bin', 'language_server_macos'],
  ['Contents', 'Resources', 'bin', 'language_server_macos_arm'],
  ['Contents', 'Resources', 'bin', 'language_server_macos_arm64'],
  ['Contents', 'Resources', 'bin', 'language_server_macos_x64'],
  ['Contents', 'Resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server'],
  ['Contents', 'Resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_macos'],
  ['Contents', 'Resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_macos_arm'],
  ['Contents', 'Resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_macos_arm64'],
  ['Contents', 'Resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_macos_x64'],
];

/**
 * Check whether a buffer starts with a valid 64-bit Mach-O or Universal2 Fat Mach-O header
 * (strictly distinguishing Universal Mach-O from Java `.class` 0xCAFEBABE headers).
 */
function isMachOBuffer(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 32) return false;
  if (buf.readUInt32LE(0) === MH_MAGIC_64) {
    const cpu = buf.readUInt32LE(4);
    return cpu === CPU_TYPE_ARM64 || cpu === CPU_TYPE_X86_64;
  }
  const beMagic = buf.readUInt32BE(0);
  if (beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64) {
    const nfat = buf.readUInt32BE(4);
    const entrySize = beMagic === FAT_MAGIC_64 ? 32 : 20;
    if (nfat < 1 || nfat > 8 || 8 + nfat * entrySize > buf.length) return false;
    let hasSupportedSlice = false;
    for (let i = 0; i < nfat; i++) {
      const off = 8 + i * entrySize;
      const cpu = buf.readUInt32BE(off);
      const sliceOff =
        beMagic === FAT_MAGIC_64 ? Number(buf.readBigUInt64BE(off + 8)) : buf.readUInt32BE(off + 8);
      const sliceSize =
        beMagic === FAT_MAGIC_64 ? Number(buf.readBigUInt64BE(off + 16)) : buf.readUInt32BE(off + 12);
      if (sliceOff < 8 + nfat * entrySize || sliceSize < 32 || sliceOff + 32 > buf.length) {
        return false;
      }
      if ((cpu === CPU_TYPE_ARM64 || cpu === CPU_TYPE_X86_64) && buf.readUInt32LE(sliceOff) === MH_MAGIC_64) {
        hasSupportedSlice = true;
      }
    }
    return hasSupportedSlice;
  }
  return false;
}

function enumerateMachOSlices(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw new Error(tr('目标文件不是有效的 Mach-O 二进制 (长度不足)', 'Target file is not a valid Mach-O binary (file too small)'));
  }
  if (buf.readUInt32LE(0) === MH_MAGIC_64) {
    return [{ sliceOffset: 0, sliceSize: buf.length, sliceBuf: buf, isFat: false }];
  }
  const beMagic = buf.readUInt32BE(0);
  if (beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64) {
    const nfat = buf.readUInt32BE(4);
    const entrySize = beMagic === FAT_MAGIC_64 ? 32 : 20;
    if (nfat < 1 || nfat > 8 || 8 + nfat * entrySize > buf.length) {
      throw new Error(tr('无效的 Universal Mach-O Fat 头', 'Invalid Universal Mach-O Fat header'));
    }
    const slices = [];
    for (let i = 0; i < nfat; i++) {
      const ent = 8 + i * entrySize;
      const cpu = buf.readUInt32BE(ent);
      const sliceOffset =
        beMagic === FAT_MAGIC_64 ? Number(buf.readBigUInt64BE(ent + 8)) : buf.readUInt32BE(ent + 8);
      const sliceSize =
        beMagic === FAT_MAGIC_64 ? Number(buf.readBigUInt64BE(ent + 16)) : buf.readUInt32BE(ent + 12);
      if (sliceOffset < 0 || sliceSize < 64 || sliceOffset + sliceSize > buf.length) {
        throw new Error(tr('Universal Mach-O 架构切片越界', 'Universal Mach-O architecture slice exceeds file bounds'));
      }
      if (cpu === CPU_TYPE_ARM64 || cpu === CPU_TYPE_X86_64) {
        slices.push({
          sliceOffset,
          sliceSize,
          sliceBuf: buf.subarray(sliceOffset, sliceOffset + sliceSize),
          isFat: true,
        });
      }
    }
    if (slices.length === 0) {
      throw new Error(
        tr(
          'Universal Mach-O 中不包含受支持的 ARM64 或 x86-64 切片',
          'Universal Mach-O contains no supported ARM64 or x86-64 slice'
        )
      );
    }
    return slices;
  }
  const magic = buf.readUInt32LE(0);
  throw new Error(tr(`非 64-bit Mach-O 文件 (magic=0x${magic.toString(16)})`, `Not a 64-bit Mach-O file (magic=0x${magic.toString(16)})`));
}

/**
 * Resolve either a `.app` bundle directory or a direct `language_server` path.
 */
function resolveDesktopLanguageServerPath(inputPath) {
  if (!inputPath || typeof inputPath !== 'string') return '';
  const resolved = path.resolve(inputPath);
  if (
    resolved.toLowerCase().endsWith('.app') ||
    (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory())
  ) {
    for (const relParts of MAC_LS_BINARY_CANDIDATES) {
      const cand = path.join(resolved, ...relParts);
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    }
    return path.join(resolved, 'Contents', 'Resources', 'bin', 'language_server');
  }
  return resolved;
}

/**
 * Parse Mach-O 64-bit (ARM64 or Intel x86-64; or primary slice of Universal2) __TEXT,__text section and LC_UUID.
 */
function parseMachOTextSection(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw new Error(tr('目标文件不是有效的 Mach-O 二进制 (长度不足)', 'Target file is not a valid Mach-O binary (file too small)'));
  }
  const slices = enumerateMachOSlices(buf);
  const { sliceOffset, sliceBuf, isFat } = slices[0];

  const magic = sliceBuf.readUInt32LE(0);
  if (magic !== MH_MAGIC_64) {
    throw new Error(tr(`非 64-bit Mach-O 文件 (magic=0x${magic.toString(16)})`, `Not a 64-bit Mach-O file (magic=0x${magic.toString(16)})`));
  }
  const cputype = sliceBuf.readUInt32LE(4);
  const arch =
    cputype === CPU_TYPE_ARM64
      ? 'arm64'
      : cputype === CPU_TYPE_X86_64
        ? 'x86-64'
        : null;
  if (!arch) {
    throw new Error(
      tr(
        `仅支持 macOS ARM64 或 Intel x86-64 Mach-O (cputype=0x${cputype.toString(16)})`,
        `Only macOS ARM64 or Intel x86-64 Mach-O is supported (cputype=0x${cputype.toString(16)})`
      )
    );
  }

  const ncmds = sliceBuf.readUInt32LE(16);
  const sizeofcmds = sliceBuf.readUInt32LE(20);
  if (32 + sizeofcmds > sliceBuf.length) {
    throw new Error(tr('Mach-O load commands 超出文件边界', 'Mach-O load commands exceed file bounds'));
  }

  let off = 32;
  let uuid = null;
  let textSection = null;

  for (let i = 0; i < ncmds && off + 8 <= sliceBuf.length; i++) {
    const cmd = sliceBuf.readUInt32LE(off);
    const cmdsize = sliceBuf.readUInt32LE(off + 4);
    if (cmdsize < 8 || off + cmdsize > sliceBuf.length) break;

    if (cmd === LC_UUID && cmdsize >= 24) {
      uuid = Buffer.from(sliceBuf.subarray(off + 8, off + 24)).toString('hex');
    } else if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const nsects = sliceBuf.readUInt32LE(off + 64);
      let sectOff = off + 72;
      for (let s = 0; s < nsects && sectOff + 80 <= off + cmdsize; s++) {
        const sectname = Buffer.from(sliceBuf.subarray(sectOff, sectOff + 16)).toString('ascii').replace(/\0.*$/, '');
        const segname = Buffer.from(sliceBuf.subarray(sectOff + 16, sectOff + 32)).toString('ascii').replace(/\0.*$/, '');
        if (segname === '__TEXT' && sectname === '__text') {
          const textVA = Number(sliceBuf.readBigUInt64LE(sectOff + 32));
          const textSize = Number(sliceBuf.readBigUInt64LE(sectOff + 40));
          const textOff = sliceOffset + sliceBuf.readUInt32LE(sectOff + 48);
          textSection = { textVA, textSize, textOff };
        }
        sectOff += 80;
      }
    }
    off += cmdsize;
  }

  if (!textSection) {
    throw new Error(tr('Mach-O 中未找到 __TEXT,__text 段', '__TEXT,__text section not found in Mach-O'));
  }

  return {
    ...textSection,
    sliceOffset,
    isFat,
    sliceCount: slices.length,
    uuid,
    arch,
    minLC: arch === 'arm64' ? 0x04 : 0x01,
    format: 'Mach-O',
  };
}

/**
 * Scan Go .gopclntab to locate a function's [fnStart, fnEnd) file offsets.
 */
function findGoFunction(buf, textOff, targetSuffix = TARGET_FUNC_SUFFIX, minLC = 0x04) {
  const res = scanGopclntabBySuffix(buf, [targetSuffix], { minLC, textOff });
  if (!res.foundPcln) return { foundPcln: false, name: null };
  const hit = res.funcs[targetSuffix];
  if (!hit) return { foundPcln: true, name: null };
  return {
    foundPcln: true,
    name: hit.name,
    entryOff: hit.entryOff,
    nextEntryOff: hit.nextEntryOff,
    fnStart: hit.fnStart,
    fnEnd: hit.fnEnd,
    nfunc: res.nfunc,
  };
}

function analyzeSingleMachOSlice(sliceBuf, sliceOffset) {
  const macho = parseMachOTextSection(sliceBuf);
  const goInfo = scanGopclntabBySuffix(sliceBuf, REGION_FUNC_CANDIDATES, {
    minLC: macho.minLC,
    textOff: macho.textOff,
    textVA: macho.textVA,
  });
  if (!goInfo.foundPcln) {
    return {
      ok: false,
      status: 'pclntab_missing',
      code: 'PCLNTAB_NOT_FOUND',
      arch: macho.arch,
      error: tr('找不到 Go .gopclntab 符号表，二进制格式可能已变更', 'Go .gopclntab symbol table not found; binary format may have changed'),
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
      arch: macho.arch,
      error: tr(
        `函数表中找不到 ${REGION_FUNC_CANDIDATES.join(' / ')}，新版可能已重命名或重构`,
        `Could not find ${REGION_FUNC_CANDIDATES.join(' / ')} in symbol table; newer version may have renamed or refactored it`
      ),
    };
  }

  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(macho.textOff, fn.fnStart);
    const fnEnd = Math.min(sliceBuf.length, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return {
        suffix,
        result: {
          ok: false,
          status: 'pattern_missing',
          code: 'FUNCTION_TOO_SMALL',
          fnName: fn.name,
          error: tr(`${fn.name} 函数体过短，无法安全匹配`, `Function ${fn.name} is too short to match safely`),
        },
      };
    }
    const result =
      macho.arch === 'arm64'
        ? analyzeArm64RegionInRange(sliceBuf, fnStart, fnEnd, fn.name)
        : analyzeX64RegionInRange(sliceBuf, fnStart, fnEnd, fn.name);
    return { suffix, result };
  });

  const analyzed = selectRegionUnlockCandidate(candidateResults);
  if (!analyzed.ok) {
    return { ...analyzed, format: 'Mach-O', arch: macho.arch, sliceOffset };
  }

  return {
    ok: true,
    format: 'Mach-O',
    arch: macho.arch,
    sliceOffset,
    status: analyzed.status,
    fnName: analyzed.fnName,
    fnStart: sliceOffset + analyzed.fnStart,
    fnEnd: sliceOffset + analyzed.fnEnd,
    cmpOffset: sliceOffset + analyzed.cmpOffset,
    branchOffset: sliceOffset + analyzed.branchOffset,
    branchLength: analyzed.branchLength || analyzed.patchedBytes.length,
    relOffsetInFn: analyzed.relOffsetInFn,
    targetOffset: sliceOffset + analyzed.targetOffset,
    ...(typeof analyzed.currentWord === 'number' ? { currentWord: analyzed.currentWord } : {}),
    ...(typeof analyzed.patchedWord === 'number' ? { patchedWord: analyzed.patchedWord } : {}),
    currentBytes: analyzed.currentBytes,
    patchedBytes: analyzed.patchedBytes,
    allowedTiersCount: analyzed.allowedTiersCount,
    hasFreeTieConst: analyzed.hasFreeTieConst,
    uuid: macho.uuid,
  };
}

/**
 * Analyze Mach-O (ARM64, Intel x86-64, or Universal2 Fat) binary using adaptive instruction-pattern matching.
 */
function analyzeRegionUnlock(filePathOrBuf) {
  let buf;
  let targetPath = null;
  if (Buffer.isBuffer(filePathOrBuf)) {
    buf = filePathOrBuf;
  } else {
    targetPath = resolveDesktopLanguageServerPath(String(filePathOrBuf || ''));
    if (!targetPath || !fs.existsSync(targetPath)) {
      return {
        ok: false,
        status: 'missing_file',
        code: 'FILE_NOT_FOUND',
        targetPath,
        error: tr(`找不到目标文件: ${targetPath}`, `Target file not found: ${targetPath}`),
      };
    }
    buf = fs.readFileSync(targetPath);
  }

  const sha256 = sha256Buffer(buf);

  let slices;
  try {
    slices = enumerateMachOSlices(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_MACHO', targetPath, sha256, error: e.message };
  }

  const sliceResults = [];
  for (const s of slices) {
    try {
      sliceResults.push(analyzeSingleMachOSlice(s.sliceBuf, s.sliceOffset));
    } catch (e) {
      return { ok: false, status: 'unsupported', code: 'INVALID_MACHO', targetPath, sha256, error: e.message };
    }
  }

  const failedSlice = sliceResults.find((r) => !r.ok);
  if (failedSlice) {
    return { ...failedSlice, format: 'Mach-O', targetPath, sha256 };
  }

  const primary = sliceResults.find((r) => r.status === 'unpatched') || sliceResults[0];
  const archLabel =
    sliceResults.length > 1
      ? `universal(${sliceResults.map((r) => r.arch).join('+')})`
      : primary.arch;
  const aggStatus = sliceResults.every((r) => r.status === 'patched') ? 'patched' : 'unpatched';

  return {
    ...primary,
    ok: true,
    format: 'Mach-O',
    arch: archLabel,
    status: aggStatus,
    targetPath,
    ...(sliceResults.length > 1 ? { slices: sliceResults } : {}),
    sha256,
  };
}

function patchMachOBuffer(inputBuf) {
  const buf = Buffer.from(inputBuf);
  const reg = analyzeRegionUnlock(buf);
  if (!reg.ok) {
    return {
      ok: false,
      modified: false,
      buffer: Buffer.from(inputBuf),
      region: reg,
    };
  }

  let modified = false;
  const sliceTargets = Array.isArray(reg.slices) && reg.slices.length > 0 ? reg.slices : [reg];
  for (const s of sliceTargets) {
    if (s.status === 'unpatched') {
      s.patchedBytes.copy(buf, s.branchOffset);
      modified = true;
    }
  }

  if (modified) {
    const verified = analyzeRegionUnlock(buf);
    if (!verified.ok || verified.status !== 'patched') {
      return {
        ok: false,
        modified: false,
        buffer: Buffer.from(inputBuf),
        region: { ok: false, code: 'REGION_VERIFY_FAILED', error: tr('Mach-O 地区补丁内存校验失败', 'Mach-O region patch in-memory verification failed') },
      };
    }
    return {
      ok: true,
      modified: true,
      buffer: buf,
      region: { ...verified, status: 'patched', changed: true },
    };
  }

  return {
    ok: true,
    modified: false,
    buffer: buf,
    region: { ...reg, changed: false },
  };
}

/**
 * Apply unconditional branch patch at ineligibleTiers free-tier check in language_server.
 * Strictly refuses official /Applications/Antigravity.app paths.
 */
function applyRegionUnlock(inputPath) {
  const targetPath = resolveDesktopLanguageServerPath(inputPath);
  assertNotOfficialAntigravityApp(targetPath, 'apply region unlock');
  if (!targetPath || !fs.existsSync(targetPath)) {
    return {
      ok: false,
      status: 'missing_file',
      code: 'FILE_NOT_FOUND',
      targetPath,
      error: tr(`找不到目标文件: ${targetPath || inputPath}`, `Target file not found: ${targetPath || inputPath}`),
    };
  }

  const stat = fs.statSync(targetPath);
  const input = fs.readFileSync(targetPath);
  const res = patchMachOBuffer(input);
  if (!res.ok) {
    return {
      ...res.region,
      ok: false,
      modified: false,
      targetPath,
    };
  }
  if (res.modified) {
    const tmpPath = `${targetPath}.region_tmp_${process.pid}`;
    fs.writeFileSync(tmpPath, res.buffer);
    fs.chmodSync(tmpPath, (stat.mode & 0o777) || 0o755);
    fs.renameSync(tmpPath, targetPath);
  }

  return {
    ...res.region,
    ok: true,
    format: 'Mach-O',
    arch: res.region.arch,
    targetPath,
    status: 'patched',
    modified: res.modified,
    alreadyPatched: !res.modified,
    afterSha256: sha256Buffer(res.buffer),
  };
}

module.exports = {
  TARGET_FUNC_SUFFIX,
  REGION_FUNC_CANDIDATES,
  MAC_LS_BINARY_CANDIDATES,
  isMachOBuffer,
  resolveDesktopLanguageServerPath,
  parseMachOTextSection,
  findGoFunction,
  analyzeRegionUnlock,
  patchMachOBuffer,
  applyRegionUnlock,
};
