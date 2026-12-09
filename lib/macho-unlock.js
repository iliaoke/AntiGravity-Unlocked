'use strict';
/**
 * macOS Apple Silicon (ARM64) Mach-O region unlock analyzer and patcher
 * for cloned desktop `language_server` (and Mach-O `agy` binaries).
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
  selectRegionUnlockCandidate,
} = require('./binary-utils');

const MH_MAGIC_64 = 0xfeedfacf;
const CPU_TYPE_ARM64 = 0x0100000c;
const LC_SEGMENT_64 = 0x19;
const LC_UUID = 0x1b;

const TARGET_FUNC_SUFFIX = 'authclient.ValidateAndOnboardAccount';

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
    return path.join(resolved, 'Contents', 'Resources', 'bin', 'language_server');
  }
  return resolved;
}

/**
 * Parse Mach-O 64-bit ARM64 __TEXT,__text section and LC_UUID.
 */
function parseMachOTextSection(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw new Error(tr('目标文件不是有效的 Mach-O 二进制 (长度不足)', 'Target file is not a valid Mach-O binary (file too small)'));
  }
  const magic = buf.readUInt32LE(0);
  if (magic !== MH_MAGIC_64) {
    throw new Error(tr(`非 64-bit Mach-O 文件 (magic=0x${magic.toString(16)})`, `Not a 64-bit Mach-O file (magic=0x${magic.toString(16)})`));
  }
  const cputype = buf.readUInt32LE(4);
  if (cputype !== CPU_TYPE_ARM64) {
    throw new Error(tr(`仅支持 Apple Silicon ARM64 Mach-O (cputype=0x${cputype.toString(16)})`, `Only Apple Silicon ARM64 Mach-O is supported (cputype=0x${cputype.toString(16)})`));
  }

  const ncmds = buf.readUInt32LE(16);
  const sizeofcmds = buf.readUInt32LE(20);
  if (32 + sizeofcmds > buf.length) {
    throw new Error(tr('Mach-O load commands 超出文件边界', 'Mach-O load commands exceed file bounds'));
  }

  let off = 32;
  let uuid = null;
  let textSection = null;

  for (let i = 0; i < ncmds && off + 8 <= buf.length; i++) {
    const cmd = buf.readUInt32LE(off);
    const cmdsize = buf.readUInt32LE(off + 4);
    if (cmdsize < 8 || off + cmdsize > buf.length) break;

    if (cmd === LC_UUID && cmdsize >= 24) {
      uuid = buf.subarray(off + 8, off + 24).toString('hex');
    } else if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const nsects = buf.readUInt32LE(off + 64);
      let sectOff = off + 72;
      for (let s = 0; s < nsects && sectOff + 80 <= off + cmdsize; s++) {
        const sectname = buf.subarray(sectOff, sectOff + 16).toString('ascii').replace(/\0.*$/, '');
        const segname = buf.subarray(sectOff + 16, sectOff + 32).toString('ascii').replace(/\0.*$/, '');
        if (segname === '__TEXT' && sectname === '__text') {
          const textVA = Number(buf.readBigUInt64LE(sectOff + 32));
          const textSize = Number(buf.readBigUInt64LE(sectOff + 40));
          const textOff = buf.readUInt32LE(sectOff + 48);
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
    uuid,
    arch: 'arm64',
    format: 'Mach-O',
  };
}

/**
 * Scan Go .gopclntab to locate a function's [fnStart, fnEnd) file offsets.
 */
function findGoFunction(buf, textOff, targetSuffix = TARGET_FUNC_SUFFIX) {
  const res = scanGopclntabBySuffix(buf, [targetSuffix], { minLC: 0x04, textOff });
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

/**
 * Analyze Mach-O ARM64 binary using adaptive instruction-pattern matching.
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

  let macho;
  try {
    macho = parseMachOTextSection(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_MACHO', targetPath, sha256, error: e.message };
  }

  const goInfo = scanGopclntabBySuffix(buf, REGION_FUNC_CANDIDATES, {
    minLC: 0x04,
    textOff: macho.textOff,
    textVA: macho.textVA,
  });
  if (!goInfo.foundPcln) {
    return {
      ok: false,
      status: 'pclntab_missing',
      code: 'PCLNTAB_NOT_FOUND',
      targetPath,
      sha256,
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
      targetPath,
      sha256,
      error: tr(
        `函数表中找不到 ${REGION_FUNC_CANDIDATES.join(' / ')}，新版可能已重命名或重构`,
        `Could not find ${REGION_FUNC_CANDIDATES.join(' / ')} in symbol table; newer version may have renamed or refactored it`
      ),
    };
  }

  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(macho.textOff, fn.fnStart);
    const fnEnd = Math.min(buf.length, fn.fnEnd);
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
    return { suffix, result: analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name) };
  });

  const analyzed = selectRegionUnlockCandidate(candidateResults);
  if (!analyzed.ok) {
    return { ...analyzed, format: 'Mach-O', arch: 'arm64', targetPath, sha256 };
  }

  return {
    ok: true,
    format: 'Mach-O',
    arch: 'arm64',
    targetPath,
    status: analyzed.status,
    fnName: analyzed.fnName,
    fnStart: analyzed.fnStart,
    fnEnd: analyzed.fnEnd,
    cmpOffset: analyzed.cmpOffset,
    branchOffset: analyzed.branchOffset,
    relOffsetInFn: analyzed.relOffsetInFn,
    targetOffset: analyzed.targetOffset,
    currentWord: analyzed.currentWord,
    patchedWord: analyzed.patchedWord,
    currentBytes: analyzed.currentBytes,
    patchedBytes: analyzed.patchedBytes,
    allowedTiersCount: analyzed.allowedTiersCount,
    hasFreeTieConst: analyzed.hasFreeTieConst,
    uuid: macho.uuid,
    sha256,
  };
}

function patchMachOBuffer(inputBuf) {
  const buf = Buffer.from(inputBuf);
  const reg = analyzeRegionUnlock(buf);
  let regionResult = reg;
  let modified = false;

  if (reg.ok && reg.status === 'unpatched') {
    buf.writeUInt32LE(reg.patchedWord >>> 0, reg.branchOffset);
    const verified = analyzeRegionUnlock(buf);
    if (!verified.ok || verified.status !== 'patched' || verified.branchOffset !== reg.branchOffset) {
      return {
        ok: false,
        modified: false,
        buffer: Buffer.from(inputBuf),
        region: { ok: false, code: 'REGION_VERIFY_FAILED', error: tr('Mach-O 地区补丁内存校验失败', 'Mach-O region patch in-memory verification failed') },
      };
    }
    regionResult = { ...reg, status: 'patched', changed: true };
    modified = true;
  } else if (reg.ok) {
    regionResult = { ...reg, changed: false };
  }

  return {
    ok: Boolean(regionResult?.ok),
    modified,
    buffer: buf,
    region: regionResult,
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
    arch: 'arm64',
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
  resolveDesktopLanguageServerPath,
  parseMachOTextSection,
  findGoFunction,
  analyzeRegionUnlock,
  patchMachOBuffer,
  applyRegionUnlock,
};
