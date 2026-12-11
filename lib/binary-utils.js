'use strict';
/**
 * Shared low-level binary helpers for standalone Antigravity region unlock engines
 * (Mach-O / ELF64 / PE32+ Go .gopclntab scanning and adaptive x86-64 & ARM64 free-tier branch analysis).
 */

const crypto = require('crypto');
const { tr } = require('./locale');

const REGION_FUNC_CANDIDATES = [
  'authclient.checkFreeTierEligibility',
  'authclient.ValidateAndOnboardAccount',
];

const FREE_TIE_BYTES = Buffer.from('667265652d746965', 'hex'); // "free-tie" LE

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function signExtend(val, bits) {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function readCString(buf, start, maxLen = 2048) {
  if (start < 0 || start >= buf.length) return '';
  let end = buf.indexOf(0, start);
  if (end < 0 || end - start > maxLen) {
    end = Math.min(buf.length, start + maxLen);
  }
  return Buffer.from(buf.subarray(start, end)).toString('utf8');
}

function decodeArm64BneTarget(word, instrOffset) {
  if (((word & 0xff00001f) >>> 0) !== 0x54000001) return null;
  const imm19 = signExtend((word >> 5) & 0x7ffff, 19);
  return instrOffset + imm19 * 4;
}

function decodeArm64CondBranchTarget(word, instrOffset) {
  if (((word & 0xff000010) >>> 0) !== 0x54000000) return null;
  const imm19 = signExtend((word >> 5) & 0x7ffff, 19);
  return instrOffset + imm19 * 4;
}

function decodeArm64UncondBranchTarget(word, instrOffset) {
  if (((word & 0xfc000000) >>> 0) !== 0x14000000) return null;
  const imm26 = signExtend(word & 0x03ffffff, 26);
  return instrOffset + imm26 * 4;
}

/**
 * Detect a short ARM64 early `return nil` epilogue at `startOff` (or reached via a
 * single unconditional `b` at `startOff`), as emitted for `allowedTiers` inside the
 * extracted `authclient.checkFreeTierEligibility` helper:
 *   mov x0, xzr; ldur x29, [sp, #-8]; ldr x30, [sp], #frame; ret
 */
function isArm64EarlyReturnNil(buf, startOff, fnEnd) {
  if (!Number.isInteger(startOff) || startOff < 0 || startOff + 4 > fnEnd) return false;
  let pos = startOff;
  const jmpTarget = decodeArm64UncondBranchTarget(buf.readUInt32LE(pos), pos);
  if (jmpTarget !== null && jmpTarget >= 0 && jmpTarget + 4 <= fnEnd) {
    pos = jmpTarget;
  }
  const limit = Math.min(fnEnd, pos + 0x28);
  let hasZeroX0 = false;
  for (let off = pos; off + 4 <= limit; off += 4) {
    const w = buf.readUInt32LE(off);
    if (((w & 0xfc000000) >>> 0) === 0x94000000) return false; // bl
    if (((w & 0xfffffc1f) >>> 0) === 0xd63f0000) return false; // blr
    if (w === 0xaa1f03e0 || w === 0x2a1f03e0 || w === 0xd2800000 || w === 0x52800000) {
      hasZeroX0 = true;
    }
    if (w === 0xd65f03c0) {
      return hasZeroX0;
    }
  }
  return false;
}

/**
 * Select a single safe region-unlock match across candidate Go functions
 * (e.g. extracted `checkFreeTierEligibility` vs legacy inline `ValidateAndOnboardAccount`).
 * Fails closed if multiple candidates match or if any candidate hits a safety violation.
 */
function selectRegionUnlockCandidate(candidateResults) {
  const okHits = candidateResults.filter((item) => item.result && item.result.ok);
  if (okHits.length === 1) {
    return okHits[0].result;
  }
  if (okHits.length > 1) {
    const names = okHits.map((h) => h.result.fnName || h.suffix).join(', ');
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      fnName: names,
      error: tr(
        `在多个候选函数 (${names}) 中同时命中 free-tier 分支，为安全起见停止处理`,
        `Matched free-tier branch in multiple candidate functions (${names}); aborting for safety`
      ),
    };
  }
  const hardFailure = candidateResults.find(
    (item) =>
      item.result &&
      item.result.code &&
      item.result.code !== 'PATTERN_NOT_FOUND' &&
      item.result.code !== 'FUNCTION_TOO_SMALL'
  );
  if (hardFailure) return hardFailure.result;
  return candidateResults[0]?.result || {
    ok: false,
    status: 'pattern_missing',
    code: 'PATTERN_NOT_FOUND',
    error: tr('未找到 free-tier 地区限制分支', 'free-tier region restriction branch not found'),
  };
}

/**
 * Scan Go .gopclntab (Go 1.18+ 0xFFFFFFF0 / Go 1.20+ 0xFFFFFFF1) for target function suffixes.
 * Continues scanning if an earlier structural header candidate contains zero matching target symbols.
 */
function scanGopclntabBySuffix(buf, targetSuffixes, options = {}) {
  const minLC = options.minLC ?? 0x04;
  const maxNfunc = options.maxNfunc ?? 5000000;
  const suffixes = Array.isArray(targetSuffixes) ? targetSuffixes : [targetSuffixes];
  const magics = [
    Buffer.from([0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
    Buffer.from([0xf0, 0xff, 0xff, 0xff, 0x00, 0x00, minLC, 0x08]),
  ];

  let fallbackCandidate = null;
  for (const pat of magics) {
    let pos = 0;
    while (pos >= 0 && pos < buf.length) {
      const i = buf.indexOf(pat, pos);
      if (i < 0) break;
      pos = i + 4;
      if (i + 72 > buf.length) continue;

      const nfunc = Number(buf.readBigUInt64LE(i + 8));
      const textStart = Number(buf.readBigUInt64LE(i + 24));
      const fnOff = Number(buf.readBigUInt64LE(i + 32));
      const pclnOff = Number(buf.readBigUInt64LE(i + 64));

      if (!(nfunc >= 1 && nfunc < maxNfunc)) continue;
      const functab = i + pclnOff;
      const fnname = i + fnOff;
      if (pclnOff <= 0 || fnOff <= 0 || functab + (nfunc + 1) * 8 > buf.length || fnname >= buf.length) {
        continue;
      }

      const base =
        typeof options.resolveBase === 'function'
          ? options.resolveBase(i, textStart, { nfunc, fnOff, pclnOff })
          : { goTextOff: options.textOff || 0, goTextVA: options.textVA || 0, source: 'explicit' };
      const found = Object.create(null);
      let foundCount = 0;

      for (let k = 0; k < nfunc; k++) {
        const entryOff = buf.readUInt32LE(functab + k * 8);
        const funcOff = buf.readUInt32LE(functab + k * 8 + 4);
        const fo = functab + funcOff;
        if (fo + 8 > buf.length) continue;
        const nameOff = buf.readInt32LE(fo + 4);
        if (nameOff < 0 || fnname + nameOff >= buf.length) continue;
        const name = readCString(buf, fnname + nameOff);

        for (const suf of suffixes) {
          if (
            !found[suf] &&
            (name === suf || name.endsWith('/' + suf) || name.endsWith('.' + suf))
          ) {
            const nextEntryOff = buf.readUInt32LE(functab + (k + 1) * 8);
            const size = nextEntryOff > entryOff ? nextEntryOff - entryOff : 0;
            found[suf] = {
              name,
              entryOff,
              nextEntryOff,
              size,
              fnStart: base.goTextOff + entryOff,
              fnEnd: base.goTextOff + nextEntryOff,
              fnVA: (base.goTextVA || 0) + entryOff,
            };
            foundCount++;
          }
        }
        if (foundCount >= suffixes.length) break;
      }

      const candidate = {
        foundPcln: true,
        pclnOff: i,
        nfunc,
        goTextVA: base.goTextVA || 0,
        goTextOff: base.goTextOff,
        goTextSource: base.source || 'explicit',
        funcs: found,
      };
      if (foundCount > 0 || suffixes.length === 0) {
        return candidate;
      }
      if (!fallbackCandidate) {
        fallbackCandidate = candidate;
      }
    }
  }

  return fallbackCandidate || { foundPcln: false, funcs: Object.create(null) };
}

/**
 * Shared adaptive ARM64 instruction-pattern analyzer for checkFreeTierEligibility / ValidateAndOnboardAccount.
 * Distinguishes allowedTiers (BREAK_ONLY / early return nil) vs ineligibleTiers (HAS_MATCH_BODY) loops
 * across macOS Mach-O ARM64, Linux ELF64 ARM64, and Windows PE32+ ARM64 binaries.
 */
function analyzeArm64RegionInRange(buf, fnStart, fnEnd, fnName) {
  let hasFreeTieConst = false;
  for (let p = fnStart; p <= fnEnd - 4; p += 4) {
    const w = buf.readUInt32LE(p);
    if (((w & 0x7fffffe0) >>> 0) === 0x528e4cc0) {
      hasFreeTieConst = true;
      break;
    }
  }

  const candidates = [];
  for (let p = fnStart; p <= fnEnd - 20; p += 4) {
    const w0 = buf.readUInt32LE(p);
    // cmp xN/wN, #9 (length of "free-tier")
    if (((w0 & 0x7ffffc1f) >>> 0) !== 0x7100241f) continue;

    const w1 = buf.readUInt32LE(p + 4);
    let T = decodeArm64BneTarget(w1, p + 4);
    let state = null;
    if (T !== null) {
      state = 'unpatched';
    } else {
      T = decodeArm64UncondBranchTarget(w1, p + 4);
      if (T !== null) state = 'patched';
    }
    if (T === null) continue;

    if (T >= fnStart && T < p) {
      // Classic layout: mismatch branches jump backward directly to loopTop (T < p).
      // Locate stage-3 tail check: cmp wM/xM, #0x72 ('r') ; b.ne T within [p+8, p+0x48)
      let tailEnd = null;
      let interBneCount = 0;
      const searchLimit = Math.min(fnEnd - 8, p + 0x48);
      for (let q = p + 8; q <= searchLimit; q += 4) {
        const wq0 = buf.readUInt32LE(q);
        const wq1 = buf.readUInt32LE(q + 4);
        if (((wq0 & 0x7ffffc1f) >>> 0) === 0x7101c81f) {
          const qt = decodeArm64BneTarget(wq1, q + 4);
          if (qt === T) {
            tailEnd = q + 8;
            break;
          }
        }
        if (decodeArm64BneTarget(wq0, q) === T) {
          interBneCount++;
        }
      }
      if (tailEnd === null || interBneCount < 1) continue;

      // Inspect loop-exit branches inside [T, min(p, T + 0x30))
      const loopExits = [];
      const loopScanEnd = Math.min(p, T + 0x30);
      for (let r = T; r < loopScanEnd; r += 4) {
        const wr = buf.readUInt32LE(r);
        const dest = decodeArm64CondBranchTarget(wr, r);
        if (dest !== null && dest >= tailEnd) {
          loopExits.push({ offset: r, dest });
        }
      }
      if (loopExits.length === 0) continue;

      const isBreakOnly = loopExits.every((e) => e.dest === tailEnd);
      const isEarlyReturn = !isBreakOnly && isArm64EarlyReturnNil(buf, tailEnd, fnEnd);
      const isAllowedExit = isBreakOnly || isEarlyReturn;
      const hasMatchBody = !isAllowedExit && loopExits.some((e) => e.dest > tailEnd);
      candidates.push({
        p,
        w0,
        w1,
        T,
        tailEnd,
        state,
        loopExits,
        hasMatchBody,
        isBreakOnly,
        isEarlyReturn,
        isAllowedExit,
      });
      continue;
    }

    // Continue-capture layout (agy >= 1.5.28): mismatch branches jump forward to a
    // short trampoline T (restoring the previous matchedFreeTier and branching back to loopTop),
    // while stage-3 `cmp wM, #'r' ; b.eq loopTop` jumps backward directly on match.
    if (T <= p + 4 || T >= Math.min(fnEnd, p + 0x50)) continue;
    let tailEnd = null;
    let loopTop = null;
    let interBneCount = 0;
    const searchLimit = Math.min(fnEnd - 8, p + 0x48);
    for (let q = p + 8; q <= searchLimit; q += 4) {
      const wq0 = buf.readUInt32LE(q);
      const wq1 = buf.readUInt32LE(q + 4);
      if (((wq0 & 0x7ffffc1f) >>> 0) === 0x7101c81f && ((wq1 & 0xff00001f) >>> 0) === 0x54000000) {
        const beqTarget = q + 4 + signExtend((wq1 >> 5) & 0x7ffff, 19) * 4;
        if (beqTarget >= fnStart && beqTarget < p) {
          loopTop = beqTarget;
          tailEnd = q + 8;
          break;
        }
      }
      if (decodeArm64BneTarget(wq0, q) === T) {
        interBneCount++;
      }
    }
    if (tailEnd === null || loopTop === null || interBneCount < 1) continue;
    if (T < tailEnd || T >= Math.min(fnEnd, tailEnd + 0x18)) continue;

    let trampolineEnd = null;
    const trampLimit = Math.min(fnEnd - 4, T + 0x18);
    for (let off = T; off <= trampLimit; off += 4) {
      const wt = buf.readUInt32LE(off);
      if (((wt & 0xfc000000) >>> 0) === 0x94000000 || ((wt & 0xfffffc1f) >>> 0) === 0xd63f0000 || wt === 0xd65f03c0) {
        break;
      }
      if (decodeArm64UncondBranchTarget(wt, off) === loopTop) {
        trampolineEnd = off + 4;
        break;
      }
    }
    if (trampolineEnd === null) continue;

    const loopExits = [];
    const loopScanEnd = Math.min(p, loopTop + 0x48);
    for (let r = loopTop; r < loopScanEnd; r += 4) {
      const wr = buf.readUInt32LE(r);
      const dest = decodeArm64CondBranchTarget(wr, r);
      if (dest !== null && dest >= trampolineEnd && dest < fnEnd) {
        loopExits.push({ offset: r, dest });
      }
    }
    if (loopExits.length === 0) continue;

    const isBreakOnly = false;
    const isEarlyReturn = false;
    const isAllowedExit = false;
    const hasMatchBody = true;
    candidates.push({
      p,
      w0,
      w1,
      T,
      tailEnd,
      state,
      loopExits,
      hasMatchBody,
      isBreakOnly,
      isEarlyReturn,
      isAllowedExit,
    });
  }

  const ineligible = candidates.filter((c) => c.hasMatchBody);
  const allowed = candidates.filter((c) => c.isAllowedExit && !c.hasMatchBody);
  const candidateSummary = candidates.map((c) => ({
    relOff: '+0x' + (c.p - fnStart).toString(16),
    state: c.state,
    hasMatchBody: c.hasMatchBody,
    isAllowedExit: c.isAllowedExit,
  }));

  if (ineligible.length === 0) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'PATTERN_NOT_FOUND',
      fnName,
      fnStart,
      fnEnd,
      fnSize: fnEnd - fnStart,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      candidatesCount: candidates.length,
      candidateSummary,
      error: tr(
        `在 ${fnName} 中未找到 free-tier 地区限制分支，新版客户端可能已移除或重构该逻辑`,
        `free-tier region restriction branch not found in ${fnName}; newer client may have removed or refactored it`
      ),
    };
  }

  if (ineligible.length > 1) {
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      fnName,
      fnStart,
      fnEnd,
      fnSize: fnEnd - fnStart,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      candidatesCount: candidates.length,
      candidateSummary,
      error: tr(
        `在 ${fnName || 'ValidateAndOnboardAccount'} 中命中 ${ineligible.length} 处候选分支，为安全起见停止处理`,
        `Matched ${ineligible.length} candidate branches in ${fnName || 'ValidateAndOnboardAccount'}; aborting for safety`
      ),
    };
  }

  if (allowed.some((c) => c.state !== 'unpatched')) {
    return {
      ok: false,
      status: 'corrupted_allowed_tiers',
      code: 'ALLOWED_TIERS_MODIFIED',
      fnName,
      fnStart,
      fnEnd,
      fnSize: fnEnd - fnStart,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      candidatesCount: candidates.length,
      candidateSummary,
      error: tr('检测到 allowedTiers 循环被意外修改', 'Detected unexpected modification in allowedTiers loop'),
    };
  }

  const hit = ineligible[0];
  const branchOffset = hit.p + 4;
  const off26 = (hit.T - branchOffset) / 4;
  if (!Number.isInteger(off26) || off26 < -(1 << 25) || off26 >= (1 << 25)) {
    return {
      ok: false,
      status: 'out_of_range',
      code: 'BRANCH_OUT_OF_RANGE',
      fnName,
      error: tr(
        '地区解锁跳转分支距离超出 ARM64 b 指令范围',
        'Region unlock branch target exceeds ARM64 unconditional b instruction range'
      ),
    };
  }

  const patchedWord = (0x14000000 | (off26 & 0x03ffffff)) >>> 0;
  const patchedBytes = Buffer.alloc(4);
  patchedBytes.writeUInt32LE(patchedWord, 0);

  return {
    ok: true,
    arch: 'arm64',
    status: hit.state,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset: hit.p,
    branchOffset,
    branchLength: 4,
    relOffsetInFn: hit.p - fnStart,
    targetOffset: hit.T,
    currentWord: hit.w1 >>> 0,
    patchedWord,
    currentBytes: Buffer.from(buf.subarray(branchOffset, branchOffset + 4)),
    patchedBytes,
    allowedTiersCount: allowed.length,
    hasFreeTieConst,
  };
}

function decodeX64JneOrJmp(buf, off, fnEnd) {
  if (off + 2 > fnEnd) return null;
  const b0 = buf[off];
  const b1 = buf[off + 1];
  if (b0 === 0x0f && b1 === 0x85 && off + 6 <= fnEnd) {
    const rel32 = buf.readInt32LE(off + 2);
    const patched = Buffer.alloc(6);
    patched[0] = 0x90;
    patched[1] = 0xe9;
    patched.writeInt32LE(rel32, 2);
    return { len: 6, state: 'unpatched', target: off + 6 + rel32, patched };
  }
  if (b0 === 0x90 && b1 === 0xe9 && off + 6 <= fnEnd) {
    const rel32 = buf.readInt32LE(off + 2);
    return { len: 6, state: 'patched', target: off + 6 + rel32, patched: Buffer.from(buf.subarray(off, off + 6)) };
  }
  if (b0 === 0xe9 && off + 6 <= fnEnd && buf[off + 5] === 0x90) {
    const rel32 = buf.readInt32LE(off + 1);
    return { len: 6, state: 'patched', target: off + 5 + rel32, patched: Buffer.from(buf.subarray(off, off + 6)) };
  }
  if (b0 === 0x75) {
    const rel8 = buf.readInt8(off + 1);
    const patched = Buffer.from([0xeb, buf[off + 1]]);
    return { len: 2, state: 'unpatched', target: off + 2 + rel8, patched };
  }
  if (b0 === 0xeb) {
    const rel8 = buf.readInt8(off + 1);
    return { len: 2, state: 'patched', target: off + 2 + rel8, patched: Buffer.from(buf.subarray(off, off + 2)) };
  }
  return null;
}

/**
 * Instruction-boundary x86-64 early `return nil` detector for Go ABIInternal epilogues.
 * Decodes ModRM/SIB/displacement/immediate lengths properly so frame sizes containing
 * `0xe8` or `0xc3` bytes (e.g. `add rsp, 0xe8`) are never mistaken for `call` or `ret`.
 * Kept self-contained so `isX64EarlyReturnNil.toString()` works inside embedded Remote SSH patchers.
 */
function isX64EarlyReturnNil(buf, pos, fnEnd) {
  if (!Number.isInteger(pos) || pos < 0 || pos >= fnEnd) return false;

  function modrmLen(off, end) {
    if (off >= end) return -1;
    const modrm = buf[off];
    const mod = (modrm >> 6) & 3;
    const rm = modrm & 7;
    if (mod === 3) return 1;
    let len = 1;
    let base = rm;
    if (rm === 4) {
      if (off + 1 >= end) return -1;
      base = buf[off + 1] & 7;
      len += 1;
    }
    if (mod === 0) {
      if (base === 5) len += 4;
    } else if (mod === 1) {
      len += 1;
    } else if (mod === 2) {
      len += 4;
    }
    return off + len <= end ? len : -1;
  }

  let cur = pos;
  let hasZeroEax = false;
  let steps = 0;
  let jumps = 0;

  while (cur >= 0 && cur < fnEnd && steps < 16) {
    steps++;
    let p = cur;
    if (buf[p] === 0x66 && p + 1 < fnEnd) p++;
    let rex = 0;
    if (buf[p] >= 0x40 && buf[p] <= 0x4f) {
      rex = buf[p];
      p++;
      if (p >= fnEnd) return false;
    }
    const op = buf[p];

    // ret
    if (op === 0xc3 && rex === 0) {
      return hasZeroEax;
    }
    // nop / leave / pop r64
    if (op === 0x90 || op === 0xc9 || (op >= 0x58 && op <= 0x5f)) {
      cur = p + 1;
      continue;
    }
    // multi-byte nop: 0f 1f /0
    if (op === 0x0f && p + 1 < fnEnd && buf[p + 1] === 0x1f) {
      const ml = modrmLen(p + 2, fnEnd);
      if (ml < 0) return false;
      cur = p + 2 + ml;
      continue;
    }
    // call rel32 -> definitely not a nil-return epilogue
    if (op === 0xe8) {
      return false;
    }
    // short jmp rel8
    if (op === 0xeb && rex === 0 && p + 2 <= fnEnd && jumps < 2) {
      const target = p + 2 + buf.readInt8(p + 1);
      if (target < 0 || target >= fnEnd) return false;
      jumps++;
      cur = target;
      continue;
    }
    // near jmp rel32
    if (op === 0xe9 && rex === 0 && p + 5 <= fnEnd && jumps < 2) {
      const target = p + 5 + buf.readInt32LE(p + 1);
      if (target < 0 || target >= fnEnd) return false;
      jumps++;
      cur = target;
      continue;
    }
    // xor r/m32..64, r32..64 (0x31) or xor r32..64, r/m32..64 (0x33)
    if ((op === 0x31 || op === 0x33) && p + 1 < fnEnd) {
      const m = buf[p + 1];
      const ml = modrmLen(p + 1, fnEnd);
      if (ml < 0) return false;
      if (((m >> 6) & 3) === 3) {
        const reg = ((m >> 3) & 7) | ((rex & 4) ? 8 : 0);
        const rm = (m & 7) | ((rex & 1) ? 8 : 0);
        if (reg === 0 && rm === 0) hasZeroEax = true;
      }
      cur = p + 1 + ml;
      continue;
    }
    // mov reg32/64, imm32 (0xb8..0xbf)
    if (op >= 0xb8 && op <= 0xbf) {
      const immLen = (rex & 8) ? 8 : 4;
      if (p + 1 + immLen > fnEnd) return false;
      const reg = (op - 0xb8) | ((rex & 1) ? 8 : 0);
      if (reg === 0) {
        let allZero = true;
        for (let k = 0; k < immLen; k++) {
          if (buf[p + 1 + k] !== 0) {
            allZero = false;
            break;
          }
        }
        hasZeroEax = allZero;
      }
      cur = p + 1 + immLen;
      continue;
    }
    // mov r/m64, imm32 (0xc7 /0)
    if (op === 0xc7 && p + 1 < fnEnd && (((buf[p + 1] >> 3) & 7) === 0)) {
      const m = buf[p + 1];
      const ml = modrmLen(p + 1, fnEnd);
      if (ml < 0 || p + 1 + ml + 4 > fnEnd) return false;
      if (((m >> 6) & 3) === 3 && ((m & 7) | ((rex & 1) ? 8 : 0)) === 0) {
        hasZeroEax = buf.readUInt32LE(p + 1 + ml) === 0;
      }
      cur = p + 1 + ml + 4;
      continue;
    }
    // ALU imm8 (0x83: e.g. add rsp, imm8)
    if (op === 0x83) {
      const ml = modrmLen(p + 1, fnEnd);
      if (ml < 0 || p + 1 + ml + 1 > fnEnd) return false;
      cur = p + 1 + ml + 1;
      continue;
    }
    // ALU imm32 (0x81: e.g. add rsp, 0xe8 -> 48 81 c4 e8 00 00 00)
    if (op === 0x81) {
      const ml = modrmLen(p + 1, fnEnd);
      if (ml < 0 || p + 1 + ml + 4 > fnEnd) return false;
      cur = p + 1 + ml + 4;
      continue;
    }
    // mov / lea epilogue restores (0x89, 0x8b, 0x8d)
    if (op === 0x89 || op === 0x8b || op === 0x8d) {
      const ml = modrmLen(p + 1, fnEnd);
      if (ml < 0) return false;
      cur = p + 1 + ml;
      continue;
    }

    return false;
  }

  return false;
}

/**
 * Shared adaptive x86-64 instruction-pattern analyzer for checkFreeTierEligibility / ValidateAndOnboardAccount.
 * Works identically across Linux ELF64 x86-64, macOS Mach-O x86-64, and Windows PE32+ x86-64 Go ABIInternal binaries.
 */
function analyzeX64RegionInRange(buf, fnStart, fnEnd, fnName) {
  const freeHit = buf.indexOf(FREE_TIE_BYTES, fnStart);
  const hasFreeTieConst = freeHit >= fnStart && freeHit < fnEnd;
  const candidates = [];
  const seenJOff = new Set();

  for (let p = fnStart; p < fnEnd - 24; p++) {
    let cmpLen = 0;
    if (
      (buf[p] === 0x48 || buf[p] === 0x49) &&
      buf[p + 1] === 0x83 &&
      (buf[p + 2] & 0xf8) === 0xf8 &&
      buf[p + 3] === 0x09
    ) {
      cmpLen = 4;
    } else if (
      buf[p] === 0x83 &&
      (buf[p + 1] & 0xf8) === 0xf8 &&
      buf[p + 2] === 0x09 &&
      !(p > fnStart && (buf[p - 1] === 0x48 || buf[p - 1] === 0x49))
    ) {
      cmpLen = 3;
    } else {
      continue;
    }

    const jOff = p + cmpLen;
    if (seenJOff.has(jOff)) continue;
    const br = decodeX64JneOrJmp(buf, jOff, fnEnd);
    if (!br) continue;

    const afterBr = jOff + br.len;
    const freeIdx = buf.indexOf(FREE_TIE_BYTES, afterBr);
    if (freeIdx < 0 || freeIdx > afterBr + 16) continue;

    function x64ModrmLen(off, end) {
      if (off >= end) return -1;
      const modrm = buf[off];
      const mod = (modrm >> 6) & 3;
      const rm = modrm & 7;
      if (mod === 3) return 1;
      let len = 1;
      let base = rm;
      if (rm === 4) {
        if (off + 1 >= end) return -1;
        base = buf[off + 1] & 7;
        len += 1;
      }
      if (mod === 0) {
        if (base === 5) len += 4;
      } else if (mod === 1) {
        len += 1;
      } else if (mod === 2) {
        len += 4;
      }
      return off + len <= end ? len : -1;
    }

    function skipX64Nops(off, limit) {
      let cur = off;
      while (cur < limit) {
        if (buf[cur] === 0x90) {
          cur += 1;
          continue;
        }
        if (buf[cur] === 0x66 && cur + 1 < limit && buf[cur + 1] === 0x90) {
          cur += 2;
          continue;
        }
        let pNop = cur;
        if (buf[pNop] === 0x66 && pNop + 1 < limit) pNop += 1;
        if (buf[pNop] === 0x0f && pNop + 1 < limit && buf[pNop + 1] === 0x1f) {
          const ml = x64ModrmLen(pNop + 2, limit);
          if (ml > 0) {
            cur = pNop + 2 + ml;
            continue;
          }
        }
        break;
      }
      return cur;
    }

    function findX64MismatchTrampolineEnd(startOff, expectedLoopTop) {
      let cur = startOff;
      const limit = Math.min(fnEnd, startOff + 0x20);
      let steps = 0;
      while (cur >= startOff && cur < limit && steps < 8) {
        steps++;
        let ptr = cur;
        if (buf[ptr] === 0x66 && ptr + 1 < limit) ptr++;
        let rex = 0;
        if (buf[ptr] >= 0x40 && buf[ptr] <= 0x4f) {
          rex = buf[ptr];
          ptr++;
          if (ptr >= limit) return -1;
        }
        const op = buf[ptr];
        if (op === 0x90) {
          cur = ptr + 1;
          continue;
        }
        if (op === 0x0f && ptr + 1 < limit && buf[ptr + 1] === 0x1f) {
          const ml = x64ModrmLen(ptr + 2, limit);
          if (ml < 0) return -1;
          cur = ptr + 2 + ml;
          continue;
        }
        if (op === 0xeb && rex === 0 && ptr + 2 <= fnEnd) {
          const dst = ptr + 2 + buf.readInt8(ptr + 1);
          return dst === expectedLoopTop ? ptr + 2 : -1;
        }
        if (op === 0xe9 && rex === 0 && ptr + 5 <= fnEnd) {
          const dst = ptr + 5 + buf.readInt32LE(ptr + 1);
          return dst === expectedLoopTop ? ptr + 5 : -1;
        }
        if (op === 0x89 || op === 0x8b || op === 0x8d || op === 0x31 || op === 0x33) {
          const ml = x64ModrmLen(ptr + 1, limit);
          if (ml < 0) return -1;
          cur = ptr + 1 + ml;
          continue;
        }
        if (op >= 0xb8 && op <= 0xbf) {
          const immLen = (rex & 8) ? 8 : 4;
          if (ptr + 1 + immLen > limit) return -1;
          cur = ptr + 1 + immLen;
          continue;
        }
        if (op === 0xc7 && ptr + 1 < limit && (((buf[ptr + 1] >> 3) & 7) === 0)) {
          const ml = x64ModrmLen(ptr + 1, limit);
          if (ml < 0 || ptr + 1 + ml + 4 > limit) return -1;
          cur = ptr + 1 + ml + 4;
          continue;
        }
        return -1;
      }
      return -1;
    }

    let tailEnd = null;
    let loopTop = null;
    let tailIsJe = false;
    let tailCmpPos = -1;
    const tailScanEnd = Math.min(fnEnd - 6, freeIdx + 0x30);
    for (let q = freeIdx + 8; q < tailScanEnd; q++) {
      let nextQ = -1;
      if (buf[q] === 0x80 && (buf[q + 1] & 0xf8) === 0x78 && buf[q + 2] === 0x08 && buf[q + 3] === 0x72) {
        nextQ = q + 4;
      } else if (buf[q] === 0x80 && buf[q + 1] === 0x7c && buf[q + 3] === 0x08 && buf[q + 4] === 0x72) {
        nextQ = q + 5;
      }
      if (nextQ < 0 || nextQ + 2 > fnEnd) continue;
      const brQ = skipX64Nops(nextQ, Math.min(fnEnd, nextQ + 16));
      if (brQ + 2 > fnEnd) continue;
      let tTarget = null;
      let tEnd = null;
      let isJe = false;
      if (buf[brQ] === 0x0f && buf[brQ + 1] === 0x85 && brQ + 6 <= fnEnd) {
        tTarget = brQ + 6 + buf.readInt32LE(brQ + 2);
        tEnd = brQ + 6;
      } else if (buf[brQ] === 0x75) {
        tTarget = brQ + 2 + buf.readInt8(brQ + 1);
        tEnd = brQ + 2;
      } else if (buf[brQ] === 0x0f && buf[brQ + 1] === 0x84 && brQ + 6 <= fnEnd) {
        tTarget = brQ + 6 + buf.readInt32LE(brQ + 2);
        tEnd = brQ + 6;
        isJe = true;
      } else if (buf[brQ] === 0x74) {
        tTarget = brQ + 2 + buf.readInt8(brQ + 1);
        tEnd = brQ + 2;
        isJe = true;
      }
      if (tTarget !== null && tTarget >= fnStart && tTarget < p) {
        loopTop = tTarget;
        tailEnd = tEnd;
        tailIsJe = isJe;
        tailCmpPos = q;
        break;
      }
    }
    if (tailEnd === null || loopTop === null) continue;

    let isBreakOnly = false;
    let isEarlyReturn = false;
    let isAllowedExit = false;
    let hasMatchBody = false;

    if (tailIsJe) {
      // Continue-capture layout (agy >= 1.5.28): `cmp [ptr+8], 'r'; je loopTop` jumps back on match,
      // while earlier `jne br.target` branches jump forward to a mismatch trampoline ending in `jmp loopTop`.
      if (br.target < tailEnd || br.target >= Math.min(fnEnd, tailEnd + 0x20)) continue;
      let hasInterJneToTramp = false;
      for (let m = freeIdx + 8; m < tailCmpPos; m++) {
        if (buf[m] === 0x75 && m + 2 <= tailCmpPos && m + 2 + buf.readInt8(m + 1) === br.target) {
          hasInterJneToTramp = true;
          break;
        }
        if (buf[m] === 0x0f && buf[m + 1] === 0x85 && m + 6 <= tailCmpPos && m + 6 + buf.readInt32LE(m + 2) === br.target) {
          hasInterJneToTramp = true;
          break;
        }
      }
      if (!hasInterJneToTramp) continue;
      const trampolineEnd = findX64MismatchTrampolineEnd(br.target, loopTop);
      if (trampolineEnd < 0) continue;

      const loopExits = [];
      const loopScanEnd = Math.min(p, loopTop + 0x48);
      for (let r = loopTop; r < loopScanEnd - 2; r++) {
        let dest = null;
        if (buf[r] === 0x0f && buf[r + 1] >= 0x80 && buf[r + 1] <= 0x8f && r + 6 <= fnEnd) {
          dest = r + 6 + buf.readInt32LE(r + 2);
        } else if (buf[r] >= 0x70 && buf[r] <= 0x7f) {
          dest = r + 2 + buf.readInt8(r + 1);
        }
        if (dest !== null && dest >= trampolineEnd && dest < fnEnd) {
          loopExits.push({ offset: r, dest });
        }
      }
      if (loopExits.length === 0) continue;
      if (isX64EarlyReturnNil(buf, br.target, fnEnd)) continue;
      hasMatchBody = true;
    } else {
      const loopExits = [];
      const loopScanEnd = Math.min(p, loopTop + 0x48);
      for (let r = loopTop; r < loopScanEnd - 2; r++) {
        let dest = null;
        if (buf[r] === 0x0f && buf[r + 1] >= 0x80 && buf[r + 1] <= 0x8f && r + 6 <= fnEnd) {
          dest = r + 6 + buf.readInt32LE(r + 2);
        } else if (buf[r] >= 0x70 && buf[r] <= 0x7f) {
          dest = r + 2 + buf.readInt8(r + 1);
        }
        if (dest !== null && dest >= tailEnd && dest < fnEnd) {
          loopExits.push({ offset: r, dest });
        }
      }
      if (loopExits.length === 0) continue;

      let immediateBreakTarget = null;
      if (tailEnd + 2 <= fnEnd && buf[tailEnd] === 0xeb) {
        immediateBreakTarget = tailEnd + 2 + buf.readInt8(tailEnd + 1);
      } else if (tailEnd + 5 <= fnEnd && buf[tailEnd] === 0xe9) {
        immediateBreakTarget = tailEnd + 5 + buf.readInt32LE(tailEnd + 1);
      }

      isBreakOnly =
        immediateBreakTarget !== null && loopExits.some((e) => e.dest === immediateBreakTarget);
      isEarlyReturn =
        !isBreakOnly &&
        isX64EarlyReturnNil(buf, immediateBreakTarget !== null ? immediateBreakTarget : tailEnd, fnEnd);
      isAllowedExit = isBreakOnly || isEarlyReturn;
      hasMatchBody =
        !isAllowedExit &&
        br.target === loopTop &&
        loopExits.some((e) => e.dest > tailEnd + 0x10);
    }

    seenJOff.add(jOff);
    candidates.push({
      p,
      jOff,
      jLen: br.len,
      state: br.state,
      target: br.target,
      patched: br.patched,
      loopTop,
      tailEnd,
      hasMatchBody,
      isBreakOnly,
      isEarlyReturn,
      isAllowedExit,
      tailIsJe,
    });
  }

  const ineligible = candidates.filter((c) => c.hasMatchBody);
  const allowed = candidates.filter((c) => c.isAllowedExit && !c.hasMatchBody);
  const candidateSummary = candidates.map((c) => ({
    relOff: '+0x' + (c.p - fnStart).toString(16),
    state: c.state,
    hasMatchBody: c.hasMatchBody,
    isAllowedExit: c.isAllowedExit,
    tailIsJe: Boolean(c.tailIsJe),
  }));

  if (ineligible.length === 0) {
    return {
      ok: false,
      status: 'pattern_missing',
      code: 'PATTERN_NOT_FOUND',
      fnName,
      fnStart,
      fnEnd,
      fnSize: fnEnd - fnStart,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      candidatesCount: candidates.length,
      candidateSummary,
      error: tr('未找到 x86-64 free-tier 地区限制分支', 'x86-64 free-tier region restriction branch not found'),
    };
  }
  if (ineligible.length > 1) {
    return {
      ok: false,
      status: 'ambiguous',
      code: 'AMBIGUOUS_MATCH',
      fnName,
      fnStart,
      fnEnd,
      fnSize: fnEnd - fnStart,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      candidatesCount: candidates.length,
      candidateSummary,
      error: tr(
        `在 ${fnName || 'ValidateAndOnboardAccount'} 中命中 ${ineligible.length} 处 x86-64 候选分支`,
        `Matched ${ineligible.length} x86-64 candidate branches in ${fnName || 'ValidateAndOnboardAccount'}`
      ),
    };
  }
  if (allowed.some((c) => c.state !== 'unpatched')) {
    return {
      ok: false,
      status: 'corrupted_allowed_tiers',
      code: 'ALLOWED_TIERS_MODIFIED',
      fnName,
      fnStart,
      fnEnd,
      fnSize: fnEnd - fnStart,
      hasFreeTieConst,
      allowedTiersCount: allowed.length,
      candidatesCount: candidates.length,
      candidateSummary,
      error: tr('检测到 allowedTiers 循环被意外修改', 'Detected unexpected modification in allowedTiers loop'),
    };
  }

  const hit = ineligible[0];
  return {
    ok: true,
    arch: 'x86-64',
    status: hit.state,
    fnName,
    fnStart,
    fnEnd,
    cmpOffset: hit.p,
    branchOffset: hit.jOff,
    branchLength: hit.jLen,
    relOffsetInFn: hit.p - fnStart,
    targetOffset: hit.target,
    currentBytes: Buffer.from(buf.subarray(hit.jOff, hit.jOff + hit.jLen)),
    patchedBytes: hit.patched,
    allowedTiersCount: allowed.length,
    hasFreeTieConst,
  };
}

module.exports = {
  REGION_FUNC_CANDIDATES,
  FREE_TIE_BYTES,
  sha256Buffer,
  signExtend,
  readCString,
  decodeArm64BneTarget,
  decodeArm64CondBranchTarget,
  decodeArm64UncondBranchTarget,
  isArm64EarlyReturnNil,
  decodeX64JneOrJmp,
  isX64EarlyReturnNil,
  selectRegionUnlockCandidate,
  scanGopclntabBySuffix,
  analyzeArm64RegionInRange,
  analyzeX64RegionInRange,
};
