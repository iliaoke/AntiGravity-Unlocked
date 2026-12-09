'use strict';
/**
 * Standalone Linux ELF64 (x86-64 & arm64, PIE & non-PIE) Region Unlock Engine
 * plus pure region-only Remote SSH bootstrapScript decorator (zero account-swap / RPC coupling).
 */

const fs = require('fs');
const path = require('path');
const { assertNotOfficialAntigravityApp } = require('./guards');
const {
  REGION_FUNC_CANDIDATES,
  sha256Buffer,
  readCString,
  scanGopclntabBySuffix,
  decodeX64JneOrJmp,
  isX64EarlyReturnNil,
  analyzeArm64RegionInRange,
  analyzeX64RegionInRange,
  selectRegionUnlockCandidate,
} = require('./binary-utils');

const TARGET_REGION_FUNCS = REGION_FUNC_CANDIDATES;

const LINUX_LS_BINARY_CANDIDATES = [
  ['resources', 'bin', 'language_server'],
  ['resources', 'bin', 'language_server_linux_x64'],
  ['resources', 'bin', 'language_server_linux_arm64'],
  ['resources', 'bin', 'language_server_linux'],
  ['resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server'],
  ['resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_linux_x64'],
  ['resources', 'app', 'extensions', 'antigravity', 'bin', 'language_server_linux_arm64'],
];

function resolveLinuxDesktopLanguageServerPath(inputPath) {
  if (!inputPath || typeof inputPath !== 'string') return '';
  const resolved = path.resolve(inputPath);
  if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
    for (const relParts of LINUX_LS_BINARY_CANDIDATES) {
      const cand = path.join(resolved, ...relParts);
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        return cand;
      }
    }
    return path.join(resolved, 'resources', 'bin', 'language_server');
  }
  return resolved;
}

// ============================================================================
// 1. Pure Node.js Linux ELF64 (x86-64 & arm64) Adaptive Region Analyzer & Patcher
// ============================================================================

function parseElf64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    throw new Error('目标文件过小，非有效 ELF64 可执行文件');
  }
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    throw new Error('非 ELF 二进制文件');
  }
  if (buf[4] !== 2 || buf[5] !== 1) {
    throw new Error(`仅支持 64-bit 小端 ELF (class=${buf[4]}, data=${buf[5]})`);
  }
  const eMachine = buf.readUInt16LE(18);
  const arch = eMachine === 62 ? 'x86-64' : eMachine === 183 ? 'arm64' : null;
  if (!arch) {
    throw new Error(`不支持的 ELF 架构 e_machine=${eMachine}`);
  }
  const eShoff = Number(buf.readBigUInt64LE(40));
  const eShentsize = buf.readUInt16LE(58);
  const eShnum = buf.readUInt16LE(60);
  const eShstrndx = buf.readUInt16LE(62);
  if (!eShoff || eShentsize < 64 || eShnum === 0 || eShstrndx >= eShnum) {
    throw new Error('ELF 缺少有效的 Section Header 表');
  }
  const shstrEntryOff = eShoff + eShstrndx * eShentsize;
  if (shstrEntryOff + 64 > buf.length) {
    throw new Error('ELF shstrtab 表项越界');
  }
  const shstrOff = Number(buf.readBigUInt64LE(shstrEntryOff + 24));
  const sections = [];
  const byName = Object.create(null);

  for (let i = 0; i < eShnum; i++) {
    const off = eShoff + i * eShentsize;
    if (off + 64 > buf.length) break;
    const shName = buf.readUInt32LE(off);
    const shType = buf.readUInt32LE(off + 4);
    const shAddr = Number(buf.readBigUInt64LE(off + 16));
    const shOffset = Number(buf.readBigUInt64LE(off + 24));
    const shSize = Number(buf.readBigUInt64LE(off + 32));
    const name = readCString(buf, shstrOff + shName, 256);
    const sec = { name, type: shType, addr: shAddr, offset: shOffset, size: shSize };
    sections.push(sec);
    if (name && !byName[name]) byName[name] = sec;
  }

  const textSec = byName['.text'];
  if (!textSec || textSec.size <= 0) {
    throw new Error('ELF 中未找到 .text 段');
  }

  return {
    format: 'ELF64',
    arch,
    textVA: textSec.addr,
    textOff: textSec.offset,
    textSize: textSec.size,
    relaDyn: byName['.rela.dyn'] || null,
    sections,
    byName,
  };
}

function fileOffToVA(elf, fileOff) {
  for (const sec of elf.sections) {
    if (sec.size > 0 && sec.addr > 0 && fileOff >= sec.offset && fileOff < sec.offset + sec.size) {
      return sec.addr + (fileOff - sec.offset);
    }
  }
  return fileOff;
}

function resolveElfGoTextBase(buf, elf, pclnOff, textStartFromHeader) {
  const { textVA, textOff, textSize } = elf;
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

  // PIE Go ELF binaries leave pcHeader.textStart == 0 and store runtime.text via .rela.dyn in firstmoduledata
  if (elf.relaDyn && elf.relaDyn.size >= 24) {
    const pclnVA = fileOffToVA(elf, pclnOff);
    const needle = Buffer.alloc(8);
    needle.writeBigUInt64LE(BigInt(pclnVA), 0);
    const rOff = elf.relaDyn.offset;
    const rEnd = Math.min(buf.length, rOff + elf.relaDyn.size);

    let pos = rOff;
    while (pos < rEnd) {
      const hit = buf.indexOf(needle, pos);
      if (hit < 0 || hit >= rEnd) break;
      pos = hit + 8;
      if ((hit - rOff) % 24 !== 16) continue;
      const moddataVA = Number(buf.readBigUInt64LE(hit - 16));
      const candidates = new Map();
      const scanRange = (start, end) => {
        for (let p = start; p + 24 <= end; p += 24) {
          const ro = Number(buf.readBigUInt64LE(p));
          if (ro >= moddataVA && ro < moddataVA + 0x160) {
            const ra = Number(buf.readBigInt64LE(p + 16));
            if (ra >= textVA && ra < textVA + textSize) {
              candidates.set(ra, (candidates.get(ra) || 0) + 1);
            }
          }
        }
      };
      const winStart = Math.max(rOff, hit - 16 - 24 * 64);
      const winEnd = Math.min(rEnd, hit - 16 + 24 * 128);
      scanRange(winStart, winEnd);
      if (candidates.size === 0) {
        scanRange(rOff, rEnd);
      }
      if (candidates.size > 0) {
        let bestVA = null;
        let bestCount = -1;
        for (const [va, cnt] of candidates.entries()) {
          if (cnt > bestCount || (cnt === bestCount && va < bestVA)) {
            bestVA = va;
            bestCount = cnt;
          }
        }
        return {
          goTextVA: bestVA,
          goTextOff: textOff + (bestVA - textVA),
          source: 'rela_firstmoduledata',
        };
      }
    }
  }

  return {
    goTextVA: textVA,
    goTextOff: textOff,
    source: 'text_section_start',
  };
}

function findElfGoFunctions(buf, elf, targetSuffixes, options = {}) {
  const minLC = elf.arch === 'arm64' ? 0x04 : 0x01;
  return scanGopclntabBySuffix(buf, targetSuffixes, {
    minLC,
    maxNfunc: options.maxNfunc ?? 5000000,
    resolveBase: (pclnOff, textStart) => resolveElfGoTextBase(buf, elf, pclnOff, textStart),
  });
}

function analyzeElfRegionUnlock(filePathOrBuf) {
  let buf;
  let targetPath = null;
  if (Buffer.isBuffer(filePathOrBuf)) {
    buf = filePathOrBuf;
  } else {
    targetPath = resolveLinuxDesktopLanguageServerPath(String(filePathOrBuf || ''));
    if (!targetPath || !fs.existsSync(targetPath)) {
      return {
        ok: false,
        status: 'missing_file',
        code: 'FILE_NOT_FOUND',
        targetPath,
        error: `找不到目标 ELF 文件: ${filePathOrBuf}`,
      };
    }
    buf = fs.readFileSync(targetPath);
  }
  const sha256 = sha256Buffer(buf);
  let elf;
  try {
    elf = parseElf64(buf);
  } catch (e) {
    return { ok: false, status: 'unsupported', code: 'INVALID_ELF', targetPath, sha256, error: e.message };
  }
  const goInfo = findElfGoFunctions(buf, elf, TARGET_REGION_FUNCS);
  if (!goInfo.foundPcln) {
    return {
      ok: false,
      status: 'pclntab_missing',
      code: 'PCLNTAB_NOT_FOUND',
      targetPath,
      sha256,
      error: '找不到 Go .gopclntab 符号表',
    };
  }
  const candidateFns = TARGET_REGION_FUNCS
    .filter((suffix) => Boolean(goInfo.funcs[suffix]))
    .map((suffix) => ({ suffix, fn: goInfo.funcs[suffix] }));
  if (candidateFns.length === 0) {
    return {
      ok: false,
      status: 'symbol_missing',
      code: 'SYMBOL_NOT_FOUND',
      targetPath,
      sha256,
      error: `找不到 ${TARGET_REGION_FUNCS.join(' / ')}`,
    };
  }
  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(elf.textOff, fn.fnStart);
    const fnEnd = Math.min(buf.length, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return {
        suffix,
        result: { ok: false, status: 'pattern_missing', code: 'FUNCTION_TOO_SMALL', fnName: fn.name, error: '函数体过短' },
      };
    }
    const res =
      elf.arch === 'arm64'
        ? analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name)
        : analyzeX64RegionInRange(buf, fnStart, fnEnd, fn.name);
    return { suffix, result: res };
  });
  const res = selectRegionUnlockCandidate(candidateResults);
  return { ...res, format: 'ELF64', targetPath, goTextSource: goInfo.goTextSource, sha256 };
}

function patchElfBuffer(inputBuf) {
  const buf = Buffer.from(inputBuf);
  const reg = analyzeElfRegionUnlock(buf);
  let regionResult = reg;
  let modified = false;

  if (reg.ok && reg.status === 'unpatched') {
    reg.patchedBytes.copy(buf, reg.branchOffset);
    const verified = analyzeElfRegionUnlock(buf);
    if (!verified.ok || verified.status !== 'patched' || verified.branchOffset !== reg.branchOffset) {
      return {
        ok: false,
        modified: false,
        buffer: Buffer.from(inputBuf),
        region: { ok: false, code: 'REGION_VERIFY_FAILED', error: 'ELF 地区补丁内存校验失败' },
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

function patchElfBinaryFile(filePath) {
  const target = resolveLinuxDesktopLanguageServerPath(String(filePath || ''));
  assertNotOfficialAntigravityApp(target, 'patch ELF binary');
  if (!target || !fs.existsSync(target)) {
    return { ok: false, error: `找不到目标 ELF 文件: ${filePath}` };
  }
  const stat = fs.statSync(target);
  const input = fs.readFileSync(target);
  const res = patchElfBuffer(input);
  if (res.modified) {
    const tmpPath = `${target}.region_tmp.${process.pid}`;
    fs.writeFileSync(tmpPath, res.buffer);
    fs.chmodSync(tmpPath, (stat.mode & 0o777) || 0o755);
    fs.renameSync(tmpPath, target);
  }
  if (!res.ok) {
    return {
      ...res.region,
      ok: false,
      modified: false,
      targetPath: target,
    };
  }
  return {
    ...res.region,
    ok: true,
    format: 'ELF64',
    modified: res.modified,
    alreadyPatched: !res.modified,
    targetPath: target,
    afterSha256: sha256Buffer(res.buffer),
    region: res.region,
  };
}

// ============================================================================
// 2. Standalone Embedded Python3 Remote SSH ELF64 Patcher & Bootstrap Decorator
//    (Pure region unlock only; zero account-swap or session-proxy coupling)
// ============================================================================

function getRemotePythonPatcherSource() {
  return `import json, os, struct, sys

FREE_TIE = bytes.fromhex("667265652d746965")

def sxt(v, bits):
    m = 1 << (bits - 1)
    return (v & (m - 1)) - (v & m)

def cstr(b, off, lim=2048):
    if off < 0 or off >= len(b):
        return ""
    e = b.find(b"\\x00", off, min(len(b), off + lim))
    if e < 0:
        e = min(len(b), off + lim)
    return b[off:e].decode("utf-8", "replace")

def parse_elf64(b):
    if len(b) < 64 or b[:4] != b"\\x7fELF" or b[4] != 2 or b[5] != 1:
        raise RuntimeError("not ELF64 LE")
    em = struct.unpack_from("<H", b, 18)[0]
    arch = "x86-64" if em == 62 else ("arm64" if em == 183 else None)
    if not arch:
        raise RuntimeError(f"unsupported arch {em}")
    shoff = struct.unpack_from("<Q", b, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", b, 58)
    shstr_off = struct.unpack_from("<Q", b, shoff + shstrndx * shentsize + 24)[0]
    secs = []
    by_name = {}
    for idx in range(shnum):
        o = shoff + idx * shentsize
        if o + 64 > len(b):
            break
        sn, st, sf, sa, so, ss = struct.unpack_from("<IIQQQQ", b, o)
        nm = cstr(b, shstr_off + sn, 256)
        sec = (nm, sa, so, ss)
        secs.append(sec)
        if nm and nm not in by_name:
            by_name[nm] = sec
    if ".text" not in by_name:
        raise RuntimeError("missing .text")
    return arch, by_name[".text"], by_name.get(".rela.dyn"), secs

def find_go_funcs(b, arch, text_sec, rela_sec, secs, targets):
    _, tva, toff, tsz = text_sec
    minlc = 4 if arch == "arm64" else 1
    for mg in (bytes([0xf1, 0xff, 0xff, 0xff, 0, 0, minlc, 8]), bytes([0xf0, 0xff, 0xff, 0xff, 0, 0, minlc, 8])):
        pos = 0
        while True:
            i = b.find(mg, pos)
            if i < 0:
                break
            pos = i + 4
            if i + 72 > len(b):
                continue
            nfunc = struct.unpack_from("<Q", b, i + 8)[0]
            tstart = struct.unpack_from("<Q", b, i + 24)[0]
            fn_off = struct.unpack_from("<Q", b, i + 32)[0]
            pcln_off = struct.unpack_from("<Q", b, i + 64)[0]
            if not (1 <= nfunc < 5000000):
                continue
            ft = i + pcln_off
            fnm = i + fn_off
            if pcln_off <= 0 or fn_off <= 0 or ft + (nfunc + 1) * 8 > len(b) or fnm >= len(b):
                continue
            go_tva = tva
            if tva <= tstart < tva + tsz:
                go_tva = tstart
            elif rela_sec and rela_sec[3] >= 24:
                pcln_va = i
                for _, sa, so, ss in secs:
                    if ss > 0 and sa > 0 and so <= i < so + ss:
                        pcln_va = sa + (i - so)
                        break
                _, _, roff, rsz = rela_sec
                rend = min(len(b), roff + rsz)
                ndl = struct.pack("<Q", pcln_va)
                p = roff
                found_va = None
                while p < rend:
                    hit = b.find(ndl, p, rend)
                    if hit < 0:
                        break
                    p = hit + 8
                    if (hit - roff) % 24 != 16:
                        continue
                    mva = struct.unpack_from("<Q", b, hit - 16)[0]
                    cands = {}
                    def scan_r(s, e):
                        for q in range(s, e - 23, 24):
                            ro, _, ra = struct.unpack_from("<QQq", b, q)
                            if mva <= ro < mva + 0x160 and tva <= ra < tva + tsz:
                                cands[ra] = cands.get(ra, 0) + 1
                    scan_r(max(roff, hit - 16 - 24 * 64), min(rend, hit - 16 + 24 * 128))
                    if not cands:
                        scan_r(roff, rend)
                    if cands:
                        found_va = sorted(cands.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
                        break
                if found_va is not None:
                    go_tva = found_va
            go_toff = toff + (go_tva - tva)
            found = {}
            for k in range(nfunc):
                eo, fo = struct.unpack_from("<II", b, ft + k * 8)
                frec = ft + fo
                if frec + 8 > len(b):
                    continue
                no = struct.unpack_from("<i", b, frec + 4)[0]
                if no < 0 or fnm + no >= len(b):
                    continue
                nm = cstr(b, fnm + no)
                for suf in targets:
                    if suf not in found and (nm == suf or nm.endswith("/" + suf) or nm.endswith("." + suf)):
                        neo = struct.unpack_from("<I", b, ft + (k + 1) * 8)[0]
                        found[suf] = (nm, eo, neo, go_toff + eo, go_toff + neo, go_tva + eo)
            return found
    return None

def is_x64_early_ret_nil(b, pos, fn_e):
    if pos is None or pos < 0 or pos >= fn_e:
        return False
    lim = min(fn_e, pos + 0x18)
    has_zero = False
    for i in range(pos, lim):
        if b[i] == 0xe8:
            return False
        if (i + 1 < lim and b[i] in (0x31, 0x33) and b[i+1] == 0xc0) or (
            i + 4 < lim and b[i] == 0xb8 and b[i+1] == 0 and b[i+2] == 0 and b[i+3] == 0 and b[i+4] == 0
        ):
            has_zero = True
        if b[i] == 0xc3:
            return has_zero
    return False

def analyze_region_x64(b, fn_s, fn_e):
    cands = []
    seen = set()
    for p in range(fn_s, fn_e - 24):
        if (b[p] in (0x48, 0x49)) and b[p+1] == 0x83 and (b[p+2] & 0xf8) == 0xf8 and b[p+3] == 0x09:
            clen = 4
        elif b[p] == 0x83 and (b[p+1] & 0xf8) == 0xf8 and b[p+2] == 0x09 and not (p > fn_s and b[p-1] in (0x48, 0x49)):
            clen = 3
        else:
            continue
        jo = p + clen
        if jo in seen or jo + 2 > fn_e:
            continue
        b0, b1 = b[jo], b[jo+1]
        if b0 == 0x0f and b1 == 0x85 and jo + 6 <= fn_e:
            r32 = struct.unpack_from("<i", b, jo + 2)[0]
            jlen, st, tgt, pbytes = 6, "unpatched", jo + 6 + r32, b"\\x90\\xe9" + b[jo+2:jo+6]
        elif b0 == 0x90 and b1 == 0xe9 and jo + 6 <= fn_e:
            r32 = struct.unpack_from("<i", b, jo + 2)[0]
            jlen, st, tgt, pbytes = 6, "patched", jo + 6 + r32, bytes(b[jo:jo+6])
        elif b0 == 0xe9 and jo + 6 <= fn_e and b[jo+5] == 0x90:
            r32 = struct.unpack_from("<i", b, jo + 1)[0]
            jlen, st, tgt, pbytes = 6, "patched", jo + 5 + r32, bytes(b[jo:jo+6])
        elif b0 == 0x75:
            r8 = struct.unpack_from("<b", b, jo + 1)[0]
            jlen, st, tgt, pbytes = 2, "unpatched", jo + 2 + r8, bytes([0xeb, b[jo+1]])
        elif b0 == 0xeb:
            r8 = struct.unpack_from("<b", b, jo + 1)[0]
            jlen, st, tgt, pbytes = 2, "patched", jo + 2 + r8, bytes(b[jo:jo+2])
        else:
            continue
        fi = b.find(FREE_TIE, jo + jlen, min(fn_e, jo + jlen + 24))
        if fi < 0:
            continue
        tail_end, ltop = None, None
        for q in range(fi + 8, min(fn_e - 6, fi + 0x30)):
            nq = -1
            if b[q] == 0x80 and (b[q+1] & 0xf8) == 0x78 and b[q+2] == 0x08 and b[q+3] == 0x72:
                nq = q + 4
            elif b[q] == 0x80 and b[q+1] == 0x7c and b[q+3] == 0x08 and b[q+4] == 0x72:
                nq = q + 5
            if nq < 0 or nq + 2 > fn_e:
                continue
            tt, te = None, None
            if b[nq] == 0x0f and b[nq+1] == 0x85 and nq + 6 <= fn_e:
                tt = nq + 6 + struct.unpack_from("<i", b, nq + 2)[0]
                te = nq + 6
            elif b[nq] == 0x75:
                tt = nq + 2 + struct.unpack_from("<b", b, nq + 1)[0]
                te = nq + 2
            if tt is not None and fn_s <= tt < p:
                ltop, tail_end = tt, te
                break
        if tail_end is None:
            continue
        exits = []
        for r in range(ltop, min(p, ltop + 0x48) - 2):
            d = None
            if b[r] == 0x0f and 0x80 <= b[r+1] <= 0x8f and r + 6 <= fn_e:
                d = r + 6 + struct.unpack_from("<i", b, r + 2)[0]
            elif 0x70 <= b[r] <= 0x7f:
                d = r + 2 + struct.unpack_from("<b", b, r + 1)[0]
            if d is not None and tail_end <= d < fn_e:
                exits.append(d)
        if not exits:
            continue
        imm_brk = None
        if tail_end + 2 <= fn_e and b[tail_end] == 0xeb:
            imm_brk = tail_end + 2 + struct.unpack_from("<b", b, tail_end + 1)[0]
        elif tail_end + 5 <= fn_e and b[tail_end] == 0xe9:
            imm_brk = tail_end + 5 + struct.unpack_from("<i", b, tail_end + 1)[0]
        is_brk = imm_brk is not None and imm_brk in exits
        is_ret = (not is_brk) and is_x64_early_ret_nil(b, imm_brk if imm_brk is not None else tail_end, fn_e)
        is_alw = is_brk or is_ret
        has_body = (not is_alw) and tgt == ltop and any(d > tail_end + 0x10 for d in exits)
        seen.add(jo)
        cands.append((jo, st, pbytes, has_body, is_alw))
    inel = [c for c in cands if c[3]]
    alw = [c for c in cands if c[4] and not c[3]]
    if len(inel) != 1 or any(c[1] != "unpatched" for c in alw):
        return None
    return inel[0][0], inel[0][1], inel[0][2]

def analyze_region_a64(b, fn_s, fn_e):
    def dec_bne(w, o):
        return o + sxt((w >> 5) & 0x7ffff, 19) * 4 if (w & 0xff00001f) == 0x54000001 else None
    def dec_cb(w, o):
        return o + sxt((w >> 5) & 0x7ffff, 19) * 4 if (w & 0xff000010) == 0x54000000 else None
    def dec_b(w, o):
        return o + sxt(w & 0x03ffffff, 26) * 4 if (w & 0xfc000000) == 0x14000000 else None
    def is_early_ret_nil(start_off):
        if start_off < 0 or start_off + 4 > fn_e:
            return False
        pos = start_off
        jt = dec_b(struct.unpack_from("<I", b, pos)[0], pos)
        if jt is not None and 0 <= jt and jt + 4 <= fn_e:
            pos = jt
        lim = min(fn_e, pos + 0x20)
        has_zero = False
        for off in range(pos, lim - 3, 4):
            w = struct.unpack_from("<I", b, off)[0]
            if (w & 0xfc000000) == 0x94000000 or (w & 0xfffffc1f) == 0xd63f0000:
                return False
            if w in (0xaa1f03e0, 0x2a1f03e0, 0xd2800000, 0x52800000):
                has_zero = True
            if w == 0xd65f03c0:
                return has_zero
        return False
    cands = []
    for p in range(fn_s, fn_e - 20, 4):
        w0, w1 = struct.unpack_from("<II", b, p)
        if (w0 & 0x7ffffc1f) != 0x7100241f:
            continue
        T = dec_bne(w1, p + 4)
        st = "unpatched" if T is not None else None
        if T is None:
            T = dec_b(w1, p + 4)
            if T is not None:
                st = "patched"
        if T is None or not (fn_s <= T < p):
            continue
        te, inter = None, 0
        for q in range(p + 8, min(fn_e - 8, p + 0x48) + 1, 4):
            wq0, wq1 = struct.unpack_from("<II", b, q)
            if (wq0 & 0x7ffffc1f) == 0x7101c81f and dec_bne(wq1, q + 4) == T:
                te = q + 8
                break
            if dec_bne(wq0, q) == T:
                inter += 1
        if te is None or inter < 1:
            continue
        exits = []
        for r in range(T, min(p, T + 0x30), 4):
            d = dec_cb(struct.unpack_from("<I", b, r)[0], r)
            if d is not None and d >= te:
                exits.append(d)
        if not exits:
            continue
        is_brk = all(d == te for d in exits)
        is_ret = (not is_brk) and is_early_ret_nil(te)
        is_alw = is_brk or is_ret
        has_body = (not is_alw) and any(d > te for d in exits)
        cands.append((p + 4, st, T, has_body, is_alw))
    inel = [c for c in cands if c[3]]
    alw = [c for c in cands if c[4] and not c[3]]
    if len(inel) != 1 or any(c[1] != "unpatched" for c in alw):
        return None
    bo, st, T = inel[0][0], inel[0][1], inel[0][2]
    off26 = (T - bo) // 4
    pbytes = struct.pack("<I", (0x14000000 | (off26 & 0x03ffffff)) & 0xffffffff)
    return bo, st, pbytes

def main():
    args = sys.argv[1:]
    analyze_only = "--analyze" in args
    pos = [a for a in args if a != "--analyze"]
    bin_path = pos[0]
    with open(bin_path, "rb") as f:
        data = bytearray(f.read())
    arch, tsec, rsec, secs = parse_elf64(data)
    targets = ["authclient.checkFreeTierEligibility", "authclient.ValidateAndOnboardAccount"]
    funcs = find_go_funcs(data, arch, tsec, rsec, secs, targets)
    if funcs is None:
        raise RuntimeError("gopclntab not found")
    present = [(t, funcs[t]) for t in targets if t in funcs]
    if not present:
        raise RuntimeError("ValidateAndOnboardAccount / checkFreeTierEligibility not found")
    hits = []
    for t, fn_reg in present:
        fn_s, fn_e = fn_reg[3], min(len(data), fn_reg[4])
        if fn_e <= fn_s + 24:
            continue
        h = analyze_region_a64(data, fn_s, fn_e) if arch == "arm64" else analyze_region_x64(data, fn_s, fn_e)
        if h:
            hits.append((t, h))
    if len(hits) != 1:
        raise RuntimeError("region free-tier branch not found" if not hits else "ambiguous free-tier branch match")
    _matched_fn, reg_hit = hits[0]
    reg_off, reg_st, reg_bytes = reg_hit
    changed = False
    if not analyze_only and reg_st == "unpatched":
        data[reg_off:reg_off+len(reg_bytes)] = reg_bytes
        changed = True
    if not analyze_only and changed:
        tmp_path = f"{bin_path}.region_tmp.{os.getpid()}"
        with open(tmp_path, "wb") as tf:
            tf.write(data)
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, bin_path)
    print(json.dumps({
        "ok": True,
        "arch": arch,
        "analyzeOnly": analyze_only,
        "region": {"status": "patched" if (not analyze_only) else reg_st, "offset": hex(reg_off)},
        "changed": changed,
    }))

if __name__ == "__main__":
    main()
`;
}

function buildRemoteBootstrapHookShell() {
  const spec = 'v2|region=1';
  const pyB64 = Buffer.from(getRemotePythonPatcherSource(), 'utf8').toString('base64');

  // POSIX sh compatible (dash/bash/ash), strict `set -u` safe, ZERO writes to stdout!
  return `
# --- Antigravity Remote SSH Auto-Unlock (Region Only) ---
ag_reg_want_spec='${spec}'
ag_reg_py_b64='${pyB64}'

ag_reg_can_patch() {
  command -v python3 >/dev/null 2>&1
}

ag_reg_stamp_matches() {
  ag_reg_stf="$1.region_stamp"
  [ -f "$ag_reg_stf" ] || return 1
  ag_reg_cur=$(cat "$ag_reg_stf" 2>/dev/null) || return 1
  [ "$ag_reg_cur" = "$ag_reg_want_spec" ]
}

ag_reg_skip_matches() {
  ag_reg_skf="$1.region_skip"
  [ -f "$ag_reg_skf" ] || return 1
  ag_reg_sk=$(cat "$ag_reg_skf" 2>/dev/null) || return 1
  ag_reg_sz=$(wc -c <"$1" 2>/dev/null | tr -d ' ') || ag_reg_sz=0
  [ "$ag_reg_sk" = "$ag_reg_want_spec|$ag_reg_sz" ]
}

ag_reg_patch_bin() {
  ag_reg_target=$1
  [ -z "\${agy_serverpath:-}" ] || return 0
  [ -f "$ag_reg_target" ] || return 0
  if ag_reg_stamp_matches "$ag_reg_target"; then
    return 0
  fi
  if ag_reg_skip_matches "$ag_reg_target"; then
    return 0
  fi
  ag_reg_log="\${agy_datadir:-/tmp}/region-unlock.log"
  mkdir -p "\${agy_datadir:-/tmp}" 2>/dev/null || true
  if ! ag_reg_can_patch; then
    printf '[region-unlock] python3 not found; skipping remote patch for %s\\n' "$ag_reg_target" >>"$ag_reg_log" 2>&1
    return 0
  fi
  ag_reg_py_file="\${agy_bindir:-/tmp}/.ag_region_patch.$$.py"
  if printf '%s' "$ag_reg_py_b64" | base64 -d >"$ag_reg_py_file" 2>>"$ag_reg_log" ||
     python3 -c 'import base64,sys; open(sys.argv[1],"wb").write(base64.b64decode(sys.argv[2]))' "$ag_reg_py_file" "$ag_reg_py_b64" 2>>"$ag_reg_log"; then
    if python3 "$ag_reg_py_file" "$ag_reg_target" >>"$ag_reg_log" 2>&1; then
      printf '%s\\n' "$ag_reg_want_spec" >"$ag_reg_target.region_stamp" 2>/dev/null || true
      rm -f "$ag_reg_target.region_skip" 2>/dev/null || true
    else
      ag_reg_sz=$(wc -c <"$ag_reg_target" 2>/dev/null | tr -d ' ') || ag_reg_sz=0
      printf '%s|%s\\n' "$ag_reg_want_spec" "$ag_reg_sz" >"$ag_reg_target.region_skip" 2>/dev/null || true
      printf '[region-unlock] patch failed (non-fatal) for %s\\n' "$ag_reg_target" >>"$ag_reg_log" 2>&1
    fi
  fi
  rm -f "$ag_reg_py_file" 2>/dev/null || true
  return 0
}

ag_reg_maybe_replace_unpatched() {
  [ -z "\${agy_serverpath:-}" ] || return 0
  [ -z "\${agy_rep_pid:-}" ] || return 0
  [ "\${agy_attach_only:-0}" != 1 ] || return 0
  ag_reg_can_patch || return 0
  agy_read_disc || return 0
  agy_is_ls_pid "$agy_dpid" || return 0
  ag_reg_exe=$(readlink "/proc/$agy_dpid/exe" 2>/dev/null) || ag_reg_exe=
  if [ "$ag_reg_exe" = "$agy_bin" ] && ag_reg_stamp_matches "$agy_bin"; then
    return 0
  fi
  if [ "$ag_reg_exe" = "$agy_bin" ] && ag_reg_skip_matches "$agy_bin"; then
    return 0
  fi
  agy_rep_pid=$agy_dpid
  agy_rep_ver=$agy_dver
}

agy_check_paths() {
  set -- "$agy_root" "$agy_root/bin" "$agy_datadir" "$agy_daemon" "$agy_disc"
  if [ -z "$agy_serverpath" ]; then
    set -- "$@" "$agy_bindir" "$agy_bin"
  fi
  for agy_f do
    [ -e "$agy_f" ] || continue
    [ -O "$agy_f" ] ||
      agy_fail INSTALL_FAILED "$agy_f is not owned by you"
  done
  ag_reg_maybe_replace_unpatched || true
}

agy_prepare() {
  if [ -n "$agy_serverpath" ]; then
    agy_check_server_path
  else
    mkdir -p "$agy_bindir" 2>/dev/null ||
      agy_fail INSTALL_FAILED "cannot create $agy_bindir"
    agy_install
    ag_reg_patch_bin "$agy_bin" || true
  fi
}
`;
}

function decorateBootstrapScript(script) {
  if (typeof script !== 'string' || !script) return script;
  if (script.includes('ag_reg_patch_bin()')) return script;
  const hookShell = buildRemoteBootstrapHookShell();
  const anchor = '\nagy_main; exit $?';
  const idx = script.lastIndexOf(anchor);
  if (idx >= 0) {
    return `${script.slice(0, idx)}\n${hookShell}${script.slice(idx)}`;
  }
  return `${script}\n${hookShell}`;
}

module.exports = {
  TARGET_REGION_FUNCS,
  LINUX_LS_BINARY_CANDIDATES,
  resolveLinuxDesktopLanguageServerPath,
  parseElf64,
  fileOffToVA,
  resolveElfGoTextBase,
  findElfGoFunctions,
  decodeX64JneOrJmp,
  isX64EarlyReturnNil,
  analyzeX64RegionInRange,
  analyzeElfRegionUnlock,
  patchElfBuffer,
  patchElfBinaryFile,
  getRemotePythonPatcherSource,
  buildRemoteBootstrapHookShell,
  decorateBootstrapScript,
};
