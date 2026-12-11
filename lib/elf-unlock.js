'use strict';
/**
 * Standalone Linux ELF64 (x86-64 & arm64, PIE & non-PIE) Region Unlock Engine
 * plus pure Node.js Remote SSH bootstrapScript decorator (zero external runtime dependency,
 * zero account-swap / RPC coupling).
 */

const fs = require('fs');
const path = require('path');
const { assertNotOfficialAntigravityApp } = require('./guards');
const {
  parseLocaleTag,
  detectSystemLang,
  isChineseLocale,
  tr,
} = require('./locale');
const {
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
    throw new Error(tr('目标文件过小，非有效 ELF64 可执行文件', 'Target file is too small to be a valid ELF64 executable'));
  }
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    throw new Error(tr('非 ELF 二进制文件', 'Not an ELF binary file'));
  }
  if (buf[4] !== 2 || buf[5] !== 1) {
    throw new Error(tr(`仅支持 64-bit 小端 ELF (class=${buf[4]}, data=${buf[5]})`, `Only 64-bit little-endian ELF is supported (class=${buf[4]}, data=${buf[5]})`));
  }
  const eMachine = buf.readUInt16LE(18);
  const arch = eMachine === 62 ? 'x86-64' : eMachine === 183 ? 'arm64' : null;
  if (!arch) {
    throw new Error(tr(`不支持的 ELF 架构 e_machine=${eMachine}`, `Unsupported ELF architecture e_machine=${eMachine}`));
  }
  const eShoff = Number(buf.readBigUInt64LE(40));
  const eShentsize = buf.readUInt16LE(58);
  const eShnum = buf.readUInt16LE(60);
  const eShstrndx = buf.readUInt16LE(62);
  if (!eShoff || eShentsize < 64 || eShnum === 0 || eShstrndx >= eShnum) {
    throw new Error(tr('ELF 缺少有效的 Section Header 表', 'ELF is missing a valid Section Header table'));
  }
  const shstrEntryOff = eShoff + eShstrndx * eShentsize;
  if (shstrEntryOff + 64 > buf.length) {
    throw new Error(tr('ELF shstrtab 表项越界', 'ELF shstrtab entry exceeds file bounds'));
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
    throw new Error(tr('ELF 中未找到 .text 段', '.text section not found in ELF'));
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
        error: tr(`找不到目标 ELF 文件: ${filePathOrBuf}`, `Target ELF file not found: ${filePathOrBuf}`),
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
      arch: elf.arch,
      sha256,
      error: tr('找不到 Go .gopclntab 符号表', 'Go .gopclntab symbol table not found'),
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
      arch: elf.arch,
      sha256,
      error: tr(`找不到 ${TARGET_REGION_FUNCS.join(' / ')}`, `Could not find ${TARGET_REGION_FUNCS.join(' / ')}`),
    };
  }
  const candidateResults = candidateFns.map(({ suffix, fn }) => {
    const fnStart = Math.max(elf.textOff, fn.fnStart);
    const fnEnd = Math.min(buf.length, fn.fnEnd);
    if (fnEnd <= fnStart + 24) {
      return {
        suffix,
        result: { ok: false, status: 'pattern_missing', code: 'FUNCTION_TOO_SMALL', fnName: fn.name, error: tr('函数体过短', 'Function body is too short') },
      };
    }
    const res =
      elf.arch === 'arm64'
        ? analyzeArm64RegionInRange(buf, fnStart, fnEnd, fn.name)
        : analyzeX64RegionInRange(buf, fnStart, fnEnd, fn.name);
    return { suffix, result: res };
  });
  const res = selectRegionUnlockCandidate(candidateResults);
  return { ...res, format: 'ELF64', arch: elf.arch, targetPath, goTextSource: goInfo.goTextSource, sha256 };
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
        region: { ok: false, code: 'REGION_VERIFY_FAILED', error: tr('ELF 地区补丁内存校验失败', 'ELF region patch in-memory verification failed') },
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
    return { ok: false, error: tr(`找不到目标 ELF 文件: ${filePath}`, `Target ELF file not found: ${filePath}`) };
  }
  const stat = fs.statSync(target);
  const input = fs.readFileSync(target);
  const res = patchElfBuffer(input);
  if (res.modified) {
    const tmpPath = `${target}.region_tmp.${process.pid}`;
    fs.writeFileSync(tmpPath, res.buffer);
    fs.chmodSync(tmpPath, (stat.mode & 0o777) || 0o755);
    try {
      if (typeof stat.uid === 'number' && typeof stat.gid === 'number') {
        fs.chownSync(tmpPath, stat.uid, stat.gid);
      }
    } catch {}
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
// 2. Standalone Embedded Node.js Remote SSH ELF64 Patcher & Bootstrap Decorator
//    (Zero external dependencies; leverages bundled `$agy_bindir/node` or host `node >= 18`)
// ============================================================================

function getRemoteNodePatcherSource() {
  return `'use strict';
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const TARGET_REGION_FUNCS = ${JSON.stringify(TARGET_REGION_FUNCS)};
const FREE_TIE_BYTES = Buffer.from('${FREE_TIE_BYTES.toString('hex')}', 'hex');
const LINUX_LS_BINARY_CANDIDATES = ${JSON.stringify(LINUX_LS_BINARY_CANDIDATES)};

${parseLocaleTag.toString()}
${detectSystemLang.toString()}
${isChineseLocale.toString()}
${tr.toString()}
${sha256Buffer.toString()}
${signExtend.toString()}
${readCString.toString()}
${decodeArm64BneTarget.toString()}
${decodeArm64CondBranchTarget.toString()}
${decodeArm64UncondBranchTarget.toString()}
${isArm64EarlyReturnNil.toString()}
${decodeX64JneOrJmp.toString()}
${isX64EarlyReturnNil.toString()}
${selectRegionUnlockCandidate.toString()}
${scanGopclntabBySuffix.toString()}
${analyzeArm64RegionInRange.toString()}
${analyzeX64RegionInRange.toString()}
${resolveLinuxDesktopLanguageServerPath.toString()}
${parseElf64.toString()}
${fileOffToVA.toString()}
${resolveElfGoTextBase.toString()}
${findElfGoFunctions.toString()}
${analyzeElfRegionUnlock.toString()}
${patchElfBuffer.toString()}

function main() {
  const args = process.argv.slice(2);
  const analyzeOnly = args.includes('--analyze');
  const pos = args.filter((a) => a !== '--analyze');
  const binPath = pos[0];
  if (!binPath) {
    throw new Error('missing target ELF64 binary path');
  }
  const stat = fs.statSync(binPath);
  const raw = fs.readFileSync(binPath);
  function logRemoteDiagnostic(reg) {
    console.error('[region-unlock] diagnostic: ' + JSON.stringify({
      node: process.version,
      platform: process.platform,
      arch: process.arch,
      binPath,
      size: stat.size,
      code: reg && reg.code,
      status: reg && reg.status,
      elfArch: reg && reg.arch,
      goTextSource: reg && reg.goTextSource,
      fnName: reg && reg.fnName,
      fnSize: reg && reg.fnSize,
      hasFreeTieConst: reg && reg.hasFreeTieConst,
      allowedTiersCount: reg && reg.allowedTiersCount,
      candidatesCount: reg && reg.candidatesCount,
      candidateSummary: reg && reg.candidateSummary,
      sha256: reg && reg.sha256 ? String(reg.sha256).slice(0, 16) : undefined,
      error: reg && reg.error,
    }));
  }
  if (analyzeOnly) {
    const reg = analyzeElfRegionUnlock(raw);
    if (!reg.ok) {
      logRemoteDiagnostic(reg);
      throw new Error(reg.error || 'ELF64 region analysis failed');
    }
    console.log(JSON.stringify({
      ok: true,
      arch: reg.arch,
      analyzeOnly: true,
      region: { status: reg.status, offset: '0x' + reg.branchOffset.toString(16) },
      changed: false,
    }));
    return;
  }
  const patched = patchElfBuffer(raw);
  if (!patched.ok) {
    logRemoteDiagnostic(patched.region);
    throw new Error((patched.region && patched.region.error) || 'ELF64 region patch failed');
  }
  if (patched.modified) {
    const tmpPath = binPath + '.region_tmp.' + process.pid;
    fs.writeFileSync(tmpPath, patched.buffer);
    fs.chmodSync(tmpPath, (stat.mode & 0o777) || 0o755);
    fs.renameSync(tmpPath, binPath);
  }
  console.log(JSON.stringify({
    ok: true,
    arch: patched.region.arch,
    analyzeOnly: false,
    region: { status: 'patched', offset: '0x' + patched.region.branchOffset.toString(16) },
    changed: patched.modified,
  }));
}

main();
`;
}

function buildRemoteBootstrapHookShell() {
  const spec = 'v4|node-region=1';
  const jsB64 = Buffer.from(getRemoteNodePatcherSource(), 'utf8').toString('base64');

  // POSIX sh compatible (dash/bash/ash), strict `set -u` safe, ZERO writes to stdout!
  return `
# --- Antigravity Remote SSH Auto-Unlock (Node.js Region Only) ---
ag_reg_want_spec='${spec}'
ag_reg_js_b64='${jsB64}'

ag_reg_node_ok() {
  [ -n "\${1:-}" ] && [ -x "$1" ] || return 1
  "$1" -e 'process.exit(parseInt(process.versions.node,10)>=18?0:1)' >/dev/null 2>&1
}

ag_reg_find_node() {
  ag_reg_bin_hint=\${1:-}
  if [ -n "\${agy_bindir:-}" ] && ag_reg_node_ok "\${agy_bindir}/node"; then
    printf '%s\\n' "\${agy_bindir}/node"
    return 0
  fi
  if [ -n "$ag_reg_bin_hint" ]; then
    ag_reg_dir=$(dirname "$ag_reg_bin_hint" 2>/dev/null || printf '.')
    if ag_reg_node_ok "$ag_reg_dir/node"; then
      printf '%s\\n' "$ag_reg_dir/node"
      return 0
    fi
    if ag_reg_node_ok "$ag_reg_dir/../node"; then
      printf '%s\\n' "$ag_reg_dir/../node"
      return 0
    fi
  fi
  ag_reg_sys_node=$(command -v node 2>/dev/null || true)
  if ag_reg_node_ok "$ag_reg_sys_node"; then
    printf '%s\\n' "$ag_reg_sys_node"
    return 0
  fi
  for ag_reg_cand in \\
    "\${HOME:-}/.volta/bin/node" \\
    "\${HOME:-}/.local/share/fnm/aliases/default/bin/node" \\
    "\${HOME:-}/.fnm/aliases/default/bin/node" \\
    "\${HOME:-}/.asdf/shims/node" \\
    "\${HOME:-}/.local/bin/node" \\
    "/usr/local/bin/node" \\
    "/usr/bin/node" \\
    "/snap/bin/node"; do
    if ag_reg_node_ok "$ag_reg_cand"; then
      printf '%s\\n' "$ag_reg_cand"
      return 0
    fi
  done
  ag_reg_last_hit=""
  for ag_reg_glob_hit in \\
    "\${HOME:-}/.nvm/versions/node"/*/bin/node \\
    "\${HOME:-}/.local/share/fnm/node-versions"/*/installation/bin/node \\
    "\${HOME:-}/.fnm/node-versions"/*/installation/bin/node \\
    "\${HOME:-}/.local/share/mise/installs/node"/*/bin/node \\
    "\${HOME:-}/.asdf/installs/nodejs"/*/bin/node \\
    "\${HOME:-}/miniconda3/bin/node" \\
    "\${HOME:-}/anaconda3/bin/node" \\
    "\${HOME:-}/miniforge3/bin/node" \\
    "/home/linuxbrew/.linuxbrew/bin/node" \\
    "\${HOME:-}/.antigravity-server/bin"/*/node \\
    "\${HOME:-}/.vscode-server/bin"/*/node \\
    "\${HOME:-}/.vscode-server/cli/servers"/*/server/node \\
    "\${HOME:-}/.cursor-server/bin"/*/node; do
    if ag_reg_node_ok "$ag_reg_glob_hit"; then
      ag_reg_last_hit=$ag_reg_glob_hit
    fi
  done
  if [ -n "\${ag_reg_last_hit:-}" ]; then
    printf '%s\\n' "$ag_reg_last_hit"
    return 0
  fi
  return 1
}

ag_reg_can_patch() {
  ag_reg_find_node "\${agy_bin:-}" >/dev/null 2>&1
}

ag_reg_file_sig() {
  ag_reg_fsz=$(wc -c <"$1" 2>/dev/null | tr -d ' ') || ag_reg_fsz=0
  ag_reg_fmt=$(stat -c '%Y' "$1" 2>/dev/null || printf '0')
  printf '%s|%s' "$ag_reg_fsz" "$ag_reg_fmt"
}

ag_reg_stamp_matches() {
  ag_reg_stf="$1.region_stamp"
  [ -f "$ag_reg_stf" ] || return 1
  ag_reg_cur=$(cat "$ag_reg_stf" 2>/dev/null) || return 1
  ag_reg_sig=$(ag_reg_file_sig "$1")
  [ "$ag_reg_cur" = "$ag_reg_want_spec|$ag_reg_sig" ]
}

ag_reg_skip_matches() {
  ag_reg_skf="$1.region_skip"
  [ -f "$ag_reg_skf" ] || return 1
  ag_reg_sk=$(cat "$ag_reg_skf" 2>/dev/null) || return 1
  ag_reg_sig=$(ag_reg_file_sig "$1")
  [ "$ag_reg_sk" = "$ag_reg_want_spec|$ag_reg_sig" ]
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
  ag_reg_node=$(ag_reg_find_node "$ag_reg_target") || ag_reg_node=""
  if [ -z "$ag_reg_node" ]; then
    printf '[region-unlock] node >= 18 not found; skipping remote patch for %s\\n' "$ag_reg_target" >>"$ag_reg_log" 2>&1
    return 0
  fi
  ag_reg_js_file="\${agy_bindir:-/tmp}/.ag_region_patch.$$.js"
  if printf '%s' "$ag_reg_js_b64" | base64 -d >"$ag_reg_js_file" 2>>"$ag_reg_log" ||
     "$ag_reg_node" -e 'require("fs").writeFileSync(process.argv[1], Buffer.from(process.argv[2], "base64"))' "$ag_reg_js_file" "$ag_reg_js_b64" 2>>"$ag_reg_log"; then
    if "$ag_reg_node" "$ag_reg_js_file" "$ag_reg_target" >>"$ag_reg_log" 2>&1; then
      ag_reg_sig=$(ag_reg_file_sig "$ag_reg_target")
      printf '%s|%s\\n' "$ag_reg_want_spec" "$ag_reg_sig" >"$ag_reg_target.region_stamp" 2>/dev/null || true
      rm -f "$ag_reg_target.region_skip" 2>/dev/null || true
    else
      ag_reg_sig=$(ag_reg_file_sig "$ag_reg_target")
      printf '%s|%s\\n' "$ag_reg_want_spec" "$ag_reg_sig" >"$ag_reg_target.region_skip" 2>/dev/null || true
      printf '[region-unlock] patch failed (non-fatal) for %s\\n' "$ag_reg_target" >>"$ag_reg_log" 2>&1
    fi
  fi
  rm -f "$ag_reg_js_file" 2>/dev/null || true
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
  getRemoteNodePatcherSource,
  buildRemoteBootstrapHookShell,
  decorateBootstrapScript,
};
