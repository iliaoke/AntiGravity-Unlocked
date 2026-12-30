'use strict';
/**
 * Unified zero-dependency multi-target region unlock manager for Windows 11, macOS & Linux / WSL2:
 *   - Multi-client auto-discovery (`agy` CLI, VSCode `~/.gemini/bin/agy[.exe]`, Cloned Desktop, Remote SSH & WSL2 Hub)
 *   - Running process PID inspection (`/proc/<pid>/exe` on Linux, CIM `Win32_Process` on Windows, symlink-aware `ps` on macOS)
 *   - Batch `patch` & idempotent `manifest.json`-verified SHA-256 `restore`
 *   - Cross-platform isolated Desktop app builder (`build-desktop`)
 *   - Go `.gopclntab` symbol locator (`locate`)
 *   - Unified cross-platform auto-repair background scheduler (`install-schedule`/`uninstall-schedule`/`schedule-status`:
 *     Windows 11 `schtasks`, macOS `launchd` LaunchAgent, Linux `systemd --user`)
 *   - Unified one-command unlock (`unlock`), desktop cleanup (`remove-desktop`), and format-agnostic binary unlock (`binary`)
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const {
  expandHomePath,
  isOfficialAntigravityPath,
  assertNotOfficialAntigravityApp,
  getUnlockStateDir,
} = require('./guards');
const {
  getManifestPath,
  normalizeManifestKey,
  loadBackupManifest,
  createVerifiedBackup,
  recordManifestEntry,
  updateManifestEntries,
  withManifestLock,
} = require('./manifest');
const { REGION_FUNC_CANDIDATES, sha256Buffer } = require('./binary-utils');
const { tr } = require('./locale');
const machoUnlock = require('./macho-unlock');
const elfUnlock = require('./elf-unlock');
const peUnlock = require('./pe-unlock');
const desktopUnlock = require('./desktop-unlock');
const cliUnlock = require('./cli-unlock');
const vscodeUnlock = require('./vscode-unlock');
const sshAsarUnlock = require('./ssh-asar-unlock');

const TOOL_VERSION = '1.2.0';
const DEFAULT_CLONED_MAC_APP = '/Applications/Antigravity-Unlocked.app';
const SYSTEMD_SERVICE_NAME = 'antigravity-region-unlock';
const WINDOWS_TASK_NAME = 'AntigravityRegionUnlock';
const MACOS_LAUNCH_AGENT_LABEL = 'com.antigravity.region-unlock';

const MH_MAGIC_64 = 0xfeedfacf;
const ELF_MAGIC = 0x464c457f;
const IMAGE_DOS_SIGNATURE = 0x5a4d;

// Map typed manifest failures to per-target result statuses so a preflight abort
// is never reported as a generic `write_failed`.
const MANIFEST_FAILURE_STATUS = {
  MANIFEST_CORRUPT: 'manifest_corrupt',
  MANIFEST_LOCK_TIMEOUT: 'manifest_lock_timeout',
};

// ============================================================================
// 1. Target Discovery, Globbing & Process PID Detection
// ============================================================================

function discoverLinuxHubServers(homeDir = os.homedir()) {
  const found = [];
  for (const dirName of ['.antigravity-hub-server', '.antigravity-server']) {
    const hubRoot = path.join(homeDir, dirName, 'bin');
    if (!fs.existsSync(hubRoot)) continue;
    let entries = [];
    try {
      entries = fs.readdirSync(hubRoot).sort();
    } catch {
      continue;
    }
    for (const entry of entries) {
      for (const binName of [
        'language_server',
        'language_server_linux',
        'language_server_linux_x64',
        'language_server_linux_arm64',
      ]) {
        const candidate = path.join(hubRoot, entry, binName);
        try {
          if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
            found.push(candidate);
          }
        } catch {}
      }
    }
  }
  return found;
}

function globSegmentToRegExp(seg, caseInsensitive) {
  let src = '^';
  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i];
    if (ch === '*') {
      src += '.*';
    } else if (ch === '?') {
      src += '.';
    } else if (ch === '[') {
      const close = seg.indexOf(']', i + 1);
      if (close > i + 1) {
        let cls = seg.slice(i + 1, close);
        if (cls.startsWith('!')) cls = '^' + cls.slice(1);
        src += `[${cls}]`;
        i = close;
      } else {
        src += '\\[';
      }
    } else if ('\\^$.|+()[]{}'.includes(ch)) {
      src += '\\' + ch;
    } else {
      src += ch;
    }
  }
  src += '$';
  return new RegExp(src, caseInsensitive ? 'i' : '');
}

/**
 * Pure Node.js (>= 18.18) zero-dependency filesystem glob expander supporting `*`, `?`, `[...]`, and `**`.
 */
function expandGlobPattern(pattern, options = {}) {
  const homeDir = options.homeDir || os.homedir();
  const platform = options.platform || process.platform;
  const cwd = options.cwd || process.cwd();
  if (!pattern || typeof pattern !== 'string') return [];

  const expanded = expandHomePath(pattern, homeDir);
  const absPattern = path.isAbsolute(expanded) ? expanded : path.resolve(cwd, expanded);
  const hasWildcard = (s) => /[*?\[]/.test(s);

  if (!hasWildcard(absPattern)) {
    return fs.existsSync(absPattern) ? [absPattern] : [];
  }

  const normalized = absPattern.replace(/\\/g, '/');
  let rootPrefix = '';
  let rest = normalized;
  if (/^[a-zA-Z]:\//.test(normalized)) {
    rootPrefix = normalized.slice(0, 3);
    rest = normalized.slice(3);
  } else if (normalized.startsWith('//')) {
    rootPrefix = '//';
    rest = normalized.slice(2);
  } else if (normalized.startsWith('/')) {
    rootPrefix = '/';
    rest = normalized.slice(1);
  }

  const parts = rest.split('/').filter(Boolean);
  let baseDir = rootPrefix || '.';
  let segIdx = 0;
  while (segIdx < parts.length && !hasWildcard(parts[segIdx])) {
    baseDir = baseDir === '/' ? `/${parts[segIdx]}` : path.join(baseDir, parts[segIdx]);
    segIdx++;
  }

  if (!fs.existsSync(baseDir)) return [];
  const patternParts = parts.slice(segIdx);
  if (patternParts.length === 0) return [path.resolve(baseDir)];

  const caseInsensitive = platform === 'win32';
  const compiled = patternParts.map((p) => (p === '**' ? '**' : globSegmentToRegExp(p, caseInsensitive)));
  const hits = new Set();

  function walk(curDir, idx) {
    if (idx >= compiled.length) {
      hits.add(path.resolve(curDir));
      return;
    }
    const token = compiled[idx];
    if (token === '**') {
      walk(curDir, idx + 1);
      let entries = [];
      try {
        entries = fs.readdirSync(curDir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const nextPath = path.join(curDir, entry.name);
        let isDir = entry.isDirectory();
        if (entry.isSymbolicLink()) {
          try { isDir = fs.statSync(nextPath).isDirectory(); } catch { isDir = false; }
        }
        if (isDir) {
          walk(nextPath, idx);
        }
      }
      return;
    }

    let entries = [];
    try {
      entries = fs.readdirSync(curDir, { withFileTypes: true });
    } catch {
      return;
    }
    const isLast = idx === compiled.length - 1;
    for (const entry of entries) {
      if (!token.test(entry.name)) continue;
      const nextPath = path.join(curDir, entry.name);
      if (isLast) {
        hits.add(path.resolve(nextPath));
      } else {
        let isDir = entry.isDirectory();
        if (entry.isSymbolicLink()) {
          try { isDir = fs.statSync(nextPath).isDirectory(); } catch { isDir = false; }
        }
        if (isDir) {
          walk(nextPath, idx + 1);
        }
      }
    }
  }

  walk(baseDir, 0);
  return Array.from(hits).sort();
}

function classifyTargetKind(filePath) {
  const norm = String(filePath || '').replace(/\\/g, '/').toLowerCase();
  const base = path.posix.basename(norm);
  if (norm.includes('/.gemini/bin/') && (base === 'agy' || base === 'agy.exe')) {
    return 'vscode-agy';
  }
  if (base.includes('language_server')) {
    if (norm.includes('/.antigravity-hub-server/') || norm.includes('/.antigravity-server/')) {
      return 'hub-ls';
    }
    return 'desktop-ls';
  }
  if (base === 'agy' || base === 'agy.real' || base === 'agy.exe' || base === 'antigravity') {
    return 'agy';
  }
  return 'binary';
}

function resolveInputToBinaryPath(rawInput, options = {}) {
  const homeDir = options.homeDir || os.homedir();
  const expanded = path.resolve(expandHomePath(rawInput, homeDir));
  if (
    expanded.toLowerCase().endsWith('.app') ||
    (fs.existsSync(expanded) && fs.statSync(expanded).isDirectory())
  ) {
    return desktopUnlock.resolveAnyDesktopTarget(expanded).targetPath;
  }
  if (fs.existsSync(expanded)) {
    try {
      const real = fs.realpathSync(expanded);
      return cliUnlock.resolveHomebrewAgyWrapper(real) || expanded;
    } catch {}
  }
  return expanded;
}

function collectDefaultAgyCandidates(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const localAppData =
    options.localAppData ||
    (options.homeDir ? path.join(homeDir, 'AppData', 'Local') : process.env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local'));
  const detected = cliUnlock.detectAgyCliBinary({ platform, homeDir, localAppData });
  const out = [];
  if (detected.found && detected.binaryPath) {
    out.push(detected.binaryPath);
  }
  if (platform === 'win32') {
    out.push(
      path.join(localAppData, 'agy', 'bin', 'agy.exe'),
      path.join(localAppData, 'Programs', 'agy', 'bin', 'agy.exe'),
      path.join(localAppData, 'antigravity', 'bin', 'agy.exe'),
      path.join(homeDir, '.local', 'bin', 'agy.exe'),
      path.join(homeDir, '.antigravity', 'antigravity', 'bin', 'agy.exe'),
      path.join(homeDir, '.antigravity', 'bin', 'agy.exe'),
      path.join(homeDir, 'bin', 'agy.exe')
    );
  } else {
    out.push(
      path.join(homeDir, '.local', 'bin', 'agy'),
      path.join(homeDir, '.local', 'bin', 'agy.real'),
      path.join(homeDir, '.antigravity', 'antigravity', 'bin', 'agy'),
      path.join(homeDir, '.antigravity', 'bin', 'agy'),
      path.join(homeDir, 'bin', 'agy')
    );
    if (!options.homeDir) {
      if (platform === 'darwin') out.push('/opt/homebrew/bin/agy');
      out.push('/usr/local/bin/agy', '/usr/bin/agy');
    }
  }
  return out;
}

function collectClonedDesktopCandidates(options = {}) {
  const platform = options.platform || process.platform;
  const out = [];
  if (platform === 'darwin') {
    const macApp = options.macClonedApp || DEFAULT_CLONED_MAC_APP;
    if (!options.homeDir && fs.existsSync(macApp)) {
      const ls = desktopUnlock.resolveAnyDesktopTarget(macApp).targetPath;
      if (fs.existsSync(ls)) out.push(ls);
    }
  } else if (platform === 'win32') {
    const winDir = desktopUnlock.getDefaultClonedWindowsAppDir(options);
    if (fs.existsSync(winDir)) {
      const ls = peUnlock.resolveWindowsDesktopLanguageServerPath(winDir);
      if (fs.existsSync(ls)) out.push(ls);
    }
  } else if (platform === 'linux') {
    const linDir = desktopUnlock.getDefaultClonedLinuxAppDir(options);
    if (fs.existsSync(linDir)) {
      const ls = elfUnlock.resolveLinuxDesktopLanguageServerPath(linDir);
      if (fs.existsSync(ls)) out.push(ls);
    }
  }
  return out;
}

function discoverTargets(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const explicitList = Array.isArray(options.binaries) ? options.binaries.filter(Boolean) : [];
  const globList = Array.isArray(options.globs) ? options.globs.filter(Boolean) : [];
  const isExplicitMode = explicitList.length > 0 || globList.length > 0;

  const candidateItems = [];
  if (isExplicitMode) {
    for (const raw of explicitList) {
      candidateItems.push({ path: resolveInputToBinaryPath(raw, options), explicit: true });
    }
    for (const pat of globList) {
      for (const hit of expandGlobPattern(pat, options)) {
        candidateItems.push({ path: resolveInputToBinaryPath(hit, options), explicit: false });
      }
    }
  } else {
    if (!options.noCli) {
      for (const p of collectDefaultAgyCandidates(options)) {
        candidateItems.push({ path: p, explicit: false });
      }
    }
    if (!options.noVscode) {
      candidateItems.push({
        path: vscodeUnlock.getVSCodeAgyBinaryPath({ homeDir, platform }),
        explicit: false,
      });
    }
    if (!options.noDesktop) {
      for (const p of collectClonedDesktopCandidates(options)) {
        candidateItems.push({ path: p, explicit: false });
      }
    }
    if (!options.noHub) {
      for (const p of discoverLinuxHubServers(homeDir)) {
        candidateItems.push({ path: p, explicit: false });
      }
    }
  }

  const seenReal = new Set();
  const targets = [];

  for (const item of candidateItems) {
    const absPath = path.resolve(expandHomePath(item.path, homeDir));
    const exists = fs.existsSync(absPath);
    let realPath = absPath;
    if (exists) {
      try {
        realPath = fs.realpathSync(absPath);
        realPath = cliUnlock.resolveHomebrewAgyWrapper(realPath) || realPath;
      } catch {}
    }

    const dedupeKey = normalizeManifestKey(realPath, platform);
    if (seenReal.has(dedupeKey)) continue;

    if (isOfficialAntigravityPath(absPath) || isOfficialAntigravityPath(realPath)) {
      if (item.explicit) {
        seenReal.add(dedupeKey);
        targets.push({
          kind: classifyTargetKind(absPath),
          path: absPath,
          realPath,
          exists,
          status: 'error',
          error: tr(
            '拒绝直接修改官方桌面安装目录（请使用 build-desktop 构建独立副本）',
            'Refusing to modify official Desktop installation directory directly (use build-desktop to build an isolated copy)'
          ),
        });
      }
      continue;
    }

    if (!exists) {
      if (item.explicit) {
        seenReal.add(dedupeKey);
        targets.push({
          kind: classifyTargetKind(absPath),
          path: absPath,
          realPath,
          exists: false,
          status: 'missing',
          error: tr('文件不存在', 'File not found'),
        });
      }
      continue;
    }

    if (!cliUnlock.isSupportedCliExecutable(realPath)) {
      if (item.explicit) {
        seenReal.add(dedupeKey);
        targets.push({
          kind: classifyTargetKind(absPath),
          path: absPath,
          realPath,
          exists: true,
          status: 'unsupported',
          error: tr(
            '不是受支持的 64 位可执行文件 (PE32+ / Mach-O / ELF64)',
            'Not a supported 64-bit executable (PE32+ / Mach-O / ELF64)'
          ),
        });
      }
      continue;
    }

    seenReal.add(dedupeKey);
    targets.push({
      kind: classifyTargetKind(absPath),
      path: absPath,
      realPath,
      exists: true,
    });
  }

  return targets;
}

function detectRunningPids(realPaths, options = {}) {
  const hits = Object.create(null);
  const list = Array.from(realPaths || []).filter(Boolean);
  if (list.length === 0) return hits;

  const platform = options.platform || process.platform;
  const spawnImpl = options.spawnSync || spawnSync;

  if (platform === 'linux' && fs.existsSync('/proc')) {
    const wanted = new Set(list);
    let procEntries = [];
    try {
      procEntries = fs.readdirSync('/proc');
    } catch {
      return hits;
    }
    for (const name of procEntries) {
      if (!/^\d+$/.test(name)) continue;
      let exe;
      try {
        exe = fs.readlinkSync(`/proc/${name}/exe`);
      } catch {
        continue;
      }
      if (exe.endsWith(' (deleted)')) {
        exe = exe.slice(0, -' (deleted)'.length);
      }
      if (wanted.has(exe)) {
        if (!hits[exe]) hits[exe] = [];
        hits[exe].push(Number(name));
      }
    }
    return hits;
  }

  if (platform === 'win32') {
    const normMap = new Map();
    for (const p of list) {
      normMap.set(normalizeManifestKey(p, 'win32'), p);
    }
    try {
      const psCmd =
        'Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ' +
        'Where-Object { $_.ExecutablePath } | ' +
        'ForEach-Object { "$($_.ProcessId)|$($_.ExecutablePath)" }';
      const res = spawnImpl('powershell', ['-NoProfile', '-Command', psCmd], {
        encoding: 'utf8',
        timeout: 8000,
      });
      for (const line of String(res.stdout || '').split(/\r?\n/)) {
        const bar = line.indexOf('|');
        if (bar < 0) continue;
        const pidStr = line.slice(0, bar).trim();
        const exePath = line.slice(bar + 1).trim();
        const key = normalizeManifestKey(exePath, 'win32');
        if (/^\d+$/.test(pidStr) && normMap.has(key)) {
          const orig = normMap.get(key);
          if (!hits[orig]) hits[orig] = [];
          hits[orig].push(Number(pidStr));
        }
      }
    } catch {}
    return hits;
  }

  if (platform === 'darwin') {
    try {
      const res = spawnImpl('ps', ['-axo', 'pid=,comm='], { encoding: 'utf8', timeout: 5000 });
      const realMap = new Map();
      for (const p of list) {
        realMap.set(p, p);
        realMap.set(p.toLowerCase(), p);
        try {
          const rp = fs.realpathSync(p);
          realMap.set(rp, p);
          realMap.set(rp.toLowerCase(), p);
        } catch {}
      }

      const resolveCommToTarget = (comm) => {
        if (realMap.has(comm)) return realMap.get(comm);
        if (realMap.has(comm.toLowerCase())) return realMap.get(comm.toLowerCase());
        let candidatePath = comm;
        if (!path.isAbsolute(candidatePath) && !candidatePath.includes('/')) {
          const inPath = findCommandInPath(candidatePath);
          if (inPath) candidatePath = inPath;
        }
        if (path.isAbsolute(candidatePath) && fs.existsSync(candidatePath)) {
          try {
            let resolved = fs.realpathSync(candidatePath);
            resolved = cliUnlock.resolveHomebrewAgyWrapper(resolved) || resolved;
            if (realMap.has(resolved)) return realMap.get(resolved);
            if (realMap.has(resolved.toLowerCase())) return realMap.get(resolved.toLowerCase());
          } catch {}
        }
        return null;
      };

      for (const line of String(res.stdout || '').split('\n')) {
        const m = /^\s*(\d+)\s+(.+)$/.exec(line);
        if (!m) continue;
        const pid = Number(m[1]);
        const comm = m[2].trim();
        const matchedTarget = resolveCommToTarget(comm);
        if (matchedTarget) {
          if (!hits[matchedTarget]) hits[matchedTarget] = [];
          if (!hits[matchedTarget].includes(pid)) {
            hits[matchedTarget].push(pid);
          }
        }
      }
    } catch {}
  }

  return hits;
}

// ============================================================================
// 2. Multi-Container Binary Analysis, Patching & Symbol Location
// ============================================================================

function analyzeAnyBinaryBuffer(buf, targetPath = null) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    return {
      ok: false,
      status: 'unsupported',
      format: null,
      arch: null,
      targetPath,
      error: tr('目标文件过小，不是有效的 64 位可执行文件', 'Target file is too small to be a valid 64-bit executable'),
    };
  }
  if (buf.readUInt32LE(0) === MH_MAGIC_64 || machoUnlock.isMachOBuffer(buf)) {
    const res = machoUnlock.analyzeRegionUnlock(buf);
    return { ...res, format: 'Mach-O', targetPath: targetPath || res.targetPath || null };
  }
  if (buf.readUInt32LE(0) === ELF_MAGIC) {
    const res = elfUnlock.analyzeElfRegionUnlock(buf);
    return { ...res, format: 'ELF64', targetPath: targetPath || res.targetPath || null };
  }
  if (buf.readUInt16LE(0) === IMAGE_DOS_SIGNATURE) {
    const res = peUnlock.analyzePeRegionUnlock(buf);
    return { ...res, format: 'PE', targetPath: targetPath || res.targetPath || null };
  }
  return {
    ok: false,
    status: 'unsupported',
    format: null,
    arch: null,
    targetPath,
    sha256: sha256Buffer(buf),
    error: tr('未识别的二进制容器（仅支持 PE32+ / Mach-O / ELF64）', 'Unrecognized binary container (only PE32+ / Mach-O / ELF64 are supported)'),
  };
}

function patchAnyBinaryBuffer(buf, options = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) {
    return {
      ok: false,
      modified: false,
      buffer: buf,
      region: { ok: false, status: 'unsupported', error: tr('文件过小', 'File is too small') },
    };
  }
  if (buf.readUInt32LE(0) === MH_MAGIC_64 || machoUnlock.isMachOBuffer(buf)) {
    return machoUnlock.patchMachOBuffer(buf);
  }
  if (buf.readUInt32LE(0) === ELF_MAGIC) {
    return elfUnlock.patchElfBuffer(buf);
  }
  if (buf.readUInt16LE(0) === IMAGE_DOS_SIGNATURE) {
    return peUnlock.patchPeBuffer(buf, { keepAuthenticode: options.keepAuthenticode === true });
  }
  return {
    ok: false,
    modified: false,
    buffer: buf,
    region: { ok: false, status: 'unsupported', error: tr('未识别的二进制容器', 'Unrecognized binary container') },
  };
}

function locateBinarySymbols(targetInput, options = {}) {
  const resolved = resolveInputToBinaryPath(targetInput, options);
  if (!fs.existsSync(resolved)) {
    return {
      ok: false,
      targetPath: resolved,
      error: tr(`找不到目标文件: ${resolved}`, `Target file not found: ${resolved}`),
    };
  }
  let realPath = resolved;
  try {
    realPath = fs.realpathSync(resolved);
    realPath = cliUnlock.resolveHomebrewAgyWrapper(realPath) || realPath;
  } catch {}

  const buf = fs.readFileSync(realPath);
  const layout = cliUnlock.inspectCliBinaryLayout(buf);
  if (!layout.ok) {
    return {
      ok: false,
      targetPath: realPath,
      format: layout.format || null,
      arch: layout.arch || null,
      error: layout.reason || tr('解析二进制符号表失败', 'Failed to parse binary symbol table'),
    };
  }
  const region = analyzeAnyBinaryBuffer(buf, realPath);
  const symbols = {};
  for (const sym of REGION_FUNC_CANDIDATES) {
    if (layout.funcs[sym]) {
      symbols[sym] = layout.funcs[sym];
    }
  }
  return {
    ok: true,
    targetPath: realPath,
    sha256: sha256Buffer(buf),
    format: layout.container.format,
    arch: region?.arch || layout.container.arch,
    goTextVA: layout.container.goTextVA || 0,
    goTextOff: layout.container.goTextOff || 0,
    goTextSource: layout.container.goTextSource || null,
    totalSymbols: layout.totalSymbols || 0,
    symbols,
    region: jsonSafeResult(region),
  };
}

function jsonSafeResult(value) {
  if (Buffer.isBuffer(value)) {
    return value.toString('hex');
  }
  if (Array.isArray(value)) {
    return value.map(jsonSafeResult);
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = jsonSafeResult(v);
    }
    return out;
  }
  return value;
}

function summarizeTargets(targets) {
  const summary = { total: targets.length, patched: 0, unpatched: 0, failed: 0 };
  for (const t of targets) {
    if (t.status === 'patched') summary.patched++;
    else if (t.status === 'unpatched') summary.unpatched++;
    else summary.failed++;
  }
  return summary;
}

function inspectDiscoveredTargets(options = {}) {
  const targets = discoverTargets(options);
  for (const entry of targets) {
    if (entry.exists && !entry.error) {
      try {
        const data = fs.readFileSync(entry.realPath);
        const analysis = analyzeAnyBinaryBuffer(data, entry.realPath);
        entry.format = analysis.format || null;
        entry.arch = analysis.arch || null;
        entry.status = analysis.ok ? analysis.status : analysis.status || 'error';
        entry.sha256 = analysis.sha256 || sha256Buffer(data);
        entry.analysis = jsonSafeResult(analysis);
        if (!analysis.ok && analysis.error) {
          entry.error = analysis.error;
        }
      } catch (err) {
        entry.status = 'error';
        entry.error = tr(
          `读取失败: ${err.message || String(err)}`,
          `Read failed: ${err.message || String(err)}`
        );
      }
    }
  }
  const pids = detectRunningPids(
    targets.filter((t) => t.exists).map((t) => t.realPath),
    options
  );
  for (const entry of targets) {
    entry.runningPids = pids[entry.realPath] || [];
  }
  return {
    stateDir: getUnlockStateDir({ ...options, ensureDir: false }),
    manifestPath: getManifestPath(options),
    targets,
    summary: summarizeTargets(targets),
  };
}

// ============================================================================
// 3. Batch `patch` & Idempotent `manifest.json`-Verified `restore`
// ============================================================================

function runBatchPatch(options = {}) {
  const targets = discoverTargets(options);
  const stateDir = getUnlockStateDir(options);
  const results = [];
  const changedPaths = [];
  let failed = 0;

  // In-place patching must never leave a patched-but-unrecorded binary. Each
  // target's critical section holds the cross-process manifest lock across
  // `loadBackupManifest` (preflight) → `createVerifiedBackup` →
  // `atomicWriteCliBinary` → `recordManifestEntry`, so a corrupt manifest or a
  // live lock (MANIFEST_LOCK_TIMEOUT) fails BEFORE any write: the target stays
  // byte-identical and no `.orig` is created. The preflight is re-run per target
  // under the lock, so a manifest damaged or locked between targets cannot let a
  // later target slip through. `--dry-run` / `--out` never touch the manifest and
  // therefore never take the lock.
  let manifestAbortError = null;

  if (options.outPath && targets.length !== 1) {
    return {
      ok: false,
      stateDir,
      error: tr(
        '--out <path> 仅在命中单个目标二进制时可用（请配合 --binary <path>）',
        '--out <path> can only be used when targeting a single binary (use with --binary <path>)'
      ),
      results: [],
    };
  }

  for (const entry of targets) {
    if (entry.error) {
      failed++;
      results.push({ path: entry.path, kind: entry.kind, ok: false, status: entry.status || 'error', error: entry.error });
      continue;
    }

    let raw;
    try {
      raw = fs.readFileSync(entry.realPath);
    } catch (err) {
      failed++;
      results.push({
        path: entry.path,
        kind: entry.kind,
        ok: false,
        status: 'error',
        error: tr(`读取失败: ${err.message}`, `Read failed: ${err.message}`),
      });
      continue;
    }

    const before = analyzeAnyBinaryBuffer(raw, entry.realPath);
    if (!before.ok && before.status !== 'patched') {
      failed++;
      results.push({
        path: entry.path,
        realPath: entry.realPath,
        kind: entry.kind,
        format: before.format || entry.format || null,
        arch: before.arch || entry.arch || null,
        sha256: before.sha256 || entry.sha256 || null,
        code: before.code || null,
        ok: false,
        status: before.status || 'error',
        error: before.error || tr('分析失败', 'Analysis failed'),
        analysis: before,
      });
      continue;
    }

    if (before.status === 'patched') {
      results.push({
        path: entry.path,
        realPath: entry.realPath,
        kind: entry.kind,
        format: before.format,
        arch: before.arch,
        ok: true,
        status: 'patched',
        changed: false,
        sha256: before.sha256,
      });
      continue;
    }

    const patched = patchAnyBinaryBuffer(raw, options);
    if (!patched.ok) {
      failed++;
      results.push({
        path: entry.path,
        realPath: entry.realPath,
        kind: entry.kind,
        format: before.format || entry.format || null,
        arch: before.arch || entry.arch || null,
        sha256: before.sha256 || entry.sha256 || null,
        code: patched.region?.code || 'REGION_VERIFY_FAILED',
        ok: false,
        status: patched.region?.status || 'patch_failed',
        error: patched.region?.error || tr('补丁内存回读校验失败', 'In-memory patch readback verification failed'),
        analysis: patched.region || before,
      });
      continue;
    }

    const curHex = Buffer.isBuffer(before.currentBytes) ? before.currentBytes.toString('hex') : '';
    const patHex = Buffer.isBuffer(before.patchedBytes) ? before.patchedBytes.toString('hex') : '';

    if (options.dryRun) {
      results.push({
        path: entry.path,
        realPath: entry.realPath,
        kind: entry.kind,
        format: before.format,
        arch: before.arch,
        ok: true,
        status: 'would_patch',
        changed: patched.modified,
        branchOffset: before.branchOffset,
        currentBytes: curHex,
        patchedBytes: patHex,
      });
      continue;
    }

    if (options.outPath) {
      const outTarget = path.resolve(expandHomePath(options.outPath, options.homeDir || os.homedir()));
      try {
        assertNotOfficialAntigravityApp(outTarget, 'write patched output binary');
        fs.mkdirSync(path.dirname(outTarget), { recursive: true });
        const writeRes = cliUnlock.atomicWriteCliBinary(outTarget, patched.buffer, {
          platform: options.platform,
          spawnSync: options.spawnSync,
          codesign: before.format === 'Mach-O',
          signMetadataSource: entry.realPath,
          skipCodesign: options.skipCodesign,
        });
        if (!writeRes.ok) {
          throw new Error(writeRes.error || tr('写入输出文件失败', 'Failed to write output binary'));
        }
        const outSha = sha256Buffer(fs.readFileSync(outTarget));
        results.push({
          path: entry.path,
          outputPath: outTarget,
          kind: entry.kind,
          format: before.format,
          arch: before.arch,
          ok: true,
          status: 'patched',
          changed: true,
          signed: Boolean(writeRes.signed),
          beforeSha256: before.sha256,
          afterSha256: outSha,
          branchOffset: before.branchOffset,
        });
      } catch (err) {
        failed++;
        results.push({ path: entry.path, kind: entry.kind, ok: false, status: 'write_failed', error: err.message });
      }
      continue;
    }

    let backupPath;
    try {
      const written = withManifestLock(options, () => {
        // In-lock preflight: a corrupt manifest is quarantined and reported as
        // MANIFEST_CORRUPT, and a live lock reports MANIFEST_LOCK_TIMEOUT on
        // acquire — both before createVerifiedBackup or the binary write.
        loadBackupManifest(options);
        const backup = createVerifiedBackup(entry.realPath, before.sha256, options);
        const enclosingMacApp =
          before.format === 'Mach-O' ? findEnclosingMacAppBundle(entry.realPath) : null;
        const shouldSignBundle =
          Boolean(enclosingMacApp) &&
          (options.platform || process.platform) === 'darwin' &&
          options.skipCodesign !== true;
        const writeRes = cliUnlock.atomicWriteCliBinary(entry.realPath, patched.buffer, {
          platform: options.platform,
          spawnSync: options.spawnSync,
          codesign: before.format === 'Mach-O' && !enclosingMacApp,
          skipCodesign: options.skipCodesign,
        });
        if (!writeRes.ok) {
          throw new Error(writeRes.error || tr('原子写入失败', 'Atomic write failed'));
        }
        let wasSigned = Boolean(writeRes.signed);
        if (shouldSignBundle) {
          assertNotOfficialAntigravityApp(enclosingMacApp, 're-sign cloned macOS .app bundle');
          signMacAppBundle(enclosingMacApp, entry.realPath, options);
          wasSigned = true;
        }
        const afterSha = wasSigned
          ? sha256Buffer(fs.readFileSync(entry.realPath))
          : sha256Buffer(patched.buffer);
        recordManifestEntry(
          {
            targetPath: entry.realPath,
            kind: entry.kind,
            backupPath: backup,
            originalSha256: before.sha256,
            patchedSha256: afterSha,
            format: before.format,
            arch: before.arch,
            fnName: before.fnName || null,
          },
          { ...options, manifestLockHeld: true }
        );
        return { backupPath: backup, afterSha, wasSigned };
      });
      backupPath = written.backupPath;
      changedPaths.push(entry.realPath);
      results.push({
        path: entry.path,
        realPath: entry.realPath,
        kind: entry.kind,
        format: before.format,
        arch: before.arch,
        ok: true,
        status: 'patched',
        changed: true,
        signed: written.wasSigned,
        backup: backupPath,
        beforeSha256: before.sha256,
        afterSha256: written.afterSha,
        branchOffset: before.branchOffset,
      });
    } catch (err) {
      failed++;
      const manifestCode = err && MANIFEST_FAILURE_STATUS[err.code] ? err.code : null;
      if (manifestCode && !manifestAbortError) manifestAbortError = err;
      results.push({
        path: entry.path,
        kind: entry.kind,
        ok: false,
        status: manifestCode ? MANIFEST_FAILURE_STATUS[manifestCode] : 'write_failed',
        ...(manifestCode ? { code: manifestCode } : {}),
        ...(err && err.quarantinePath ? { quarantinePath: err.quarantinePath } : {}),
        error: err.message || String(err),
      });
    }
  }

  const runningPids = detectRunningPids(changedPaths, options);
  return {
    ok: failed === 0,
    stateDir,
    manifestPath: getManifestPath(options),
    ...(manifestAbortError
      ? {
          code: manifestAbortError.code || 'MANIFEST_READ_FAILED',
          ...(manifestAbortError.code === 'MANIFEST_CORRUPT' ? { corrupt: true } : {}),
          error: manifestAbortError.message || String(manifestAbortError),
          ...(manifestAbortError.quarantinePath
            ? { quarantinePath: manifestAbortError.quarantinePath }
            : {}),
          ...(manifestAbortError.lockPath ? { lockPath: manifestAbortError.lockPath } : {}),
        }
      : {}),
    results,
    runningPids,
  };
}

function atomicRestoreFile(targetPath, originalBuf) {
  assertNotOfficialAntigravityApp(targetPath, 'restore binary');
  const stat = fs.statSync(targetPath);
  if ((stat.mode & 0o200) === 0) {
    try {
      fs.chmodSync(targetPath, stat.mode | 0o200);
    } catch {}
  }
  const tmpPath = `${targetPath}.region_restore_${process.pid}_${Date.now()}`;
  try {
    fs.writeFileSync(tmpPath, originalBuf);
    if (process.platform !== 'win32') {
      fs.chmodSync(tmpPath, (stat.mode & 0o777) || 0o755);
      try {
        if (typeof stat.uid === 'number' && typeof stat.gid === 'number') {
          fs.chownSync(tmpPath, stat.uid, stat.gid);
        }
      } catch {}
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    if (process.platform === 'win32' && err && (err.code === 'EPERM' || err.code === 'EBUSY' || err.code === 'EACCES')) {
      throw new Error(
        tr(
          `写入失败 (${err.code})：目标进程可能正在运行并被 Windows 锁定，请先退出相关进程后重试`,
          `Write failed (${err.code}): target process may be running and locked by Windows; close related processes and retry`
        )
      );
    }
    throw err;
  }
}

// `.orig` backup files are content-addressed: `createVerifiedBackup()` names them
// `<basename>.<sha12>.orig`. That lets a restore independently confirm a backup file whose
// recorded `original_sha256` was corrupted by an older build (issue #65) instead of trusting
// the manifest blindly.
function backupFilenameEmbedsSha(backupPath, sha) {
  const name = path.basename(String(backupPath || '')).toLowerCase();
  const token = String(sha || '').toLowerCase().slice(0, 12);
  if (!name.endsWith('.orig') || token.length !== 12) return false;
  return name.includes(`.${token}.orig`) || name.includes(`-${token}.orig`) || name.includes(`_${token}.orig`);
}

// Older builds rewrote `original_sha256` with the post-`codesign` hash of a re-signed macOS
// `.app` payload while leaving the `.orig` backup bytes untouched. Only such manifests are
// eligible for self-healing: the entry must already carry `restored_at` (written by that same
// buggy restore) and the backup file must match the hash embedded in its own file name.
function isLegacyResignedOriginalShaPollution(meta, backupPath, actualBackupSha) {
  if (!meta || !meta.restored_at) return false;
  if (typeof meta.original_sha256 !== 'string' || !meta.original_sha256) return false;
  if (meta.original_sha256 === actualBackupSha) return false;
  return backupFilenameEmbedsSha(backupPath, actualBackupSha);
}

function runBatchRestore(options = {}) {
  const platform = options.platform || process.platform;
  let manifest;
  try {
    manifest = loadBackupManifest(options);
  } catch (err) {
    // A corrupt manifest is a recoverable, user-actionable state: report it as a
    // structured error instead of letting it escape as an uncaught exception
    // (which used to crash `restore --json` and print a stack trace).
    if (err && (err.code === 'MANIFEST_CORRUPT' || err.code === 'MANIFEST_LOCK_TIMEOUT')) {
      return {
        ok: false,
        code: err.code,
        ...(err.code === 'MANIFEST_CORRUPT' ? { corrupt: true } : {}),
        error: err.message || String(err),
        manifestPath: getManifestPath(options),
        ...(err.quarantinePath ? { quarantinePath: err.quarantinePath } : {}),
        ...(err.lockPath ? { lockPath: err.lockPath } : {}),
        results: [],
      };
    }
    throw err;
  }
  const entries = manifest.entries || {};
  const explicitList = Array.isArray(options.binaries) ? options.binaries.filter(Boolean) : [];

  const normalizedEntryMap = new Map();
  for (const [rawKey, meta] of Object.entries(entries)) {
    const targetPath = (meta && meta.target_path) || rawKey;
    normalizedEntryMap.set(normalizeManifestKey(targetPath, platform), { rawKey, targetPath, meta });
  }

  const selected = [];
  const missing = [];

  if (explicitList.length > 0) {
    const seenKeys = new Set();
    for (const raw of explicitList) {
      const resolved = resolveInputToBinaryPath(raw, options);
      let real = resolved;
      if (fs.existsSync(resolved)) {
        try {
          real = fs.realpathSync(resolved);
          real = cliUnlock.resolveHomebrewAgyWrapper(real) || real;
        } catch {}
      }
      const normKey = normalizeManifestKey(real, platform);
      if (seenKeys.has(normKey)) continue;
      seenKeys.add(normKey);
      if (normalizedEntryMap.has(normKey)) {
        selected.push(normalizedEntryMap.get(normKey));
      } else {
        missing.push(real);
      }
    }
  } else {
    for (const item of normalizedEntryMap.values()) {
      selected.push(item);
    }
  }

  if (selected.length === 0) {
    const noRecordMsg = tr('没有备份记录', 'No backup record found');
    const missingResults = missing.map((p) => ({ path: p, ok: false, error: noRecordMsg }));
    return {
      ok: false,
      error: tr('没有可还原的备份记录', 'No backup records available to restore'),
      results: missingResults,
    };
  }

  let failed = missing.length;
  const manifestUpdates = new Map();
  const results = missing.map((p) => ({ path: p, ok: false, error: tr('没有备份记录', 'No backup record found') }));
  // Accumulate partial manifest patches per entry so several fixes in one iteration (legacy
  // manifest repair + `restored_at` + post-sign hash) do not overwrite each other.
  const queueManifestUpdate = (rawKey, patch) => {
    manifestUpdates.set(rawKey, { ...(manifestUpdates.get(rawKey) || {}), ...patch });
  };
  const markRestoredOnce = (rawKey) => {
    if (manifest.entries[rawKey] && !manifest.entries[rawKey].restored_at) {
      queueManifestUpdate(rawKey, { restored_at: new Date().toISOString() });
    }
  };

  for (const { rawKey, targetPath, meta } of selected) {
    if (isOfficialAntigravityPath(targetPath)) {
      failed++;
      results.push({
        path: targetPath,
        ok: false,
        error: tr('拒绝处理官方 Antigravity 桌面安装路径', 'Refusing to modify official Antigravity Desktop installation path'),
      });
      continue;
    }
    const backup = meta && meta.backup;
    if (!backup || !fs.existsSync(backup)) {
      failed++;
      results.push({ path: targetPath, ok: false, error: tr('备份文件不存在', 'Backup file not found') });
      continue;
    }
    if (!fs.existsSync(targetPath)) {
      failed++;
      results.push({ path: targetPath, ok: false, error: tr('目标文件不存在', 'Target file not found') });
      continue;
    }

    const originalBuf = fs.readFileSync(backup);
    const actualBackupSha = sha256Buffer(originalBuf);
    let originalSha = meta.original_sha256;
    let legacyResignedSha = null;
    if (actualBackupSha !== meta.original_sha256) {
      if (isLegacyResignedOriginalShaPollution(meta, backup, actualBackupSha)) {
        // Repair the manifest instead of failing forever: keep the backup hash as
        // `original_sha256` and preserve the stale value as the post-sign hash so an already
        // re-signed target is still recognised as restored.
        originalSha = actualBackupSha;
        legacyResignedSha = meta.original_sha256;
        queueManifestUpdate(rawKey, {
          original_sha256: actualBackupSha,
          restored_signed_sha256: meta.original_sha256,
        });
      } else {
        failed++;
        results.push({ path: targetPath, ok: false, error: tr('备份文件 SHA-256 校验失败', 'Backup file SHA-256 verification failed') });
        continue;
      }
    }
    const restoredSignedSha =
      (typeof meta.restored_signed_sha256 === 'string' && meta.restored_signed_sha256) || legacyResignedSha;

    const currentBuf = fs.readFileSync(targetPath);
    const currentSha = sha256Buffer(currentBuf);

    // Idempotent no-op when target on disk is already byte-for-byte identical to the original backup
    if (currentSha === originalSha && !options.force) {
      const verify = analyzeAnyBinaryBuffer(originalBuf, targetPath);
      markRestoredOnce(rawKey);
      results.push({
        path: targetPath,
        ok: true,
        changed: false,
        alreadyRestored: true,
        status: verify.status || 'unpatched',
        format: verify.format || meta.format || null,
        arch: verify.arch || meta.arch || null,
        backup,
      });
      continue;
    }

    // A restored macOS `.app` payload is re-signed by `codesign`, so the bytes on disk are
    // neither the pristine `.orig` copy nor the patched build. Recognise that recorded
    // post-sign hash as "already restored" instead of reporting a foreign modification.
    if (
      restoredSignedSha &&
      currentSha === restoredSignedSha &&
      currentSha !== meta.patched_sha256 &&
      !options.force
    ) {
      const verify = analyzeAnyBinaryBuffer(originalBuf, targetPath);
      markRestoredOnce(rawKey);
      results.push({
        path: targetPath,
        ok: true,
        changed: false,
        alreadyRestored: true,
        signed: true,
        status: verify.status || 'unpatched',
        format: verify.format || meta.format || null,
        arch: verify.arch || meta.arch || null,
        backup,
      });
      continue;
    }

    if (currentSha !== meta.patched_sha256 && !options.force) {
      failed++;
      results.push({
        path: targetPath,
        ok: false,
        error: tr(
          '目标已被更新或改动，未还原（可加 --force 强制覆盖）',
          'Target has been updated or modified since patching; skipped restore (pass --force to overwrite)'
        ),
      });
      continue;
    }

    let signed = false;
    try {
      atomicRestoreFile(targetPath, originalBuf);
      const isMachO = (meta && meta.format === 'Mach-O') || machoUnlock.isMachOBuffer(originalBuf);
      const enclosingMacApp = isMachO ? findEnclosingMacAppBundle(targetPath) : null;
      if (
        enclosingMacApp &&
        platform === 'darwin' &&
        options.skipCodesign !== true
      ) {
        assertNotOfficialAntigravityApp(enclosingMacApp, 're-sign cloned macOS .app bundle after restore');
        signMacAppBundle(enclosingMacApp, targetPath, options);
        signed = true;
      }
    } catch (err) {
      failed++;
      results.push({ path: targetPath, ok: false, error: err.message || String(err) });
      continue;
    }

    // `original_sha256` must keep pointing at the `.orig` backup hash. Re-signing rewrites the
    // Mach-O bytes, so storing the post-sign hash there broke every later restore with
    // "Backup file SHA-256 verification failed" (issue #65); track it separately instead.
    const restoredSignedShaAfterSign = signed ? sha256Buffer(fs.readFileSync(targetPath)) : null;
    if (manifest.entries[rawKey]) {
      queueManifestUpdate(rawKey, {
        ...(signed ? { restored_signed_sha256: restoredSignedShaAfterSign } : {}),
        restored_at: new Date().toISOString(),
      });
    }

    const verify = analyzeAnyBinaryBuffer(originalBuf, targetPath);
    results.push({
      path: targetPath,
      ok: true,
      changed: true,
      ...(signed ? { signed: true } : {}),
      status: verify.status || 'unpatched',
      format: verify.format || meta.format || null,
      arch: verify.arch || meta.arch || null,
      backup,
    });
  }

  if (manifestUpdates.size > 0) {
    try {
      updateManifestEntries(manifestUpdates, options);
    } catch {}
  }

  return {
    ok: failed === 0,
    manifestPath: getManifestPath(options),
    results,
  };
}

function findEnclosingMacAppBundle(filePath) {
  let cur = path.resolve(filePath);
  while (true) {
    if (cur.toLowerCase().endsWith('.app') && fs.existsSync(path.join(cur, 'Contents'))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

function signMacAppBundle(appDir, lsPath, options = {}) {
  const spawnImpl = options.spawnSync || spawnSync;
  const srcAppForEnt = options.entitlementSourceApp || appDir;
  const srcLsForEnt = options.entitlementSourceLs || lsPath;

  const macOsExecDir = path.join(appDir, 'Contents', 'MacOS');
  if (fs.existsSync(macOsExecDir) && fs.statSync(macOsExecDir).isDirectory()) {
    for (const execName of ['Antigravity', 'Antigravity IDE']) {
      const mainExec = path.join(macOsExecDir, execName);
      if (fs.existsSync(mainExec) && fs.statSync(mainExec).isFile()) {
        const stMain = fs.statSync(mainExec);
        const tmpInode = `${mainExec}.tmp_inode_${process.pid}`;
        fs.copyFileSync(mainExec, tmpInode);
        fs.chmodSync(tmpInode, stMain.mode & 0o777);
        fs.renameSync(tmpInode, mainExec);
      }
    }
  }

  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-mac-ent-'));
  try {
    const entApp = path.join(workDir, 'app.entitlements');
    const entLs = path.join(workDir, 'ls.entitlements');
    const rEntApp = spawnImpl('codesign', ['-d', '--entitlements', '-', '--xml', srcAppForEnt], { encoding: 'utf8' });
    const rEntLs = spawnImpl('codesign', ['-d', '--entitlements', '-', '--xml', srcLsForEnt], { encoding: 'utf8' });

    fs.writeFileSync(
      entApp,
      rEntApp.stdout && rEntApp.stdout.trim()
        ? rEntApp.stdout
        : '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict/></plist>\n',
      'utf8'
    );
    fs.writeFileSync(
      entLs,
      rEntLs.stdout && rEntLs.stdout.trim()
        ? rEntLs.stdout
        : '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>com.apple.security.cs.allow-jit</key><true/><key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/><key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>\n',
      'utf8'
    );

    const signId = options.signIdentity || '-';
    const lsIdent = cliUnlock.extractCodeSignIdentifier(srcLsForEnt, 'language_server', spawnImpl) || 'language_server';
    const lsSignArgs = ['--force', '--sign', signId, '--identifier', lsIdent];
    const appSignArgs = ['--force', '--sign', signId];
    if (signId !== '-') {
      lsSignArgs.push('--timestamp=none');
      appSignArgs.push('--timestamp=none');
    }
    lsSignArgs.push('--options', 'runtime', '--entitlements', entLs, lsPath);
    appSignArgs.push('--entitlements', entApp, appDir);

    const s1 = spawnImpl('codesign', lsSignArgs, { encoding: 'utf8' });
    if (s1.status !== 0) {
      throw new Error(tr(`codesign language_server 失败: ${s1.stderr || s1.stdout}`, `codesign language_server failed: ${s1.stderr || s1.stdout}`));
    }
    const s2 = spawnImpl('codesign', appSignArgs, { encoding: 'utf8' });
    if (s2.status !== 0) {
      throw new Error(tr(`codesign .app 失败: ${s2.stderr || s2.stdout}`, `codesign .app failed: ${s2.stderr || s2.stdout}`));
    }
    const v1 = spawnImpl('codesign', ['--verify', '--strict', lsPath], { encoding: 'utf8' });
    if (v1.status !== 0) {
      throw new Error(tr(`codesign 校验 language_server 失败: ${v1.stderr || v1.stdout}`, `codesign verification of language_server failed: ${v1.stderr || v1.stdout}`));
    }
    const v2 = spawnImpl('codesign', ['--verify', '--strict', appDir], { encoding: 'utf8' });
    if (v2.status !== 0) {
      throw new Error(tr(`codesign 校验 .app 失败: ${v2.stderr || v2.stdout}`, `codesign verification of .app failed: ${v2.stderr || v2.stdout}`));
    }
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

// ============================================================================
// 4. Cross-Platform Isolated Desktop Copy Builder (`build-desktop`)
// ============================================================================

function cloneDirectoryPreservePlatform(srcDir, destDir, platform = process.platform) {
  if (platform === 'darwin') {
    const r = spawnSync('cp', ['-R', '-p', srcDir, destDir], { encoding: 'utf8' });
    if (r.status === 0) return;
  } else if (platform === 'linux') {
    const r = spawnSync('cp', ['-a', srcDir, destDir], { encoding: 'utf8' });
    if (r.status === 0) return;
  } else if (platform === 'win32') {
    const robocopy = findCommandInPath('robocopy');
    if (robocopy) {
      fs.mkdirSync(destDir, { recursive: true });
      const r = spawnSync(
        robocopy,
        [srcDir, destDir, '/E', '/COPY:DAT', '/R:2', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP'],
        { encoding: 'utf8' }
      );
      if (typeof r.status === 'number' && r.status < 8) return;
    }
  }
  fs.cpSync(srcDir, destDir, {
    recursive: true,
    verbatimSymlinks: true,
    errorOnExist: false,
  });
}

function moveDirectorySafe(srcDir, destDir, platform = process.platform) {
  assertNotOfficialAntigravityApp(destDir, 'move cloned desktop directory');
  fs.mkdirSync(path.dirname(destDir), { recursive: true });
  try {
    fs.renameSync(srcDir, destDir);
    return;
  } catch (err) {
    if (!err || err.code !== 'EXDEV') throw err;
  }
  if (platform !== 'win32') {
    const r = spawnSync('mv', ['-f', srcDir, destDir], { encoding: 'utf8' });
    if (r.status === 0) return;
  }
  cloneDirectoryPreservePlatform(srcDir, destDir, platform);
  removeDirectoryForceWritable(srcDir);
}

function stopWindowsProcessesUnderDir(targetDir, options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32' || !fs.existsSync(targetDir)) return;
  const spawnImpl = options.spawnSync || spawnSync;
  try {
    const psCmd =
      '$p = ([System.IO.Path]::GetFullPath($env:AG_STOP_DIR).TrimEnd("\\") + "\\").ToLowerInvariant(); ' +
      '$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ' +
      'Where-Object { $_.ExecutablePath -and $_.ExecutablePath.ToLowerInvariant().StartsWith($p) }); ' +
      'foreach ($proc in $procs) { Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue }; ' +
      'if ($procs.Count -gt 0) { Start-Sleep -Milliseconds 600 }';
    spawnImpl('powershell', ['-NoProfile', '-Command', psCmd], {
      encoding: 'utf8',
      timeout: 10000,
      env: { ...process.env, AG_STOP_DIR: targetDir },
    });
  } catch {}
}

function makeTreeWritableRecursive(targetPath) {
  let lst;
  try {
    lst = fs.lstatSync(targetPath);
  } catch {
    return;
  }
  if (lst.isSymbolicLink()) return;
  try {
    const minPerm = lst.isDirectory() ? 0o700 : 0o600;
    if ((lst.mode & minPerm) !== minPerm) {
      fs.chmodSync(targetPath, (lst.mode & 0o777) | minPerm);
    }
  } catch {}
  if (lst.isDirectory()) {
    let entries = [];
    try {
      entries = fs.readdirSync(targetPath);
    } catch {
      return;
    }
    for (const name of entries) {
      makeTreeWritableRecursive(path.join(targetPath, name));
    }
  }
}

function removeDirectoryForceWritable(dirPath) {
  if (!fs.existsSync(dirPath)) return;
  assertNotOfficialAntigravityApp(dirPath, 'remove previous cloned desktop copy');
  makeTreeWritableRecursive(dirPath);
  fs.rmSync(dirPath, {
    recursive: true,
    force: true,
    maxRetries: 5,
    retryDelay: 200,
  });
}

function findCommandInPath(cmdName) {
  const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const dir of pathDirs) {
    for (const ext of exts) {
      const full = path.join(dir, cmdName + ext);
      try {
        if (fs.existsSync(full) && fs.statSync(full).isFile()) {
          return full;
        }
      } catch {}
    }
  }
  return null;
}

function collectOfficialDesktopSourceCandidates(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();

  if (platform === 'darwin') {
    const cands = [
      '/Applications/Antigravity.app.orig',
      '/Applications/Antigravity.app',
      '/Applications/Antigravity IDE.app.orig',
      '/Applications/Antigravity IDE.app',
      path.join(homeDir, 'Applications', 'Antigravity.app.orig'),
      path.join(homeDir, 'Applications', 'Antigravity.app'),
      path.join(homeDir, 'Applications', 'Antigravity IDE.app.orig'),
      path.join(homeDir, 'Applications', 'Antigravity IDE.app'),
    ];
    return cands;
  }

  if (platform === 'win32') {
    const localBase =
      options.localAppData ||
      (options.homeDir ? path.join(homeDir, 'AppData', 'Local') : process.env.LOCALAPPDATA || path.join(homeDir, 'AppData', 'Local'));
    const dirNames = [
      'Antigravity.orig',
      'Antigravity',
      'antigravity',
      'Antigravity IDE.orig',
      'Antigravity IDE',
      'antigravity-ide.orig',
      'antigravity-ide',
    ];
    const cands = dirNames.map((n) => path.join(localBase, 'Programs', n));
    if (!options.homeDir) {
      for (const envKey of ['PROGRAMFILES', 'PROGRAMFILES(X86)']) {
        if (process.env[envKey]) {
          for (const n of dirNames) {
            cands.push(path.join(process.env[envKey], n));
          }
        }
      }
    }
    return cands;
  }

  // Linux
  const xdgDataHome =
    options.xdgDataHome ||
    (options.homeDir ? path.join(homeDir, '.local', 'share') : process.env.XDG_DATA_HOME || path.join(homeDir, '.local', 'share'));
  const cands = [];
  if (!options.homeDir) {
    cands.push(
      '/opt/Antigravity.orig',
      '/opt/Antigravity',
      '/opt/antigravity.orig',
      '/opt/antigravity',
      '/opt/antigravity-ide.orig',
      '/opt/antigravity-ide',
      '/opt/Antigravity-IDE.orig',
      '/opt/Antigravity-IDE',
      '/opt/Antigravity IDE.orig',
      '/opt/Antigravity IDE',
      '/usr/share/antigravity.orig',
      '/usr/share/antigravity',
      '/usr/share/antigravity-ide.orig',
      '/usr/share/antigravity-ide',
      '/usr/lib/antigravity',
      '/usr/lib/antigravity-ide'
    );
  }
  cands.push(
    path.join(xdgDataHome, 'antigravity'),
    path.join(xdgDataHome, 'antigravity-ide'),
    path.join(homeDir, '.local', 'opt', 'antigravity', 'current'),
    path.join(homeDir, 'opt', 'Antigravity-IDE'),
    path.join(homeDir, 'opt', 'Antigravity IDE'),
    path.join(homeDir, 'Antigravity-x64'),
    path.join(homeDir, 'Antigravity-arm64'),
    path.join(homeDir, 'Antigravity'),
    path.join(homeDir, 'Antigravity-IDE'),
    path.join(homeDir, 'Antigravity IDE')
  );
  if (!options.homeDir) {
    for (const cmd of ['antigravity', 'antigravity-ide']) {
      const whichBin = findCommandInPath(cmd);
      if (whichBin) {
        try {
          const binDir = path.dirname(fs.realpathSync(whichBin));
          if (binDir !== '/usr/bin' && binDir !== '/usr/local/bin' && binDir !== '/bin') {
            cands.push(binDir);
          }
        } catch {}
      }
    }
  }
  return cands;
}

/**
 * Detect whether `dirPath` is a standalone Antigravity IDE v2.6.0+ installation directory
 * that no longer bundles `language_server` locally and instead spawns `~/.gemini/bin/agy[.exe] --hub`.
 */
function isStandaloneIdeInstallWithoutLs(dirPath) {
  if (!dirPath || typeof dirPath !== 'string' || !fs.existsSync(dirPath)) return false;
  let st;
  try {
    st = fs.statSync(dirPath);
  } catch {
    return false;
  }
  if (!st.isDirectory()) return false;

  const resolvedLs = desktopUnlock.resolveAnyDesktopTarget(dirPath);
  if (resolvedLs.targetPath && fs.existsSync(resolvedLs.targetPath) && fs.statSync(resolvedLs.targetPath).isFile()) {
    return false;
  }

  // Direct standalone IDE executable markers across Windows, macOS, and Linux
  const directMarkers = [
    path.join(dirPath, 'Antigravity IDE.exe'),
    path.join(dirPath, '_', 'Antigravity IDE.exe'),
    path.join(dirPath, 'Contents', 'MacOS', 'Antigravity IDE'),
    path.join(dirPath, 'antigravity-ide'),
    path.join(dirPath, 'Antigravity-IDE', 'antigravity-ide'),
  ];
  for (const m of directMarkers) {
    try {
      if (fs.existsSync(m) && fs.statSync(m).isFile()) return true;
    } catch {}
  }

  // Fallback: inspect resources/app/package.json or resources/app/product.json for Antigravity IDE product identity
  for (const metaRel of [
    ['resources', 'app', 'package.json'],
    ['resources', 'app', 'product.json'],
    ['Contents', 'Resources', 'app', 'package.json'],
    ['Contents', 'Resources', 'app', 'product.json'],
  ]) {
    const metaPath = path.join(dirPath, ...metaRel);
    try {
      if (fs.existsSync(metaPath) && fs.statSync(metaPath).isFile()) {
        const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        const prod = String(parsed?.productName || parsed?.nameLong || parsed?.applicationName || parsed?.name || '').toLowerCase();
        if (prod === 'antigravity ide' || prod === 'antigravity-ide') {
          return true;
        }
      }
    } catch {}
  }

  return false;
}

function detectOfficialDesktopSourceDir(options = {}) {
  const platform = options.platform || process.platform;
  const excludeReal =
    options.excludeDir && fs.existsSync(options.excludeDir)
      ? fs.realpathSync(options.excludeDir)
      : options.excludeDir
        ? path.resolve(options.excludeDir)
        : null;

  for (const cand of collectOfficialDesktopSourceCandidates(options)) {
    if (!fs.existsSync(cand)) continue;
    let candReal = path.resolve(cand);
    try { candReal = fs.realpathSync(cand); } catch {}
    if (excludeReal && candReal === excludeReal) continue;

    const ls =
      platform === 'darwin'
        ? machoUnlock.resolveDesktopLanguageServerPath(cand)
        : platform === 'win32'
          ? peUnlock.resolveWindowsDesktopLanguageServerPath(cand)
          : elfUnlock.resolveLinuxDesktopLanguageServerPath(cand);
    if (fs.existsSync(ls) && fs.statSync(ls).isFile()) {
      return platform === 'darwin' ? cand : path.resolve(cand);
    }
  }
  return null;
}

function detectStandaloneIdeWithoutBundledLs(options = {}) {
  const excludeReal =
    options.excludeDir && fs.existsSync(options.excludeDir)
      ? fs.realpathSync(options.excludeDir)
      : options.excludeDir
        ? path.resolve(options.excludeDir)
        : null;

  for (const cand of collectOfficialDesktopSourceCandidates(options)) {
    if (!fs.existsSync(cand)) continue;
    let candReal = path.resolve(cand);
    try { candReal = fs.realpathSync(cand); } catch {}
    if (excludeReal && candReal === excludeReal) continue;
    if (isStandaloneIdeInstallWithoutLs(cand)) {
      return path.resolve(cand);
    }
  }
  return null;
}

function getDefaultClonedDesktopDir(options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'darwin') return DEFAULT_CLONED_MAC_APP;
  if (platform === 'win32') return desktopUnlock.getDefaultClonedWindowsAppDir(options);
  return desktopUnlock.getDefaultClonedLinuxAppDir(options);
}

function unlockStandaloneIdeSharedBackend(ideDir, options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const vscodeAgy = vscodeUnlock.getVSCodeAgyBinaryPath({ homeDir, platform });

  if (!fs.existsSync(vscodeAgy)) {
    throw new Error(
      tr(
        `检测到独立版 Antigravity IDE 2.6+ (${ideDir})：新版不再内置 language_server，改由内置扩展自动下载并运行 ${vscodeAgy}。当前尚未发现该后端文件，请先启动一次 Antigravity IDE 等待内置扩展完成后端下载，再执行 node unlock.js patch（或 node unlock.js build-desktop）。`,
        `Detected standalone Antigravity IDE 2.6+ (${ideDir}): v2.6+ no longer bundles language_server locally and instead downloads and spawns ${vscodeAgy}. That backend binary has not been downloaded yet; launch Antigravity IDE once so its built-in extension finishes downloading the backend, then re-run node unlock.js patch (or node unlock.js build-desktop).`
      )
    );
  }

  if (options.stageOnly) {
    const analyzed = vscodeUnlock.runVSCodeAntigravityRegionUnlock({
      action: 'analyze',
      platform,
      homeDir,
      stateDir: options.stateDir,
    });
    if (!analyzed.ok || !analyzed.found || (analyzed.status !== 'patched' && analyzed.status !== 'unpatched')) {
      throw new Error(
        analyzed.error ||
          analyzed.reason ||
          tr(`分析独立版 Antigravity IDE 共享后端失败: ${vscodeAgy}`, `Failed to analyze standalone Antigravity IDE shared backend: ${vscodeAgy}`)
      );
    }
    return {
      ok: true,
      mode: 'shared_agy_backend',
      stageOnly: true,
      source_dir: ideDir,
      app_dir: ideDir,
      language_server: analyzed.realPath || vscodeAgy,
      backend_binary: analyzed.realPath || vscodeAgy,
      desktop_entry: null,
      asar_header_sha256: null,
      format: analyzed.format,
      arch: analyzed.arch,
      status: analyzed.status,
      changed: false,
    };
  }

  const applied = vscodeUnlock.runVSCodeAntigravityRegionUnlock({
    action: 'apply',
    platform,
    homeDir,
    stateDir: options.stateDir,
    skipCodesign: options.skipCodesign,
    spawnSync: options.spawnSync,
  });
  if (!applied.ok) {
    throw new Error(
      applied.error ||
        tr(`解锁独立版 Antigravity IDE 共享后端失败: ${vscodeAgy}`, `Failed to unlock standalone Antigravity IDE shared backend: ${vscodeAgy}`)
    );
  }

  return {
    ok: true,
    mode: 'shared_agy_backend',
    source_dir: ideDir,
    app_dir: ideDir,
    language_server: applied.targetPath || vscodeAgy,
    backend_binary: applied.targetPath || vscodeAgy,
    desktop_entry: null,
    asar_header_sha256: null,
    format: applied.format,
    arch: applied.arch,
    status: 'patched',
    changed: Boolean(applied.changed),
    backup: applied.backupPath || null,
  };
}

function runBuildDesktop(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const destDir = options.appDir
    ? path.resolve(expandHomePath(options.appDir, homeDir))
    : getDefaultClonedDesktopDir({ ...options, platform, homeDir });

  assertNotOfficialAntigravityApp(destDir, 'build isolated desktop copy');

  const srcDir = options.srcDir
    ? path.resolve(expandHomePath(options.srcDir, homeDir))
    : detectOfficialDesktopSourceDir({ ...options, platform, homeDir, excludeDir: destDir });

  if (!srcDir || !fs.existsSync(srcDir) || !fs.statSync(srcDir).isDirectory()) {
    if (!options.srcDir) {
      const standaloneIdeDir = detectStandaloneIdeWithoutBundledLs({
        ...options,
        platform,
        homeDir,
        excludeDir: destDir,
      });
      if (standaloneIdeDir) {
        return unlockStandaloneIdeSharedBackend(standaloneIdeDir, { ...options, platform, homeDir });
      }
    }
    throw new Error(
      tr(
        '未找到官方 Antigravity 桌面目录，请通过 --from <path> 指定源目录',
        'Official Antigravity Desktop directory not found; specify source directory via --from <path>'
      )
    );
  }

  const srcResolved = desktopUnlock.resolveAnyDesktopTarget(srcDir);
  if (!srcResolved.targetPath || !fs.existsSync(srcResolved.targetPath)) {
    if (isStandaloneIdeInstallWithoutLs(srcDir)) {
      return unlockStandaloneIdeSharedBackend(srcDir, { ...options, platform, homeDir });
    }
    throw new Error(
      tr(
        `源目录中未找到 language_server 可执行文件: ${srcDir}`,
        `language_server executable not found in source directory: ${srcDir}`
      )
    );
  }

  if (!options.stageOnly && fs.existsSync(destDir) && options.noOverwrite) {
    throw new Error(
      tr(
        `目标目录已存在且指定了 --no-overwrite: ${destDir}`,
        `Destination directory already exists and --no-overwrite was specified: ${destDir}`
      )
    );
  }

  const isMacTarget = platform === 'darwin' || destDir.toLowerCase().endsWith('.app');
  const parentDir = options.stageOnly || isMacTarget ? os.tmpdir() : path.dirname(destDir) || os.tmpdir();
  fs.mkdirSync(parentDir, { recursive: true });
  const stageRoot = fs.mkdtempSync(path.join(parentDir, '.ag-desktop-stage-'));
  const stageApp = path.join(stageRoot, path.basename(destDir));

  let asarHeaderSha256 = null;
  let desktopEntryPath = null;

  try {
    cloneDirectoryPreservePlatform(srcDir, stageApp, platform);

    // Unprivileged Linux userns sandbox adaptation: non-root copies lose root:4755 SUID on chrome-sandbox
    const sandboxBin = path.join(stageApp, 'chrome-sandbox');
    if (
      srcResolved.kind === 'elf' &&
      typeof process.geteuid === 'function' &&
      process.geteuid() !== 0
    ) {
      try {
        if (fs.lstatSync(sandboxBin)) fs.unlinkSync(sandboxBin);
      } catch {}
    }

    const stageTarget = desktopUnlock.resolveAnyDesktopTarget(stageApp);
    if (!stageTarget.targetPath || !fs.existsSync(stageTarget.targetPath)) {
      throw new Error(tr('克隆副本中缺少 language_server 可执行文件', 'Cloned copy is missing the language_server executable'));
    }

    try {
      const lsSt = fs.statSync(stageTarget.targetPath);
      if ((lsSt.mode & 0o200) === 0) {
        fs.chmodSync(stageTarget.targetPath, lsSt.mode | 0o200);
      }
    } catch {}

    const patchRes = desktopUnlock.applyDesktopRegionUnlock(stageTarget.targetPath);
    if (!patchRes.ok) {
      throw new Error(
        patchRes.error ||
          tr('桌面端 language_server 地区限制分支修补失败', 'Failed to patch desktop language_server region restriction branch')
      );
    }

    const winMainExe = fs.existsSync(path.join(stageApp, 'Antigravity.exe'))
      ? path.join(stageApp, 'Antigravity.exe')
      : path.join(stageApp, 'Antigravity IDE.exe');

    if (options.withRemoteSsh) {
      const isMacBundle = stageTarget.kind === 'macho' && stageApp.toLowerCase().endsWith('.app');
      const srcAsar = isMacBundle
        ? path.join(srcDir, 'Contents', 'Resources', 'app.asar')
        : path.join(srcDir, 'resources', 'app.asar');
      const stageAsar = isMacBundle
        ? path.join(stageApp, 'Contents', 'Resources', 'app.asar')
        : path.join(stageApp, 'resources', 'app.asar');
      if (!fs.existsSync(srcAsar)) {
        throw new Error(tr(`未找到源 ASAR 文件: ${srcAsar}`, `Source ASAR file not found: ${srcAsar}`));
      }
      const macInfoPlist = path.join(stageApp, 'Contents', 'Info.plist');
      const asarRes = sshAsarUnlock.injectRemoteSshRegionIntoAsar({
        srcAsar,
        destAsar: stageAsar,
        exePath: stageTarget.kind === 'pe' && fs.existsSync(winMainExe) ? winMainExe : null,
        plistPath: isMacBundle && fs.existsSync(macInfoPlist) ? macInfoPlist : null,
      });
      if (!asarRes.ok) {
        throw new Error(
          asarRes.error ||
            tr('注入 Remote SSH ASAR 自动解锁钩子失败', 'Failed to inject Remote SSH ASAR auto-unlock hook')
        );
      }
      asarHeaderSha256 = asarRes.headerSha256;
    }

    // Windows 11 optional local Authenticode self-signing
    if (
      stageTarget.kind === 'pe' &&
      platform === 'win32' &&
      (options.selfSign || options.certThumbprint) &&
      options.skipCodesign !== true
    ) {
      const signTargets = [stageTarget.targetPath];
      if (options.withRemoteSsh && fs.existsSync(winMainExe)) {
        signTargets.push(winMainExe);
      }
      signWindowsPeFiles(signTargets, options);
    }

    // macOS .app bundle inode refresh + codesign re-signing
    if (stageTarget.kind === 'macho' && stageApp.toLowerCase().endsWith('.app') && platform === 'darwin' && options.skipCodesign !== true) {
      signMacAppBundle(stageApp, stageTarget.targetPath, {
        ...options,
        entitlementSourceApp: srcDir,
        entitlementSourceLs: srcResolved.targetPath,
      });
    }

    const verify = desktopUnlock.analyzeDesktopRegionUnlock(stageTarget.targetPath);
    if (!verify.ok || verify.status !== 'patched') {
      throw new Error(
        verify.error ||
          tr('修补后桌面端 language_server 状态校验失败', 'Post-patch desktop language_server status verification failed')
      );
    }

    if (options.stageOnly) {
      return {
        ok: true,
        mode: 'cloned_desktop',
        stageOnly: true,
        source_dir: srcDir,
        app_dir: stageApp,
        language_server: stageTarget.targetPath,
        desktop_entry: null,
        asar_header_sha256: asarHeaderSha256,
        format: verify.format,
        arch: verify.arch,
        status: verify.status,
      };
    }

    if (fs.existsSync(destDir)) {
      stopWindowsProcessesUnderDir(destDir, options);
      removeDirectoryForceWritable(destDir);
    }
    moveDirectorySafe(stageApp, destDir, platform);

    if (process.platform === 'darwin' && destDir.toLowerCase().endsWith('.app')) {
      spawnSync('xattr', ['-dr', 'com.apple.quarantine', destDir], { stdio: 'ignore' });
    }

    if (options.createShortcut) {
      const linMainBin = fs.existsSync(path.join(destDir, 'antigravity'))
        ? path.join(destDir, 'antigravity')
        : path.join(destDir, 'antigravity-ide');
      const winMainBin = fs.existsSync(path.join(destDir, 'Antigravity.exe'))
        ? path.join(destDir, 'Antigravity.exe')
        : path.join(destDir, 'Antigravity IDE.exe');
      if (srcResolved.kind === 'elf' && fs.existsSync(linMainBin)) {
        const xdgDataBase =
          options.xdgDataHome ||
          (options.homeDir ? path.join(homeDir, '.local', 'share') : process.env.XDG_DATA_HOME || path.join(homeDir, '.local', 'share'));
        const appsDir = path.join(xdgDataBase, 'applications');
        fs.mkdirSync(appsDir, { recursive: true });
        desktopEntryPath = path.join(appsDir, 'antigravity-unlocked.desktop');
        let iconPath = 'antigravity';
        for (const rel of [
          path.join('resources', 'app', 'resources', 'linux', 'code.png'),
          path.join('resources', 'app', 'out', 'media', 'code-icon.svg'),
        ]) {
          const candIcon = path.join(destDir, rel);
          if (fs.existsSync(candIcon)) {
            iconPath = candIcon;
            break;
          }
        }
        const desktopBody =
          '[Desktop Entry]\n' +
          'Name=Antigravity Unlocked\n' +
          'Comment=Google Antigravity Desktop (Region Unlocked Copy)\n' +
          `Exec="${linMainBin}" %F\n` +
          `Icon=${iconPath}\n` +
          'Terminal=false\n' +
          'Type=Application\n' +
          'Categories=Development;IDE;\n' +
          'StartupWMClass=Antigravity\n';
        fs.writeFileSync(desktopEntryPath, desktopBody, { encoding: 'utf8', mode: 0o644 });
      } else if (srcResolved.kind === 'pe' && process.platform === 'win32' && fs.existsSync(winMainBin)) {
        const psShortcut =
          '$desk = [Environment]::GetFolderPath("Desktop"); ' +
          '$lnk = Join-Path $desk "Antigravity Unlocked.lnk"; ' +
          '$sh = New-Object -ComObject WScript.Shell; ' +
          '$sc = $sh.CreateShortcut($lnk); ' +
          '$sc.TargetPath = $env:AG_TARGET_EXE; ' +
          '$sc.WorkingDirectory = $env:AG_TARGET_DIR; ' +
          '$sc.IconLocation = "$($env:AG_TARGET_EXE),0"; ' +
          '$sc.Description = "Antigravity Desktop (Region Unlocked Copy)"; ' +
          '$sc.Save(); Write-Output $lnk';
        const rLnk = spawnSync('powershell', ['-NoProfile', '-Command', psShortcut], {
          encoding: 'utf8',
          env: { ...process.env, AG_TARGET_EXE: winMainBin, AG_TARGET_DIR: destDir },
        });
        if (rLnk.status === 0 && rLnk.stdout.trim()) {
          desktopEntryPath = rLnk.stdout.trim().split(/\r?\n/).pop();
        }
      } else if (srcResolved.kind === 'macho' && destDir.toLowerCase().endsWith('.app')) {
        const desktopDir = options.desktopDir || path.join(homeDir, 'Desktop');
        if (fs.existsSync(desktopDir)) {
          const linkPath = path.join(desktopDir, 'Antigravity Unlocked.app');
          try {
            if (fs.lstatSync(linkPath).isSymbolicLink()) fs.unlinkSync(linkPath);
          } catch {}
          if (!fs.existsSync(linkPath)) {
            fs.symlinkSync(destDir, linkPath);
            desktopEntryPath = linkPath;
          }
        }
      }
    }

    const finalTarget = desktopUnlock.resolveAnyDesktopTarget(destDir);
    return {
      ok: true,
      mode: 'cloned_desktop',
      source_dir: srcDir,
      app_dir: destDir,
      language_server: finalTarget.targetPath,
      desktop_entry: desktopEntryPath,
      asar_header_sha256: asarHeaderSha256,
      format: verify.format,
      arch: verify.arch,
      status: verify.status,
    };
  } finally {
    if (!options.stageOnly && fs.existsSync(stageRoot)) {
      fs.rmSync(stageRoot, { recursive: true, force: true });
    }
  }
}


function signWindowsPeFiles(filePaths, options = {}) {
  const spawnImpl = options.spawnSync || spawnSync;
  const thumbprint = options.certThumbprint ? String(options.certThumbprint).trim() : '';
  const psScript = [
    '$ErrorActionPreference = "Stop"',
    '$thumb = $env:AG_CERT_THUMBPRINT',
    '$cert = $null',
    'if (-not [string]::IsNullOrWhiteSpace($thumb)) {',
    '  $cert = Get-ChildItem -Path Cert:\\CurrentUser\\My, Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1',
    '  if (-not $cert) { throw ("Certificate not found: " + $thumb) }',
    '} else {',
    '  $subject = "CN=Antigravity Unlocked Local Code Signing"',
    '  $cert = Get-ChildItem -Path Cert:\\CurrentUser\\My -CodeSigningCert -ErrorAction SilentlyContinue | Where-Object { ($_.Subject -eq $subject) -and ($_.NotAfter -gt (Get-Date)) } | Select-Object -First 1',
    '  if (-not $cert) { $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject -CertStoreLocation "Cert:\\CurrentUser\\My" }',
    '}',
    '$targets = $env:AG_SIGN_TARGETS -split "\\|" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }',
    'foreach ($t in $targets) { Set-AuthenticodeSignature -FilePath $t -Certificate $cert -HashAlgorithm SHA256 | Out-Null }',
  ].join('; ');
  const res = spawnImpl('powershell', ['-NoProfile', '-Command', psScript], {
    encoding: 'utf8',
    env: {
      ...process.env,
      AG_CERT_THUMBPRINT: thumbprint,
      AG_SIGN_TARGETS: filePaths.join('|'),
    },
  });
  if (res.status !== 0) {
    throw new Error(
      tr(
        `Windows Authenticode 签名失败: ${(res.stderr || res.stdout || '').trim()}`,
        `Windows Authenticode signing failed: ${(res.stderr || res.stdout || '').trim()}`
      )
    );
  }
}

function removeIsolatedDesktopCopy(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const destDir = options.appDir
    ? path.resolve(expandHomePath(options.appDir, homeDir))
    : getDefaultClonedDesktopDir({ ...options, platform, homeDir });

  assertNotOfficialAntigravityApp(destDir, 'remove isolated desktop copy');

  let removedApp = null;
  let removedShortcut = null;

  if (fs.existsSync(destDir)) {
    if (platform === 'win32') {
      stopWindowsProcessesUnderDir(destDir, options);
    }
    removeDirectoryForceWritable(destDir);
    removedApp = destDir;
  }

  const defaultDestDir = path.resolve(getDefaultClonedDesktopDir({ ...options, platform, homeDir }));
  const isDefaultTarget = !options.appDir || destDir.toLowerCase() === defaultDestDir.toLowerCase();

  if (platform === 'win32' && isDefaultTarget) {
    let desktopDir = options.desktopDir || null;
    if (!desktopDir && process.platform === 'win32') {
      const rDesk = (options.spawnSync || spawnSync)(
        'powershell',
        ['-NoProfile', '-Command', '[Environment]::GetFolderPath("Desktop")'],
        { encoding: 'utf8' }
      );
      if (rDesk.status === 0 && rDesk.stdout && rDesk.stdout.trim()) {
        desktopDir = rDesk.stdout.trim().split(/\r?\n/).pop();
      }
    }
    desktopDir = desktopDir || path.join(homeDir, 'Desktop');
    const lnkPath = path.join(desktopDir, 'Antigravity Unlocked.lnk');
    if (fs.existsSync(lnkPath)) {
      fs.unlinkSync(lnkPath);
      removedShortcut = lnkPath;
    }
  } else if (platform === 'darwin') {
    const desktopDir = options.desktopDir || path.join(homeDir, 'Desktop');
    const linkPath = path.join(desktopDir, 'Antigravity Unlocked.app');
    try {
      if (fs.lstatSync(linkPath).isSymbolicLink()) {
        const linkTarget = path.resolve(desktopDir, fs.readlinkSync(linkPath));
        if (isDefaultTarget || linkTarget.toLowerCase() === destDir.toLowerCase()) {
          fs.unlinkSync(linkPath);
          removedShortcut = linkPath;
        }
      }
    } catch {}
  } else if (platform === 'linux' && isDefaultTarget) {
    const xdgDataBase =
      options.xdgDataHome ||
      (options.homeDir
        ? path.join(homeDir, '.local', 'share')
        : process.env.XDG_DATA_HOME || path.join(homeDir, '.local', 'share'));
    const entryPath = path.join(xdgDataBase, 'applications', 'antigravity-unlocked.desktop');
    if (fs.existsSync(entryPath)) {
      fs.unlinkSync(entryPath);
      removedShortcut = entryPath;
    }
  }

  return {
    ok: true,
    platform,
    appDir: destDir,
    existed: Boolean(removedApp || removedShortcut),
    removedApp,
    removedShortcut,
  };
}

function detectBinaryFileFormat(filePath) {
  const resolved = path.resolve(expandHomePath(filePath));
  if (!fs.existsSync(resolved)) {
    throw new Error(tr(`目标路径不存在: ${resolved}`, `Target path does not exist: ${resolved}`));
  }
  const st = fs.statSync(resolved);
  if (st.isDirectory()) {
    if (resolved.toLowerCase().endsWith('.app')) return 'macho';
    const dt = desktopUnlock.resolveAnyDesktopTarget(resolved);
    if (dt && dt.kind) return dt.kind;
    throw new Error(tr(`无法识别目录中的目标二进制格式: ${resolved}`, `Unable to detect binary format in directory: ${resolved}`));
  }
  const fd = fs.openSync(resolved, 'r');
  try {
    const header = Buffer.alloc(4);
    const bytesRead = fs.readSync(fd, header, 0, 4, 0);
    if (bytesRead < 4) {
      throw new Error(tr(`文件过小，无法识别二进制格式: ${resolved}`, `File too small to detect binary format: ${resolved}`));
    }
    if (header.readUInt16LE(0) === IMAGE_DOS_SIGNATURE) return 'pe';
    if (header.readUInt32LE(0) === ELF_MAGIC) return 'elf';
    const magicLE = header.readUInt32LE(0);
    const magicBE = header.readUInt32BE(0);
    const machoMagics = new Set([0xfeedfacf, 0xcffaedfe, 0xfeedface, 0xcefaedfe, 0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca]);
    if (machoMagics.has(magicLE) || machoMagics.has(magicBE)) return 'macho';
  } finally {
    fs.closeSync(fd);
  }
  throw new Error(
    tr(
      `不支持的二进制格式（仅支持 Windows PE32+、macOS Mach-O 与 Linux ELF64）: ${resolved}`,
      `Unsupported binary format (only Windows PE32+, macOS Mach-O, and Linux ELF64 are supported): ${resolved}`
    )
  );
}

function resolveBinaryTargetPath(filePath) {
  const resolved = path.resolve(expandHomePath(filePath));
  if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
    const dt = desktopUnlock.resolveAnyDesktopTarget(resolved);
    if (dt && dt.targetPath) return dt.targetPath;
  }
  return resolved;
}

function analyzeBinaryFile(filePath) {
  const kind = detectBinaryFileFormat(filePath);
  const resolvedTarget = resolveBinaryTargetPath(filePath);
  if (kind === 'pe') return { kind, ...peUnlock.analyzePeRegionUnlock(resolvedTarget) };
  if (kind === 'elf') return { kind, ...elfUnlock.analyzeElfRegionUnlock(resolvedTarget) };
  return { kind: 'macho', ...machoUnlock.analyzeRegionUnlock(resolvedTarget) };
}

function patchBinaryFile(filePath) {
  const kind = detectBinaryFileFormat(filePath);
  const resolvedTarget = resolveBinaryTargetPath(filePath);
  if (kind === 'pe') return { kind, ...peUnlock.patchPeBinaryFile(resolvedTarget) };
  if (kind === 'elf') return { kind, ...elfUnlock.patchElfBinaryFile(resolvedTarget) };
  return { kind: 'macho', ...machoUnlock.applyRegionUnlock(resolvedTarget) };
}

function runUnifiedUnlock(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  let desktop = { skipped: true, reason: 'disabled' };

  if (!options.noDesktop && !options.dryRun) {
    const destDir = options.appDir
      ? path.resolve(expandHomePath(options.appDir, homeDir))
      : getDefaultClonedDesktopDir({ ...options, platform, homeDir });
    const detectedSrc = options.srcDir
      ? path.resolve(expandHomePath(options.srcDir, homeDir))
      : detectOfficialDesktopSourceDir({ ...options, platform, homeDir, excludeDir: destDir });
    const detectedStandalone = !detectedSrc && !options.srcDir
      ? detectStandaloneIdeWithoutBundledLs({ ...options, platform, homeDir, excludeDir: destDir })
      : null;

    if (detectedSrc || detectedStandalone) {
      desktop = runBuildDesktop({ ...options, platform, homeDir });
    } else {
      desktop = { skipped: true, reason: 'not_found' };
    }
  } else if (options.dryRun) {
    desktop = { skipped: true, reason: 'dry_run' };
  }

  const desktopAlreadyHandled = !desktop.skipped && Boolean(desktop.ok);
  const patch = runBatchPatch({
    ...options,
    noDesktop: Boolean(options.noDesktop || desktopAlreadyHandled),
    platform,
    homeDir,
  });

  const desktopOk = desktop.skipped ? true : Boolean(desktop.ok);
  const hasAnyTarget = desktopAlreadyHandled || (patch.results && patch.results.length > 0);
  const ok = desktopOk && !patch.error && (patch.results.length === 0 ? true : Boolean(patch.ok));

  return {
    ok,
    platform,
    arch: process.arch,
    hasAnyTarget,
    desktop,
    patch,
  };
}

// ============================================================================
// 5. Auto-Repair Background Scheduler (Windows `schtasks`, macOS `launchd`, Linux `systemd --user`)
// ============================================================================

function getManagedRuntimeDir(options = {}) {
  const stateDir = getUnlockStateDir(options);
  return path.join(stateDir, 'runtime');
}

function stageManagedRuntime(options = {}) {
  if (options.unlockScriptPath) {
    return options.unlockScriptPath;
  }
  const repoRoot = path.resolve(__dirname, '..');
  const runtimeDir = getManagedRuntimeDir({ ...options, ensureDir: true });
  const stagedUnlockScript = path.join(runtimeDir, 'unlock.js');
  const stagedLibDir = path.join(runtimeDir, 'lib');
  const stagedScriptsDir = path.join(runtimeDir, 'scripts');

  if (path.resolve(repoRoot) === path.resolve(runtimeDir)) {
    return stagedUnlockScript;
  }

  fs.rmSync(runtimeDir, { recursive: true, force: true });
  fs.mkdirSync(runtimeDir, { recursive: true });
  fs.copyFileSync(path.join(repoRoot, 'unlock.js'), stagedUnlockScript);
  fs.cpSync(path.join(repoRoot, 'lib'), stagedLibDir, { recursive: true });
  if (fs.existsSync(path.join(repoRoot, 'scripts'))) {
    fs.cpSync(path.join(repoRoot, 'scripts'), stagedScriptsDir, { recursive: true });
  }
  return stagedUnlockScript;
}

function removeManagedRuntime(options = {}) {
  const runtimeDir = getManagedRuntimeDir({ ...options, ensureDir: false });
  if (!fs.existsSync(runtimeDir)) return null;
  fs.rmSync(runtimeDir, { recursive: true, force: true });
  return runtimeDir;
}

function collectScheduleWatchPaths(options = {}) {
  const platform = options.platform || process.platform;
  const homeDir = options.homeDir || os.homedir();
  const dirs = new Set();

  try {
    const discovered = discoverTargets({ ...options, platform, homeDir });
    const targets = Array.isArray(discovered) ? discovered : discovered?.targets || [];
    for (const item of targets) {
      if (!item || item.exists === false) continue;
      const targetPath = item.realPath || item.path;
      if (targetPath) {
        const dir = path.dirname(targetPath);
        if (fs.existsSync(dir)) dirs.add(dir);
      }
    }
  } catch {}

  const knownDirs = [
    path.join(homeDir, '.gemini', 'bin'),
    path.join(homeDir, '.antigravity-server', 'bin'),
    path.join(homeDir, '.antigravity-hub-server', 'bin'),
  ];
  for (const dir of knownDirs) {
    if (fs.existsSync(dir)) dirs.add(dir);
  }

  return Array.from(dirs);
}

function getSystemdUserUnitPaths(options = {}) {
  const homeDir = options.homeDir || os.homedir();
  const cfgBase =
    options.xdgConfigHome ||
    (options.homeDir ? path.join(homeDir, '.config') : process.env.XDG_CONFIG_HOME || path.join(homeDir, '.config'));
  const dir = path.join(cfgBase, 'systemd', 'user');
  return {
    dir,
    servicePath: path.join(dir, `${SYSTEMD_SERVICE_NAME}.service`),
    timerPath: path.join(dir, `${SYSTEMD_SERVICE_NAME}.timer`),
    pathUnitPath: path.join(dir, `${SYSTEMD_SERVICE_NAME}.path`),
  };
}

function escapeSystemdExecArg(value) {
  const str = String(value || '');
  if (str.includes('\n') || str.includes('\r') || str.includes('\0')) {
    throw new Error(tr('路径包含非法控制字符，无法写入 systemd unit', 'Path contains invalid control characters and cannot be written to systemd unit'));
  }
  return `"${str.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;
}

function shellSingleQuote(value) {
  return `'${String(value || '').replace(/'/g, `'\\''`)}'`;
}

function runSystemctlUser(argv, spawnImpl = spawnSync) {
  try {
    const r = spawnImpl('systemctl', ['--user', ...argv], { encoding: 'utf8', timeout: 15000 });
    return {
      status: r.status ?? 127,
      stdout: String(r.stdout || ''),
      stderr: String(r.stderr || (r.error ? r.error.message : '')),
    };
  } catch (err) {
    return { status: 127, stdout: '', stderr: err.message || String(err) };
  }
}

function installLinuxTimer(options = {}) {
  const interval = Math.max(1, Number.parseInt(String(options.intervalMinutes ?? 10), 10) || 10);
  const nodeExec = options.nodeExecPath || process.execPath;
  const unlockScript = stageManagedRuntime(options);
  const nodeBinDir = path.dirname(nodeExec).replace(/%/g, '%%');
  const { dir, servicePath, timerPath, pathUnitPath } = getSystemdUserUnitPaths(options);
  const spawnImpl = options.spawnSync || spawnSync;
  const watchPaths = collectScheduleWatchPaths({ ...options, platform: 'linux' });
  const usePathTrigger = watchPaths.length > 0 && options.forcePolling !== true;

  fs.mkdirSync(dir, { recursive: true });

  const serviceBody =
    '[Unit]\n' +
    'Description=Antigravity Linux agy/VSCode/language_server region unlock auto-repair (Node.js)\n' +
    'After=default.target\n\n' +
    '[Service]\n' +
    'Type=oneshot\n' +
    `Environment="PATH=${nodeBinDir}:%h/.local/bin:/usr/local/bin:/usr/bin:/bin"\n` +
    `ExecStart=${escapeSystemdExecArg(nodeExec)} ${escapeSystemdExecArg(unlockScript)} patch --quiet\n`;

  fs.writeFileSync(servicePath, serviceBody, 'utf8');

  let activeUnit;
  if (usePathTrigger) {
    const pathLines = watchPaths
      .map((p) => `PathChanged=${p.replace(/%/g, '%%')}`)
      .join('\n');
    const pathBody =
      '[Unit]\n' +
      'Description=Watch Antigravity binaries and re-apply region unlock on update\n\n' +
      '[Path]\n' +
      `${pathLines}\n` +
      'TriggerLimitIntervalSec=10s\n' +
      'TriggerLimitBurst=2\n' +
      `Unit=${SYSTEMD_SERVICE_NAME}.service\n\n` +
      '[Install]\n' +
      'WantedBy=default.target\n';
    fs.writeFileSync(pathUnitPath, pathBody, 'utf8');
    runSystemctlUser(['disable', '--now', `${SYSTEMD_SERVICE_NAME}.timer`], spawnImpl);
    if (fs.existsSync(timerPath)) fs.unlinkSync(timerPath);
    activeUnit = `${SYSTEMD_SERVICE_NAME}.path`;
  } else {
    const timerBody =
      '[Unit]\n' +
      'Description=Periodically re-apply Antigravity Linux region unlock after binary updates\n\n' +
      '[Timer]\n' +
      'OnBootSec=2min\n' +
      `OnUnitActiveSec=${interval}min\n` +
      'AccuracySec=1min\n' +
      `Unit=${SYSTEMD_SERVICE_NAME}.service\n\n` +
      '[Install]\n' +
      'WantedBy=timers.target\n';
    fs.writeFileSync(timerPath, timerBody, 'utf8');
    activeUnit = `${SYSTEMD_SERVICE_NAME}.timer`;
  }

  runSystemctlUser(['daemon-reload'], spawnImpl);
  const enable = runSystemctlUser(['enable', '--now', activeUnit], spawnImpl);

  return {
    ok: enable.status === 0,
    triggerMode: usePathTrigger ? 'path' : 'timer',
    watchPaths,
    runtimeScript: unlockScript,
    intervalMinutes: interval,
    servicePath,
    timerPath,
    pathUnitPath,
    cronFallback: `*/${interval} * * * * ${shellSingleQuote(nodeExec)} ${shellSingleQuote(unlockScript)} patch --quiet`,
    systemctlError: enable.status !== 0 ? (enable.stderr.trim() || enable.stdout.trim()) : null,
  };
}

function uninstallLinuxTimer(options = {}) {
  const { servicePath, timerPath, pathUnitPath } = getSystemdUserUnitPaths(options);
  const spawnImpl = options.spawnSync || spawnSync;
  runSystemctlUser(['disable', '--now', `${SYSTEMD_SERVICE_NAME}.path`], spawnImpl);
  runSystemctlUser(['disable', '--now', `${SYSTEMD_SERVICE_NAME}.timer`], spawnImpl);
  const removed = [];
  for (const p of [pathUnitPath, timerPath, servicePath]) {
    if (fs.existsSync(p)) {
      fs.unlinkSync(p);
      removed.push(p);
    }
  }
  const removedRuntime = removeManagedRuntime(options);
  runSystemctlUser(['daemon-reload'], spawnImpl);
  return { ok: true, removed, removedRuntime };
}

function statusLinuxTimer(options = {}) {
  const { servicePath, timerPath, pathUnitPath } = getSystemdUserUnitPaths(options);
  const spawnImpl = options.spawnSync || spawnSync;
  const serviceExists = fs.existsSync(servicePath);
  const pathUnitExists = fs.existsSync(pathUnitPath);
  const timerExists = fs.existsSync(timerPath);
  const activeUnit = pathUnitExists ? `${SYSTEMD_SERVICE_NAME}.path` : `${SYSTEMD_SERVICE_NAME}.timer`;
  const res = runSystemctlUser(['status', activeUnit, '--no-pager'], spawnImpl);
  return {
    ok: pathUnitExists || timerExists,
    triggerMode: pathUnitExists ? 'path' : 'timer',
    servicePath,
    timerPath,
    pathUnitPath,
    serviceExists,
    pathUnitExists,
    timerExists,
    systemctlStatus: res.status,
    stdout: res.stdout.trimEnd(),
    stderr: res.stderr.trimEnd(),
  };
}

function getWindowsTaskLauncherPath(options = {}) {
  const stateDir = getUnlockStateDir(options);
  return path.join(stateDir, 'antigravity-task-runner.vbs');
}

function installWindowsTask(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32') {
    throw new Error(
      tr(
        'install-task 仅适用于 Windows 11 环境（全平台请使用统一命令 install-schedule）',
        'install-task is only available on Windows 11 (use unified command install-schedule across all OSes)'
      )
    );
  }
  const interval = Math.max(1, Math.min(1439, Number.parseInt(String(options.intervalMinutes ?? 10), 10) || 10));
  const nodeExec = options.nodeExecPath || process.execPath;
  const unlockScript = stageManagedRuntime(options);
  const spawnImpl = options.spawnSync || spawnSync;

  const vbsPath = getWindowsTaskLauncherPath(options);
  const vbsEscape = (s) => String(s).replace(/"/g, '""');
  const vbsBody =
    `Dim sh\r\n` +
    `Set sh = CreateObject("WScript.Shell")\r\n` +
    `sh.Run """${vbsEscape(nodeExec)}"" ""${vbsEscape(unlockScript)}"" patch --quiet", 0, True\r\n`;
  // Windows wscript.exe parses BOM-less UTF-8 as legacy ANSI (e.g. GBK), breaking non-ASCII/CJK paths;
  // UTF-16 LE with BOM (0xFF 0xFE) is natively supported by wscript.exe on all Windows locales.
  const vbsBuf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(vbsBody, 'utf16le')]);
  fs.writeFileSync(vbsPath, vbsBuf);

  const trCmd = `wscript.exe //B //NoLogo "${vbsPath}"`;
  const res = spawnImpl(
    'schtasks',
    ['/Create', '/SC', 'MINUTE', '/MO', String(interval), '/TN', WINDOWS_TASK_NAME, '/TR', trCmd, '/F'],
    { encoding: 'utf8' }
  );
  if (res.status !== 0) {
    return {
      ok: false,
      taskName: WINDOWS_TASK_NAME,
      intervalMinutes: interval,
      launcherPath: vbsPath,
      error: String(res.stderr || res.stdout || tr('schtasks 创建失败', 'schtasks create failed')).trim(),
    };
  }
  return {
    ok: true,
    taskName: WINDOWS_TASK_NAME,
    intervalMinutes: interval,
    runtimeScript: unlockScript,
    launcherPath: vbsPath,
    command: trCmd,
  };
}

function uninstallWindowsTask(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32') {
    throw new Error(
      tr(
        'uninstall-task 仅适用于 Windows 11 环境（全平台请使用统一命令 uninstall-schedule）',
        'uninstall-task is only available on Windows 11 (use unified command uninstall-schedule across all OSes)'
      )
    );
  }
  const spawnImpl = options.spawnSync || spawnSync;
  const res = spawnImpl('schtasks', ['/Delete', '/TN', WINDOWS_TASK_NAME, '/F'], { encoding: 'utf8' });
  const vbsPath = getWindowsTaskLauncherPath({ ...options, ensureDir: false });
  if (fs.existsSync(vbsPath)) {
    try { fs.unlinkSync(vbsPath); } catch {}
  }
  removeManagedRuntime(options);
  if (res.status !== 0) {
    return {
      ok: false,
      taskName: WINDOWS_TASK_NAME,
      error: String(res.stderr || res.stdout || tr('schtasks 删除失败', 'schtasks delete failed')).trim(),
    };
  }
  return { ok: true, taskName: WINDOWS_TASK_NAME };
}

function statusWindowsTask(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32') {
    throw new Error(
      tr(
        'task-status 仅适用于 Windows 11 环境（全平台请使用统一命令 schedule-status）',
        'task-status is only available on Windows 11 (use unified command schedule-status across all OSes)'
      )
    );
  }
  const spawnImpl = options.spawnSync || spawnSync;
  const res = spawnImpl('schtasks', ['/Query', '/TN', WINDOWS_TASK_NAME, '/FO', 'LIST', '/V'], {
    encoding: 'utf8',
  });
  return {
    ok: res.status === 0,
    taskName: WINDOWS_TASK_NAME,
    stdout: String(res.stdout || '').trimEnd(),
    stderr: String(res.stderr || '').trimEnd(),
  };
}


function getMacLaunchAgentPath(options = {}) {
  const homeDir = options.homeDir || os.homedir();
  const dir = path.join(homeDir, 'Library', 'LaunchAgents');
  return {
    dir,
    plistPath: path.join(dir, `${MACOS_LAUNCH_AGENT_LABEL}.plist`),
  };
}

function escapeXmlText(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function runLaunchctl(argv, spawnImpl = spawnSync) {
  try {
    const r = spawnImpl('launchctl', argv, { encoding: 'utf8', timeout: 15000 });
    return {
      status: r.status ?? 127,
      stdout: String(r.stdout || ''),
      stderr: String(r.stderr || (r.error ? r.error.message : '')),
    };
  } catch (err) {
    return { status: 127, stdout: '', stderr: err.message || String(err) };
  }
}

function installMacLaunchAgent(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'darwin') {
    throw new Error(
      tr(
        'macOS LaunchAgent 仅适用于 macOS 环境（请使用统一命令 install-schedule 自动适配当前系统）',
        'macOS LaunchAgent is only available on macOS (use the unified install-schedule command to auto-detect your OS)'
      )
    );
  }
  const interval = Math.max(1, Number.parseInt(String(options.intervalMinutes ?? 10), 10) || 10);
  const nodeExec = options.nodeExecPath || process.execPath;
  const unlockScript = stageManagedRuntime(options);
  const nodeBinDir = path.dirname(nodeExec);
  const homeDir = options.homeDir || os.homedir();
  const stateDir = getUnlockStateDir({ ...options, homeDir, ensureDir: true });
  const logPath = path.join(stateDir, 'launchd-auto-repair.log');
  const { dir, plistPath } = getMacLaunchAgentPath({ ...options, homeDir });
  const spawnImpl = options.spawnSync || spawnSync;
  const watchPaths = collectScheduleWatchPaths({ ...options, platform: 'darwin', homeDir });
  const useWatchPaths = watchPaths.length > 0 && options.forcePolling !== true;

  fs.mkdirSync(dir, { recursive: true });

  const plistBody = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${escapeXmlText(MACOS_LAUNCH_AGENT_LABEL)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${escapeXmlText(nodeExec)}</string>`,
    `    <string>${escapeXmlText(unlockScript)}</string>`,
    '    <string>patch</string>',
    '    <string>--quiet</string>',
    '  </array>',
    ...(useWatchPaths
      ? [
          '  <key>WatchPaths</key>',
          '  <array>',
          ...watchPaths.map((p) => `    <string>${escapeXmlText(p)}</string>`),
          '  </array>',
          '  <key>ThrottleInterval</key>',
          '  <integer>10</integer>',
        ]
      : ['  <key>StartInterval</key>', `  <integer>${interval * 60}</integer>`]),
    '  <key>RunAtLoad</key>',
    '  <true/>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>PATH</key>',
    `    <string>${escapeXmlText(`${nodeBinDir}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin${homeDir ? `:${homeDir}/.local/bin` : ''}`)}</string>`,
    '  </dict>',
    '  <key>StandardOutPath</key>',
    `  <string>${escapeXmlText(logPath)}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${escapeXmlText(logPath)}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');

  fs.writeFileSync(plistPath, plistBody, 'utf8');

  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  let loadRes;
  if (uid !== null) {
    runLaunchctl(['bootout', `gui/${uid}`, plistPath], spawnImpl);
    loadRes = runLaunchctl(['bootstrap', `gui/${uid}`, plistPath], spawnImpl);
    if (loadRes.status !== 0) {
      loadRes = runLaunchctl(['load', '-w', plistPath], spawnImpl);
    }
  } else {
    loadRes = runLaunchctl(['load', '-w', plistPath], spawnImpl);
  }

  return {
    ok: loadRes.status === 0,
    platform: 'darwin',
    scheduler: 'launchd',
    label: MACOS_LAUNCH_AGENT_LABEL,
    triggerMode: useWatchPaths ? 'watch-paths' : 'interval',
    watchPaths,
    runtimeScript: unlockScript,
    intervalMinutes: interval,
    plistPath,
    error: loadRes.status !== 0 ? (loadRes.stderr.trim() || loadRes.stdout.trim() || tr('launchctl 加载失败', 'launchctl load failed')) : null,
  };
}

function uninstallMacLaunchAgent(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'darwin') {
    throw new Error(
      tr(
        'macOS LaunchAgent 仅适用于 macOS 环境（请使用统一命令 uninstall-schedule 自动适配当前系统）',
        'macOS LaunchAgent is only available on macOS (use the unified uninstall-schedule command to auto-detect your OS)'
      )
    );
  }
  const { plistPath } = getMacLaunchAgentPath(options);
  const spawnImpl = options.spawnSync || spawnSync;
  const uid = typeof process.getuid === 'function' ? process.getuid() : null;
  if (uid !== null) {
    runLaunchctl(['bootout', `gui/${uid}`, plistPath], spawnImpl);
  }
  runLaunchctl(['unload', '-w', plistPath], spawnImpl);
  const removed = [];
  if (fs.existsSync(plistPath)) {
    fs.unlinkSync(plistPath);
    removed.push(plistPath);
  }
  const removedRuntime = removeManagedRuntime(options);
  return {
    ok: true,
    platform: 'darwin',
    removedRuntime,
    scheduler: 'launchd',
    label: MACOS_LAUNCH_AGENT_LABEL,
    removed,
  };
}

function statusMacLaunchAgent(options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'darwin') {
    throw new Error(
      tr(
        'macOS LaunchAgent 仅适用于 macOS 环境（请使用统一命令 schedule-status 自动适配当前系统）',
        'macOS LaunchAgent is only available on macOS (use the unified schedule-status command to auto-detect your OS)'
      )
    );
  }
  const { plistPath } = getMacLaunchAgentPath(options);
  const spawnImpl = options.spawnSync || spawnSync;
  const plistExists = fs.existsSync(plistPath);
  const res = runLaunchctl(['list', MACOS_LAUNCH_AGENT_LABEL], spawnImpl);
  return {
    ok: plistExists,
    platform: 'darwin',
    scheduler: 'launchd',
    label: MACOS_LAUNCH_AGENT_LABEL,
    plistPath,
    plistExists,
    launchctlStatus: res.status,
    stdout: res.stdout.trimEnd(),
    stderr: res.stderr.trimEnd(),
  };
}

function installSchedule(options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'win32') {
    return { platform: 'win32', scheduler: 'schtasks', ...installWindowsTask({ ...options, platform }) };
  }
  if (platform === 'darwin') {
    return installMacLaunchAgent({ ...options, platform });
  }
  if (platform === 'linux') {
    return { platform: 'linux', scheduler: 'systemd', ...installLinuxTimer({ ...options, platform }) };
  }
  throw new Error(tr(`当前系统暂不支持后台自动巡检任务: ${platform}`, `Background auto-repair scheduling is not supported on platform: ${platform}`));
}

function uninstallSchedule(options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'win32') {
    return { platform: 'win32', scheduler: 'schtasks', ...uninstallWindowsTask({ ...options, platform }) };
  }
  if (platform === 'darwin') {
    return uninstallMacLaunchAgent({ ...options, platform });
  }
  if (platform === 'linux') {
    return { platform: 'linux', scheduler: 'systemd', ...uninstallLinuxTimer({ ...options, platform }) };
  }
  throw new Error(tr(`当前系统暂不支持后台自动巡检任务: ${platform}`, `Background auto-repair scheduling is not supported on platform: ${platform}`));
}

function statusSchedule(options = {}) {
  const platform = options.platform || process.platform;
  if (platform === 'win32') {
    return { platform: 'win32', scheduler: 'schtasks', ...statusWindowsTask({ ...options, platform }) };
  }
  if (platform === 'darwin') {
    return statusMacLaunchAgent({ ...options, platform });
  }
  if (platform === 'linux') {
    return { platform: 'linux', scheduler: 'systemd', ...statusLinuxTimer({ ...options, platform }) };
  }
  throw new Error(tr(`当前系统暂不支持后台自动巡检任务: ${platform}`, `Background auto-repair scheduling is not supported on platform: ${platform}`));
}

module.exports = {
  findEnclosingMacAppBundle,
  signMacAppBundle,
  cloneDirectoryPreservePlatform,
  moveDirectorySafe,
  TOOL_VERSION,
  DEFAULT_CLONED_MAC_APP,
  SYSTEMD_SERVICE_NAME,
  WINDOWS_TASK_NAME,
  MACOS_LAUNCH_AGENT_LABEL,
  discoverLinuxHubServers,
  expandGlobPattern,
  classifyTargetKind,
  resolveInputToBinaryPath,
  discoverTargets,
  detectRunningPids,
  analyzeAnyBinaryBuffer,
  patchAnyBinaryBuffer,
  locateBinarySymbols,
  inspectDiscoveredTargets,
  runBatchPatch,
  runBatchRestore,
  removeDirectoryForceWritable,
  collectOfficialDesktopSourceCandidates,
  isStandaloneIdeInstallWithoutLs,
  detectOfficialDesktopSourceDir,
  detectStandaloneIdeWithoutBundledLs,
  unlockStandaloneIdeSharedBackend,
  getDefaultClonedDesktopDir,
  runBuildDesktop,
  getManagedRuntimeDir,
  stageManagedRuntime,
  removeManagedRuntime,
  collectScheduleWatchPaths,
  getSystemdUserUnitPaths,
  escapeSystemdExecArg,
  installLinuxTimer,
  uninstallLinuxTimer,
  statusLinuxTimer,
  getWindowsTaskLauncherPath,
  installWindowsTask,
  uninstallWindowsTask,
  statusWindowsTask,
  signWindowsPeFiles,
  removeIsolatedDesktopCopy,
  detectBinaryFileFormat,
  analyzeBinaryFile,
  patchBinaryFile,
  runUnifiedUnlock,
  getMacLaunchAgentPath,
  installMacLaunchAgent,
  uninstallMacLaunchAgent,
  statusMacLaunchAgent,
  installSchedule,
  uninstallSchedule,
  statusSchedule,
};
