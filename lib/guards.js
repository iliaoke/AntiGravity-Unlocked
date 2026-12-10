'use strict';
/**
 * Official Antigravity Desktop & Standalone Antigravity IDE read-only path protection
 * (macOS, Windows 11 & Linux) and standalone state directory helper.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');

const OFFICIAL_MAC_BUNDLE_NAMES = new Set([
  'antigravity.app',
  'antigravity.app.orig',
  'antigravity ide.app',
  'antigravity ide.app.orig',
]);
const OFFICIAL_WIN_APP_DIR_NAMES = new Set([
  'antigravity',
  'antigravity.orig',
  'antigravity ide',
  'antigravity ide.orig',
  'antigravity-ide',
  'antigravity-ide.orig',
]);
const OFFICIAL_LINUX_SYSTEM_ROOTS = [
  '/opt/antigravity',
  '/opt/antigravity.orig',
  '/opt/antigravity ide',
  '/opt/antigravity ide.orig',
  '/opt/antigravity-ide',
  '/opt/antigravity-ide.orig',
  '/usr/share/antigravity',
  '/usr/share/antigravity.orig',
  '/usr/share/antigravity-ide',
  '/usr/share/antigravity-ide.orig',
  '/usr/lib/antigravity',
  '/usr/lib/antigravity.orig',
  '/usr/lib/antigravity-ide',
  '/usr/lib/antigravity-ide.orig',
];

function withNoAsar(fn) {
  const prev = process.noAsar;
  process.noAsar = true;
  try {
    return fn();
  } finally {
    process.noAsar = prev;
  }
}

function normalizeSlashesLower(inputPath) {
  return String(inputPath || '')
    .replace(/\\/g, '/')
    .replace(/\/+/g, '/')
    .replace(/\/+$/, '')
    .toLowerCase();
}

function isWindowsStylePath(raw) {
  return /^[a-zA-Z]:[\\/]/.test(raw) || raw.startsWith('\\\\');
}

function expandHomePath(rawPath, homeDir = os.homedir()) {
  const raw = String(rawPath || '');
  if (raw === '~') return homeDir;
  if (raw.startsWith('~/') || raw.startsWith('~\\')) {
    return path.join(homeDir, raw.slice(2));
  }
  return raw;
}

function resolveCandidateForMatch(candidatePath) {
  const raw = expandHomePath(candidatePath);
  if (!raw) return '';
  if (isWindowsStylePath(raw) && process.platform !== 'win32') {
    return normalizeSlashesLower(path.win32.normalize(raw));
  }
  return normalizeSlashesLower(path.resolve(raw));
}

function resolveWithExistingAncestor(targetPath) {
  const raw = expandHomePath(targetPath);
  if (isWindowsStylePath(raw) && process.platform !== 'win32') {
    return path.win32.normalize(raw);
  }
  const abs = path.resolve(raw);
  const pending = [];
  let cur = abs;
  while (true) {
    try {
      if (fs.existsSync(cur)) {
        const real = fs.realpathSync(cur);
        return pending.length ? path.join(real, ...pending.reverse()) : real;
      }
    } catch {}
    const parent = path.dirname(cur);
    if (parent === cur) return abs;
    pending.push(path.basename(cur));
    cur = parent;
  }
}

function matchesMacOfficialBundle(normalized) {
  for (const bundleName of OFFICIAL_MAC_BUNDLE_NAMES) {
    const appRoot = `/applications/${bundleName}`;
    if (normalized === appRoot || normalized.startsWith(`${appRoot}/`)) {
      return true;
    }
  }
  const parts = normalized.split('/').filter(Boolean);
  for (const part of parts) {
    if (OFFICIAL_MAC_BUNDLE_NAMES.has(part)) return true;
  }
  return false;
}

function matchesWindowsOfficialInstall(normalized) {
  const parts = normalized.split('/').filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    if (
      i + 3 < parts.length &&
      parts[i] === 'appdata' &&
      parts[i + 1] === 'local' &&
      parts[i + 2] === 'programs' &&
      OFFICIAL_WIN_APP_DIR_NAMES.has(parts[i + 3])
    ) {
      return true;
    }
    if (
      i + 1 < parts.length &&
      (parts[i] === 'program files' || parts[i] === 'program files (x86)') &&
      OFFICIAL_WIN_APP_DIR_NAMES.has(parts[i + 1])
    ) {
      return true;
    }
  }

  const envRoots = [];
  if (process.env.LOCALAPPDATA) {
    envRoots.push(`${resolveCandidateForMatch(process.env.LOCALAPPDATA)}/programs`);
  }
  if (process.env.PROGRAMFILES) {
    envRoots.push(resolveCandidateForMatch(process.env.PROGRAMFILES));
  }
  if (process.env['PROGRAMFILES(X86)']) {
    envRoots.push(resolveCandidateForMatch(process.env['PROGRAMFILES(X86)']));
  }

  for (const root of envRoots) {
    if (!root) continue;
    for (const dirName of OFFICIAL_WIN_APP_DIR_NAMES) {
      const candidateRoot = `${root}/${dirName}`;
      if (normalized === candidateRoot || normalized.startsWith(`${candidateRoot}/`)) {
        return true;
      }
    }
  }

  return false;
}

function matchesLinuxOfficialInstall(normalized) {
  for (const root of OFFICIAL_LINUX_SYSTEM_ROOTS) {
    if (normalized === root || normalized.startsWith(`${root}/`)) {
      return true;
    }
  }
  return false;
}

function classifyOfficialBundlePath(candidatePath) {
  const normalized = resolveCandidateForMatch(candidatePath);
  if (!normalized) return null;
  if (matchesMacOfficialBundle(normalized)) return 'macos';
  if (matchesWindowsOfficialInstall(normalized)) return 'windows';
  if (matchesLinuxOfficialInstall(normalized)) return 'linux';
  return null;
}

/**
 * Check whether targetPath points to (or inside) official macOS Antigravity.app / Antigravity IDE.app,
 * official Windows Desktop / IDE install, or official Linux system package install.
 */
function isOfficialAntigravityPath(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') return false;
  return withNoAsar(() => {
    if (classifyOfficialBundlePath(targetPath)) return true;
    const real = resolveWithExistingAncestor(targetPath);
    return Boolean(classifyOfficialBundlePath(real));
  });
}

/**
 * Guard every mutating operation so official Antigravity Desktop and Antigravity IDE installations
 * are never modified in place.
 */
function assertNotOfficialAntigravityApp(targetPath, actionDesc) {
  if (!targetPath || typeof targetPath !== 'string') return;
  const kind = withNoAsar(() => {
    return (
      classifyOfficialBundlePath(targetPath) ||
      classifyOfficialBundlePath(resolveWithExistingAncestor(targetPath))
    );
  });
  if (kind === 'macos') {
    throw new Error(
      `Refusing to ${actionDesc || 'modify'} official Antigravity.app path: ${targetPath}`
    );
  }
  if (kind === 'windows') {
    throw new Error(
      `Refusing to ${actionDesc || 'modify'} official Windows Antigravity installation path: ${targetPath}`
    );
  }
  if (kind === 'linux') {
    throw new Error(
      `Refusing to ${actionDesc || 'modify'} official Linux Antigravity installation path: ${targetPath}`
    );
  }
}

/**
 * Standalone state directory used exclusively for region-unlock binary backups & manifest.
 */
function getUnlockStateDir(options = {}) {
  if (options.stateDir) {
    const dir = path.resolve(expandHomePath(options.stateDir, options.homeDir || os.homedir()));
    if (options.ensureDir !== false) fs.mkdirSync(dir, { recursive: true });
    return dir;
  }
  const home = options.homeDir || os.homedir();
  const platform = options.platform || process.platform;
  const override =
    process.env.AG_REGION_UNLOCK_STATE_DIR ||
    (platform === 'win32' ? process.env.AG_REGION_WINDOWS_STATE_DIR : null) ||
    (platform === 'linux' ? process.env.AG_REGION_LINUX_STATE_DIR : null) ||
    process.env.AG_REGION_WINDOWS_STATE_DIR ||
    process.env.AG_REGION_LINUX_STATE_DIR;
  if (override && !options.homeDir) {
    const dir = path.resolve(expandHomePath(override, home));
    if (options.ensureDir !== false) fs.mkdirSync(dir, { recursive: true });
    return dir;
  }
  const base =
    platform === 'win32'
      ? options.localAppData ||
        (options.homeDir ? path.join(home, 'AppData', 'Local') : process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'))
      : platform === 'darwin'
        ? path.join(home, 'Library', 'Application Support')
        : options.xdgStateHome ||
          (options.homeDir ? path.join(home, '.local', 'state') : process.env.XDG_STATE_HOME || path.join(home, '.local', 'state'));
  const dir = path.join(base, 'antigravity-region-unlock');
  if (options.ensureDir !== false) fs.mkdirSync(dir, { recursive: true });
  return dir;
}

module.exports = {
  OFFICIAL_ANTIGRAVITY_NAMES: OFFICIAL_MAC_BUNDLE_NAMES,
  OFFICIAL_MAC_BUNDLE_NAMES,
  OFFICIAL_WIN_APP_DIR_NAMES,
  OFFICIAL_LINUX_SYSTEM_ROOTS,
  withNoAsar,
  isWindowsStylePath,
  expandHomePath,
  isOfficialAntigravityPath,
  assertNotOfficialAntigravityApp,
  getUnlockStateDir,
};
