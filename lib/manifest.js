'use strict';
/**
 * Content-addressed `.orig` backup & atomic `manifest.json` tracker shared across
 * `node unlock.js patch`, `restore`, `cli --apply`, and `vscode --apply`.
 */

const fs = require('fs');
const path = require('path');
const { getUnlockStateDir, isWindowsStylePath } = require('./guards');
const { sha256Buffer } = require('./binary-utils');
const { tr } = require('./locale');

function getBackupRootDir(options = {}) {
  const stateDir = getUnlockStateDir({ ...options, ensureDir: false });
  return path.join(stateDir, 'backups');
}

function getManifestPath(options = {}) {
  return path.join(getBackupRootDir(options), 'manifest.json');
}

function normalizeManifestKey(realPath, platform = process.platform) {
  const raw = String(realPath || '');
  if (platform === 'win32' || isWindowsStylePath(raw)) {
    return path.win32.normalize(raw).toLowerCase();
  }
  return path.resolve(raw);
}

function loadBackupManifest(options = {}) {
  const mPath = getManifestPath(options);
  if (!fs.existsSync(mPath)) {
    return { version: 1, entries: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(mPath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || !parsed.entries || typeof parsed.entries !== 'object') {
      return { version: 1, entries: {} };
    }
    return { version: parsed.version || 1, entries: { ...parsed.entries } };
  } catch {
    return { version: 1, entries: {} };
  }
}

function saveBackupManifest(manifest, options = {}) {
  const bRoot = getBackupRootDir(options);
  fs.mkdirSync(bRoot, { recursive: true });
  const mPath = path.join(bRoot, 'manifest.json');
  const tmpPath = `${mPath}.tmp.${process.pid}.${Date.now()}`;
  const sortedEntries = {};
  for (const key of Object.keys(manifest.entries || {}).sort()) {
    sortedEntries[key] = manifest.entries[key];
  }
  const payload = JSON.stringify({ version: 1, entries: sortedEntries }, null, 2) + '\n';
  try {
    fs.writeFileSync(tmpPath, payload, 'utf8');
    fs.renameSync(tmpPath, mPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
  return mPath;
}

/**
 * Copy `realPath` to `<backupDir>/<basename><sep><sha12>.orig` and verify SHA-256 integrity.
 */
function createVerifiedBackup(realPath, originalSha, options = {}) {
  const bDir = options.backupDir || getBackupRootDir(options);
  fs.mkdirSync(bDir, { recursive: true });
  const sep = options.separator || '.';
  const fileName = `${path.basename(realPath)}${sep}${String(originalSha).slice(0, 12)}.orig`;
  const dest = path.join(bDir, fileName);

  if (fs.existsSync(dest)) {
    const existingSha = sha256Buffer(fs.readFileSync(dest));
    if (existingSha === originalSha) {
      return dest;
    }
    throw new Error(
      tr(
        `备份文件已存在但 SHA-256 内容不匹配: ${dest}`,
        `Backup file already exists with mismatched SHA-256: ${dest}`
      )
    );
  }

  fs.copyFileSync(realPath, dest);
  const copiedSha = sha256Buffer(fs.readFileSync(dest));
  if (copiedSha !== originalSha) {
    throw new Error(
      tr(
        `备份文件写入后 SHA-256 校验失败: ${dest}`,
        `Backup file SHA-256 verification failed after write: ${dest}`
      )
    );
  }
  return dest;
}

function recordManifestEntry(entry, options = {}) {
  const platform = options.platform || process.platform;
  const manifest = loadBackupManifest(options);
  const key = normalizeManifestKey(entry.targetPath, platform);
  manifest.entries[key] = {
    target_path: entry.targetPath,
    ...(entry.kind ? { kind: entry.kind } : {}),
    backup: entry.backupPath,
    original_sha256: entry.originalSha256,
    patched_sha256: entry.patchedSha256,
    patched_at: entry.patchedAt || new Date().toISOString(),
    format: entry.format || null,
    arch: entry.arch || null,
    fn_name: entry.fnName || null,
  };
  saveBackupManifest(manifest, options);
  return manifest.entries[key];
}

module.exports = {
  getBackupRootDir,
  getManifestPath,
  normalizeManifestKey,
  loadBackupManifest,
  saveBackupManifest,
  createVerifiedBackup,
  recordManifestEntry,
};
