'use strict';
/**
 * Content-addressed `.orig` backup & atomic `manifest.json` tracker shared across
 * `node unlock.js patch`, `restore`, `cli --apply`, and `vscode --apply`.
 *
 * Reliability guarantees:
 *   - `createVerifiedBackup` writes to a unique temp file, verifies SHA-256, then
 *     atomically renames into place; failures never leave a half-written `.orig`.
 *   - `loadBackupManifest` distinguishes `ENOENT` (fresh manifest) from a present
 *     but unreadable/invalid one: the latter is quarantined and reported via a
 *     typed `MANIFEST_CORRUPT` error instead of being silently reset.
 *   - `recordManifestEntry` / `updateManifestEntries` wrap load→mutate→save in a
 *     zero-dependency cross-process lock so concurrent patch/restore runs cannot
 *     overwrite each other's entries.
 *   - `original_sha256` is the immutable hash of the `.orig` backup, while the
 *     optional `restored_sha256` records the post-restore on-disk hash (which
 *     may differ after macOS re-signing).
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const { getUnlockStateDir, isWindowsStylePath } = require('./guards');
const { sha256Buffer } = require('./binary-utils');
const { tr } = require('./locale');

const MANIFEST_LOCK_STALE_MS = 10000;
const MANIFEST_LOCK_TIMEOUT_MS = 5000;
const LOCK_RETRY_MIN_MS = 20;
const LOCK_RETRY_MAX_MS = 200;
const LOCK_BACKOFF_FACTOR = 1.5;
const LOCK_NAME = 'manifest.json.lock';

function getBackupRootDir(options = {}) {
  const stateDir = getUnlockStateDir({ ...options, ensureDir: false });
  return path.join(stateDir, 'backups');
}

function getManifestPath(options = {}) {
  return path.join(getBackupRootDir(options), 'manifest.json');
}

function getManifestLockPath(options = {}) {
  return path.join(getBackupRootDir(options), LOCK_NAME);
}

function normalizeManifestKey(realPath, platform = process.platform) {
  const raw = String(realPath || '');
  if (platform === 'win32' || isWindowsStylePath(raw)) {
    return path.win32.normalize(raw).toLowerCase();
  }
  return path.resolve(raw);
}

class ManifestCorruptError extends Error {
  constructor(quarantinePath) {
    super(
      tr(
        `备份清单 manifest.json 已损坏，已隔离为 ${quarantinePath}；请检查后重试（不会自动覆写为空清单）`,
        `Backup manifest manifest.json is corrupt and was quarantined to ${quarantinePath}; inspect it and retry (an empty manifest will not overwrite it)`
      )
    );
    this.name = 'ManifestCorruptError';
    this.code = 'MANIFEST_CORRUPT';
    this.quarantinePath = quarantinePath || null;
  }
}

class ManifestLockTimeoutError extends Error {
  constructor(lockPath, timeoutMs) {
    super(
      tr(
        `等待备份清单写锁超时（${lockPath}，${timeoutMs}ms）：另一个进程正在写入 manifest.json，请稍后重试`,
        `Timed out waiting for the backup manifest write lock (${lockPath}, ${timeoutMs}ms); another process is writing manifest.json. Retry later`
      )
    );
    this.name = 'ManifestLockTimeoutError';
    this.code = 'MANIFEST_LOCK_TIMEOUT';
    this.lockPath = lockPath || null;
  }
}

function formatQuarantineStamp(date = new Date()) {
  const pad = (n, len = 2) => String(n).padStart(len, '0');
  return (
    `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}` +
    `T${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}${pad(date.getMilliseconds(), 3)}`
  );
}

function quarantineCorruptManifest(manifestPath) {
  const stamp = formatQuarantineStamp();
  const quarantinePath = `${manifestPath}.corrupt.${stamp}.${process.pid}`;
  try {
    fs.renameSync(manifestPath, quarantinePath);
    return quarantinePath;
  } catch {
    try {
      fs.copyFileSync(manifestPath, quarantinePath);
      fs.unlinkSync(manifestPath);
      return quarantinePath;
    } catch {
      return quarantinePath;
    }
  }
}

/**
 * Read-only manifest probe (never mutates disk). Returns one of:
 *   { missing: true, corrupt: false }
 *   { missing: false, corrupt: false, manifest: { version, entries } }
 *   { missing: false, corrupt: true, error }
 */
function readManifestState(options = {}) {
  const mPath = getManifestPath(options);
  let raw;
  try {
    raw = fs.readFileSync(mPath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { missing: true, corrupt: false };
    }
    return { missing: false, corrupt: true, error: err };
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return { missing: false, corrupt: true, error: err };
  }
  if (!parsed || typeof parsed !== 'object' || !parsed.entries || typeof parsed.entries !== 'object') {
    return { missing: false, corrupt: true, error: new Error('invalid manifest structure') };
  }
  return {
    missing: false,
    corrupt: false,
    manifest: { version: parsed.version || 1, entries: { ...parsed.entries } },
  };
}

function loadBackupManifest(options = {}) {
  const state = readManifestState(options);
  if (state.missing) {
    return { version: 1, entries: {} };
  }
  if (state.corrupt) {
    const quarantinePath = quarantineCorruptManifest(getManifestPath(options));
    throw new ManifestCorruptError(quarantinePath);
  }
  return state.manifest;
}

/**
 * Read-only entry for reporting commands (`status`): returns a status object
 * instead of throwing and never writes to disk (corrupt manifests stay in place).
 */
function tryLoadBackupManifest(options = {}) {
  const state = readManifestState(options);
  if (state.corrupt) {
    return { ok: false, corrupt: true, manifest: { version: 1, entries: {} }, quarantinePath: null };
  }
  return {
    ok: true,
    corrupt: false,
    manifest: state.missing ? { version: 1, entries: {} } : state.manifest,
    quarantinePath: null,
  };
}

function sleepSync(ms) {
  if (ms <= 0) return;
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // busy fallback for environments without SharedArrayBuffer
    }
  }
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return !!err && err.code === 'EPERM';
  }
}

function isStaleLock(lockPath, staleMs) {
  let stat;
  try {
    stat = fs.statSync(lockPath);
  } catch {
    return true;
  }
  if (Date.now() - stat.mtimeMs <= staleMs) return false;
  let meta = null;
  try {
    meta = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  } catch {
    meta = null;
  }
  const pid = meta && Number(meta.pid);
  const host = meta && meta.hostname;
  if (host && host !== os.hostname()) return true;
  return !isProcessAlive(pid);
}

/**
 * Zero-dependency cross-process mutex over `manifest.json`. Runs `fn` while a
 * `<backupRoot>/manifest.json.lock` exclusive file is held. Stale locks (mtime
 * older than `staleMs` with a dead/missing owner) are reclaimed; waiting longer
 * than `timeoutMs` throws `ManifestLockTimeoutError`.
 */
function withManifestLock(options = {}, fn) {
  if (typeof fn !== 'function') {
    throw new TypeError('withManifestLock requires a callback function');
  }
  const bRoot = getBackupRootDir(options);
  fs.mkdirSync(bRoot, { recursive: true });
  const lockPath = path.join(bRoot, LOCK_NAME);
  const staleMs = Number.isFinite(options.lockStaleMs) ? options.lockStaleMs : MANIFEST_LOCK_STALE_MS;
  const timeoutMs = Number.isFinite(options.lockTimeoutMs) ? options.lockTimeoutMs : MANIFEST_LOCK_TIMEOUT_MS;
  const startedAt = Date.now();
  const meta = JSON.stringify({ pid: process.pid, hostname: os.hostname(), created_at: new Date().toISOString() });
  let delay = LOCK_RETRY_MIN_MS;

  for (;;) {
    let fd;
    try {
      fd = fs.openSync(lockPath, 'wx');
    } catch (err) {
      if (!err || err.code !== 'EEXIST') throw err;
      if (isStaleLock(lockPath, staleMs)) {
        try {
          fs.unlinkSync(lockPath);
        } catch {}
        continue;
      }
      if (Date.now() - startedAt >= timeoutMs) {
        throw new ManifestLockTimeoutError(lockPath, timeoutMs);
      }
      sleepSync(delay);
      delay = Math.min(LOCK_RETRY_MAX_MS, Math.round(delay * LOCK_BACKOFF_FACTOR));
      continue;
    }

    try {
      fs.writeSync(fd, meta);
    } catch (err) {
      try {
        fs.closeSync(fd);
      } catch {}
      try {
        fs.unlinkSync(lockPath);
      } catch {}
      throw err;
    }
    try {
      fs.closeSync(fd);
    } catch {}

    try {
      return fn();
    } finally {
      try {
        fs.unlinkSync(lockPath);
      } catch {}
    }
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
 * The copy lands in a unique temp file first; only a verified file is renamed into
 * place, and any failure removes the temp file so retries are not wedged.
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

  const tmpDest = `${dest}.tmp.${process.pid}.${Date.now()}`;
  try {
    fs.copyFileSync(realPath, tmpDest);
    const copiedSha = sha256Buffer(fs.readFileSync(tmpDest));
    if (copiedSha !== originalSha) {
      throw new Error(
        tr(
          `备份文件写入后 SHA-256 校验失败: ${dest}`,
          `Backup file SHA-256 verification failed after write: ${dest}`
        )
      );
    }
    fs.renameSync(tmpDest, dest);
  } catch (err) {
    try {
      if (fs.existsSync(tmpDest)) fs.unlinkSync(tmpDest);
    } catch {}
    throw err;
  }
  return dest;
}

function buildManifestRecord(entry) {
  return {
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
}

/**
 * Load → mutate → save one entry WITHOUT acquiring the lock. Only for callers
 * that already hold it (e.g. a patch critical section wrapped end-to-end in
 * `withManifestLock`); acquiring it twice in the same process would self-block
 * until the timeout.
 */
function applyManifestEntry(entry, options = {}) {
  const platform = options.platform || process.platform;
  const manifest = loadBackupManifest(options);
  const key = normalizeManifestKey(entry.targetPath, platform);
  manifest.entries[key] = buildManifestRecord(entry);
  saveBackupManifest(manifest, options);
  return manifest.entries[key];
}

/**
 * Load → mutate → save one entry while holding the cross-process manifest lock.
 * `options.manifestLockHeld === true` records under a lock the caller already
 * holds (re-entrancy is explicit, never inferred).
 */
function recordManifestEntry(entry, options = {}) {
  if (options.manifestLockHeld === true) {
    return applyManifestEntry(entry, options);
  }
  return withManifestLock(options, () => applyManifestEntry(entry, options));
}

/**
 * Load → apply partial updates → save while holding the manifest lock, so a
 * `restore` writeback cannot clobber entries added by a concurrent `patch`.
 * `updates` is a Map/plain object of `rawKey -> partialRecord` merged into the
 * freshly loaded entry (only keys already present are touched).
 */
function updateManifestEntries(updates, options = {}) {
  const pairs = updates instanceof Map ? [...updates.entries()] : Object.entries(updates || {});
  return withManifestLock(options, () => {
    const manifest = loadBackupManifest(options);
    for (const [rawKey, partial] of pairs) {
      if (manifest.entries[rawKey]) {
        manifest.entries[rawKey] = { ...manifest.entries[rawKey], ...partial };
      }
    }
    saveBackupManifest(manifest, options);
    return manifest;
  });
}

module.exports = {
  getBackupRootDir,
  getManifestPath,
  getManifestLockPath,
  normalizeManifestKey,
  loadBackupManifest,
  tryLoadBackupManifest,
  saveBackupManifest,
  createVerifiedBackup,
  recordManifestEntry,
  updateManifestEntries,
  withManifestLock,
  ManifestCorruptError,
  ManifestLockTimeoutError,
};
