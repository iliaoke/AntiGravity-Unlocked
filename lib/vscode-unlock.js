'use strict';
/**
 * Standalone Google Antigravity VSCode extension (`~/.gemini/bin/agy[.exe] --hub`) region unlock engine.
 * Supports Windows 11 PE32+ (x86-64 / arm64), macOS Mach-O (arm64 / x86-64 / Universal2),
 * and Linux ELF64 (x86-64 / arm64) without falling back to unrelated agy binaries.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { getUnlockStateDir } = require('./guards');
const { analyzeAgyCli, applyAgyCliUnlock } = require('./cli-unlock');
const { tr } = require('./locale');

const SUPPORTED_PLATFORMS = new Set(['win32', 'darwin', 'linux']);

function getUnsupportedPlatformMsg() {
  return tr(
    '暂不支持当前操作系统平台（仅支持 Windows 11 PE32+、macOS Mach-O 与 Linux x86-64 / arm64 ELF64）',
    'Current operating system platform is not supported (only Windows 11 PE32+, macOS Mach-O, and Linux x86-64 / arm64 ELF64 are supported)'
  );
}

function getUnsupportedBinaryMsg() {
  return tr(
    '目标不是受支持的 Windows PE32+、macOS Mach-O 或 Linux ELF64 可执行文件',
    'Target is not a supported Windows PE32+, macOS Mach-O, or Linux ELF64 executable'
  );
}

function getVSCodeAgyBinaryPath(options = {}) {
  const homeDir = options.homeDir || os.homedir();
  const platform = options.platform || process.platform;
  return path.join(homeDir, '.gemini', 'bin', platform === 'win32' ? 'agy.exe' : 'agy');
}

function resolveRequestedBinaryPath(options = {}) {
  if (!options.binaryPath) return getVSCodeAgyBinaryPath(options);
  const homeDir = options.homeDir || os.homedir();
  const raw = String(options.binaryPath);
  const requested =
    raw === '~'
      ? homeDir
      : raw.startsWith('~/') || raw.startsWith('~\\')
        ? path.join(homeDir, raw.slice(2))
        : raw;
  return path.resolve(requested);
}

function runVSCodeAntigravityRegionUnlock(options = {}) {
  const action = options.action || 'analyze';
  if (action !== 'analyze' && action !== 'apply') {
    throw new Error(tr(`不支持的操作: ${action}`, `Unsupported action: ${action}`));
  }

  const platform = options.platform || process.platform;
  const binaryPath = resolveRequestedBinaryPath(options);
  if (!SUPPORTED_PLATFORMS.has(platform)) {
    return {
      ok: false,
      found: false,
      status: 'unsupported',
      code: 'UNSUPPORTED_PLATFORM',
      binaryPath,
      error: getUnsupportedPlatformMsg(),
    };
  }

  const engineOptions = {
    binaryPath,
    platform,
    strict: true,
    manifestKind: 'vscode-agy',
  };
  for (const key of ['homeDir', 'localAppData', 'stateDir', 'backupDir', 'skipCodesign', 'skipBackup', 'keepAuthenticode', 'spawnSync', 'lockStaleMs', 'lockTimeoutMs']) {
    if (Object.prototype.hasOwnProperty.call(options, key)) {
      engineOptions[key] = options[key];
    }
  }
  if (!engineOptions.backupDir && action === 'apply' && engineOptions.skipBackup !== true) {
    const baseStateDir = engineOptions.stateDir || getUnlockStateDir(engineOptions);
    engineOptions.backupDir = path.join(baseStateDir, 'backups', 'vscode-unlock');
  }

  const result = action === 'apply' ? applyAgyCliUnlock(engineOptions) : analyzeAgyCli(engineOptions);

  if (action === 'analyze' && !result.found && fs.existsSync(binaryPath)) {
    let realPath = binaryPath;
    try { realPath = fs.realpathSync(binaryPath); } catch {}
    return {
      ...result,
      found: true,
      status: 'unsupported',
      binaryPath,
      realPath,
      reason: getUnsupportedBinaryMsg(),
    };
  }

  if (action === 'apply' && !result.ok && result.code === 'CLI_NOT_FOUND' && fs.existsSync(binaryPath)) {
    return {
      ...result,
      code: 'UNSUPPORTED_CLI_BINARY',
      error: `${getUnsupportedBinaryMsg()}: ${binaryPath}`,
    };
  }

  return result;
}

module.exports = {
  get UNSUPPORTED_PLATFORM_MSG() {
    return getUnsupportedPlatformMsg();
  },
  get UNSUPPORTED_BINARY_MSG() {
    return getUnsupportedBinaryMsg();
  },
  getVSCodeAgyBinaryPath,
  resolveRequestedBinaryPath,
  runVSCodeAntigravityRegionUnlock,
};
