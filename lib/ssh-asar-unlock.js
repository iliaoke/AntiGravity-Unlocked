'use strict';
/**
 * Optional pure region-only Remote SSH ASAR patcher:
 * Modifies ONLY `dist/remote/bootstrapScript.js` (and writes a self-contained
 * `dist/region-ssh-bootstrap.js`) so Remote SSH connections from a cloned macOS
 * or Windows 11 desktop app to remote Linux servers automatically apply ELF64 region unlock.
 *
 * Leaves `dist/utils.js`, `dist/preload.js`, `dist/updater.js`, `dist/remote/remoteManager.js`,
 * UI, icons, and network settings 100% untouched.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { assertNotOfficialAntigravityApp } = require('./guards');
const {
  computeAsarHeaderSha256,
  collectUnpackedFiles,
  extractAllAsar,
  createAsarPackage,
} = require('./asar-minimal');
const {
  getRemotePythonPatcherSource,
  buildRemoteBootstrapHookShell,
  decorateBootstrapScript,
} = require('./elf-unlock');
const { syncWindowsExeAsarIntegrity } = require('./pe-unlock');

const SSH_TAG_START = '/* __AG_REGION_SSH_BOOTSTRAP_START__ */';
const SSH_TAG_END = '/* __AG_REGION_SSH_BOOTSTRAP_END__ */';

function validateJsSyntax(code, filename = 'check.js') {
  new vm.Script(code, { filename });
  return true;
}

function cleanSshBootstrapSource(source) {
  if (!source || typeof source !== 'string') return source;
  const escapedStart = SSH_TAG_START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const escapedEnd = SSH_TAG_END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const blockRe = new RegExp(`${escapedStart}[\\s\\S]*?${escapedEnd}`, 'g');
  return source.replace(blockRe, 'return header + SCRIPT_BODY;');
}

function injectSshBootstrapSource(source) {
  const cleaned = cleanSshBootstrapSource(source);
  const anchor = 'return header + SCRIPT_BODY;';
  const parts = cleaned.split(anchor);
  if (parts.length !== 2) {
    throw new Error(
      `Expected unique anchor "${anchor}" in dist/remote/bootstrapScript.js (matches=${parts.length - 1})`
    );
  }
  const replacement = `${SSH_TAG_START}\n    return require("../region-ssh-bootstrap").decorateBootstrapScript(header + SCRIPT_BODY);\n    ${SSH_TAG_END}`;
  return parts[0] + replacement + parts[1];
}

function generateSelfContainedRuntimeModuleSource() {
  const pyJson = JSON.stringify(getRemotePythonPatcherSource());
  return `'use strict';
function getRemotePythonPatcherSource() {
  return ${pyJson};
}
${buildRemoteBootstrapHookShell.toString()}
${decorateBootstrapScript.toString()}
module.exports = { decorateBootstrapScript };
`;
}

function injectRemoteSshRegionIntoAsar(options = {}) {
  const rawSrc = String(options.srcAsar || '').trim();
  if (!rawSrc) {
    throw new Error('必须提供有效的源 ASAR 文件路径 (--src-asar)');
  }
  const srcAsar = path.resolve(rawSrc);
  const rawDest = String(options.destAsar || '').trim();
  const destAsar = rawDest ? path.resolve(rawDest) : srcAsar;
  const exePath = options.exePath ? path.resolve(String(options.exePath)) : null;
  if (!fs.existsSync(srcAsar) || !fs.statSync(srcAsar).isFile()) {
    throw new Error(`找不到源 ASAR 文件: ${srcAsar}`);
  }
  assertNotOfficialAntigravityApp(destAsar, 'patch Remote SSH bootstrap in ASAR');
  if (exePath) {
    assertNotOfficialAntigravityApp(exePath, 'sync ElectronAsar integrity in Windows executable');
  }

  const oldHeaderSha256 = computeAsarHeaderSha256(srcAsar);
  const unpackedSet = collectUnpackedFiles(srcAsar);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-region-asar-'));
  try {
    extractAllAsar(srcAsar, workDir);
    const sshBootstrapPath = path.join(workDir, 'dist', 'remote', 'bootstrapScript.js');
    if (!fs.existsSync(sshBootstrapPath)) {
      return {
        ok: false,
        skipped: true,
        error: '目标 app.asar 中未包含 dist/remote/bootstrapScript.js',
      };
    }

    const rawBootstrap = fs.readFileSync(sshBootstrapPath, 'utf8');
    const injectedBootstrap = injectSshBootstrapSource(rawBootstrap);
    validateJsSyntax(injectedBootstrap, 'dist/remote/bootstrapScript.js');
    validateJsSyntax(cleanSshBootstrapSource(injectedBootstrap), 'dist/remote/bootstrapScript.js (cleaned)');
    fs.writeFileSync(sshBootstrapPath, injectedBootstrap, 'utf8');

    const runtimeModuleSource = generateSelfContainedRuntimeModuleSource();
    validateJsSyntax(runtimeModuleSource, 'dist/region-ssh-bootstrap.js');
    fs.writeFileSync(path.join(workDir, 'dist', 'region-ssh-bootstrap.js'), runtimeModuleSource, 'utf8');

    createAsarPackage(workDir, destAsar, {
      unpack: (relPosix) => unpackedSet.has(relPosix),
      skipUnpackedWrite: srcAsar === destAsar,
    });

    const headerSha256 = computeAsarHeaderSha256(destAsar);
    let exeIntegritySync = null;
    if (exePath) {
      exeIntegritySync = syncWindowsExeAsarIntegrity(exePath, oldHeaderSha256, headerSha256);
      if (!exeIntegritySync.ok) {
        return {
          ok: false,
          error: exeIntegritySync.error || '同步 Windows Antigravity.exe ASAR 摘要失败',
        };
      }
    }

    return {
      ok: true,
      destAsar,
      oldHeaderSha256,
      headerSha256,
      ...(exeIntegritySync ? { exeIntegritySync } : {}),
    };
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

module.exports = {
  SSH_TAG_START,
  SSH_TAG_END,
  cleanSshBootstrapSource,
  injectSshBootstrapSource,
  generateSelfContainedRuntimeModuleSource,
  injectRemoteSshRegionIntoAsar,
};
