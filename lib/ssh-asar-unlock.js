'use strict';
/**
 * Optional pure region-only Remote SSH ASAR patcher:
 * Modifies ONLY `dist/remote/bootstrapScript.js` (and writes a self-contained
 * `dist/region-ssh-bootstrap.js`) so Remote SSH connections from a cloned macOS,
 * Windows 11, or Linux desktop app to remote Linux servers automatically apply
 * ELF64 region unlock using pure Node.js.
 *
 * Also provides pure-Node `Info.plist` (`ElectronAsarIntegrity`) synchronization
 * on macOS (pure built-in Node.js XML/plutil sync).
 */

const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const { assertNotOfficialAntigravityApp } = require('./guards');
const { tr } = require('./locale');
const {
  computeAsarHeaderSha256,
  inspectAsarMetadata,
  extractAllAsar,
  createAsarPackage,
} = require('./asar-minimal');
const {
  getRemoteNodePatcherSource,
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
  const remoteNodeSrc = getRemoteNodePatcherSource();
  validateJsSyntax(remoteNodeSrc, 'remote-elf-patcher.js');
  const jsJson = JSON.stringify(remoteNodeSrc);
  return `'use strict';
function getRemoteNodePatcherSource() {
  return ${jsJson};
}
${buildRemoteBootstrapHookShell.toString()}
${decorateBootstrapScript.toString()}
module.exports = { decorateBootstrapScript };
`;
}

function unescapeXmlEntities(str) {
  return String(str || '')
    .replace(/&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, '>')
    .replace(/&lt;/g, '<')
    .replace(/&amp;/g, '&');
}

function tokenizeXmlTags(xml) {
  const tokens = [];
  const re = /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<![\s\S]*?>|<\/?([A-Za-z0-9_:-]+)(?:\s[^>]*)?\/?>/g;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const raw = m[0];
    if (raw.startsWith('<!--') || raw.startsWith('<?') || raw.startsWith('<!')) {
      continue;
    }
    const name = m[1];
    const isClose = raw.startsWith('</');
    const isSelfClose = !isClose && raw.endsWith('/>');
    tokens.push({
      name,
      isClose,
      isSelfClose,
      start: m.index,
      end: m.index + raw.length,
    });
  }
  return tokens;
}

/**
 * Parse a `<dict>...</dict>` or `<dict/>` starting at `tokens[startIdx]` and return
 * `{ openTok, closeTok, isEmpty, entries: [{ key, keyStart, keyEnd, valStartIdx, valEndIdx, valOpenTok, valCloseTok }] }`.
 */
function parseXmlPlistDictAt(xml, tokens, startIdx) {
  const openTok = tokens[startIdx];
  if (!openTok || openTok.name !== 'dict' || openTok.isClose) {
    throw new Error('Expected <dict> element in Info.plist');
  }
  if (openTok.isSelfClose) {
    return { openTok, closeTok: openTok, isEmpty: true, entries: [], nextIdx: startIdx + 1 };
  }

  function skipElement(idx) {
    const tok = tokens[idx];
    if (!tok || tok.isClose) {
      throw new Error('Malformed XML element structure in Info.plist');
    }
    if (tok.isSelfClose) {
      return { valOpenTok: tok, valCloseTok: tok, nextIdx: idx + 1 };
    }
    let depth = 1;
    let cur = idx + 1;
    while (cur < tokens.length && depth > 0) {
      const t = tokens[cur];
      if (!t.isSelfClose) {
        if (t.isClose) depth--;
        else depth++;
      }
      if (depth === 0) {
        return { valOpenTok: tok, valCloseTok: t, nextIdx: cur + 1 };
      }
      cur++;
    }
    throw new Error(`Unclosed <${tok.name}> tag in Info.plist`);
  }

  const entries = [];
  let i = startIdx + 1;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok.isClose && tok.name === 'dict') {
      return { openTok, closeTok: tok, isEmpty: false, entries, nextIdx: i + 1 };
    }
    if (tok.name !== 'key' || tok.isClose) {
      throw new Error(`Expected <key> inside <dict> in Info.plist, got <${tok.name}>`);
    }
    let keyCloseIdx = i + 1;
    let keyText = '';
    if (!tok.isSelfClose) {
      if (keyCloseIdx >= tokens.length || !tokens[keyCloseIdx].isClose || tokens[keyCloseIdx].name !== 'key') {
        throw new Error('Unclosed <key> tag in Info.plist');
      }
      keyText = unescapeXmlEntities(xml.slice(tok.end, tokens[keyCloseIdx].start));
    } else {
      keyCloseIdx = i;
    }
    const valStartIdx = keyCloseIdx + 1;
    if (valStartIdx >= tokens.length) {
      throw new Error(`Missing value for key "${keyText}" in Info.plist`);
    }
    const skipped = skipElement(valStartIdx);
    entries.push({
      key: keyText,
      keyOpenTok: tok,
      keyCloseTok: tokens[keyCloseIdx],
      valStartIdx,
      valOpenTok: skipped.valOpenTok,
      valCloseTok: skipped.valCloseTok,
    });
    i = skipped.nextIdx;
  }
  throw new Error('Unclosed root <dict> in Info.plist');
}

/**
 * Pure-Node XML Plist `ElectronAsarIntegrity` updater:
 * Updates or inserts `ElectronAsarIntegrity -> Resources/app.asar -> { algorithm: SHA256, hash: <newHash> }`
 * without altering unrelated keys, comments, or ordering.
 */
function updatePlistXmlElectronAsarIntegrity(xmlSource, newHash, relAsarKey = 'Resources/app.asar') {
  const hash = String(newHash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hash)) {
    throw new Error(tr(`非法 ASAR SHA-256 摘要长度或格式: ${newHash}`, `Invalid ASAR SHA-256 hash length or format: ${newHash}`));
  }
  const xml = String(xmlSource || '');
  const tokens = tokenizeXmlTags(xml);
  const plistIdx = tokens.findIndex((t) => t.name === 'plist' && !t.isClose && !t.isSelfClose);
  const rootDictIdx = tokens.findIndex(
    (t, idx) => idx > plistIdx && t.name === 'dict' && !t.isClose
  );
  if (plistIdx < 0 || rootDictIdx < 0) {
    throw new Error(tr('Info.plist 中未找到有效的 <plist><dict> 根节点', 'Valid <plist><dict> root node not found in Info.plist'));
  }

  const indentUnit = xml.includes('\t<key>') ? '\t' : '  ';
  const i1 = indentUnit;
  const i2 = indentUnit + indentUnit;

  const buildAppDictBlock = (baseIndent) =>
    `<dict>\n${baseIndent}${indentUnit}<key>algorithm</key>\n${baseIndent}${indentUnit}<string>SHA256</string>\n${baseIndent}${indentUnit}<key>hash</key>\n${baseIndent}${indentUnit}<string>${hash}</string>\n${baseIndent}</dict>`;

  const buildFullIntegrityEntry = () =>
    `${i1}<key>ElectronAsarIntegrity</key>\n${i1}<dict>\n${i2}<key>${relAsarKey}</key>\n${i2}${buildAppDictBlock(i2)}\n${i1}</dict>`;

  const rootDict = parseXmlPlistDictAt(xml, tokens, rootDictIdx);
  if (rootDict.isEmpty) {
    const replacement = `<dict>\n${buildFullIntegrityEntry()}\n</dict>`;
    return xml.slice(0, rootDict.openTok.start) + replacement + xml.slice(rootDict.openTok.end);
  }

  const integrityEntry = rootDict.entries.find((e) => e.key === 'ElectronAsarIntegrity');
  if (!integrityEntry) {
    let insertPos = rootDict.closeTok.start;
    while (insertPos > rootDict.openTok.end && (xml[insertPos - 1] === ' ' || xml[insertPos - 1] === '\t')) {
      insertPos--;
    }
    const needsLeadingNewline = insertPos > 0 && xml[insertPos - 1] !== '\n';
    const prefix = needsLeadingNewline ? '\n' : '';
    return (
      xml.slice(0, insertPos) +
      `${prefix}${buildFullIntegrityEntry()}\n` +
      xml.slice(insertPos)
    );
  }

  if (integrityEntry.valOpenTok.name !== 'dict') {
    const replacement = `<dict>\n${i2}<key>${relAsarKey}</key>\n${i2}${buildAppDictBlock(i2)}\n${i1}</dict>`;
    return (
      xml.slice(0, integrityEntry.valOpenTok.start) +
      replacement +
      xml.slice(integrityEntry.valCloseTok.end)
    );
  }

  const integrityDict = parseXmlPlistDictAt(xml, tokens, integrityEntry.valStartIdx);
  if (integrityDict.isEmpty) {
    const replacement = `<dict>\n${i2}<key>${relAsarKey}</key>\n${i2}${buildAppDictBlock(i2)}\n${i1}</dict>`;
    return (
      xml.slice(0, integrityDict.openTok.start) +
      replacement +
      xml.slice(integrityDict.openTok.end)
    );
  }

  const appEntry = integrityDict.entries.find((e) => e.key === relAsarKey);
  if (!appEntry) {
    let insertPos = integrityDict.closeTok.start;
    while (insertPos > integrityDict.openTok.end && (xml[insertPos - 1] === ' ' || xml[insertPos - 1] === '\t')) {
      insertPos--;
    }
    const needsLeadingNewline = insertPos > 0 && xml[insertPos - 1] !== '\n';
    const prefix = needsLeadingNewline ? '\n' : '';
    const block = `${prefix}${i2}<key>${relAsarKey}</key>\n${i2}${buildAppDictBlock(i2)}\n`;
    return xml.slice(0, insertPos) + block + xml.slice(insertPos);
  }

  return (
    xml.slice(0, appEntry.valOpenTok.start) +
    buildAppDictBlock(i2) +
    xml.slice(appEntry.valCloseTok.end)
  );
}

function syncMacInfoPlistAsarIntegrity(plistPath, newHash, options = {}) {
  const target = path.resolve(String(plistPath || ''));
  assertNotOfficialAntigravityApp(target, 'update macOS Info.plist ElectronAsarIntegrity');
  if (!fs.existsSync(target)) {
    return { ok: false, error: tr(`找不到目标 Info.plist: ${target}`, `Target Info.plist not found: ${target}`) };
  }
  const hash = String(newHash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hash)) {
    return { ok: false, error: tr(`非法 ASAR SHA-256 摘要: ${newHash}`, `Invalid ASAR SHA-256 hash: ${newHash}`) };
  }

  const rawBuf = fs.readFileSync(target);
  const isBinaryPlist = rawBuf.length >= 8 && rawBuf.subarray(0, 8).toString('ascii') === 'bplist00';
  let xmlInput;
  let tmpBinaryWork = null;

  try {
    if (isBinaryPlist) {
      if (process.platform !== 'darwin') {
        return {
          ok: false,
          error: tr(
            '当前非 macOS 环境不支持转换二进制 bplist00 格式 Info.plist',
            'Converting binary bplist00 Info.plist is not supported outside macOS'
          ),
        };
      }
      tmpBinaryWork = `${target}.xml_tmp.${process.pid}`;
      execFileSync('/usr/bin/plutil', ['-convert', 'xml1', '-o', tmpBinaryWork, target], { stdio: 'pipe' });
      xmlInput = fs.readFileSync(tmpBinaryWork, 'utf8');
    } else {
      xmlInput = rawBuf.toString('utf8');
    }

    const updatedXml = updatePlistXmlElectronAsarIntegrity(
      xmlInput,
      hash,
      options.relAsarKey || 'Resources/app.asar'
    );
    const tmpOut = `${target}.tmp.${process.pid}`;
    fs.writeFileSync(tmpOut, updatedXml, 'utf8');
    if (isBinaryPlist) {
      execFileSync('/usr/bin/plutil', ['-convert', 'binary1', tmpOut], { stdio: 'pipe' });
    }
    fs.renameSync(tmpOut, target);
    return {
      ok: true,
      updated: updatedXml !== xmlInput,
      format: isBinaryPlist ? 'binary1' : 'xml1',
      targetPath: target,
      hash,
    };
  } catch (err) {
    return { ok: false, error: err.message || String(err) };
  } finally {
    if (tmpBinaryWork && fs.existsSync(tmpBinaryWork)) {
      try { fs.unlinkSync(tmpBinaryWork); } catch {}
    }
  }
}

function injectRemoteSshRegionIntoAsar(options = {}) {
  const rawSrc = String(options.srcAsar || '').trim();
  if (!rawSrc) {
    throw new Error(
      tr(
        '必须提供有效的源 ASAR 文件路径 (--src-asar)',
        'A valid source ASAR file path (--src-asar) is required'
      )
    );
  }
  const srcAsar = path.resolve(rawSrc);
  const rawDest = String(options.destAsar || '').trim();
  const destAsar = rawDest ? path.resolve(rawDest) : srcAsar;
  const exePath = options.exePath ? path.resolve(String(options.exePath)) : null;
  const plistPath = options.plistPath ? path.resolve(String(options.plistPath)) : null;
  if (!fs.existsSync(srcAsar) || !fs.statSync(srcAsar).isFile()) {
    throw new Error(tr(`找不到源 ASAR 文件: ${srcAsar}`, `Source ASAR file not found: ${srcAsar}`));
  }
  assertNotOfficialAntigravityApp(destAsar, 'patch Remote SSH bootstrap in ASAR');
  if (exePath) {
    assertNotOfficialAntigravityApp(exePath, 'sync ElectronAsar integrity in Windows executable');
  }
  if (plistPath) {
    assertNotOfficialAntigravityApp(plistPath, 'sync ElectronAsarIntegrity in macOS Info.plist');
  }

  const oldHeaderSha256 = computeAsarHeaderSha256(srcAsar);
  const { unpackedFiles, unpackedDirs, blockSize } = inspectAsarMetadata(srcAsar);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-region-asar-'));
  try {
    extractAllAsar(srcAsar, workDir);
    const sshBootstrapPath = path.join(workDir, 'dist', 'remote', 'bootstrapScript.js');
    if (!fs.existsSync(sshBootstrapPath)) {
      return {
        ok: false,
        skipped: true,
        error: tr(
          '目标 app.asar 中未包含 dist/remote/bootstrapScript.js',
          'Target app.asar does not contain dist/remote/bootstrapScript.js'
        ),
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
      unpack: (relPosix) => unpackedFiles.has(relPosix),
      unpackDir: (relPosix) => unpackedDirs.has(relPosix),
      blockSize,
      skipUnpackedWrite: srcAsar === destAsar,
    });

    const headerSha256 = computeAsarHeaderSha256(destAsar);
    let exeIntegritySync = null;
    if (exePath) {
      exeIntegritySync = syncWindowsExeAsarIntegrity(exePath, oldHeaderSha256, headerSha256);
      if (!exeIntegritySync.ok) {
        return {
          ok: false,
          error:
            exeIntegritySync.error ||
            tr('同步 Windows Antigravity.exe ASAR 摘要失败', 'Failed to sync ASAR hash in Windows Antigravity.exe'),
        };
      }
    }

    let plistIntegritySync = null;
    if (plistPath) {
      plistIntegritySync = syncMacInfoPlistAsarIntegrity(plistPath, headerSha256);
      if (!plistIntegritySync.ok) {
        return {
          ok: false,
          error:
            plistIntegritySync.error ||
            tr(
              '同步 macOS Info.plist ElectronAsarIntegrity 摘要失败',
              'Failed to sync ElectronAsarIntegrity hash in macOS Info.plist'
            ),
        };
      }
    }

    return {
      ok: true,
      destAsar,
      oldHeaderSha256,
      headerSha256,
      ...(exeIntegritySync ? { exeIntegritySync } : {}),
      ...(plistIntegritySync ? { plistIntegritySync } : {}),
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
  updatePlistXmlElectronAsarIntegrity,
  syncMacInfoPlistAsarIntegrity,
  injectRemoteSshRegionIntoAsar,
};
