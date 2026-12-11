'use strict';
/**
 * Cross-platform diagnostic logging helpers for Antigravity Region Unlocker.
 * Produces structured, copy-pasteable terminal diagnostics when compatibility,
 * binary analysis, or patch failures occur on any OS (Windows / macOS / Linux / WSL2 / Remote SSH)
 * and any client (Desktop / Standalone IDE / CLI / VSCode / Hub).
 *
 * Strictly zero external dependencies and respects `--json` / `--quiet` / bilingual `tr()` rules.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { tr } = require('./locale');

const ISSUES_URL = 'https://www.google.com/search?q=https://github.com/iliaoke/AntiGravity-Unlocked/issues';

let cachedToolVersion = null;

function getToolVersion() {
  if (cachedToolVersion) return cachedToolVersion;
  try {
    const pkgPath = path.resolve(__dirname, '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    cachedToolVersion = String(pkg.version || 'unknown');
  } catch {
    cachedToolVersion = 'unknown';
  }
  return cachedToolVersion;
}

function detectRuntimeHints(options = {}) {
  const platform = options.platform || process.platform;
  const env = options.env || process.env;
  const hints = [];

  if (platform === 'linux') {
    let isWsl = Boolean(env.WSL_DISTRO_NAME || env.WSL_INTEROP);
    if (!isWsl) {
      try {
        const procVer = typeof options.procVersion === 'string'
          ? options.procVersion
          : fs.readFileSync('/proc/version', 'utf8');
        if (/microsoft|wsl/i.test(procVer)) isWsl = true;
      } catch {}
    }
    if (isWsl) hints.push('WSL2');
  }

  if (env.SSH_CONNECTION || env.SSH_CLIENT || env.SSH_TTY) {
    hints.push('SSH');
  }
  if (env.VSCODE_IPC_HOOK_CLI || env.VSCODE_GIT_IPC_HANDLE) {
    hints.push('VSCode-Terminal');
  }
  if (env.REMOTE_CONTAINERS || env.CODESPACES || env.container) {
    hints.push('Container');
  }
  return hints;
}

function getRuntimeEnvironment(options = {}) {
  const platform = options.platform || process.platform;
  const arch = options.arch || process.arch;
  const release = options.release || os.release();
  const nodeVersion = options.nodeVersion || process.version;
  const toolVersion = options.toolVersion || getToolVersion();
  const runtimeHints = detectRuntimeHints(options);
  return {
    toolVersion,
    nodeVersion,
    platform,
    arch,
    release,
    runtimeHints,
  };
}

function safeFileSize(filePath) {
  if (!filePath || typeof filePath !== 'string') return null;
  try {
    const st = fs.statSync(filePath);
    return st.isFile() ? st.size : null;
  } catch {
    return null;
  }
}

function formatHex(num) {
  if (!Number.isInteger(num) || num < 0) return null;
  return `0x${num.toString(16)}`;
}

function getCompatibilityHint(code, errorMsg, env) {
  const errText = String(errorMsg || '');
  const upperCode = String(code || '').toUpperCase();

  if (upperCode === 'PATTERN_NOT_FOUND') {
    return tr(
      '客户端版本可能已更新并重构了 free-tier 校验分支；请先升级本工具至最新版，若仍失败请附带以下诊断信息提交 Issue。',
      'The client build may have refactored its free-tier eligibility branch; update this tool first, and if it still fails, open an issue with the diagnostics below.'
    );
  }
  if (upperCode === 'SYMBOL_NOT_FOUND' || upperCode === 'PCLNTAB_NOT_FOUND') {
    return tr(
      '目标二进制中未找到 Go 符号表或目标校验函数，可能不是 Antigravity Go 后端文件或新版已变更符号结构。',
      'Go .gopclntab or target eligibility symbol was not found; verify the target is an Antigravity Go backend binary or report the new build structure.'
    );
  }
  if (upperCode === 'ALLOWED_TIERS_MODIFIED') {
    return tr(
      '检测到 allowedTiers 白名单分支已被改动（安全熔断已阻止写入）；请先还原官方原版客户端或执行 node unlock.js restore。',
      'allowedTiers whitelist branch appears modified (fail-closed guard triggered); restore the original client binary or run `node unlock.js restore` first.'
    );
  }
  if (upperCode === 'AMBIGUOUS_MATCH') {
    return tr(
      '检测到多处候选地区校验分支，为防止误改已安全中止；请附带以下诊断信息反馈以收紧特征匹配。',
      'Multiple candidate region-check branches matched and patching was aborted for safety; please report the diagnostics below to tighten signature matching.'
    );
  }
  if (upperCode === 'BRANCH_OUT_OF_RANGE' || upperCode === 'REGION_VERIFY_FAILED') {
    return tr(
      '补丁生成或内存二次校验未通过（原文件未被修改）；请附带以下诊断信息反馈排查。',
      'Patch encoding or in-memory verification failed (original file left untouched); please share the diagnostics below for investigation.'
    );
  }
  if (
    upperCode === 'INVALID_ELF' ||
    upperCode === 'INVALID_PE' ||
    upperCode === 'INVALID_MACHO' ||
    upperCode === 'UNSUPPORTED_CLI_BINARY' ||
    upperCode === 'UNSUPPORTED_DESKTOP_BINARY' ||
    upperCode === 'UNSUPPORTED_PLATFORM'
  ) {
    return tr(
      '目标文件格式或架构不受当前引擎支持（常见原因：指向了外壳脚本/32位文件/损坏下载文件）；可用 node unlock.js locate --binary <path> 检查真实文件。',
      'Target binary format or architecture is unsupported (often a wrapper script, 32-bit binary, or corrupted download); inspect the real file with `node unlock.js locate --binary <path>`.'
    );
  }
  if (upperCode === 'OFFICIAL_APP_FORBIDDEN') {
    return tr(
      '为保护官方安装目录完整性，禁止就地修改官方桌面端；请改用 node unlock.js build-desktop 生成独立副本。',
      'In-place patching of official Desktop installs is blocked for safety; run `node unlock.js build-desktop` to create an isolated unlocked copy.'
    );
  }
  if (upperCode === 'BACKUP_HASH_MISMATCH') {
    return tr(
      '磁盘文件与备份清单哈希不一致（客户端可能已被外部升级）；如确认需要强制还原请附加 --force。',
      'On-disk file hash differs from the backup manifest (client may have been updated externally); pass `--force` only if you want to overwrite anyway.'
    );
  }
  if (/EACCES|EPERM|EBUSY|ETXTBSY/i.test(errText)) {
    if ((env && env.platform) === 'win32') {
      return tr(
        '文件被占用或权限不足；请关闭正在运行的 Antigravity / VSCode / agy.exe 进程后重试。',
        'File is locked or permission denied; close running Antigravity / VSCode / agy.exe processes and retry.'
      );
    }
    return tr(
      '目标文件无写权限或正被占用；请确认目标进程已退出，或检查目标目录权限。',
      'Permission denied or file busy; ensure target processes are stopped and verify directory write permissions.'
    );
  }
  return tr(
    '如在升级工具后问题仍复现，请将以上完整诊断信息附带至 GitHub Issue 以便快速定位。',
    'If this persists on the latest version, attach the full diagnostics block above to a GitHub Issue for fast triage.'
  );
}

function buildDiagnosticReport(resultOrError, context = {}) {
  const env = getRuntimeEnvironment(context.envOptions);
  const isErrObj = resultOrError instanceof Error;
  const top = isErrObj
    ? { ok: false, code: resultOrError.code || 'UNEXPECTED_ERROR', error: resultOrError.message || String(resultOrError) }
    : (resultOrError && typeof resultOrError === 'object' ? resultOrError : { ok: false, error: String(resultOrError || '') });

  const nested =
    (top.regionUnlock && typeof top.regionUnlock === 'object' ? top.regionUnlock : null) ||
    (top.region && typeof top.region === 'object' ? top.region : null) ||
    (top.analysis && typeof top.analysis === 'object' ? top.analysis : null) ||
    null;

  const pick = (key) => {
    if (top[key] !== undefined && top[key] !== null && top[key] !== '') return top[key];
    if (nested && nested[key] !== undefined && nested[key] !== null && nested[key] !== '') return nested[key];
    if (context[key] !== undefined && context[key] !== null && context[key] !== '') return context[key];
    return undefined;
  };

  const targetPath = pick('realPath') || pick('targetPath') || pick('path') || pick('binaryPath') || null;
  const rawPath = pick('path') || pick('binaryPath') || targetPath;
  const format = pick('format') || null;
  const arch = pick('arch') || null;
  const sha256 = pick('sha256') || null;
  const goTextSource = pick('goTextSource') || null;
  const fnName = pick('fnName') || null;
  const fnStart = pick('fnStart');
  const fnEnd = pick('fnEnd');
  const fnSize =
    Number.isInteger(pick('fnSize'))
      ? pick('fnSize')
      : Number.isInteger(fnStart) && Number.isInteger(fnEnd) && fnEnd >= fnStart
        ? fnEnd - fnStart
        : null;
  const hasFreeTieConst = pick('hasFreeTieConst');
  const allowedTiersCount = pick('allowedTiersCount');
  const candidatesCount = pick('candidatesCount');
  const candidateSummary = Array.isArray(pick('candidateSummary')) ? pick('candidateSummary') : null;
  const code = pick('code') || (isErrObj ? 'UNEXPECTED_ERROR' : 'UNKNOWN_FAILURE');
  const status = pick('status') || 'error';
  const error =
    pick('error') ||
    pick('reason') ||
    (top.ok === false ? tr('未知错误', 'Unknown error') : '');
  const sizeBytes = safeFileSize(targetPath);

  return {
    env,
    command: context.command || null,
    client: context.client || pick('kind') || null,
    code,
    status,
    error,
    target: {
      path: rawPath,
      realPath: targetPath && targetPath !== rawPath ? targetPath : null,
      format,
      arch,
      sizeBytes,
      sha256,
      goTextSource,
    },
    symbol: {
      fnName,
      fnStart: formatHex(fnStart),
      fnEnd: formatHex(fnEnd),
      fnSize: formatHex(fnSize),
    },
    scan: {
      hasFreeTieConst: typeof hasFreeTieConst === 'boolean' ? hasFreeTieConst : null,
      allowedTiersCount: Number.isInteger(allowedTiersCount) ? allowedTiersCount : null,
      candidatesCount: Number.isInteger(candidatesCount) ? candidatesCount : null,
      candidates: candidateSummary,
    },
    hint: getCompatibilityHint(code, error, env),
    issuesUrl: ISSUES_URL,
  };
}

function formatDiagnosticBlock(resultOrError, context = {}) {
  const report = buildDiagnosticReport(resultOrError, context);
  const { env, target, symbol, scan } = report;

  const runtimeTag = env.runtimeHints.length > 0 ? ` [${env.runtimeHints.join(', ')}]` : '';
  const lines = [
    tr(
      '--- [Antigravity-Unlocked 兼容性诊断信息] ---',
      '--- [Antigravity-Unlocked Compatibility Diagnostics] ---'
    ),
    `  env:      tool=v${env.toolVersion} | node=${env.nodeVersion} | os=${env.platform}/${env.arch} (${env.release})${runtimeTag}`,
  ];

  if (report.command || report.client) {
    const parts = [];
    if (report.command) parts.push(`cmd=${report.command}`);
    if (report.client) parts.push(`client=${report.client}`);
    lines.push(`  context:  ${parts.join(' | ')}`);
  }

  lines.push(`  failure:  code=${report.code} | status=${report.status}`);
  if (report.error) {
    lines.push(`  message:  ${report.error}`);
  }

  if (target.path || target.format || target.arch || target.sha256) {
    const metaParts = [];
    if (target.format || target.arch) {
      metaParts.push(`${target.format || '?'}/${target.arch || '?'}`);
    }
    if (target.sizeBytes !== null) metaParts.push(`size=${target.sizeBytes}`);
    if (target.sha256) metaParts.push(`sha256=${String(target.sha256).slice(0, 16)}`);
    if (target.goTextSource) metaParts.push(`goText=${target.goTextSource}`);
    const metaStr = metaParts.length > 0 ? ` (${metaParts.join(', ')})` : '';
    lines.push(`  target:   ${target.path || '(unknown)'}${metaStr}`);
    if (target.realPath) {
      lines.push(`  realPath: ${target.realPath}`);
    }
  }

  if (symbol.fnName || symbol.fnStart) {
    const rangeParts = [];
    if (symbol.fnStart && symbol.fnEnd) rangeParts.push(`${symbol.fnStart}..${symbol.fnEnd}`);
    if (symbol.fnSize) rangeParts.push(`len=${symbol.fnSize}`);
    const rangeStr = rangeParts.length > 0 ? ` [${rangeParts.join(', ')}]` : '';
    lines.push(`  symbol:   ${symbol.fnName || '(unresolved)'}${rangeStr}`);
  }

  const scanParts = [];
  if (scan.hasFreeTieConst !== null) scanParts.push(`hasFreeTieConst=${scan.hasFreeTieConst}`);
  if (scan.allowedTiersCount !== null) scanParts.push(`allowedTiers=${scan.allowedTiersCount}`);
  if (scan.candidatesCount !== null) scanParts.push(`candidates=${scan.candidatesCount}`);
  if (scanParts.length > 0) {
    lines.push(`  scan:     ${scanParts.join(' | ')}`);
  }

  if (Array.isArray(scan.candidates) && scan.candidates.length > 0) {
    const compact = scan.candidates
      .slice(0, 6)
      .map((c) => {
        const flags = [];
        if (c.state) flags.push(c.state);
        if (c.hasMatchBody) flags.push('ineligible');
        if (c.isAllowedExit) flags.push('allowed');
        if (c.tailIsJe) flags.push('tail=je');
        return `${c.relOff || '?'}(${flags.join(',') || 'other'})`;
      })
      .join(', ');
    lines.push(`  branches: ${compact}`);
  }

  if (report.hint) {
    lines.push(`  ${tr('建议', 'hint')}:     ${report.hint}`);
  }
  lines.push(
    tr(
      `  反馈:     请附带以上诊断块与 \`node unlock.js status --json\` 提交至 ${report.issuesUrl}`,
      `  report:   Attach this diagnostics block and \`node unlock.js status --json\` at ${report.issuesUrl}`
    )
  );
  lines.push('-----------------------------------------------------');
  return lines.join('\n');
}

function printDiagnosticBlock(resultOrError, context = {}, writer = console.error) {
  if (context.json || context.quiet) return false;
  const block = formatDiagnosticBlock(resultOrError, context);
  writer(block);
  return true;
}

module.exports = {
  ISSUES_URL,
  getToolVersion,
  detectRuntimeHints,
  getRuntimeEnvironment,
  getCompatibilityHint,
  buildDiagnosticReport,
  formatDiagnosticBlock,
  printDiagnosticBlock,
};
