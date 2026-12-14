#!/usr/bin/env node
'use strict';

const {
  getVSCodeAgyBinaryPath,
  runVSCodeAntigravityRegionUnlock,
} = require('../lib/vscode-unlock');
const { tr } = require('../lib/locale');
const { notifyPatchSuccess } = require('../lib/post-patch');
const { printDiagnosticBlock } = require('../lib/diagnostics');

function getUsage() {
  return tr(
    '用法: node scripts/vscode-unlock.js [--analyze|--apply] [--binary <path>] [--json]',
    'Usage: node scripts/vscode-unlock.js [--analyze|--apply] [--binary <path>] [--json]'
  );
}

function parseArgs(argv) {
  const options = { action: 'analyze', binaryPath: null, json: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--analyze') options.action = 'analyze';
    else if (arg === '--apply') options.action = 'apply';
    else if (arg === '--json') options.json = true;
    else if (arg === '-h' || arg === '--help') options.help = true;
    else if (arg === '--binary') {
      const value = argv[++i];
      if (!value || value.startsWith('--')) {
        throw new Error(tr('--binary 需要文件路径', '--binary requires a file path'));
      }
      options.binaryPath = value;
    } else {
      throw new Error(tr(`未知参数: ${arg}`, `Unknown option: ${arg}`));
    }
  }
  return options;
}

function printResult(result, options) {
  if (options.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }

  if (!result.ok) {
    const prefix =
      options.action === 'apply'
        ? tr('解锁失败', 'Unlock failed')
        : tr('检查失败', 'Check failed');
    console.error(`${prefix}: ${result.error || result.reason || tr('未知错误', 'Unknown error')}`);
    printDiagnosticBlock(result, { command: `vscode --${options.action}`, client: 'vscode-agy', json: options.json });
    return;
  }

  if (options.action === 'apply') {
    console.log(result.message);
    console.log(tr(`目标: ${result.targetPath}`, `Target: ${result.targetPath}`));
    if (result.backupPath) console.log(tr(`备份: ${result.backupPath}`, `Backup: ${result.backupPath}`));
    if (result.changed) {
      console.log(
        tr(
          '重载 VSCode 窗口或重启 Antigravity Agent Server 后生效。',
          'Reload the VSCode window or restart Antigravity Agent Server to apply changes.'
        )
      );
    }
    console.log(
      tr(
        '扩展更新 agy 后补丁会被替换，需要重新运行本命令。',
        'Extension updates to agy will overwrite the patch; re-run this command after updating.'
      )
    );
    return;
  }

  if (!result.found) {
    console.log(`[not_found] ${result.message}`);
    const target = result.binaryPath || result.candidatePaths?.[0] || getVSCodeAgyBinaryPath();
    console.log(tr(`目标: ${target}`, `Target: ${target}`));
    return;
  }

  console.log(`[${result.status}] ${result.realPath} (${result.format || 'unknown'} ${result.arch || 'unknown'})`);
  const detail =
    result.reason ||
    (result.regionUnlock && !result.regionUnlock.ok
      ? result.regionUnlock.error || result.regionUnlock.reason || tr('地区分支分析失败', 'Region branch analysis failed')
      : null);
  if (detail) {
    console.log(detail);
  }
  if (result.status !== 'patched' && result.status !== 'unpatched') {
    printDiagnosticBlock(result, { command: `vscode --${options.action}`, client: 'vscode-agy', json: options.json });
  }
}

function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    console.error(error.message);
    console.error(getUsage());
    return 2;
  }

  if (options.help) {
    console.log(
      tr(
        'Google Antigravity VSCode 扩展地区解锁（修改其 ~/.gemini/bin/agy[.exe] 后端）',
        'Google Antigravity VSCode Extension region unlocker (patches ~/.gemini/bin/agy[.exe] backend)'
      )
    );
    console.log(getUsage());
    console.log(
      tr(
        '支持 Windows 11 PE32+ (x86-64/ARM64)、macOS Mach-O (ARM64/x86-64/Universal2) 与 Linux x86-64/ARM64 ELF64；默认仅分析，--apply 才写入。',
        'Supports Windows 11 PE32+ (x86-64/ARM64), macOS Mach-O (ARM64/x86-64/Universal2), and Linux x86-64/ARM64 ELF64; read-only analyze by default, writes only with --apply.'
      )
    );
    return 0;
  }

  try {
    const result = runVSCodeAntigravityRegionUnlock(options);
    printResult(result, options);
    if (options.action === 'apply') {
      if (result.ok && result.found) {
        notifyPatchSuccess({ json: options.json });
      }
      return result.ok && result.found ? 0 : 1;
    }
    return result.ok && result.found && (result.status === 'patched' || result.status === 'unpatched')
      ? 0
      : 1;
  } catch (error) {
    if (options.json) {
      console.log(
        JSON.stringify(
          { ok: false, ...(error && error.code ? { code: error.code } : {}), error: error.message || String(error) },
          null,
          2
        )
      );
    } else {
      console.error(error.message || String(error));
      printDiagnosticBlock(error, { command: `vscode --${options.action}`, client: 'vscode-agy', binaryPath: options.binaryPath, json: options.json });
    }
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = main();
}

module.exports = {
  getVSCodeAgyBinaryPath,
  runVSCodeAntigravityRegionUnlock,
  parseArgs,
  main,
};
