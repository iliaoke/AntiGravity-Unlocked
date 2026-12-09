#!/usr/bin/env node
'use strict';

const {
  getVSCodeAgyBinaryPath,
  runVSCodeAntigravityRegionUnlock,
} = require('../lib/vscode-unlock');

const USAGE = 'Usage: node scripts/vscode-unlock.js [--analyze|--apply] [--binary <path>] [--json]';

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
      if (!value || value.startsWith('--')) throw new Error('--binary 需要文件路径');
      options.binaryPath = value;
    } else {
      throw new Error(`未知参数: ${arg}`);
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
    const prefix = options.action === 'apply' ? '解锁失败' : '检查失败';
    console.error(`${prefix}: ${result.error || result.reason || '未知错误'}`);
    return;
  }

  if (options.action === 'apply') {
    console.log(result.message);
    console.log(`目标: ${result.targetPath}`);
    if (result.backupPath) console.log(`备份: ${result.backupPath}`);
    if (result.changed) {
      console.log('重载 VSCode 窗口或重启 Antigravity Agent Server 后生效。');
    }
    console.log('扩展更新 agy 后补丁会被替换，需要重新运行本命令。');
    return;
  }

  if (!result.found) {
    console.log(`[not_found] ${result.message}`);
    const target = result.binaryPath || result.candidatePaths?.[0] || getVSCodeAgyBinaryPath();
    console.log(`目标: ${target}`);
    return;
  }

  console.log(`[${result.status}] ${result.realPath} (${result.format || 'unknown'} ${result.arch || 'unknown'})`);
  const detail =
    result.reason ||
    (result.regionUnlock && !result.regionUnlock.ok
      ? result.regionUnlock.error || result.regionUnlock.reason || '地区分支分析失败'
      : null);
  if (detail) {
    console.log(detail);
  }
}

function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (error) {
    console.error(error.message);
    console.error(USAGE);
    return 2;
  }

  if (options.help) {
    console.log('Google Antigravity VSCode 扩展地区解锁（修改其 ~/.gemini/bin/agy[.exe] 后端）');
    console.log(USAGE);
    console.log('支持 Windows 11 PE32+ (x86-64/ARM64)、macOS ARM64 Mach-O 与 Linux x86-64/ARM64 ELF64；默认仅分析，--apply 才写入。');
    return 0;
  }

  try {
    const result = runVSCodeAntigravityRegionUnlock(options);
    printResult(result, options);
    if (options.action === 'apply') {
      return result.ok && result.found ? 0 : 1;
    }
    return result.ok && result.found && (result.status === 'patched' || result.status === 'unpatched')
      ? 0
      : 1;
  } catch (error) {
    console.error(error.message || String(error));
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
