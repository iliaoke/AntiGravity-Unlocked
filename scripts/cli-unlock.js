#!/usr/bin/env node
'use strict';

const {
  detectAgyCliBinary,
  analyzeAgyCli,
  applyAgyCliUnlock,
} = require('../lib/cli-unlock');
const { tr } = require('../lib/locale');
const { notifyPatchSuccess } = require('../lib/post-patch');
const { printDiagnosticBlock } = require('../lib/diagnostics');

function getUsage() {
  return tr(
    '用法: node scripts/cli-unlock.js [--analyze|--apply] [--binary <path>] [--strict] [--json]',
    'Usage: node scripts/cli-unlock.js [--analyze|--apply] [--binary <path>] [--strict] [--json]'
  );
}

function parseArgs(argv) {
  const opts = {
    action: 'analyze',
    binaryPath: null,
    strict: false,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--analyze') opts.action = 'analyze';
    else if (a === '--apply') opts.action = 'apply';
    else if (a === '--binary') {
      const val = argv[++i];
      if (!val || val.startsWith('--')) {
        throw new Error(tr('--binary 需要提供文件路径', '--binary requires a file path'));
      }
      opts.binaryPath = val;
    } else if (a === '--strict') opts.strict = true;
    else if (a === '--json') opts.json = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else if (!a.startsWith('--') && !opts.binaryPath) opts.binaryPath = a;
    else throw new Error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
  }
  return opts;
}

function runCli(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    console.error(e.message);
    console.error(getUsage());
    return 2;
  }

  if (opts.help) {
    console.log(getUsage());
    return 0;
  }

  let res;
  try {
    res =
      opts.action === 'apply'
        ? applyAgyCliUnlock(opts)
        : analyzeAgyCli(opts.binaryPath || null, opts);
  } catch (err) {
    if (opts.json) {
      console.log(
        JSON.stringify(
          { ok: false, ...(err && err.code ? { code: err.code } : {}), error: err.message || String(err) },
          null,
          2
        )
      );
    } else {
      console.error(err.message || String(err));
      printDiagnosticBlock(err, {
        command: `cli --${opts.action}`,
        client: 'agy-cli',
        binaryPath: opts.binaryPath,
        json: opts.json,
      });
    }
    return 1;
  }

  if (opts.json) {
    console.log(JSON.stringify(res, null, 2));
  } else if (opts.action === 'apply') {
    if (!res.ok) {
      console.error(tr(`agy CLI 地区解锁失败: ${res.error}`, `agy CLI region unlock failed: ${res.error}`));
      if (/EACCES|EPERM|EBUSY/i.test(String(res.error || ''))) {
        if (process.platform === 'win32') {
          console.error(
            tr(
              '提示: 请先关闭正在运行的 agy.exe 终端会话（或执行 taskkill /F /IM agy.exe）后重试',
              'Note: Close running agy.exe terminal sessions (or run taskkill /F /IM agy.exe) and retry'
            )
          );
        } else {
          console.error(
            tr(
              '提示: 目标 agy 二进制所在目录无写权限，可尝试使用 sudo 执行或将 agy 安装到 ~/.local/bin/agy',
              'Note: No write permission in target agy directory; try running with sudo or install agy under ~/.local/bin/agy'
            )
          );
        }
      }
      printDiagnosticBlock(res, { command: 'cli --apply', client: 'agy-cli', binaryPath: opts.binaryPath, json: opts.json });
      return 1;
    }
    console.log(res.message);
    if (res.targetPath) console.log(tr(`  目标文件: ${res.targetPath}`, `  target: ${res.targetPath}`));
    if (res.backupPath) console.log(tr(`  备份文件: ${res.backupPath}`, `  backup: ${res.backupPath}`));
    if (res.brokenSymlinks && res.brokenSymlinks.length) {
      for (const b of res.brokenSymlinks) {
        console.log(
          tr(
            `  发现失效软链接: ${b.path} -> ${b.target || 'unknown'}`,
            `  broken symlink: ${b.path} -> ${b.target || 'unknown'}`
          )
        );
      }
    }
    if (!res.found) {
      console.log(
        tr(
          '提示: 如 agy 位于自定义路径，可传 --binary <path> 或设置 AGY_CLI_BIN=<path>',
          'Note: If agy is in a custom location, pass --binary <path> or set AGY_CLI_BIN=<path>'
        )
      );
    } else {
      notifyPatchSuccess({ json: opts.json });
    }
  } else if (!res.found) {
    console.log(`[not_found] ${res.message}`);
    if (res.brokenSymlinks && res.brokenSymlinks.length) {
      for (const b of res.brokenSymlinks) {
        console.log(
          tr(
            `  发现失效软链接: ${b.path} -> ${b.target || 'unknown'}`,
            `  broken symlink: ${b.path} -> ${b.target || 'unknown'}`
          )
        );
      }
    }
  } else {
    const targetMeta = res.format && res.arch ? `${res.format} ${res.arch}` : 'unknown';
    console.log(
      `[${res.status}] ${res.realPath} (${targetMeta}; regionUnlock=${res.regionUnlock?.status || 'missing'})`
    );
    if (res.reason) console.log(`  ${res.reason}`);
    if (res.status !== 'patched' && res.status !== 'unpatched') {
      printDiagnosticBlock(res, { command: 'cli --analyze', client: 'agy-cli', binaryPath: opts.binaryPath, json: opts.json });
    }
  }
  return res.ok ? 0 : 1;
}

if (require.main === module) {
  process.exitCode = runCli();
}

module.exports = {
  detectAgyCliBinary,
  analyzeAgyCli,
  applyAgyCliUnlock,
  parseArgs,
  runCli,
};
