#!/usr/bin/env node
'use strict';

const machoUnlock = require('../lib/macho-unlock');
const peUnlock = require('../lib/pe-unlock');
const desktopUnlock = require('../lib/desktop-unlock');
const { tr } = require('../lib/locale');
const { notifyPatchSuccess } = require('../lib/post-patch');
const { printDiagnosticBlock } = require('../lib/diagnostics');

function getUsage() {
  return tr(
    '用法: node scripts/desktop-unlock.js <--analyze|--apply> <ClonedApp.app|ClonedAppDir|language_server[.exe]> [--json]',
    'Usage: node scripts/desktop-unlock.js <--analyze|--apply> <ClonedApp.app|ClonedAppDir|language_server[.exe]> [--json]'
  );
}

function formatPatchSummary(res) {
  if (typeof res.currentWord === 'number' && typeof res.patchedWord === 'number') {
    const fmt32 = (w) => `0x${(w >>> 0).toString(16).padStart(8, '0')}`;
    return `${fmt32(res.currentWord)}(b.ne) -> ${fmt32(res.patchedWord)}(b)`;
  }
  const curHex = Buffer.isBuffer(res.currentBytes) ? res.currentBytes.toString('hex') : String(res.currentBytes || '');
  const patHex = Buffer.isBuffer(res.patchedBytes) ? res.patchedBytes.toString('hex') : String(res.patchedBytes || '');
  return `${curHex} -> ${patHex}`;
}

function runCli(argv = process.argv.slice(2)) {
  let mode = null;
  let target = null;
  let jsonOut = false;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--analyze') {
      mode = 'analyze';
      if (argv[i + 1] && !argv[i + 1].startsWith('-')) target = argv[++i];
    } else if (a === '--apply') {
      mode = 'apply';
      if (argv[i + 1] && !argv[i + 1].startsWith('-')) target = argv[++i];
    } else if (a === '--json') {
      jsonOut = true;
    } else if (a === '-h' || a === '--help') {
      console.log(getUsage());
      return 0;
    } else if (!a.startsWith('-') && !target) {
      target = a;
    } else {
      console.error(tr(`未知参数: ${a}`, `Unknown option: ${a}`));
      console.error(getUsage());
      return 2;
    }
  }

  if (!mode || !target) {
    console.error(getUsage());
    return 2;
  }

  try {
    const res =
      mode === 'apply'
        ? desktopUnlock.applyDesktopRegionUnlock(target)
        : desktopUnlock.analyzeDesktopRegionUnlock(target);
    if (jsonOut) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      const fnShort = String(res.fnName || machoUnlock.TARGET_FUNC_SUFFIX).split('/').pop();
      const relOff = Number.isInteger(res.relOffsetInFn) ? res.relOffsetInFn : (res.cmpOffset - res.fnStart);
      if (mode === 'analyze') {
        console.log(
          `[${res.status}] ${fnShort} (${res.format} ${res.arch}) @ 0x${res.fnStart.toString(16)} (rel +0x${relOff.toString(16)}, allowedTiers=${res.allowedTiersCount})`
        );
      } else if (res.alreadyPatched) {
        console.log(
          tr(
            `已处于地区解锁状态: ${fnShort} (${res.format} ${res.arch}) @ file 0x${res.branchOffset.toString(16)}`,
            `already patched: ${fnShort} (${res.format} ${res.arch}) @ file 0x${res.branchOffset.toString(16)}`
          )
        );
      } else {
        console.log(
          tr(
            `找到 ${fnShort} (${res.format} ${res.arch}) @ file offset 0x${res.fnStart.toString(16)} (len 0x${(res.fnEnd - res.fnStart).toString(16)}, allowedTiers=${res.allowedTiersCount})`,
            `Found ${fnShort} (${res.format} ${res.arch}) @ file offset 0x${res.fnStart.toString(16)} (len 0x${(res.fnEnd - res.fnStart).toString(16)}, allowedTiers=${res.allowedTiersCount})`
          )
        );
        console.log(
          tr(
            `已修补: file 0x${res.branchOffset.toString(16)}  ${formatPatchSummary(res)}  target 0x${res.targetOffset.toString(16)}`,
            `patched: file 0x${res.branchOffset.toString(16)}  ${formatPatchSummary(res)}  target 0x${res.targetOffset.toString(16)}`
          )
        );
      }
      if (mode === 'apply') {
        notifyPatchSuccess({ json: jsonOut });
      }
    } else {
      console.error(res.error || tr('地区解锁分析失败', 'Region unlock analysis failed'));
      printDiagnosticBlock(res, { command: `desktop --${mode}`, client: 'desktop', targetPath: target, json: jsonOut });
    }
    return res.ok ? 0 : 1;
  } catch (err) {
    if (jsonOut) {
      console.log(JSON.stringify({ ok: false, error: err.message }, null, 2));
    } else {
      console.error(err.message);
      printDiagnosticBlock(err, { command: `desktop --${mode}`, client: 'desktop', targetPath: target, json: jsonOut });
    }
    return 1;
  }
}

if (require.main === module) {
  process.exitCode = runCli();
}

module.exports = {
  ...machoUnlock,
  ...peUnlock,
  ...desktopUnlock,
  analyzeRegionUnlock: desktopUnlock.analyzeDesktopRegionUnlock,
  applyRegionUnlock: desktopUnlock.applyDesktopRegionUnlock,
  runCli,
};
