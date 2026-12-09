'use strict';
/**
 * Zero-dependency system environment locale detector (Chinese `zh` vs English `en`).
 *
 * Resolution priority:
 *   1. Explicit `options.lang` (when passed programmatically)
 *   2. `AG_LANG` environment variable override
 *   3. Standard POSIX / terminal locale variables: `LC_ALL` -> `LC_MESSAGES` -> `LANGUAGE` -> `LANG`
 *   4. OS locale resolved by built-in Node.js `Intl.DateTimeFormat().resolvedOptions().locale`
 *      (queries Windows user locale, macOS CFLocale, or system ICU locale)
 *   5. Fallback: `'en'`
 */

function parseLocaleTag(raw) {
  if (raw === undefined || raw === null) return null;
  const trimmed = String(raw).trim();
  if (!trimmed) return null;

  let firstToken = '';
  for (const part of trimmed.split(':')) {
    const candidate = part.trim();
    if (candidate) {
      firstToken = candidate;
      break;
    }
  }
  if (!firstToken) return null;

  const base = firstToken
    .split('@')[0]
    .split('.')[0]
    .trim()
    .replace(/_/g, '-')
    .toLowerCase();
  if (!base) return null;

  if (
    base === 'zh' ||
    base.startsWith('zh-') ||
    base === 'chs' ||
    base === 'cht' ||
    base === 'chinese' ||
    base.startsWith('chinese-')
  ) {
    return 'zh';
  }
  return 'en';
}

function detectSystemLang(options) {
  const opts = options || {};
  if (opts.lang) {
    const explicit = parseLocaleTag(opts.lang);
    if (explicit) return explicit;
  }

  const env = opts.env || (typeof process !== 'undefined' && process.env) || {};
  for (const key of ['AG_LANG', 'LC_ALL', 'LC_MESSAGES', 'LANGUAGE', 'LANG']) {
    const parsed = parseLocaleTag(env[key]);
    if (parsed) return parsed;
  }

  if (opts.intlLocale !== undefined) {
    return parseLocaleTag(opts.intlLocale) || 'en';
  }

  if (detectSystemLang._intl === undefined) {
    try {
      detectSystemLang._intl = Intl.DateTimeFormat().resolvedOptions().locale || '';
    } catch {
      detectSystemLang._intl = '';
    }
  }
  return parseLocaleTag(detectSystemLang._intl) || 'en';
}

function isChineseLocale(options) {
  return detectSystemLang(options) === 'zh';
}

function tr(zhText, enText, options) {
  return isChineseLocale(options) ? zhText : enText;
}

module.exports = {
  parseLocaleTag,
  detectSystemLang,
  isChineseLocale,
  tr,
};
