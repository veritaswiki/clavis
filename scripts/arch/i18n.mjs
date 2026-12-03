import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';

const PLACEHOLDER_RE = /\{\{([a-zA-Z0-9_]+)\}\}/g;
const WEB_NAMESPACES = ['common', 'workspace', 'vault', 'gateway'];

function unwrapExpression(expr) {
  let cur = expr;
  while (cur) {
    if (
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression(cur) ||
      ts.isParenthesizedExpression(cur)
    ) {
      cur = cur.expression;
    } else {
      break;
    }
  }
  return cur;
}

function evalStaticString(expr) {
  const node = unwrapExpression(expr);
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = evalStaticString(node.left);
    const right = evalStaticString(node.right);
    if (left !== null && right !== null) return left + right;
  }
  return null;
}

export function extractSupportedLocales(sourceText, fileName = 'i18n.ts') {
  const sf = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  let locales = null;
  function visit(node) {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === 'SUPPORTED_LOCALES' &&
      node.initializer
    ) {
      const init = unwrapExpression(node.initializer);
      if (init && ts.isArrayLiteralExpression(init)) {
        const items = [];
        for (const el of init.elements) {
          const val = evalStaticString(el);
          if (val !== null) items.push(val);
        }
        locales = items;
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return locales;
}

export function extractCatalogEntries(sourceText, fileName = 'locale.ts') {
  const sf = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const entries = new Map();
  const duplicates = [];
  const dynamicKeys = [];

  for (const stmt of sf.statements) {
    if (!ts.isVariableStatement(stmt)) continue;
    const isExported = stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
    if (!isExported) continue;

    for (const decl of stmt.declarationList.declarations) {
      if (!decl.initializer) continue;
      const init = unwrapExpression(decl.initializer);
      if (!init || !ts.isObjectLiteralExpression(init)) continue;

      for (const prop of init.properties) {
        if (!ts.isPropertyAssignment(prop)) continue;
        let key = null;
        if (ts.isStringLiteral(prop.name) || ts.isNoSubstitutionTemplateLiteral(prop.name)) {
          key = prop.name.text;
        } else if (ts.isIdentifier(prop.name)) {
          key = prop.name.text;
        }
        if (key === null) continue;
        if (entries.has(key)) {
          duplicates.push(key);
        }
        const value = evalStaticString(prop.initializer);
        if (value === null) {
          dynamicKeys.push(key);
        } else {
          entries.set(key, value);
        }
      }
    }
  }

  return { entries, duplicates, dynamicKeys };
}

export function extractPlaceholderNames(template) {
  const names = new Set();
  for (const match of template.matchAll(PLACEHOLDER_RE)) {
    if (match[1]) names.add(match[1]);
  }
  return [...names].sort();
}

export function compareCatalogParity(label, baseLocale, baseEntries, locale, targetEntries, fail) {
  const missing = [];
  const extra = [];
  for (const key of baseEntries.keys()) {
    if (!targetEntries.has(key)) missing.push(key);
  }
  for (const key of targetEntries.keys()) {
    if (!baseEntries.has(key)) extra.push(key);
  }
  if (missing.length > 0) {
    fail(
      'ssot:i18n-parity',
      `${label} [${locale}] missing ${missing.length} key(s) from ${baseLocale}: ${missing.slice(0, 5).join(', ')}`,
    );
  }
  if (extra.length > 0) {
    fail(
      'ssot:i18n-parity',
      `${label} [${locale}] has ${extra.length} extra key(s) not in ${baseLocale}: ${extra.slice(0, 5).join(', ')}`,
    );
  }

  for (const [key, baseVal] of baseEntries) {
    const targetVal = targetEntries.get(key);
    if (targetVal === undefined) continue;
    const basePh = extractPlaceholderNames(baseVal);
    const targetPh = extractPlaceholderNames(targetVal);
    if (JSON.stringify(basePh) !== JSON.stringify(targetPh)) {
      fail(
        'ssot:i18n-parity',
        `${label} [${locale}] placeholder mismatch for "${key}": expected [${basePh.join(', ')}], got [${targetPh.join(', ')}]`,
      );
    }
  }
}

function loadCatalog(absPath, label, fail) {
  if (!existsSync(absPath)) {
    fail('ssot:i18n-parity', `Missing locale catalog file for ${label}: ${absPath}`);
    return null;
  }
  const { entries, duplicates, dynamicKeys } = extractCatalogEntries(
    readFileSync(absPath, 'utf8'),
    absPath,
  );
  if (entries.size === 0) {
    fail('ssot:i18n-parity', `No static translation entries found for ${label}`);
    return null;
  }
  if (duplicates.length > 0) {
    fail('ssot:i18n-parity', `${label} has duplicate key(s): ${duplicates.join(', ')}`);
  }
  if (dynamicKeys.length > 0) {
    fail(
      'ssot:i18n-parity',
      `${label} has non-static translation value(s): ${dynamicKeys.join(', ')}`,
    );
  }
  return entries;
}

export function checkI18nParity(ctx, fail) {
  const { root, fileTexts } = ctx;
  const sharedI18n = fileTexts.get('packages/shared/src/i18n.ts');
  if (!sharedI18n) {
    fail('ssot:i18n-parity', 'Missing packages/shared/src/i18n.ts');
    return;
  }
  const locales = extractSupportedLocales(sharedI18n);
  if (!locales || locales.length === 0 || !locales.includes('en')) {
    fail(
      'ssot:i18n-parity',
      'Could not extract SUPPORTED_LOCALES (including "en") from packages/shared/src/i18n.ts',
    );
    return;
  }

  const otherLocales = locales.filter((loc) => loc !== 'en');

  // Web console: 4 namespaces across all SUPPORTED_LOCALES
  for (const ns of WEB_NAMESPACES) {
    const baseEntries = loadCatalog(
      join(root, `apps/web/src/i18n/locales/en/${ns}.ts`),
      `web/${ns} [en]`,
      fail,
    );
    if (!baseEntries) continue;
    for (const locale of otherLocales) {
      const targetEntries = loadCatalog(
        join(root, `apps/web/src/i18n/locales/${locale}/${ns}.ts`),
        `web/${ns} [${locale}]`,
        fail,
      );
      if (targetEntries) {
        compareCatalogParity(`web/${ns}`, 'en', baseEntries, locale, targetEntries, fail);
      }
    }
  }

  // Extension: single catalog per locale across all SUPPORTED_LOCALES
  const extBase = loadCatalog(join(root, 'apps/extension/src/i18n/en.ts'), 'extension [en]', fail);
  if (extBase) {
    for (const locale of otherLocales) {
      const extTarget = loadCatalog(
        join(root, `apps/extension/src/i18n/${locale}.ts`),
        `extension [${locale}]`,
        fail,
      );
      if (extTarget) {
        compareCatalogParity('extension', 'en', extBase, locale, extTarget, fail);
      }
    }
  }
}
