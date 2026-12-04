import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { checkPqcSecurity } from './pqc-security.mjs';

export const MAX_WEB_STYLES_LOC = 450;

const GLOBAL_ROOTS = new Set(['window', 'globalThis', 'self']);
const VAPID_KEYS_PATH = 'apps/worker/src/durable/account/vapid-keys.ts';
const MIDDLEWARE_PATH = 'apps/worker/src/middleware.ts';
const WEB_STYLES_PATH = 'apps/web/src/styles.css';
const SHARED_PKG_PATH = 'packages/shared/package.json';
const CSS_ATTR_HACK_RE = /\[\s*class\s*[~*]=/gi;

function toSourceFile(sourceFileOrText, fileName = 'file.tsx') {
  if (typeof sourceFileOrText !== 'string') return sourceFileOrText;
  const scriptKind = fileName.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : fileName.endsWith('.mjs') || fileName.endsWith('.js')
      ? ts.ScriptKind.JS
      : ts.ScriptKind.TS;
  return ts.createSourceFile(fileName, sourceFileOrText, ts.ScriptTarget.Latest, true, scriptKind);
}

function unwrapParens(expr) {
  let cur = expr;
  while (cur && ts.isParenthesizedExpression(cur)) {
    cur = cur.expression;
  }
  return cur;
}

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
  return null;
}

function collectStaticStrings(node, out = []) {
  if (!node) return out;
  if (
    ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateHead(node) ||
    ts.isTemplateMiddle(node) ||
    ts.isTemplateTail(node)
  ) {
    out.push(node.text);
  }
  ts.forEachChild(node, (child) => {
    collectStaticStrings(child, out);
  });
  return out;
}

function lineOf(sf, node) {
  return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

function propertyNameText(nameNode) {
  if (!nameNode) return null;
  if (
    ts.isIdentifier(nameNode) ||
    ts.isStringLiteral(nameNode) ||
    ts.isNoSubstitutionTemplateLiteral(nameNode)
  ) {
    return nameNode.text;
  }
  return null;
}

function isDocumentReceiver(expr) {
  const unwrapped = unwrapParens(expr);
  if (!unwrapped) return null;
  if (ts.isIdentifier(unwrapped) && unwrapped.text === 'document') {
    return 'document';
  }
  if (
    ts.isPropertyAccessExpression(unwrapped) &&
    unwrapped.name.text === 'document' &&
    ts.isIdentifier(unwrapped.expression) &&
    GLOBAL_ROOTS.has(unwrapped.expression.text)
  ) {
    return `${unwrapped.expression.text}.document`;
  }
  return null;
}

/**
 * AST check forbidding `dangerouslySetInnerHTML`, direct/indirect `eval(...)`,
 * `new Function(...)` / `Function(...)`, and `document.write(...)`.
 */
export function findUnsafeDomUsages(sourceFileOrText, fileName = 'file.tsx') {
  const sf = toSourceFile(sourceFileOrText, fileName);
  const hits = [];

  function visit(node) {
    if (ts.isJsxAttribute(node) && ts.isIdentifier(node.name)) {
      if (node.name.text === 'dangerouslySetInnerHTML') {
        hits.push({ kind: 'dangerouslySetInnerHTML', line: lineOf(sf, node) });
      }
    } else if (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node)) {
      if (propertyNameText(node.name) === 'dangerouslySetInnerHTML') {
        hits.push({ kind: 'dangerouslySetInnerHTML', line: lineOf(sf, node) });
      }
    } else if (ts.isPropertyAccessExpression(node) && node.name.text === 'dangerouslySetInnerHTML') {
      hits.push({ kind: 'dangerouslySetInnerHTML', line: lineOf(sf, node) });
    } else if (ts.isCallExpression(node)) {
      const expr = unwrapParens(node.expression);
      if (ts.isIdentifier(expr) && expr.text === 'eval') {
        hits.push({ kind: 'eval(...)', line: lineOf(sf, node) });
      } else if (
        ts.isBinaryExpression(expr) &&
        expr.operatorToken.kind === ts.SyntaxKind.CommaToken &&
        ts.isIdentifier(expr.right) &&
        expr.right.text === 'eval'
      ) {
        hits.push({ kind: 'indirect eval(...)', line: lineOf(sf, node) });
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === 'eval' &&
        ts.isIdentifier(expr.expression) &&
        GLOBAL_ROOTS.has(expr.expression.text)
      ) {
        hits.push({ kind: `${expr.expression.text}.eval(...)`, line: lineOf(sf, node) });
      } else if (ts.isIdentifier(expr) && expr.text === 'Function') {
        hits.push({ kind: 'Function(...)', line: lineOf(sf, node) });
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === 'Function' &&
        ts.isIdentifier(expr.expression) &&
        GLOBAL_ROOTS.has(expr.expression.text)
      ) {
        hits.push({ kind: `${expr.expression.text}.Function(...)`, line: lineOf(sf, node) });
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        (expr.name.text === 'write' || expr.name.text === 'writeln')
      ) {
        const docRecv = isDocumentReceiver(expr.expression);
        if (docRecv) {
          hits.push({ kind: `${docRecv}.${expr.name.text}(...)`, line: lineOf(sf, node) });
        }
      }
    } else if (ts.isNewExpression(node)) {
      const expr = unwrapParens(node.expression);
      if (ts.isIdentifier(expr) && expr.text === 'Function') {
        hits.push({ kind: 'new Function(...)', line: lineOf(sf, node) });
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.name.text === 'Function' &&
        ts.isIdentifier(expr.expression) &&
        GLOBAL_ROOTS.has(expr.expression.text)
      ) {
        hits.push({ kind: `new ${expr.expression.text}.Function(...)`, line: lineOf(sf, node) });
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sf);
  return hits;
}

/**
 * AST check forbidding any identifier or string literal reference to
 * `ownerPassphraseVerified` (prevents raw boolean cross-DO trust bridge).
 */
export function findBooleanTrustBridge(sourceFileOrText, fileName = 'worker.ts') {
  const sf = toSourceFile(sourceFileOrText, fileName);
  const lines = new Set();

  function visit(node) {
    if (
      (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) &&
      node.text === 'ownerPassphraseVerified'
    ) {
      lines.add(lineOf(sf, node));
    } else if (
      (ts.isStringLiteral(node) ||
        ts.isNoSubstitutionTemplateLiteral(node) ||
        ts.isTemplateHead(node) ||
        ts.isTemplateMiddle(node) ||
        ts.isTemplateTail(node)) &&
      node.text.includes('ownerPassphraseVerified')
    ) {
      lines.add(lineOf(sf, node));
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return [...lines].sort((a, b) => a - b);
}

/**
 * Strip CSS block comments while preserving line breaks so line numbers remain accurate.
 */
function stripCssComments(cssText) {
  return cssText.replace(/\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, ' '));
}

export function findCssAttrHacks(cssText) {
  const stripped = stripCssComments(cssText);
  const lines = stripped.split('\n');
  const hits = [];
  for (let i = 0; i < lines.length; i += 1) {
    const matches = lines[i].match(CSS_ATTR_HACK_RE);
    if (matches) {
      for (const m of matches) {
        hits.push({ selector: m, line: i + 1 });
      }
    }
  }
  return hits;
}

function loadSourceFile(ctx, rel) {
  const cached = ctx.modules?.get(rel);
  if (cached?.sourceFile) return cached.sourceFile;
  if (!ctx.root) return null;
  const abs = join(ctx.root, rel);
  if (!existsSync(abs)) return null;
  return toSourceFile(readFileSync(abs, 'utf8'), abs);
}

export function checkNoUnsafeDom(modules, fail) {
  for (const [from, mod] of modules) {
    if (!/^(?:apps|packages)\/[^/]+\/src\/.+\.tsx?$/.test(from)) continue;
    const hits = findUnsafeDomUsages(mod.sourceFile ?? mod.sourceText, from);
    if (hits.length > 0) {
      const summary = hits.map((h) => `${h.kind}@L${h.line}`).join(', ');
      fail(
        'sec:no-unsafe-dom',
        `${from} contains forbidden unsafe DOM/code-execution construct(s): ${summary}`,
      );
    }
  }
}

export function checkNoBooleanTrustBridge(modules, fail) {
  for (const [from, mod] of modules) {
    if (!from.startsWith('apps/worker/src/')) continue;
    const lines = findBooleanTrustBridge(mod.sourceFile ?? mod.sourceText, from);
    if (lines.length > 0) {
      fail(
        'sec:no-boolean-trust-bridge',
        `${from} references forbidden boolean trust bridge "ownerPassphraseVerified" at line(s): ${lines.join(', ')} (use signed owner-auth proof tokens instead)`,
      );
    }
  }
}

export function checkNoPlaintextVapid(ctx, fail) {
  const sf = loadSourceFile(ctx, VAPID_KEYS_PATH);
  if (!sf) {
    fail('sec:no-plaintext-vapid', `Missing ${VAPID_KEYS_PATH}`);
    return;
  }

  const importedNames = new Set();
  let hasInstantiation = false;
  let hasWrapCall = false;

  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) &&
      stmt.importClause &&
      !stmt.importClause.isTypeOnly &&
      stmt.importClause.namedBindings &&
      ts.isNamedImports(stmt.importClause.namedBindings)
    ) {
      for (const el of stmt.importClause.namedBindings.elements) {
        if (el.isTypeOnly) continue;
        const imported = el.propertyName ? el.propertyName.text : el.name.text;
        if (imported === 'EnvelopeWrapManager') {
          importedNames.add(el.name.text);
        }
      }
    }
  }

  function visit(node) {
    if (ts.isNewExpression(node)) {
      const expr = unwrapParens(node.expression);
      if (ts.isIdentifier(expr) && importedNames.has(expr.text)) {
        hasInstantiation = true;
      }
    } else if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'wrapCombined'
    ) {
      hasWrapCall = true;
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);

  if (importedNames.size === 0) {
    fail(
      'sec:no-plaintext-vapid',
      `${VAPID_KEYS_PATH} must import EnvelopeWrapManager to encrypt managed VAPID private keys at rest`,
    );
    return;
  }
  if (!hasInstantiation || !hasWrapCall) {
    fail(
      'sec:no-plaintext-vapid',
      `${VAPID_KEYS_PATH} must instantiate EnvelopeWrapManager and call wrapCombined() so VAPID private keys are never stored in plaintext`,
    );
  }
}

export function checkApiSecurityMiddleware(ctx, fail) {
  const sf = loadSourceFile(ctx, MIDDLEWARE_PATH);
  if (!sf) {
    fail('sec:api-no-store', `Missing ${MIDDLEWARE_PATH}`);
    return;
  }

  let hasNoStore = false;
  let hasCorp = false;
  let readsSecFetchSite = false;
  let checksCrossSite = false;

  function visit(node) {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'header' &&
      node.arguments.length >= 1
    ) {
      const headerName = evalStaticString(node.arguments[0])?.toLowerCase();
      if (headerName === 'cache-control' && node.arguments.length >= 2) {
        const vals = collectStaticStrings(node.arguments[1]);
        if (vals.some((v) => /\bno-store\b/i.test(v))) {
          hasNoStore = true;
        }
      } else if (headerName === 'cross-origin-resource-policy' && node.arguments.length >= 2) {
        const vals = collectStaticStrings(node.arguments[1]);
        if (vals.some((v) => /\bsame-origin\b/i.test(v))) {
          hasCorp = true;
        }
      } else if (headerName === 'sec-fetch-site') {
        readsSecFetchSite = true;
      }
    }

    if (
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
      node.text.toLowerCase() === 'cross-site'
    ) {
      checksCrossSite = true;
    }

    ts.forEachChild(node, visit);
  }
  visit(sf);

  if (!hasNoStore) {
    fail(
      'sec:api-no-store',
      `${MIDDLEWARE_PATH} must enforce Cache-Control: no-store on sensitive API/auth surfaces`,
    );
  }
  if (!hasCorp) {
    fail(
      'sec:api-no-store',
      `${MIDDLEWARE_PATH} must enforce Cross-Origin-Resource-Policy (same-origin default)`,
    );
  }
  if (!readsSecFetchSite || !checksCrossSite) {
    fail(
      'sec:api-no-store',
      `${MIDDLEWARE_PATH} must enforce Sec-Fetch-Site cross-site rejection on cookie-authenticated mutations`,
    );
  }
}

export function checkWebStylesGuard(ctx, fail) {
  const stylesAbs = join(ctx.root, WEB_STYLES_PATH);
  if (!existsSync(stylesAbs)) {
    fail('ssot:no-css-attr-hacks', `Missing ${WEB_STYLES_PATH}`);
    return;
  }
  const cssText = readFileSync(stylesAbs, 'utf8');
  const hacks = findCssAttrHacks(cssText);
  if (hacks.length > 0) {
    const summary = hacks
      .slice(0, 5)
      .map((h) => `${h.selector}@L${h.line}`)
      .join(', ');
    fail(
      'ssot:no-css-attr-hacks',
      `${WEB_STYLES_PATH} must not use [class~= or [class*= light-mode override hacks (${summary}); use semantic design tokens`,
    );
  }
  const loc = cssText.split('\n').length;
  if (loc > MAX_WEB_STYLES_LOC) {
    fail(
      'ssot:no-css-attr-hacks',
      `${WEB_STYLES_PATH} is ${loc} LOC (max ${MAX_WEB_STYLES_LOC}). Keep semantic token CSS lean without override bloat.`,
    );
  }
}

export function checkSharedSideEffects(ctx, fail) {
  const pkgAbs = join(ctx.root, SHARED_PKG_PATH);
  if (!existsSync(pkgAbs)) {
    fail('ssot:shared-side-effects', `Missing ${SHARED_PKG_PATH}`);
    return;
  }
  const pkg = JSON.parse(readFileSync(pkgAbs, 'utf8'));
  if (pkg.sideEffects !== false) {
    fail(
      'ssot:shared-side-effects',
      `${SHARED_PKG_PATH} must set "sideEffects": false to keep tldts tree-shakeable`,
    );
  }
  const hostExport =
    pkg.exports && typeof pkg.exports === 'object' ? pkg.exports['./host'] : undefined;
  if (typeof hostExport !== 'string' || hostExport.trim().length === 0) {
    fail(
      'ssot:shared-side-effects',
      `${SHARED_PKG_PATH} must export "./host" for zero-tldts host/origin utilities`,
    );
    return;
  }

  const hostRel = `packages/shared/${hostExport.replace(/^\.\//, '')}`;
  const hostMod = ctx.modules?.get(hostRel);
  if (hostMod?.edges?.some((e) => e.specifier === 'tldts' || e.specifier.startsWith('tldts/'))) {
    fail(
      'ssot:shared-side-effects',
      `${hostRel} (exported as "@clavis/shared/host") must remain zero-tldts`,
    );
  }
}

export function checkSecurity(ctx, fail) {
  checkNoUnsafeDom(ctx.modules, fail);
  checkNoBooleanTrustBridge(ctx.modules, fail);
  checkNoPlaintextVapid(ctx, fail);
  checkApiSecurityMiddleware(ctx, fail);
  checkPqcSecurity(ctx, fail);
  checkWebStylesGuard(ctx, fail);
  checkSharedSideEffects(ctx, fail);
}
