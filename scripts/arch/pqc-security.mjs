import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';

const PATHS = {
  sharedPkg: 'packages/shared/package.json',
  sharedIndex: 'packages/shared/src/index.ts',
  sharedPq: 'packages/shared/src/pq.ts',
  sharedConstants: 'packages/shared/src/constants.ts',
  workerHttp: 'apps/worker/src/lib/http.ts',
  workerMiddleware: 'apps/worker/src/middleware.ts',
  accountAudit: 'apps/worker/src/durable/account/audit-ledger.ts',
  gatewayAudit: 'apps/worker/src/durable/gateway/quotas-audit.ts',
  auditSigning: 'apps/worker/src/durable/account/audit-signing.ts',
  kekWrap: 'apps/worker/src/lib/kek-wrap.ts',
};
const INDEX_PQ_SPEC_RE = /^(?:\.\/pq(?:\.[cm]?[jt]s)?|@clavis\/shared\/pq)$/;
const HTTP_HELPER_SPEC_RE = /^\.\/lib\/http(?:\.[cm]?[jt]s)?$/;

function loadSourceFile(ctx, rel) {
  const cached = ctx.modules?.get(rel);
  if (cached?.sourceFile) return cached.sourceFile;
  if (!ctx.root) return null;
  const abs = join(ctx.root, rel);
  if (!existsSync(abs)) return null;
  const kind = rel.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : /\.[cm]?js$/.test(rel)
      ? ts.ScriptKind.JS
      : ts.ScriptKind.TS;
  return ts.createSourceFile(abs, readFileSync(abs, 'utf8'), ts.ScriptTarget.Latest, true, kind);
}

function unwrap(expr) {
  let cur = expr;
  while (cur && (ts.isAsExpression(cur) || ts.isSatisfiesExpression(cur) || ts.isParenthesizedExpression(cur))) {
    cur = cur.expression;
  }
  return cur;
}

const staticStr = (expr) => {
  const n = unwrap(expr);
  return n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null;
};

const propName = (n) =>
  n && (ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null;

function walk(root, fn) {
  let stop = false;
  (function visit(node) {
    if (stop || fn(node) === true) {
      stop = true;
      return;
    }
    ts.forEachChild(node, visit);
  })(root);
  return stop;
}

function collectSpecifiers(sf) {
  const specs = [];
  walk(sf, (n) => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) specs.push(n.moduleSpecifier.text);
    else if (ts.isExportDeclaration(n) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) specs.push(n.moduleSpecifier.text);
    else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword && n.arguments.length === 1 && ts.isStringLiteral(n.arguments[0])) {
      specs.push(n.arguments[0].text);
    }
  });
  return specs;
}

function valueImports(sf, importedName, matchSpec = null) {
  const locals = new Set();
  for (const stmt of sf.statements) {
    if (!ts.isImportDeclaration(stmt) || !stmt.importClause || stmt.importClause.isTypeOnly || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    if (matchSpec && !matchSpec(stmt.moduleSpecifier.text)) continue;
    const bindings = stmt.importClause.namedBindings;
    if (!bindings || !ts.isNamedImports(bindings)) continue;
    for (const el of bindings.elements) {
      if (!el.isTypeOnly && (el.propertyName ? el.propertyName.text : el.name.text) === importedName) {
        locals.add(el.name.text);
      }
    }
  }
  return locals;
}

const hasCall = (sf, names) =>
  names.size > 0 &&
  walk(sf, (n) => ts.isCallExpression(n) && ts.isIdentifier(unwrap(n.expression)) && names.has(unwrap(n.expression).text));

const hasCallArg = (sf, names) =>
  names.size > 0 &&
  walk(sf, (n) => ts.isCallExpression(n) && n.arguments.some((a) => ts.isIdentifier(unwrap(a)) && names.has(unwrap(a).text)));

/** Enforce `@noble/post-quantum` isolation inside `packages/shared/src/pq.ts` and clean subpath exports. */
export function checkPqSubpathIsolation(ctx, fail) {
  const pkgAbs = ctx.root ? join(ctx.root, PATHS.sharedPkg) : null;
  if (!pkgAbs || !existsSync(pkgAbs)) {
    fail('sec:pq-subpath-isolation', `Missing ${PATHS.sharedPkg}`);
  } else {
    const exportsMap = JSON.parse(readFileSync(pkgAbs, 'utf8')).exports ?? {};
    for (const sub of ['./pq', './audit-chain']) {
      if (typeof exportsMap[sub] !== 'string' || !exportsMap[sub].trim()) {
        fail('sec:pq-subpath-isolation', `${PATHS.sharedPkg} must declare subpath export "${sub}"`);
      }
    }
  }

  for (const [from, mod] of ctx.modules ?? []) {
    if (from === PATHS.sharedPq) continue;
    const specs = mod.edges ? mod.edges.map((e) => e.specifier) : mod.sourceFile ? collectSpecifiers(mod.sourceFile) : [];
    const hit = specs.find((s) => s === '@noble/post-quantum' || s.startsWith('@noble/post-quantum/'));
    if (hit) fail('sec:pq-subpath-isolation', `${from} must not import "${hit}" outside ${PATHS.sharedPq}`);
  }

  const indexSf = loadSourceFile(ctx, PATHS.sharedIndex);
  if (!indexSf) {
    fail('sec:pq-subpath-isolation', `Missing ${PATHS.sharedIndex}`);
    return;
  }
  const bad = collectSpecifiers(indexSf).find((s) => INDEX_PQ_SPEC_RE.test(s));
  if (bad) fail('sec:pq-subpath-isolation', `${PATHS.sharedIndex} must not import or re-export "${bad}"`);
}

/** Enforce `__Host-` session cookie prefix definition and usage across worker HTTP & middleware. */
export function checkHostCookiePrefix(ctx, fail) {
  const constSf = loadSourceFile(ctx, PATHS.sharedConstants);
  if (!constSf) {
    fail('sec:host-cookie-prefix', `Missing ${PATHS.sharedConstants}`);
  } else {
    let cookieVal = null;
    for (const stmt of constSf.statements) {
      if (!ts.isVariableStatement(stmt) || !stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) continue;
      for (const decl of stmt.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.name.text === 'HOST_SESSION_COOKIE' && decl.initializer) {
          cookieVal = staticStr(decl.initializer);
        }
      }
    }
    if (!cookieVal?.startsWith('__Host-')) {
      fail('sec:host-cookie-prefix', `${PATHS.sharedConstants} must export HOST_SESSION_COOKIE starting with "__Host-"`);
    }
  }

  const httpSf = loadSourceFile(ctx, PATHS.workerHttp);
  if (!httpSf) {
    fail('sec:host-cookie-prefix', `Missing ${PATHS.workerHttp}`);
  } else if (!hasCallArg(httpSf, valueImports(httpSf, 'HOST_SESSION_COOKIE'))) {
    fail('sec:host-cookie-prefix', `${PATHS.workerHttp} must import and use HOST_SESSION_COOKIE in cookie helpers`);
  }

  const mwSf = loadSourceFile(ctx, PATHS.workerMiddleware);
  if (!mwSf) {
    fail('sec:host-cookie-prefix', `Missing ${PATHS.workerMiddleware}`);
  } else {
    const direct = hasCallArg(mwSf, valueImports(mwSf, 'HOST_SESSION_COOKIE'));
    const viaHelper = hasCall(mwSf, valueImports(mwSf, 'getSessionCookie', (s) => HTTP_HELPER_SPEC_RE.test(s)));
    if (!direct && !viaHelper) {
      fail('sec:host-cookie-prefix', `${PATHS.workerMiddleware} must use HOST_SESSION_COOKIE or getSessionCookie() from ./lib/http`);
    }
  }
}

/** Enforce SHA-512 hash chaining in both DO audit ledgers and hybrid ML-DSA-65 checkpoint signing. */
export function checkAuditHashChain(ctx, fail) {
  for (const rel of [PATHS.accountAudit, PATHS.gatewayAudit]) {
    const sf = loadSourceFile(ctx, rel);
    if (!sf) fail('sec:audit-hash-chain', `Missing ${rel}`);
    else if (!hasCall(sf, valueImports(sf, 'computeAuditEntryHash'))) {
      fail('sec:audit-hash-chain', `${rel} must import and call computeAuditEntryHash()`);
    }
  }

  const signSf = loadSourceFile(ctx, PATHS.auditSigning);
  if (!signSf) fail('sec:audit-hash-chain', `Missing ${PATHS.auditSigning}`);
  else if (!hasCall(signSf, valueImports(signSf, 'signHybridAuditPayload', (s) => s === '@clavis/shared/pq'))) {
    fail('sec:audit-hash-chain', `${PATHS.auditSigning} must import and call signHybridAuditPayload() from "@clavis/shared/pq"`);
  }
}

/** Enforce HKDF-SHA-512 KEK derivation and `wrapped:v2:` prefix in `apps/worker/src/lib/kek-wrap.ts`. */
export function checkKekHkdfV2(ctx, fail) {
  const sf = loadSourceFile(ctx, PATHS.kekWrap);
  if (!sf) {
    fail('sec:kek-hkdf-v2', `Missing ${PATHS.kekWrap}`);
    return;
  }

  let hasHkdfSha512 = false;
  let hasV2Literal = false;
  let wrapCombinedNode = null;
  const v2Ids = new Set();

  walk(sf, (n) => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression) && n.expression.name.text === 'deriveKey' && n.arguments.length >= 1) {
      const alg = unwrap(n.arguments[0]);
      if (alg && ts.isObjectLiteralExpression(alg)) {
        const props = new Map(alg.properties.filter(ts.isPropertyAssignment).map((p) => [propName(p.name), staticStr(p.initializer)]));
        if (props.get('name') === 'HKDF' && props.get('hash') === 'SHA-512') hasHkdfSha512 = true;
      }
    } else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && staticStr(n.initializer) === 'wrapped:v2:') {
      v2Ids.add(n.name.text);
      hasV2Literal = true;
    } else if ((ts.isMethodDeclaration(n) || ts.isFunctionDeclaration(n)) && propName(n.name) === 'wrapCombined') {
      wrapCombinedNode = n;
    } else if ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) && n.text === 'wrapped:v2:') {
      hasV2Literal = true;
    }
  });

  const usesV2InWrap =
    !wrapCombinedNode ||
    walk(
      wrapCombinedNode,
      (n) =>
        (ts.isIdentifier(n) && v2Ids.has(n.text)) ||
        ((ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n)) &&
          n.text.includes('wrapped:v2:')),
    );

  if (!hasHkdfSha512) fail('sec:kek-hkdf-v2', `${PATHS.kekWrap} must call deriveKey({ name: 'HKDF', hash: 'SHA-512', ... })`);
  if (!hasV2Literal || !usesV2InWrap) {
    fail('sec:kek-hkdf-v2', `${PATHS.kekWrap} must enforce the "wrapped:v2:" envelope prefix inside wrapCombined()`);
  }
}

export function checkPqcSecurity(ctx, fail) {
  checkPqSubpathIsolation(ctx, fail);
  checkHostCookiePrefix(ctx, fail);
  checkAuditHashChain(ctx, fail);
  checkKekHkdfV2(ctx, fail);
}
