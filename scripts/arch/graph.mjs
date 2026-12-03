import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import ts from 'typescript';

export const WORKSPACES = [
  'packages/shared',
  'packages/varlock-plugin',
  'apps/worker',
  'apps/web',
  'apps/extension',
  'apps/cli',
];

export const DEFAULT_MAX_LOC = 650;

/**
 * Shrinking baseline ratchet for existing large files.
 * - Any file NOT listed here must stay <= DEFAULT_MAX_LOC.
 * - Listed files may NEVER grow above their recorded cap.
 */
export const LEGACY_LOC_RATCHET = {};

export function toPosix(p) {
  return p.split('\\').join('/');
}

export function relPath(root, absPath) {
  return toPosix(relative(root, absPath));
}

export function walkFiles(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    if (
      entry === 'node_modules' ||
      entry === 'dist' ||
      entry === 'dist-firefox' ||
      entry === 'dist-packages' ||
      entry === '.wrangler'
    ) {
      continue;
    }
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkFiles(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

export function readJson(root, rel) {
  return JSON.parse(readFileSync(join(root, rel), 'utf8'));
}

export function extractPackageName(specifier) {
  if (!specifier || specifier.startsWith('.') || specifier.startsWith('/')) return null;
  if (specifier.startsWith('node:') || specifier.startsWith('cloudflare:')) return null;
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}` : specifier;
  }
  return specifier.split('/')[0];
}

export function resolveLocalImport(root, fromAbs, specifier) {
  if (!specifier.startsWith('.')) return null;
  const baseDir = dirname(fromAbs);
  const stripped = specifier.endsWith('.js')
    ? specifier.slice(0, -3)
    : specifier.endsWith('.jsx')
      ? specifier.slice(0, -4)
      : specifier;

  const raw = resolve(baseDir, stripped);
  const candidates = [
    raw,
    `${raw}.ts`,
    `${raw}.tsx`,
    join(raw, 'index.ts'),
    join(raw, 'index.tsx'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate) && statSync(candidate).isFile()) {
      return relPath(root, candidate);
    }
  }
  return null;
}

function unwrapInit(expr) {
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

function isDoStubFactoryCall(expr) {
  if (!ts.isCallExpression(expr)) return false;
  if (ts.isIdentifier(expr.expression) && /^get[A-Z]\w*Stub$/.test(expr.expression.text)) {
    return `${expr.expression.text}(...)`;
  }
  if (
    ts.isPropertyAccessExpression(expr.expression) &&
    expr.expression.name.text === 'get' &&
    ts.isPropertyAccessExpression(expr.expression.expression)
  ) {
    return `${expr.expression.expression.name.text}.get(...)`;
  }
  return null;
}

function isDoStubReceiver(expr, stubVarNames) {
  const direct = isDoStubFactoryCall(expr);
  if (direct) return `${direct}.fetch(...)`;
  if (ts.isIdentifier(expr) && (/stub$/i.test(expr.text) || stubVarNames.has(expr.text))) {
    return `${expr.text}.fetch(...)`;
  }
  return null;
}

export function parseModuleAst(absPath, root) {
  const sourceText = readFileSync(absPath, 'utf8');
  const scriptKind = absPath.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : absPath.endsWith('.mjs') || absPath.endsWith('.js')
      ? ts.ScriptKind.JS
      : ts.ScriptKind.TS;
  const sourceFile = ts.createSourceFile(
    absPath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    scriptKind,
  );

  const edges = [];
  const stringLiterals = [];
  const nativeDialogCalls = [];
  const declaredIdentifiers = [];
  const doStubFetchCalls = [];
  const stubVarNames = new Set();
  let hasJsx = false;

  const dialogNames = new Set(['confirm', 'alert', 'prompt']);

  function addEdge(specifier, typeOnly) {
    const target = root ? resolveLocalImport(root, absPath, specifier) : null;
    edges.push({ specifier, target, typeOnly });
  }

  function visit(node) {
    if (ts.isJsxElement(node) || ts.isJsxSelfClosingElement(node) || ts.isJsxFragment(node)) {
      hasJsx = true;
    }

    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.importClause;
      let typeOnly = false;
      if (clause) {
        if (clause.isTypeOnly) {
          typeOnly = true;
        } else if (!clause.name && clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
          const elems = clause.namedBindings.elements;
          if (elems.length > 0 && elems.every((e) => e.isTypeOnly)) {
            typeOnly = true;
          }
        }
      }
      addEdge(node.moduleSpecifier.text, typeOnly);
    } else if (
      ts.isExportDeclaration(node) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      let typeOnly = Boolean(node.isTypeOnly);
      if (!typeOnly && node.exportClause && ts.isNamedExports(node.exportClause)) {
        const elems = node.exportClause.elements;
        if (elems.length > 0 && elems.every((e) => e.isTypeOnly)) {
          typeOnly = true;
        }
      }
      addEdge(node.moduleSpecifier.text, typeOnly);
    } else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length === 1 &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      addEdge(node.arguments[0].text, false);
    } else if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isIdentifier(expr) && dialogNames.has(expr.text)) {
        nativeDialogCalls.push(`${expr.text}()`);
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        ts.isIdentifier(expr.expression) &&
        (expr.expression.text === 'window' || expr.expression.text === 'globalThis') &&
        dialogNames.has(expr.name.text)
      ) {
        nativeDialogCalls.push(`${expr.expression.text}.${expr.name.text}()`);
      } else if (ts.isPropertyAccessExpression(expr) && expr.name.text === 'fetch') {
        const stubCall = isDoStubReceiver(expr.expression, stubVarNames);
        if (stubCall) {
          doStubFetchCalls.push(stubCall);
        }
      }
    } else if (ts.isFunctionDeclaration(node) && node.name) {
      declaredIdentifiers.push(node.name.text);
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const init = unwrapInit(node.initializer);
      if (init && isDoStubFactoryCall(init)) {
        stubVarNames.add(node.name.text);
      }
      const isFunctionInit = init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init));
      const stmt = node.parent?.parent;
      const isTopLevelExport =
        stmt &&
        ts.isVariableStatement(stmt) &&
        stmt.parent === sourceFile &&
        stmt.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword);
      if (isFunctionInit || isTopLevelExport) {
        declaredIdentifiers.push(node.name.text);
      }
    }

    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      stringLiterals.push(node.text);
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
  return {
    sourceText,
    sourceFile,
    edges,
    stringLiterals,
    nativeDialogCalls,
    declaredIdentifiers,
    doStubFetchCalls,
    hasJsx,
  };
}

export function buildWorkspaceContext(root, workspaces = WORKSPACES) {
  const tsFiles = [];
  const allSrcFiles = [];
  for (const ws of workspaces) {
    const srcDir = join(root, ws, 'src');
    walkFiles(srcDir, (f) => /\.(ts|tsx)$/.test(f), tsFiles);
    walkFiles(srcDir, (f) => /\.(ts|tsx|css)$/.test(f), allSrcFiles);
  }

  const scriptFiles = walkFiles(
    join(root, 'scripts'),
    (f) => f.endsWith('.mjs') && !f.endsWith('.test.mjs'),
  );

  const graphAll = new Map();
  const graphRuntime = new Map();
  const fileTexts = new Map();
  const modules = new Map();
  const scriptModules = new Map();

  for (const absPath of tsFiles) {
    const from = relPath(root, absPath);
    const parsed = parseModuleAst(absPath, root);
    modules.set(from, parsed);
    fileTexts.set(from, parsed.sourceText);
    graphAll.set(from, []);
    graphRuntime.set(from, []);

    for (const edge of parsed.edges) {
      if (edge.target) {
        graphAll.get(from).push(edge.target);
        if (!edge.typeOnly) {
          graphRuntime.get(from).push(edge.target);
        }
      }
    }
  }

  for (const absPath of scriptFiles) {
    const from = relPath(root, absPath);
    scriptModules.set(from, parseModuleAst(absPath, root));
  }

  return {
    root,
    workspaces,
    tsFiles,
    allSrcFiles,
    scriptFiles,
    modules,
    scriptModules,
    graphAll,
    graphRuntime,
    fileTexts,
  };
}

export function findCycles(adj) {
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done
  const stack = [];
  const cycles = new Set();

  function dfs(u) {
    state.set(u, 1);
    stack.push(u);
    for (const v of adj.get(u) ?? []) {
      const st = state.get(v) ?? 0;
      if (st === 1) {
        const idx = stack.indexOf(v);
        const loop = stack.slice(idx);
        const minNode = [...loop].sort()[0];
        const rotIdx = loop.indexOf(minNode);
        const canonical = [...loop.slice(rotIdx), ...loop.slice(0, rotIdx)].join(' -> ');
        cycles.add(canonical);
      } else if (st === 0) {
        dfs(v);
      }
    }
    stack.pop();
    state.set(u, 2);
  }

  for (const node of [...adj.keys()].sort()) {
    if ((state.get(node) ?? 0) === 0) dfs(node);
  }
  return [...cycles];
}
