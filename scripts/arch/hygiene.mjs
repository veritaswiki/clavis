import { existsSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';
import ts from 'typescript';
import {
  DEFAULT_MAX_LOC,
  LEGACY_LOC_RATCHET,
  extractPackageName,
  parseModuleAst,
  readJson,
  relPath,
  walkFiles,
} from './graph.mjs';

const OFF_PALETTE_CLASS_RE = /\b(?:emerald|rose)-(?:\d{2,3}|950)\b/g;

/**
 * Find every `process.exit(...)` (or `exit(...)` imported from `node:process`)
 * located inside a `try` or `catch` block that has a `finally` clause.
 */
export function findProcessExitInTryFinally(sourceText, fileName = 'script.mjs') {
  const sf = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const importedExitNames = new Set();

  for (const stmt of sf.statements) {
    if (
      ts.isImportDeclaration(stmt) &&
      ts.isStringLiteral(stmt.moduleSpecifier) &&
      (stmt.moduleSpecifier.text === 'node:process' || stmt.moduleSpecifier.text === 'process') &&
      stmt.importClause?.namedBindings &&
      ts.isNamedImports(stmt.importClause.namedBindings)
    ) {
      for (const el of stmt.importClause.namedBindings.elements) {
        const imported = el.propertyName ? el.propertyName.text : el.name.text;
        if (imported === 'exit') {
          importedExitNames.add(el.name.text);
        }
      }
    }
  }

  const hits = [];

  function isProcessExitCall(node) {
    if (!ts.isCallExpression(node)) return false;
    const expr = node.expression;
    if (ts.isIdentifier(expr) && importedExitNames.has(expr.text)) return true;
    if (ts.isPropertyAccessExpression(expr) && expr.name.text === 'exit') {
      if (ts.isIdentifier(expr.expression) && expr.expression.text === 'process') return true;
      if (
        ts.isPropertyAccessExpression(expr.expression) &&
        ts.isIdentifier(expr.expression.expression) &&
        expr.expression.expression.text === 'globalThis' &&
        expr.expression.name.text === 'process'
      ) {
        return true;
      }
    }
    return false;
  }

  function visit(node, insideTryWithFinally) {
    if (ts.isTryStatement(node) && node.finallyBlock) {
      visit(node.tryBlock, true);
      if (node.catchClause) visit(node.catchClause, true);
      visit(node.finallyBlock, insideTryWithFinally);
      return;
    }

    if (insideTryWithFinally && isProcessExitCall(node)) {
      const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      hits.push(line + 1);
    }

    ts.forEachChild(node, (child) => visit(child, insideTryWithFinally));
  }

  visit(sf, false);
  return hits;
}

export function findOffPaletteClasses(stringLiterals) {
  const matches = new Set();
  for (const lit of stringLiterals) {
    for (const m of lit.matchAll(OFF_PALETTE_CLASS_RE)) {
      matches.add(m[0]);
    }
  }
  return [...matches].sort();
}

export function checkWorkspaceTsconfigAndDeps(ctx, fail) {
  const { root, workspaces, modules } = ctx;

  // Verify packages/shared/tsconfig.json excludes "node" from compilerOptions.types
  const sharedTsconfigPath = join(root, 'packages/shared/tsconfig.json');
  if (existsSync(sharedTsconfigPath)) {
    const sharedTsconfig = JSON.parse(readFileSync(sharedTsconfigPath, 'utf8'));
    const types = sharedTsconfig.compilerOptions?.types;
    if (!Array.isArray(types) || types.includes('node')) {
      fail(
        'hygiene:tsconfig-and-deps',
        'packages/shared/tsconfig.json must explicitly set compilerOptions.types without "node" so shared code stays runtime-pure',
      );
    }
  }

  // Flag unused direct runtime dependencies per workspace (AST imports across src/ + test/)
  for (const ws of workspaces) {
    const pkg = readJson(root, `${ws}/package.json`);
    const runtimeDeps = Object.keys(pkg.dependencies ?? {});
    if (runtimeDeps.length === 0) continue;

    const importedPackages = new Set();
    let usesJsx = false;

    const wsSrcPrefix = `${ws}/src/`;
    for (const [file, mod] of modules) {
      if (!file.startsWith(wsSrcPrefix)) continue;
      if (mod.hasJsx) usesJsx = true;
      for (const edge of mod.edges) {
        const pkgName = extractPackageName(edge.specifier);
        if (pkgName) importedPackages.add(pkgName);
      }
    }

    const testFiles = walkFiles(join(root, ws, 'test'), (f) => /\.(ts|tsx)$/.test(f));
    for (const testAbs of testFiles) {
      const parsed = parseModuleAst(testAbs, root);
      if (parsed.hasJsx) usesJsx = true;
      for (const edge of parsed.edges) {
        const pkgName = extractPackageName(edge.specifier);
        if (pkgName) importedPackages.add(pkgName);
      }
    }

    if (usesJsx) importedPackages.add('react');

    for (const dep of runtimeDeps) {
      if (!importedPackages.has(dep)) {
        fail(
          'hygiene:tsconfig-and-deps',
          `${ws}/package.json declares unused runtime dependency "${dep}" (0 AST imports in src/ or test/)`,
        );
      }
    }
  }
}

export function checkHygiene(ctx, fail) {
  const { root, workspaces, allSrcFiles, scriptFiles, modules, scriptModules } = ctx;
  const rootPkg = readJson(root, 'package.json');

  // Rule 5: Workspace test & typecheck hygiene
  if ((rootPkg.scripts?.test ?? '').includes('--root ../../')) {
    fail('hygiene:test', 'Root package.json test script must not use cross-workspace --root hacks');
  }
  for (const ws of workspaces) {
    const pkg = readJson(root, `${ws}/package.json`);
    if (!pkg.scripts?.typecheck) fail('hygiene:typecheck', `${ws}/package.json missing scripts.typecheck`);
    if (!pkg.scripts?.test) fail('hygiene:test', `${ws}/package.json missing scripts.test`);
    if (!existsSync(join(root, ws, 'vitest.config.ts'))) {
      fail('hygiene:test', `${ws} missing vitest.config.ts`);
    }
    const tsconfig = readJson(root, `${ws}/tsconfig.json`);
    const includesTest = (tsconfig.include ?? []).some((inc) => inc.startsWith('test/'));
    if (!includesTest) {
      fail('hygiene:typecheck', `${ws}/tsconfig.json must include test/** so tests are typechecked`);
    }
    const tests = walkFiles(join(root, ws, 'test'), (f) => /\.test\.tsx?$/.test(f));
    if (tests.length === 0) {
      fail('hygiene:test', `${ws}/test/ must contain at least one *.test.ts(x) file`);
    }
  }

  checkWorkspaceTsconfigAndDeps(ctx, fail);

  // Rule 6: UI/UX anti-regression guardrails
  for (const [from, mod] of modules) {
    if (!from.startsWith('apps/')) continue;
    if (mod.nativeDialogCalls.length > 0) {
      fail(
        'ux:no-native-dialog',
        `${from} must not call blocking native dialogs (${[...new Set(mod.nativeDialogCalls)].join(', ')})`,
      );
    }
    if (/\btransition-all\b/.test(mod.sourceText)) {
      fail(
        'ux:no-transition-all',
        `${from} must not use transition-all (animate explicit GPU-safe properties only)`,
      );
    }
    if (from.startsWith('apps/web/src/')) {
      const offPalette = findOffPaletteClasses(mod.stringLiterals);
      if (offPalette.length > 0) {
        fail(
          'ux:palette-only',
          `${from} uses off-palette Tailwind color class(es): ${offPalette.join(', ')} (use Clavis palette tokens)`,
        );
      }
    }
  }

  // Rule 7: File-size LOC ratchet (workspace src + scripts/*.mjs)
  const seenRatchet = new Set();
  for (const absPath of allSrcFiles) {
    const file = relPath(root, absPath);
    const ext = extname(file);
    if (!['.ts', '.tsx', '.css'].includes(ext)) continue;
    const text = readFileSync(absPath, 'utf8');
    if (ext === '.css' && file.startsWith('apps/web/src/')) {
      const offPalette = findOffPaletteClasses([text]);
      if (offPalette.length > 0) {
        fail(
          'ux:palette-only',
          `${file} uses off-palette Tailwind color class(es): ${offPalette.join(', ')}`,
        );
      }
    }
    const loc = text.split('\n').length;
    const cap = LEGACY_LOC_RATCHET[file] ?? DEFAULT_MAX_LOC;
    if (LEGACY_LOC_RATCHET[file] !== undefined) {
      seenRatchet.add(file);
    }
    if (loc > cap) {
      fail('size:ratchet', `${file} is ${loc} LOC (max ${cap}). Decompose into cohesive deep modules.`);
    }
  }
  for (const file of Object.keys(LEGACY_LOC_RATCHET)) {
    if (!seenRatchet.has(file)) {
      fail('size:stale-ratchet', `Remove stale LEGACY_LOC_RATCHET entry for missing file: ${file}`);
    }
  }

  // Scripts LOC ratchet & no-exit-in-try-finally
  for (const absPath of scriptFiles) {
    const file = relPath(root, absPath);
    const mod = scriptModules.get(file);
    const sourceText = mod ? mod.sourceText : readFileSync(absPath, 'utf8');
    const loc = sourceText.split('\n').length;
    if (loc > DEFAULT_MAX_LOC) {
      fail(
        'size:scripts-ratchet',
        `${file} is ${loc} LOC (max ${DEFAULT_MAX_LOC}). Decompose into cohesive modules.`,
      );
    }

    const exitLines = findProcessExitInTryFinally(sourceText, absPath);
    if (exitLines.length > 0) {
      fail(
        'hygiene:no-exit-in-try-finally',
        `${file} calls process.exit() inside try/catch with a finally block at line(s): ${exitLines.join(', ')} (throw a typed error caught outside try/finally so cleanup always runs)`,
      );
    }
  }
}
