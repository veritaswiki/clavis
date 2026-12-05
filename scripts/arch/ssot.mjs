import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { CLOUDFLARE_API_ORIGIN } from '../lib/cloudflare-api.mjs';
import { readJsoncFile } from '../lib/jsonc.mjs';
import { readJson } from './graph.mjs';

const API_PREFIX_EXEMPT_FILES = new Set([
  'packages/shared/src/types.ts',
  'packages/shared/src/constants.ts',
]);

export const CANONICAL_SHARED_HELPERS = new Set([
  'escapeHtml',
  'formatBytes',
  'errorMessage',
  'bytesToBase64',
  'bytesToBase64Url',
  'base64ToBytes',
  'base64UrlToBytes',
  'bytesToHex',
  'concatBytes',
  'timingSafeEqual',
  'timingSafeEqualStrings',
  'isIpAddress',
  'isLocalhost',
  'isWorkersDevHost',
  'renderVarlockSchema',
  'deriveEnvVarName',
  'detectOutboundMailProvider',
  'resolveSafeNextPath',
  'createKeyedAsyncQueue',
  'prefersReducedMotion',
  'copyToClipboard',
  'translateCatalog',
]);

export const CANONICAL_CLOUDFLARE_API_FILES = new Set([
  'packages/shared/src/gateway/providers.ts',
  'scripts/lib/cloudflare-api.mjs',
]);

export function extractThemeStorageKeyFromThemeTsx(sourceText, fileName = 'theme.tsx') {
  const sf = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  let found = null;
  function visit(node) {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === 'THEME_STORAGE_KEY' &&
      node.initializer &&
      (ts.isStringLiteral(node.initializer) || ts.isNoSubstitutionTemplateLiteral(node.initializer))
    ) {
      found = node.initializer.text;
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return found;
}

export function extractThemeStorageKeyFromInitJs(sourceText, fileName = 'theme-init.js') {
  const sf = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  let found = null;
  function visit(node) {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'getItem' &&
      node.arguments.length >= 1 &&
      (ts.isStringLiteral(node.arguments[0]) || ts.isNoSubstitutionTemplateLiteral(node.arguments[0]))
    ) {
      const receiver = node.expression.expression;
      const isLocalStorage =
        (ts.isIdentifier(receiver) && receiver.text === 'localStorage') ||
        (ts.isPropertyAccessExpression(receiver) && receiver.name.text === 'localStorage');
      if (isLocalStorage) {
        found = node.arguments[0].text;
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return found;
}

export function extractEnvBindingNames(envSourceText, fileName = 'env.ts') {
  const sf = ts.createSourceFile(fileName, envSourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const props = new Set();
  function collectMembers(members) {
    for (const member of members) {
      if (ts.isPropertySignature(member) && member.name) {
        if (ts.isIdentifier(member.name) || ts.isStringLiteral(member.name)) {
          props.add(member.name.text);
        }
      }
    }
  }
  function visit(node) {
    if (ts.isInterfaceDeclaration(node) && node.name.text === 'Env') {
      collectMembers(node.members);
    } else if (
      ts.isTypeAliasDeclaration(node) &&
      node.name.text === 'Env' &&
      ts.isTypeLiteralNode(node.type)
    ) {
      collectMembers(node.type.members);
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
  return props;
}

function collectWranglerBindingNames(cfg) {
  const bindings = [];
  for (const item of cfg.durable_objects?.bindings ?? []) {
    if (item?.name) bindings.push(item.name);
  }
  for (const item of cfg.r2_buckets ?? []) {
    if (item?.binding) bindings.push(item.binding);
  }
  for (const item of cfg.send_email ?? []) {
    if (item?.name) bindings.push(item.name);
  }
  if (cfg.assets?.binding) {
    bindings.push(cfg.assets.binding);
  }
  for (const item of cfg.kv_namespaces ?? []) {
    if (item?.binding) bindings.push(item.binding);
  }
  for (const item of cfg.d1_databases ?? []) {
    if (item?.binding) bindings.push(item.binding);
  }
  for (const item of cfg.queues?.producers ?? []) {
    if (item?.binding) bindings.push(item.binding);
  }
  for (const item of cfg.secrets_store_secrets ?? []) {
    if (item?.binding) bindings.push(item.binding);
  }
  for (const key of Object.keys(cfg.vars ?? {})) {
    bindings.push(key);
  }
  return bindings;
}

export function checkThemeKeySsot(root, fileTexts, fail) {
  const themeTsx = fileTexts.get('apps/web/src/lib/theme.tsx');
  const themeInitPath = join(root, 'apps/web/public/theme-init.js');
  if (!themeTsx || !existsSync(themeInitPath)) {
    fail('ssot:theme-key', 'Missing apps/web/src/lib/theme.tsx or apps/web/public/theme-init.js');
    return;
  }
  const themeKey = extractThemeStorageKeyFromThemeTsx(themeTsx);
  const initKey = extractThemeStorageKeyFromInitJs(readFileSync(themeInitPath, 'utf8'));
  if (!themeKey || !initKey || themeKey !== initKey) {
    fail(
      'ssot:theme-key',
      `Theme storage key drift: apps/web/src/lib/theme.tsx (${themeKey ?? 'missing'}) !== apps/web/public/theme-init.js (${initKey ?? 'missing'})`,
    );
  }
}

export function checkWranglerParity(root, fileTexts, fail) {
  const prodWrangler = readJsoncFile(join(root, 'wrangler.jsonc'));
  const testWrangler = readJsoncFile(join(root, 'apps/worker/wrangler.test.jsonc'));

  if (prodWrangler.compatibility_date !== testWrangler.compatibility_date) {
    fail(
      'ssot:wrangler',
      `compatibility_date drift: wrangler.jsonc (${prodWrangler.compatibility_date}) !== apps/worker/wrangler.test.jsonc (${testWrangler.compatibility_date})`,
    );
  }
  if (
    JSON.stringify(prodWrangler.durable_objects?.bindings) !==
    JSON.stringify(testWrangler.durable_objects?.bindings)
  ) {
    fail(
      'ssot:wrangler',
      'durable_objects.bindings drift between wrangler.jsonc and apps/worker/wrangler.test.jsonc',
    );
  }
  if (JSON.stringify(prodWrangler.migrations) !== JSON.stringify(testWrangler.migrations)) {
    fail('ssot:wrangler', 'migrations drift between wrangler.jsonc and apps/worker/wrangler.test.jsonc');
  }

  const workerIndexText = fileTexts.get('apps/worker/src/index.ts') ?? '';
  for (const binding of prodWrangler.durable_objects?.bindings ?? []) {
    const cls = binding.class_name;
    const exportRe = new RegExp(`export\\s*\\{[^}]*\\b${cls}\\b[^}]*\\}`);
    if (!exportRe.test(workerIndexText)) {
      fail(
        'ssot:wrangler-exports',
        `wrangler.jsonc DO class_name "${cls}" is not exported from apps/worker/src/index.ts`,
      );
    }
  }

  // Extended Wrangler bindings parity (`ssot:wrangler-bindings`)
  // R2 (`MAIL_BUCKET`) is optional in default `wrangler.jsonc` so fresh Cloudflare accounts
  // can deploy without activating R2 (avoids Error 10042), while `wrangler.test.jsonc` may
  // declare it to test R2 archival paths. Every prod R2 binding MUST exist in test config,
  // and every R2 binding declared in either config MUST be typed on `Env`.
  const prodR2 = (prodWrangler.r2_buckets ?? []).map((b) => b.binding).sort();
  const testR2 = (testWrangler.r2_buckets ?? []).map((b) => b.binding).sort();
  const testR2Set = new Set(testR2);
  const missingTestR2 = prodR2.filter((binding) => !testR2Set.has(binding));
  if (missingTestR2.length > 0) {
    fail(
      'ssot:wrangler-bindings',
      `r2_buckets binding drift: wrangler.jsonc (${prodR2.join(', ')}) !== apps/worker/wrangler.test.jsonc (${testR2.join(', ')})`,
    );
  }

  const prodEmail = (prodWrangler.send_email ?? []).map((b) => b.name).sort();
  const testEmail = (testWrangler.send_email ?? []).map((b) => b.name).sort();
  if (JSON.stringify(prodEmail) !== JSON.stringify(testEmail)) {
    fail(
      'ssot:wrangler-bindings',
      `send_email binding drift: wrangler.jsonc (${prodEmail.join(', ')}) !== apps/worker/wrangler.test.jsonc (${testEmail.join(', ')})`,
    );
  }

  const siteWranglerPath = join(root, 'site/wrangler.jsonc');
  if (existsSync(siteWranglerPath)) {
    const siteWrangler = readJsoncFile(siteWranglerPath);
    if (siteWrangler.compatibility_date !== prodWrangler.compatibility_date) {
      fail(
        'ssot:wrangler-bindings',
        `compatibility_date drift: wrangler.jsonc (${prodWrangler.compatibility_date}) !== site/wrangler.jsonc (${siteWrangler.compatibility_date})`,
      );
    }
  }

  const envText = fileTexts.get('apps/worker/src/env.ts') ?? '';
  const envBindings = extractEnvBindingNames(envText);
  const allCheckedBindings = new Set([...collectWranglerBindingNames(prodWrangler), ...testR2]);
  for (const name of allCheckedBindings) {
    if (!envBindings.has(name)) {
      fail(
        'ssot:wrangler-bindings',
        `wrangler.jsonc binding/var "${name}" is not typed on Env in apps/worker/src/env.ts`,
      );
    }
  }
}

export function checkDuplicateSharedHelpers(modules, fail) {
  for (const [from, mod] of modules) {
    if (from.startsWith('packages/shared/src/')) continue;
    const dupes = [...new Set(mod.declaredIdentifiers.filter((id) => CANONICAL_SHARED_HELPERS.has(id)))];
    if (dupes.length > 0) {
      fail(
        'ssot:no-duplicate-shared-helpers',
        `${from} must import canonical @clavis/shared helper(s) instead of re-declaring: ${dupes.join(', ')}`,
      );
    }
  }
}

export function checkCloudflareApiOrigin(modules, scriptModules, fail) {
  const checkMap = (map) => {
    for (const [from, mod] of map) {
      if (CANONICAL_CLOUDFLARE_API_FILES.has(from)) continue;
      if (mod.stringLiterals.some((lit) => lit.includes(CLOUDFLARE_API_ORIGIN))) {
        fail(
          'ssot:cloudflare-api-origin',
          `${from} must not hardcode "${CLOUDFLARE_API_ORIGIN}" (use canonical CF API modules only)`,
        );
      }
    }
  };
  checkMap(modules);
  checkMap(scriptModules);
}

export function checkNpmPublishGuard(root, workspaces, fail) {
  for (const ws of workspaces) {
    const pkg = readJson(root, `${ws}/package.json`);
    if (pkg.private === true) continue;
    for (const [dep, ver] of Object.entries(pkg.dependencies ?? {})) {
      if (String(ver).startsWith('workspace:')) {
        fail(
          'ssot:npm-publish-guard',
          `Non-private workspace ${ws} (${pkg.name}) must not declare runtime dependency "${dep}": "${ver}"`,
        );
      }
    }
  }
}

export function checkSsot(ctx, fail) {
  const { root, workspaces, modules, scriptModules, fileTexts } = ctx;

  // Full-scope API prefix SSOT + extension alarm & shadow token SSOT
  for (const [from, mod] of modules) {
    if (!API_PREFIX_EXEMPT_FILES.has(from)) {
      if (mod.stringLiterals.some((lit) => lit.includes('/api/v1'))) {
        fail(
          'ssot:api-prefix',
          `${from} must import API_PREFIX / API_PATHS from @clavis/shared instead of hardcoding "/api/v1"`,
        );
      }
    }

    if (
      from.startsWith('apps/') &&
      from !== 'apps/extension/src/lib/vault.ts' &&
      mod.stringLiterals.some((lit) => lit === 'clavis-auto-lock')
    ) {
      fail(
        'ssot:ext-alarm',
        `${from} must import AUTO_LOCK_ALARM from apps/extension/src/lib/vault.ts`,
      );
    }

    if (from.startsWith('apps/extension/src/') && /--kc-/.test(mod.sourceText)) {
      fail(
        'ssot:ext-shadow-tokens',
        `${from} must use canonical --clv-* tokens from SHADOW_TOKENS_CSS, not legacy --kc-*`,
      );
    }
  }

  // Version SSOT
  const rootPkg = readJson(root, 'package.json');
  const expectedVersion = rootPkg.version;
  for (const ws of workspaces) {
    const pkg = readJson(root, `${ws}/package.json`);
    if (pkg.version !== expectedVersion) {
      fail(
        'ssot:version',
        `${ws}/package.json version (${pkg.version}) !== root (${expectedVersion})`,
      );
    }
  }
  const extManifest = readJson(root, 'apps/extension/public/manifest.json');
  if (extManifest.version !== expectedVersion) {
    fail(
      'ssot:version',
      `apps/extension/public/manifest.json version (${extManifest.version}) !== root (${expectedVersion})`,
    );
  }
  const sharedTypesText = fileTexts.get('packages/shared/src/types.ts') ?? '';
  const clavisVersionMatch = sharedTypesText.match(
    /export const CLAVIS_VERSION\s*=\s*['"]([^'"]+)['"]/,
  );
  if (!clavisVersionMatch || clavisVersionMatch[1] !== expectedVersion) {
    fail(
      'ssot:version',
      `packages/shared/src/types.ts CLAVIS_VERSION (${clavisVersionMatch?.[1] ?? 'missing'}) !== root (${expectedVersion})`,
    );
  }
  for (const [file, text] of fileTexts) {
    if (file.startsWith('apps/cli/src/') && /CLI_VERSION\s*=\s*['"][^'"]+['"]/.test(text)) {
      fail(
        'ssot:version',
        `${file} must re-export CLAVIS_VERSION rather than hardcoding CLI_VERSION`,
      );
    }
  }

  // Theme CSS SSOT + Theme storage key SSOT
  const webStylesPath = join(root, 'apps/web/src/styles.css');
  if (existsSync(webStylesPath)) {
    const webStylesText = readFileSync(webStylesPath, 'utf8');
    if (/@media\s*\(\s*prefers-color-scheme\s*:\s*light\s*\)/.test(webStylesText)) {
      fail(
        'ssot:theme-css',
        "apps/web/src/styles.css must use :root[data-theme='light'] SSOT, not duplicate @media (prefers-color-scheme: light) blocks",
      );
    }
  }
  checkThemeKeySsot(root, fileTexts, fail);

  // Wrangler parity & bindings
  checkWranglerParity(root, fileTexts, fail);

  // Duplicate shared helper declarations
  checkDuplicateSharedHelpers(modules, fail);

  // Publishable package workspace:* guard
  checkNpmPublishGuard(root, workspaces, fail);

  // Canonical Cloudflare API v4 origin guard
  checkCloudflareApiOrigin(modules, scriptModules, fail);

  return { expectedVersion };
}
