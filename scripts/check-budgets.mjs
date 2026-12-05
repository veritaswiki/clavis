#!/usr/bin/env node
/**
 * Clavis Built Bundle Budget & Leak Verifier (`pnpm check:budgets`)
 *
 * Inspects built `dist/` artifacts across workspaces after `pnpm build` to
 * enforce size ceilings, zero `tldts` PSL leakage, zero `@noble/post-quantum`
 * PQC leakage, zero static non-English catalog bundling in extension
 * `content.js`, and zero eager preloading of heavy/PQC/non-English chunks in
 * the Web Console.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, dirname, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';
import ts from 'typescript';

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const KIB = 1024;

export const BUDGETS = Object.freeze({
  varlockIndexMaxBytes: 32 * KIB, // 32,768 B
  varlockPluginMaxBytes: 26 * KIB, // 26,624 B
  cliTotalJsMaxBytes: 35 * KIB, // 35,840 B
  extContentMaxBytes: 60 * KIB, // 61,440 B
  webEagerJsRawMaxBytes: 420 * KIB, // 430,080 B
  webEagerJsGzipMaxBytes: 135 * KIB, // 138,240 B
  webCssRawMaxBytes: 95 * KIB, // 97,280 B
  webCssGzipMaxBytes: 18 * KIB, // 18,432 B
});

export const TLDTS_PSL_MARKERS = Object.freeze([
  'blogspot',
  's3-website',
  'dyndns-wiki',
  'is-a-photographer',
  'is-a-techie',
  'prairielearn-user',
  'isIcann',
  'publicSuffix',
]);

export const PQC_LEAK_MARKERS = Object.freeze([
  'ml_kem768',
  'ml_kem1024',
  'ml_dsa65',
  'ml_dsa87',
  'clv2:pq-hybrid-mlkem768',
  'clavis-cnsa2-kem-v1',
  'clavis-cnsa2-sig-v1',
  'clv2:audit-checkpoint:v1:',
  'ECDH-P256+ML-KEM-768',
  'ECDH-P384+ML-KEM-1024',
  'ECDSA-P256+ML-DSA-65',
  'ECDSA-P384+ML-DSA-87',
  'SampleNTT: unaligned block',
  'RejNTTPoly: unaligned block',
]);

export const NON_ENGLISH_CATALOG_MARKERS = Object.freeze({
  'zh-CN': ['你的网络钥匙串', '正在打开钥匙串', '使用 Clavis 继续'],
  ja: ['ウェブのための鍵束', 'キーリングを開いています', 'Clavis で続行'],
  ko: ['웹을 여는 나만의 키링', '키링을 여는 중', 'Clavis로 계속하기'],
  es: ['tu llave para la web', 'Abriendo tu llavero', 'Continuar con Clavis'],
});

const FORBIDDEN_WEB_EAGER_CHUNK_RE =
  /^(?:tldts-vendor|crypto-vendor|pq|locale-(?:zh-CN|ja|ko|es))(?:[-.]|$)/i;

function toUnicodeEscapes(str) {
  let out = '';
  for (const ch of str) {
    const code = ch.codePointAt(0);
    if (code !== undefined && code > 0x7f) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else {
      out += ch;
    }
  }
  return out;
}

export function detectTldtsPslMarkers(sourceText) {
  const hits = [];
  for (const marker of TLDTS_PSL_MARKERS) {
    if (sourceText.includes(marker)) {
      hits.push(marker);
    }
  }
  return hits;
}

export function detectPqcMarkers(sourceText) {
  const hits = [];
  for (const marker of PQC_LEAK_MARKERS) {
    if (sourceText.includes(marker)) {
      hits.push(marker);
    }
  }
  return hits;
}

export function detectNonEnglishExtensionCatalogs(sourceText) {
  const leaked = [];
  for (const [locale, phrases] of Object.entries(NON_ENGLISH_CATALOG_MARKERS)) {
    const found = phrases.some((phrase) => {
      if (sourceText.includes(phrase)) return true;
      const escaped = toUnicodeEscapes(phrase);
      return escaped !== phrase && sourceText.includes(escaped);
    });
    if (found) leaked.push(locale);
  }
  return leaked;
}

function readAttr(tag, attrName) {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const m = tag.match(re);
  return m ? (m[1] ?? m[2] ?? m[3] ?? '') : null;
}

export function parseHtmlModuleRefs(html) {
  const stripped = html.replace(/<!--[\s\S]*?-->/g, '');
  const entryScripts = [];
  const preloadLinks = [];

  for (const m of stripped.matchAll(/<script\b[^>]*>/gi)) {
    const tag = m[0];
    const type = readAttr(tag, 'type')?.toLowerCase();
    const src = readAttr(tag, 'src');
    if (type === 'module' && src) {
      entryScripts.push(src);
    }
  }

  for (const m of stripped.matchAll(/<link\b[^>]*>/gi)) {
    const tag = m[0];
    const rel = readAttr(tag, 'rel')?.toLowerCase();
    const href = readAttr(tag, 'href');
    if (rel && rel.split(/\s+/).includes('modulepreload') && href) {
      preloadLinks.push(href);
    }
  }

  return { entryScripts, preloadLinks };
}

export function extractStaticJsImports(sourceText, fileName = 'chunk.js') {
  const sf = ts.createSourceFile(fileName, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const specifiers = [];
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      specifiers.push(stmt.moduleSpecifier.text);
    } else if (
      ts.isExportDeclaration(stmt) &&
      stmt.moduleSpecifier &&
      ts.isStringLiteral(stmt.moduleSpecifier)
    ) {
      specifiers.push(stmt.moduleSpecifier.text);
    }
  }
  return specifiers;
}

function normalizeDistAssetRef(ref, fromRel = null) {
  if (!ref || /^(?:https?:)?\/\//i.test(ref) || ref.startsWith('data:')) return null;
  const clean = ref.split(/[?#]/)[0];
  if (!clean) return null;
  if (clean.startsWith('/')) {
    return posix.normalize(clean.slice(1));
  }
  const base = fromRel ? posix.dirname(fromRel) : '.';
  return posix.normalize(posix.join(base, clean));
}

export function collectWebEagerJs(webDistDir) {
  const indexPath = join(webDistDir, 'index.html');
  if (!existsSync(indexPath)) {
    return {
      missingHtml: true,
      files: [],
      missingRefs: [],
      forbiddenRefs: [],
      pqcLeaks: [],
      rawBytes: 0,
      gzipBytes: 0,
    };
  }

  const html = readFileSync(indexPath, 'utf8');
  const { entryScripts, preloadLinks } = parseHtmlModuleRefs(html);
  const queue = [];
  const seen = new Set();
  const missingRefs = [];
  const forbiddenRefs = new Set();
  const pqcLeaks = new Set();

  const enqueue = (rel, sourceLabel) => {
    if (!rel) return;
    const base = basename(rel);
    if (FORBIDDEN_WEB_EAGER_CHUNK_RE.test(base)) {
      forbiddenRefs.add(`${base} (via ${sourceLabel})`);
    }
    if (!seen.has(rel)) {
      seen.add(rel);
      queue.push(rel);
    }
  };

  for (const src of entryScripts) {
    enqueue(normalizeDistAssetRef(src), 'index.html script');
  }
  for (const href of preloadLinks) {
    enqueue(normalizeDistAssetRef(href), 'index.html modulepreload');
  }

  const files = [];
  let rawBytes = 0;
  let gzipBytes = 0;

  while (queue.length > 0) {
    const rel = queue.shift();
    const abs = join(webDistDir, rel);
    if (!existsSync(abs)) {
      missingRefs.push(rel);
      continue;
    }
    const buf = readFileSync(abs);
    const gz = gzipSync(buf, { level: 9 }).length;
    rawBytes += buf.length;
    gzipBytes += gz;
    files.push({ rel, rawBytes: buf.length, gzipBytes: gz });

    const text = buf.toString('utf8');
    for (const marker of detectPqcMarkers(text)) {
      pqcLeaks.add(`${basename(rel)}:${marker}`);
    }
    for (const spec of extractStaticJsImports(text, abs)) {
      if (!spec.startsWith('.') && !spec.startsWith('/')) continue;
      const targetRel = normalizeDistAssetRef(spec, rel);
      enqueue(targetRel, `${basename(rel)} static import`);
    }
  }

  return {
    missingHtml: false,
    entryCount: entryScripts.length,
    files,
    missingRefs,
    forbiddenRefs: [...forbiddenRefs].sort(),
    pqcLeaks: [...pqcLeaks].sort(),
    rawBytes,
    gzipBytes,
  };
}

function walkMatchingFiles(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir).sort()) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkMatchingFiles(full, predicate, out);
    } else if (predicate(full, entry)) {
      out.push(full);
    }
  }
  return out;
}

function fmtKb(bytes) {
  return `${(bytes / KIB).toFixed(2)} KB`;
}

function fmtBudgetKb(bytes) {
  const kb = bytes / KIB;
  return Number.isInteger(kb) ? `${kb} KB` : `${kb.toFixed(2)} KB`;
}

export function runBudgetChecks(root = DEFAULT_ROOT) {
  const rows = [];
  const failures = [];

  const record = (name, actual, budget, errs) => {
    const ok = errs.length === 0;
    rows.push({ name, actual, budget, ok });
    for (const e of errs) failures.push(`[${name}] ${e}`);
  };

  const checkSingleBundleFile = (rel, maxBytes, { checkNonEnglish = false } = {}) => {
    const abs = join(root, rel);
    const budgetStr = `<= ${fmtBudgetKb(maxBytes)}, 0 PSL, 0 PQC${checkNonEnglish ? ', 0 non-EN' : ''}`;
    const errs = [];
    if (!existsSync(abs)) {
      errs.push(`Missing built artifact: ${rel}`);
      record(rel, 'missing', budgetStr, errs);
      return;
    }
    const buf = readFileSync(abs);
    const text = buf.toString('utf8');
    const psl = detectTldtsPslMarkers(text);
    const pqc = detectPqcMarkers(text);
    const nonEn = checkNonEnglish ? detectNonEnglishExtensionCatalogs(text) : [];
    if (buf.length > maxBytes) {
      errs.push(`Size ${buf.length} B exceeds ${maxBytes} B (${fmtBudgetKb(maxBytes)})`);
    }
    if (psl.length > 0) {
      errs.push(`Leaked tldts PSL marker(s): ${psl.join(', ')}`);
    }
    if (pqc.length > 0) {
      errs.push(`Leaked PQC marker(s): ${pqc.join(', ')}`);
    }
    if (nonEn.length > 0) {
      errs.push(`Statically bundled non-English locale catalog(s): ${nonEn.join(', ')}`);
    }
    const actualStr = checkNonEnglish
      ? `${fmtKb(buf.length)}, ${psl.length} PSL, ${pqc.length} PQC, ${nonEn.length} non-EN`
      : `${fmtKb(buf.length)} (${buf.length} B), ${psl.length} PSL, ${pqc.length} PQC`;
    record(rel, actualStr, budgetStr, errs);
  };

  // 1 & 2. packages/varlock-plugin/dist/{index.js,plugin.cjs}
  checkSingleBundleFile('packages/varlock-plugin/dist/index.js', BUDGETS.varlockIndexMaxBytes);
  checkSingleBundleFile('packages/varlock-plugin/dist/plugin.cjs', BUDGETS.varlockPluginMaxBytes);

  // 3. apps/cli/dist/ total JS
  {
    const label = 'apps/cli/dist/*.js (total)';
    const dir = join(root, 'apps/cli/dist');
    const jsFiles = walkMatchingFiles(dir, (_full, name) => /\.(?:m?js|cjs)$/.test(name));
    const errs = [];
    if (jsFiles.length === 0) {
      errs.push('No built JS artifacts found in apps/cli/dist');
      record(label, 'missing', `<= ${fmtBudgetKb(BUDGETS.cliTotalJsMaxBytes)}, 0 PSL, 0 PQC`, errs);
    } else {
      let totalBytes = 0;
      const pslHits = new Set();
      const pqcHits = new Set();
      for (const file of jsFiles) {
        const buf = readFileSync(file);
        const text = buf.toString('utf8');
        totalBytes += buf.length;
        for (const m of detectTldtsPslMarkers(text)) pslHits.add(`${basename(file)}:${m}`);
        for (const m of detectPqcMarkers(text)) pqcHits.add(`${basename(file)}:${m}`);
      }
      if (totalBytes > BUDGETS.cliTotalJsMaxBytes) {
        errs.push(`Total JS ${totalBytes} B exceeds ${BUDGETS.cliTotalJsMaxBytes} B (${fmtBudgetKb(BUDGETS.cliTotalJsMaxBytes)})`);
      }
      if (pslHits.size > 0) errs.push(`Leaked tldts PSL marker(s): ${[...pslHits].join(', ')}`);
      if (pqcHits.size > 0) errs.push(`Leaked PQC marker(s): ${[...pqcHits].join(', ')}`);
      record(
        label,
        `${fmtKb(totalBytes)} (${jsFiles.length} files), ${pslHits.size} PSL, ${pqcHits.size} PQC`,
        `<= ${fmtBudgetKb(BUDGETS.cliTotalJsMaxBytes)}, 0 PSL, 0 PQC`,
        errs,
      );
    }
  }

  // 4. apps/extension/dist/content.js
  checkSingleBundleFile('apps/extension/dist/content.js', BUDGETS.extContentMaxBytes, {
    checkNonEnglish: true,
  });

  // 5. apps/extension/dist/assets/*.js (Popup/Options chunks)
  {
    const label = 'apps/extension/dist/assets/*.js';
    const dir = join(root, 'apps/extension/dist/assets');
    const jsFiles = walkMatchingFiles(dir, (_full, name) => /\.(?:m?js|cjs)$/.test(name));
    const errs = [];
    if (jsFiles.length === 0) {
      errs.push('No built JS chunks found in apps/extension/dist/assets');
      record(label, 'missing', '0 PSL, 0 PQC', errs);
    } else {
      const pslHits = new Set();
      const pqcHits = new Set();
      for (const file of jsFiles) {
        const text = readFileSync(file, 'utf8');
        for (const m of detectTldtsPslMarkers(text)) pslHits.add(`${basename(file)}:${m}`);
        for (const m of detectPqcMarkers(text)) pqcHits.add(`${basename(file)}:${m}`);
      }
      if (pslHits.size > 0) {
        errs.push(`Leaked tldts PSL marker(s) in Popup/Options chunks: ${[...pslHits].join(', ')}`);
      }
      if (pqcHits.size > 0) {
        errs.push(`Leaked PQC marker(s) in Popup/Options chunks: ${[...pqcHits].join(', ')}`);
      }
      record(
        label,
        `${jsFiles.length} chunks, ${pslHits.size} PSL, ${pqcHits.size} PQC`,
        '0 PSL, 0 PQC',
        errs,
      );
    }
  }

  // 6 & 7. apps/web/dist/index.html eager JS sum + forbidden static preload/import & PQC check
  {
    const webDist = join(root, 'apps/web/dist');
    const eager = collectWebEagerJs(webDist);
    const sizeErrs = [];
    const preloadErrs = [];

    if (eager.missingHtml) {
      sizeErrs.push('Missing apps/web/dist/index.html');
      preloadErrs.push('Missing apps/web/dist/index.html');
      record(
        'apps/web eager JS (raw / gzip)',
        'missing',
        `<= ${fmtBudgetKb(BUDGETS.webEagerJsRawMaxBytes)} / ${fmtBudgetKb(BUDGETS.webEagerJsGzipMaxBytes)}`,
        sizeErrs,
      );
      record('apps/web eager static preloads', 'missing', '0 forbidden chunks, 0 PQC', preloadErrs);
    } else {
      if (eager.entryCount === 0) {
        sizeErrs.push('No <script type="module" src="..."> entry found in apps/web/dist/index.html');
      }
      if (eager.missingRefs.length > 0) {
        sizeErrs.push(`Missing eager JS chunk(s): ${eager.missingRefs.join(', ')}`);
      }
      if (eager.rawBytes > BUDGETS.webEagerJsRawMaxBytes) {
        sizeErrs.push(
          `Eager JS raw ${eager.rawBytes} B (${fmtKb(eager.rawBytes)}) exceeds ${BUDGETS.webEagerJsRawMaxBytes} B (${fmtBudgetKb(BUDGETS.webEagerJsRawMaxBytes)})`,
        );
      }
      if (eager.gzipBytes > BUDGETS.webEagerJsGzipMaxBytes) {
        sizeErrs.push(
          `Eager JS gzip ${eager.gzipBytes} B (${fmtKb(eager.gzipBytes)}) exceeds ${BUDGETS.webEagerJsGzipMaxBytes} B (${fmtBudgetKb(BUDGETS.webEagerJsGzipMaxBytes)})`,
        );
      }
      if (eager.forbiddenRefs.length > 0) {
        preloadErrs.push(
          `Forbidden static preload/import of heavy, PQC, or non-English chunk(s): ${eager.forbiddenRefs.join(', ')}`,
        );
      }
      if (eager.pqcLeaks.length > 0) {
        preloadErrs.push(`Leaked PQC marker(s) in eager web JS: ${eager.pqcLeaks.join(', ')}`);
      }

      record(
        'apps/web eager JS (raw / gzip)',
        `${fmtKb(eager.rawBytes)} / ${fmtKb(eager.gzipBytes)} (${eager.files.length} chunks)`,
        `<= ${fmtBudgetKb(BUDGETS.webEagerJsRawMaxBytes)} / ${fmtBudgetKb(BUDGETS.webEagerJsGzipMaxBytes)}`,
        sizeErrs,
      );
      record(
        'apps/web eager static preloads',
        `${eager.forbiddenRefs.length} forbidden, ${eager.pqcLeaks.length} PQC`,
        '0 forbidden (tldts/crypto/pq/non-EN), 0 PQC',
        preloadErrs,
      );
    }
  }

  // 8. apps/web/dist/assets/*.css total
  {
    const label = 'apps/web/dist/assets/*.css';
    const dir = join(root, 'apps/web/dist/assets');
    const cssFiles = walkMatchingFiles(dir, (_full, name) => name.endsWith('.css'));
    const errs = [];
    if (cssFiles.length === 0) {
      errs.push('No built CSS assets found in apps/web/dist/assets');
      record(
        label,
        'missing',
        `<= ${fmtBudgetKb(BUDGETS.webCssRawMaxBytes)} / ${fmtBudgetKb(BUDGETS.webCssGzipMaxBytes)}`,
        errs,
      );
    } else {
      let rawBytes = 0;
      let gzipBytes = 0;
      for (const file of cssFiles) {
        const buf = readFileSync(file);
        rawBytes += buf.length;
        gzipBytes += gzipSync(buf, { level: 9 }).length;
      }
      if (rawBytes > BUDGETS.webCssRawMaxBytes) {
        errs.push(
          `CSS raw ${rawBytes} B (${fmtKb(rawBytes)}) exceeds ${BUDGETS.webCssRawMaxBytes} B (${fmtBudgetKb(BUDGETS.webCssRawMaxBytes)})`,
        );
      }
      if (gzipBytes > BUDGETS.webCssGzipMaxBytes) {
        errs.push(
          `CSS gzip ${gzipBytes} B (${fmtKb(gzipBytes)}) exceeds ${BUDGETS.webCssGzipMaxBytes} B (${fmtBudgetKb(BUDGETS.webCssGzipMaxBytes)})`,
        );
      }
      record(
        label,
        `${fmtKb(rawBytes)} / ${fmtKb(gzipBytes)} (${cssFiles.length} file${cssFiles.length === 1 ? '' : 's'})`,
        `<= ${fmtBudgetKb(BUDGETS.webCssRawMaxBytes)} / ${fmtBudgetKb(BUDGETS.webCssGzipMaxBytes)}`,
        errs,
      );
    }
  }

  return { rows, failures };
}

export function formatBudgetTable(result) {
  const headers = ['Artifact / Check', 'Actual', 'Budget', 'Status'];
  const data = result.rows.map((r) => [r.name, r.actual, r.budget, r.ok ? 'PASS' : 'FAIL']);
  const widths = headers.map((h, i) => Math.max(h.length, ...data.map((row) => row[i].length)));

  const line = (cells) => `| ${cells.map((c, i) => c.padEnd(widths[i])).join(' | ')} |`;
  const sep = `|-${widths.map((w) => '-'.repeat(w)).join('-|-')}-|`;

  return [line(headers), sep, ...data.map(line)].join('\n');
}

const isMain =
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const result = runBudgetChecks(DEFAULT_ROOT);
  console.log('\nClavis Bundle Size & Leak Budgets:\n');
  console.log(formatBudgetTable(result));
  console.log('');
  if (result.failures.length > 0) {
    console.error(`Bundle budget check failed with ${result.failures.length} violation(s):\n`);
    for (const f of result.failures) {
      console.error(`  ✗ ${f}`);
    }
    console.error('');
    process.exit(1);
  }
  console.log(`✓ All ${result.rows.length} bundle budget checks passed (0 violations).`);
}
