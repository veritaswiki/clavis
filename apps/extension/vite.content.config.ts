import { createRequire } from 'node:module';
import { defineConfig, type Plugin } from 'vite';

const requireFromVite = createRequire(import.meta.resolve('vite'));
const esbuild = requireFromVite('esbuild') as {
  transformSync: (
    input: string,
    options: { loader: 'css'; minify: boolean },
  ) => { code: string };
};

const CSS_TEMPLATE_FILES = new Set([
  '/src/lib/shadow-tokens.ts',
  '/src/overlay/styles.ts',
  '/src/lib/key-capture-styles.ts',
]);

const HTML_TEMPLATE_FILES = new Set([
  '/src/overlay/templates.ts',
  '/src/lib/key-capture.ts',
  '/src/lib/approval-toast.ts',
]);

function minifyCssTemplateLiteral(source: string): string {
  return source.replace(/`([\s\S]*?)`/g, (_full, body: string) => {
    const parts = body.split(/(\$\{[^}]+\})/g);
    const minified = parts
      .map((part) => {
        if (part.startsWith('${') && part.endsWith('}')) return part;
        if (!part.trim()) return '';
        return esbuild.transformSync(part, { loader: 'css', minify: true }).code.trim();
      })
      .join('');
    return `\`${minified}\``;
  });
}

function minifyHtmlTemplateWhitespace(source: string): string {
  // Collapse formatting newlines + indentation strictly between HTML tags and template interpolations.
  return source
    .replace(/>\s*\n\s*</g, '><')
    .replace(/`\s*\n\s*</g, '`<')
    .replace(/>\s*\n\s*`/g, '>`')
    .replace(/>\s*\n\s*(\$\{)/g, '>$1')
    .replace(/(\})\s*\n\s*</g, '$1<');
}

function contentAssetMinifyPlugin(): Plugin {
  return {
    name: 'clavis-content-asset-minify',
    enforce: 'pre',
    transform(code, id) {
      const normalized = id.replace(/\\/g, '/');
      for (const suffix of CSS_TEMPLATE_FILES) {
        if (normalized.endsWith(suffix)) {
          return { code: minifyCssTemplateLiteral(code), map: null };
        }
      }
      for (const suffix of HTML_TEMPLATE_FILES) {
        if (normalized.endsWith(suffix)) {
          return { code: minifyHtmlTemplateWhitespace(code), map: null };
        }
      }
      return null;
    },
  };
}

export default defineConfig({
  plugins: [contentAssetMinifyPlugin()],
  esbuild: {
    legalComments: 'none',
  },
  build: {
    outDir: 'dist',
    emptyOutDir: false,
    target: ['chrome120', 'firefox121'],
    lib: {
      entry: 'src/content.ts',
      formats: ['iife'],
      name: 'ClavisContent',
      fileName: () => 'content.js',
    },
    rollupOptions: {
      output: {
        extend: true,
      },
    },
  },
});
