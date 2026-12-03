import { defineConfig } from 'vite';

/**
 * Builds the self-contained single-file CommonJS bundle exported as `"./plugin"`
 * for Varlock v1.22+ (`loadPluginModuleCJS` intercepts `require("varlock/plugin-lib")`).
 */
export default defineConfig({
  build: {
    outDir: 'dist',
    emptyOutDir: false,
    target: 'node22',
    minify: false,
    ssr: true,
    lib: {
      entry: 'src/plugin.ts',
      formats: ['cjs'],
      fileName: () => 'plugin.cjs',
    },
    rollupOptions: {
      external: [/^node:/, 'varlock/plugin-lib'],
      output: {
        inlineDynamicImports: true,
      },
    },
  },
  ssr: {
    noExternal: ['@clavis/shared', 'tldts', '@noble/hashes'],
  },
});
