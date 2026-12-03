import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'node22',
    minify: 'esbuild',
    ssr: true,
    lib: {
      entry: 'src/index.ts',
      formats: ['es'],
      fileName: () => 'index.js',
    },
    rollupOptions: {
      external: [/^node:/, 'varlock/plugin-lib'],
      output: {
        inlineDynamicImports: true,
      },
    },
  },
  ssr: {
    noExternal: [/^@clavis\/shared(?:\/|$)/],
  },
});
