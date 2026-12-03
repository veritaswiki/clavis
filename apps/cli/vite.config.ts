import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'node22',
    minify: false,
    ssr: true,
    lib: {
      entry: {
        bin: 'src/bin.ts',
        index: 'src/index.ts',
      },
      formats: ['es'],
      fileName: (_format, entryName) => `${entryName}.js`,
    },
    rollupOptions: {
      external: [/^node:/],
    },
  },
  ssr: {
    // Bundle @clavis/shared so dist/bin.js executes natively under Node 22 ESM
    // without requiring raw .ts imports or external workspace symlinks.
    noExternal: ['@clavis/shared', 'tldts', '@noble/hashes'],
  },
});
