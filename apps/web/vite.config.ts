import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [
    react(),
    tailwindcss(),
    {
      name: 'clavis-tldts-pure',
      transform(_code, id) {
        if (id.includes('/node_modules/tldts/') || id.includes('/node_modules/tldts-core/')) {
          return { moduleSideEffects: false };
        }
        return null;
      },
    },
  ],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('/node_modules/react/') || id.includes('/node_modules/react-dom/') || id.includes('/node_modules/scheduler/')) {
            return 'react-vendor';
          }
          if (id.includes('/node_modules/tldts')) {
            return 'tldts-vendor';
          }
          if (id.includes('/node_modules/@noble/post-quantum')) {
            return undefined;
          }
          if (id.includes('/node_modules/@noble/')) {
            return 'crypto-vendor';
          }
          const localeMatch = id.match(/\/src\/i18n\/locales\/([^/]+)\/([^/.]+)\./);
          if (localeMatch) {
            const [, locale, ns] = localeMatch;
            if (locale === 'en') {
              return ns === 'common' ? 'locale-en' : `locale-en-${ns}`;
            }
            return `locale-${locale}`;
          }
          return undefined;
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8787',
        changeOrigin: false,
      },
    },
  },
});
