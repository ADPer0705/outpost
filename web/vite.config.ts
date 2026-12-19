import { mkdirSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

function preserveDistKeep() {
  return {
    name: 'preserve-dist-keep',
    closeBundle() {
      const distDir = resolve(__dirname, 'dist');
      mkdirSync(distDir, { recursive: true });
      writeFileSync(resolve(distDir, '.keep'), '');
    },
  };
}

export default defineConfig({
  plugins: [react(), preserveDistKeep()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:30001',
        changeOrigin: false,
      },
    },
  },
});
