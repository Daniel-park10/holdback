import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const outDir = fileURLToPath(new URL('../internal/server/ui', import.meta.url));

// The production build is embedded in the Go binary (internal/server/ui).
// go:embed needs that folder to exist in a fresh clone, so the build puts the
// tracked .gitkeep back after emptying it.
export default defineConfig({
  plugins: [
    react(),
    {
      name: 'keep-embed-dir',
      closeBundle() {
        writeFileSync(`${outDir}/.gitkeep`, '');
      },
    },
  ],
  build: {
    outDir,
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8080',
      '/healthz': 'http://127.0.0.1:8080',
    },
  },
  test: {
    environment: 'jsdom',
    globals: true,
  },
});
