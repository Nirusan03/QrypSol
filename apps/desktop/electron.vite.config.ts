import { readFileSync } from 'node:fs';
import path from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'electron-vite';
import type { Plugin } from 'vite';

const file = (name: string): string => path.join(import.meta.dirname, name);
const engine = JSON.parse(readFileSync(file('../../package.json'), 'utf8')) as { version: string };

/** The engine reads its version from package.json next to it, which a bundle does not have. */
const engineVersion: Plugin = {
  name: 'engine-version',
  enforce: 'pre',
  load: (id) => (path.normalize(id) === file('../../src/version.ts') ? `export const VERSION = ${JSON.stringify(engine.version)};` : undefined),
};

// Everything is bundled, so the app ships without node_modules.
export default defineConfig({
  main: {
    plugins: [engineVersion],
    build: { outDir: 'dist/main', license: { fileName: 'licenses.md' }, rollupOptions: { input: file('src/main/index.ts') } },
  },
  preload: {
    // Sandboxed preload scripts have to be CommonJS.
    build: { outDir: 'dist/preload', rollupOptions: { input: file('src/preload/index.ts'), output: { format: 'cjs', entryFileNames: '[name].cjs' } } },
  },
  renderer: {
    root: file('src/renderer'),
    base: './',
    plugins: [react(), tailwindcss()],
    build: { outDir: file('dist/renderer'), license: { fileName: 'licenses.md' }, assetsInlineLimit: 0, rollupOptions: { input: file('src/renderer/index.html') } },
  },
});
