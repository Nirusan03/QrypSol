import { readFileSync } from 'node:fs';
import path from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'electron-vite';
import type { Plugin } from 'vite';
import { themeCss } from '../../src/ui/theme.js';

const file = (name: string): string => path.join(import.meta.dirname, name);
const engine = JSON.parse(readFileSync(file('../../package.json'), 'utf8')) as { version: string };

/** The engine reads its version from package.json next to it, which a bundle does not have. */
const engineVersion: Plugin = {
  name: 'engine-version',
  enforce: 'pre',
  load: (id) => (path.normalize(id) === file('../../src/version.ts') ? `export const VERSION = ${JSON.stringify(engine.version)};` : undefined),
};

/** The colours come from the same source as the report and the website. */
const theme: Plugin = {
  name: 'theme',
  resolveId: (id) => (id === 'virtual:theme.css' ? '\0virtual:theme.css' : undefined),
  load: (id) => (id === '\0virtual:theme.css' ? themeCss() : undefined),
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
    plugins: [react(), tailwindcss(), theme],
    build: { outDir: file('dist/renderer'), license: { fileName: 'licenses.md' }, assetsInlineLimit: 0, rollupOptions: { input: file('src/renderer/index.html') } },
  },
});
