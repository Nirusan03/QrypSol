// Bundles the extension with the scanner engine from the root of this repository into one file.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';
import { licensesOf } from '../../../scripts/licenses.mjs';

const root = new URL('../../../', import.meta.url);
const { version } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8'));

/** The engine reads its version from package.json next to it, which a bundle does not have. */
const engineVersion = {
  name: 'engine-version',
  setup(build) {
    build.onLoad({ filter: /[\\/]src[\\/]version\.ts$/ }, ({ path }) => (path === fileURLToPath(new URL('src/version.ts', root)) ? { contents: `export const VERSION = ${JSON.stringify(version)};` } : undefined));
  },
};

const here = fileURLToPath(new URL('../', import.meta.url));
const minify = process.argv.includes('--minify');
const context = await esbuild.context({
  absWorkingDir: here,
  entryPoints: ['src/extension.ts'],
  outfile: 'dist/extension.js',
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node20',
  external: ['vscode'],
  plugins: [engineVersion],
  minify,
  metafile: true,
  sourcemap: !minify,
  logLevel: 'info',
});
if (process.argv.includes('--watch')) await context.watch();
else {
  const { metafile } = await context.rebuild();
  writeFileSync(new URL('../dist/licenses.txt', import.meta.url), licensesOf(metafile, here));
  await context.dispose();
}
