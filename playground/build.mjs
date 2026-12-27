// Bundles the scanner engine and the playground for the browser. Run it with "npm run playground".
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import esbuild from 'esbuild';
import { licensesOf } from '../scripts/licenses.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

/** Replaces the modules that need Node.js or the storage of the browser. */
const forBrowser = {
  name: 'for-browser',
  setup(build) {
    build.onResolve({ filter: /^node:crypto$/ }, () => ({ path: fileURLToPath(new URL('keys.ts', import.meta.url)) }));
    // Babel logs through this package, which looks for its settings in localStorage.
    build.onResolve({ filter: /^debug$/ }, () => ({ path: 'debug', namespace: 'silent' }));
    build.onLoad({ filter: /.*/, namespace: 'silent' }, () => ({ contents: 'module.exports = () => Object.assign(() => {}, { enabled: false });' }));
    build.onLoad({ filter: /[\\/]src[\\/]version\.ts$/ }, () => ({ contents: `export const VERSION = ${JSON.stringify(version)};` }));
  },
};

export async function bundle() {
  const { outputFiles, metafile } = await esbuild.build({
    absWorkingDir: root,
    entryPoints: ['playground/main.ts'],
    bundle: true,
    write: false,
    metafile: true,
    minify: true,
    platform: 'browser',
    format: 'iife',
    target: 'es2022',
    define: { 'process.env': '{}' },
    banner: { js: `/* QrypSol ${version}, MIT licence. Built from playground/main.ts. Includes the packages in playground.licenses.txt. */` },
    legalComments: 'none',
    plugins: [forBrowser],
  });
  return { code: outputFiles[0].text, licenses: licensesOf(metafile, root) };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const { code, licenses } = await bundle();
  writeFileSync(new URL('../docs/playground.js', import.meta.url), code);
  writeFileSync(new URL('../docs/playground.licenses.txt', import.meta.url), licenses);
  console.log(`Updated docs/playground.js (${Math.round(code.length / 1024)} KB)`);
}
