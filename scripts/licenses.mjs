import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

/** The licence texts of all packages in a bundle. Their licences ask for this wherever a copy goes. */
export function licensesOf({ inputs }, base) {
  const folders = new Set();
  for (const input of Object.keys(inputs)) {
    const match = /^.*node_modules\/(?:@[^/]+\/)?[^/]+/.exec(input);
    if (match) folders.add(path.resolve(base, match[0]));
  }
  const parts = [...folders].map((folder) => {
    const { name, version, license } = JSON.parse(readFileSync(path.join(folder, 'package.json'), 'utf8'));
    const file = readdirSync(folder).find((entry) => /^licen[cs]e(?:-mit)?(?:\.(?:md|txt))?$/i.test(entry));
    if (!file) throw new Error(`${name} has no licence file`);
    return `${name} ${version} (${license})\n\n${readFileSync(path.join(folder, file), 'utf8').trim()}\n`;
  });
  return `QrypSol includes these packages.\n\n${parts.sort().join(`\n${'-'.repeat(72)}\n\n`)}`;
}
