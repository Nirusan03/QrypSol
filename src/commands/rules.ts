import { promises as fs } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { MAX_RULES_FILE_BYTES, parseRules, type RulePack, RulesError } from '../engine/policy/rules.js';

/** Rule packs in the `policies` folder of the package. */
export const BUILT_IN_PACKS = ['cnsa-2.0', 'agent-safety', 'sql-injection-lite'] as const;

const packFile = (name: string): string => fileURLToPath(new URL(`../../policies/${name}.yml`, import.meta.url));

/** Reads rules files before anything is scanned, so a mistake does not cost a scan. A name such as `cnsa-2.0` stands for a built-in pack. */
export async function loadPacks(files: readonly string[] = []): Promise<RulePack[]> {
  return Promise.all(
    [...new Set(files)].map(async (file) => {
      const isPack = (BUILT_IN_PACKS as readonly string[]).includes(file);
      const location = isPack ? packFile(file) : file;
      const stat = await fs.stat(location).catch(() => null);
      if (!stat?.isFile()) throw new RulesError(`There is no rules file at ${file}. Pass the path of a YAML file, or one of the built-in packs: ${BUILT_IN_PACKS.join(', ')}.`);
      if (stat.size > MAX_RULES_FILE_BYTES) throw new RulesError(`${file} is larger than ${MAX_RULES_FILE_BYTES / 1024} KB. A rules file is a short list of patterns.`);
      return parseRules(await fs.readFile(location, 'utf8'), file);
    }),
  );
}
