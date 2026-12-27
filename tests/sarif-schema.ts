import { readFileSync } from 'node:fs';
import { Ajv } from 'ajv';
import addFormatsModule from 'ajv-formats';

/** Problems found by the official schema. OASIS wrote it in draft 4, which differs only in the name of its ID for what it uses. */
export function validateSarif(log: unknown): string[] {
  const { $schema: _, id: __, ...schema } = JSON.parse(readFileSync(new URL('schemas/sarif-2.1.0.json', import.meta.url), 'utf8')) as Record<string, unknown>;
  const ajv = new Ajv({ strict: false, allErrors: true, unicodeRegExp: false });
  (addFormatsModule as unknown as (instance: Ajv) => void)(ajv);
  const check = ajv.compile(schema);
  return check(log) ? [] : (check.errors ?? []).map((error) => `${error.instancePath} ${error.message}`);
}
