import { sha256 } from '../engine/hash.js';
import { RULES } from '../engine/rules/catalog.js';

/** Private keys have several lines, which most .env files and hosting services handle badly. They stay in the fix plan. */
export const SECRET_RULES: readonly string[] = Object.keys(RULES).filter((id) => id.startsWith('secret/') && id !== 'secret/private-key');

/** What to do about a secret that was in the code. */
export const SECRET_NOTE =
  'The old secret is still in your Git history. Create a new one at the provider, turn the old one off, and set the variable wherever the code runs.';

/** The names that the tools of each provider use. */
const KNOWN: Readonly<Record<string, string>> = {
  'secret/openai-key': 'OPENAI_API_KEY',
  'secret/anthropic-key': 'ANTHROPIC_API_KEY',
  'secret/aws-access-key-id': 'AWS_ACCESS_KEY_ID',
  'secret/aws-secret-key': 'AWS_SECRET_ACCESS_KEY',
  'secret/stripe-live-key': 'STRIPE_SECRET_KEY',
  'secret/stripe-test-key': 'STRIPE_SECRET_KEY',
  'secret/github-token': 'GITHUB_TOKEN',
  'secret/supabase-service-role': 'SUPABASE_SERVICE_ROLE_KEY',
  'secret/slack-token': 'SLACK_TOKEN',
  'secret/slack-webhook': 'SLACK_WEBHOOK_URL',
};

/** `sessionSecret` becomes SESSION_SECRET. */
function toEnvName(name: string): string {
  const words = name
    .slice(0, 60)
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z\d]+/g, '_')
    .replace(/^[_\d]+|_+$/g, '');
  return words === '' ? 'APP_SECRET' : words.toUpperCase();
}

export const secretName = (ruleId: string, variable: string | undefined): string => KNOWN[ruleId] ?? toEnvName(variable ?? '');

/** One name per secret in the whole project. Two secrets never share a name, and only their hashes are kept. */
export class EnvNames {
  private readonly bySecret = new Map<string, string>();
  private readonly taken = new Set<string>();

  nameFor(suggestion: string, secret: string): string {
    const id = sha256(secret);
    const existing = this.bySecret.get(id);
    if (existing) return existing;
    let name = suggestion;
    for (let count = 2; this.taken.has(name); count++) name = `${suggestion}_${count}`;
    this.taken.add(name);
    this.bySecret.set(id, name);
    return name;
  }
}

const HEADER = '# Added by qrypsol fix. Real values belong in .env, which must stay out of Git.';

/** The text to append to .env.example. Only names, never values. Null when all of them are there. */
export function envExampleAddition(content: string | null, names: Iterable<string>): string | null {
  const existing = new Set([...(content ?? '').matchAll(/^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)[ \t]*=/gm)].map(([, name]) => name));
  const missing = [...new Set(names)].filter((name) => !existing.has(name));
  if (missing.length === 0) return null;
  const eol = content?.includes('\r\n') ? '\r\n' : '\n';
  const gap = content && !content.endsWith('\n') ? eol : '';
  return gap + [...(content?.includes(HEADER) ? [] : [HEADER]), ...missing.map((name) => `${name}=`)].map((line) => line + eol).join('');
}
