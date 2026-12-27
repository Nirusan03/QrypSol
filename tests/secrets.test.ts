import { describe, expect, it } from 'vitest';
import { looksRandom, redact } from '../src/engine/rules/secrets.js';
import { fake, hits, scanText } from './helpers.js';

const BODY = 'Zk3vQ9xLm2Rt7Yb4Wc8Nf5Hd1Jg6Ps0AaUeIo';
const jwt = (payload: object): string =>
  [{ alg: 'HS256', typ: 'JWT' }, payload].map((part) => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.c2lnbmF0dXJlLXNpZ25hdHVyZQ';

describe('provider tokens', () => {
  it.each([
    ['secret/openai-key', fake('sk-', 'proj-', BODY)],
    ['secret/openai-key', fake('sk-', BODY, 'x9Y8z7')],
    ['secret/anthropic-key', fake('sk-', 'ant-', 'api03-', BODY)],
    ['secret/aws-access-key-id', fake('AK', 'IA', 'Q7R2T9W4X6Y1Z8B3')],
    ['secret/stripe-live-key', fake('sk', '_live_', '9aB3cD7eF1gH5jK2mN8p')],
    ['secret/stripe-test-key', fake('sk', '_test_', '9aB3cD7eF1gH5jK2mN8p')],
    ['secret/github-token', fake('gh', 'p_', 'a8Kd02mZqL4xVt7Rb1Nc9Wf3Yh6Js5Pe0Gu2')],
    ['secret/github-token', fake('github', '_pat_', '11ABCDEFG0a8Kd02mZqL4x_Vt7Rb1Nc9Wf3Yh6Js5')],
    ['secret/slack-token', fake('xo', 'xb-', '1234567890-abcdefABCDEF123456')],
    ['secret/slack-webhook', fake('https://hooks.', 'slack.com/services/', 'T0A1B2C3D/B0A1B2C3D/a8Kd02mZqL4xVt7Rb1Nc9Wf3')],
    ['secret/supabase-service-role', jwt({ role: 'service_role' })],
    ['secret/supabase-service-role', fake('sb_', 'secret_', 'a8Kd02mZqL4xVt7Rb1Nc9W')],
  ])('%s is reported once', (rule, token) => {
    expect(hits('config.rb', `key = "${token}"`)).toEqual([`${rule}@1`]);
  });

  it('finds an AWS secret key by its variable name', () => {
    expect(hits('.env', 'AWS_SECRET_ACCESS_KEY=QwxpsJ005CzJrCERCc533aavUQ0T5EtkGuAVAizT')).toEqual(['secret/aws-secret-key@1']);
  });

  it('ignores Supabase anon keys, which are public by design', () => {
    expect(hits('.env', `SUPABASE_ANON_KEY=${jwt({ role: 'anon' })}`)).toEqual([]);
  });

  it('ignores placeholders and references', () => {
    const lines = [
      `OPENAI_API_KEY=${fake('sk-', 'proj-', 'your-key-goes-right-here')}`,
      'API_KEY=xxxxxxxxxxxxxxxxxxxxxxxx1a',
      'DB_PASSWORD=${VAULT_DB_PASSWORD_1}',
      'const token = process.env.SESSION_TOKEN_2024_ABC;',
      `AWS_KEY=${fake('AK', 'IA', 'IOSFODNN7EXAMPLE')}`,
    ];
    expect(hits('.env', lines.join('\n'))).toEqual([]);
  });
});

describe('generic secrets', () => {
  it('needs a credential-like name and a random-looking value', () => {
    expect(hits('a.ts', 'const sessionSecret = "f4K9z1Qw8Xr3Tn6Vb2Ls7Hd5";')).toEqual(['secret/generic@1']);
    expect(hits('a.ts', 'const label = "f4K9z1Qw8Xr3Tn6Vb2Ls7Hd5";')).toEqual([]);
    expect(hits('a.ts', 'const tokenLabel = "settings.tokens.title";')).toEqual([]);
  });

  it('finds values that a formatter has lined up', () => {
    expect(hits('main.tf', `  password            = "${fake('Hq8Zt3Nw', '6Kc1Xv5J')}"\n`)).toEqual(['secret/generic@1']);
    expect(hits('.env', `API_TOKEN          = ${fake('Zk4Tn8Wq2L', 'x7Vb3Rm9Pd')}\n`)).toEqual(['secret/generic@1']);
    expect(hits('app.yml', `api_token:            "${fake('Zk4Tn8Wq2L', 'x7Vb3Rm9Pd')}"\n`)).toEqual(['secret/generic@1']);
  });

  it('skips integrity hashes in lockfiles', () => {
    expect(hits('package-lock.json', '{"token": "f4K9z1Qw8Xr3Tn6Vb2Ls7Hd5"}')).toEqual([]);
  });

  it('measures randomness', () => {
    expect(looksRandom('f4K9z1Qw8Xr3Tn6Vb2Ls7Hd5')).toBe(true);
    expect(looksRandom('aaaaaaaaaaaaaaaaaaaa1')).toBe(false);
    expect(looksRandom('correct-horse-battery-staple')).toBe(false);
    expect(looksRandom('cache_creation.ephemeral_1h_input_tokens')).toBe(false);
    expect(looksRandom('9f8e7d6c-5b4a-3928-1706-f5e4d3c2b1a0')).toBe(true);
  });
});

describe('private keys', () => {
  const body = 'MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MbCsk4jQ1f7rT9sX';
  it.each(['RSA ', 'EC ', 'DSA ', 'OPENSSH ', ''])('finds a %sPRIVATE KEY block', (label) => {
    const pem = `-----BEGIN ${label}PRIVATE KEY-----\n${body}\n-----END ${label}PRIVATE KEY-----`;
    expect(hits('key.txt', `\n${pem}\n`)).toEqual(['secret/private-key@2']);
  });

  it('finds a key written on one line with escaped line breaks', () => {
    expect(hits('.env', `KEY="-----BEGIN PRIVATE KEY-----\\n${body}\\n-----END PRIVATE KEY-----"`)).toEqual(['secret/private-key@1']);
  });

  it('ignores code that only looks for the header', () => {
    expect(hits('a.rb', "raise 'bad key' unless pem.include?('-----BEGIN PRIVATE KEY-----')")).toEqual([]);
  });
});

describe('redaction', () => {
  it('masks every secret near a finding, including ones that are not reported', () => {
    const { findings } = scanText('a.ts', ['const db = "postgres://app:hunter2secret@db/x";', 'const password = "hunter22";', `const key = "${fake('sk-', 'proj-', BODY)}";`].join('\n'));
    const snippet = findings[0]?.snippet.lines.join('\n') ?? '';
    expect(snippet).toContain('sk-proj-[REDACTED]');
    expect(snippet).not.toMatch(/hunter2|Zk3vQ9/);
  });

  it.each([
    ['a passphrase with spaces', 'correct horse battery staple'],
    ['brackets', fake('aB3(xK9)', 'pQ7rT2')],
    ['a leading slash', fake('/k3Jd8Fh2', 'Lq9Zx4Vb7Nm1')],
    ['a password hash', fake('$2b$10$N9qo8uLO', 'ickgx2ZMRZoMye')],
    ['a very long value', 'Qz7'.repeat(700)],
  ])('masks %s in a snippet', (_, value) => {
    const [finding] = scanText('a.js', `const password = "${value}";\neval(input);\n`).findings.filter(({ ruleId }) => ruleId === 'web/eval');
    const text = JSON.stringify(finding);
    expect(text).toContain('[REDACTED]');
    expect(text).not.toContain(JSON.stringify(value).slice(1, 20));
  });

  it('masks overlapping spans completely', () => {
    const spans = [{ start: 4, end: 12, keep: 2 }, { start: 8, end: 16, keep: 4 }, { start: 20, end: 24, keep: 0 }];
    expect(redact('abc 0123456789AB xyz 1234', spans)).toBe('abc 01[REDACTED] xyz[REDACTED]4');
    expect(redact('abc 0123456789AB xyz 1234', [...spans].reverse())).toBe('abc 01[REDACTED] xyz[REDACTED]4');
  });

  it('keeps references readable', () => {
    const [finding] = scanText('a.js', 'const password = "$DB_PASSWORD_2";\nconst token = "/run/secrets/token";\neval(input);\n').findings;
    expect(JSON.stringify(finding)).not.toContain('[REDACTED]');
  });

  it('keeps line numbers correct when a multi-line key is masked', () => {
    const pem = `-----BEGIN PRIVATE KEY-----\n${'QUJDREVGR0hJSktMTU5PUFFSU1RVVldY\n'.repeat(5)}-----END PRIVATE KEY-----`;
    const { findings } = scanText('app.py', `K = """${pem}"""\nh = hashlib.md5(b"")\n`);
    const md5 = findings.find((finding) => finding.ruleId === 'pqc/md5');
    expect(md5?.line).toBe(8);
    expect(md5?.snippet.lines[(md5.line ?? 0) - md5.snippet.startLine]).toContain('hashlib.md5');
    expect(JSON.stringify(findings)).not.toContain('QUJDREVG');
  });
});

describe('web patterns', () => {
  it('finds dangerous JavaScript patterns', () => {
    const code = [
      "import cp, { execSync as run } from 'child_process';",
      "import cors from 'cors';",
      'eval(input);',
      'cp.exec(`ls ${dir}`);',
      "run('rm ' + name);",
      'app.use(cors());',
      "res.setHeader('Access-Control-Allow-Origin', '*');",
      'const a = <p dangerouslySetInnerHTML={{ __html: x }} />;',
    ].join('\n');
    expect(hits('a.jsx', code)).toEqual([
      'web/eval@3',
      'web/command-injection@4',
      'web/command-injection@5',
      'web/cors-wildcard@6',
      'web/cors-wildcard@7',
      'web/dangerous-html@8',
    ]);
  });

  it('accepts safe versions of the same calls', () => {
    const code = [
      "import { exec } from 'child_process';",
      "import cors from 'cors';",
      "const dir = 'src';",
      'exec(`ls ${dir}`);',
      "exec('ls -la');",
      "app.use(cors({ origin: 'https://example.org' }));",
      'app.use(cors({ origin(o, done) { done(null, allowed.has(o)); } }));',
      'const evaluate = { eval: () => 1 }; evaluate.eval();',
      '// eval(x) in a comment',
      "const text = 'eval(x)';",
      'function f(eval_, exec) { exec(`x ${eval_}`); }',
    ].join('\n');
    expect(hits('a.js', code)).toEqual([]);
  });

  it('finds wildcard CORS and eval in Python and Nginx', () => {
    expect(hits('a.py', 'app.add_middleware(CORSMiddleware, allow_origins=["*"])\nx = eval(y)\nmodel.eval()')).toEqual(['web/cors-wildcard@1', 'web/eval@2']);
    expect(hits('nginx.conf', 'server {\n  add_header Access-Control-Allow-Origin *;\n}')).toEqual(['web/cors-wildcard@2']);
  });
});
