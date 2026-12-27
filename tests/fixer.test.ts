import { spawnSync } from 'node:child_process';
import { parse } from '@babel/parser';
import { describe, expect, it } from 'vitest';
import { RULES } from '../src/engine/rules/catalog.js';
import { parseConfig } from '../src/engine/config.js';
import { applyEdits, unifiedDiff } from '../src/fixer/edits.js';
import { patchesFor, planFiles } from '../src/fixer/plan.js';
import { FIXERS } from '../src/fixer/registry.js';
import type { Fix, Fixer } from '../src/fixer/types.js';
import { verifyPatch } from '../src/fixer/verify.js';
import { fake } from './helpers.js';

const plan = (path: string, content: string, rc?: string): Fix[] => planFiles([{ path, content }], parseConfig(rc ?? null, null).disabledRules).files.flatMap(({ fixes }) => fixes);
/** The file after all fixes, or only after the safe ones. */
function fixed(path: string, content: string, { review = true, rc }: { review?: boolean; rc?: string } = {}): string {
  const result = planFiles([{ path, content }], parseConfig(rc ?? null, null).disabledRules);
  const { patches, problems } = patchesFor(result, (fix) => review || fix.tier === 'safe');
  expect(problems).toEqual([]);
  return patches.find((patch) => patch.path === path)?.after ?? content;
}
const safe = (path: string, content: string): string => fixed(path, content, { review: false });
const unchanged = (path: string, content: string): void => expect(fixed(path, content)).toBe(content);
const IMPORT = "import { createHash } from 'node:crypto';\n";

describe('registry', () => {
  it('links every fixer to rules that exist, with a tier', () => {
    expect(FIXERS.length).toBeGreaterThanOrEqual(8);
    expect(new Set(FIXERS.map(({ id }) => id)).size).toBe(FIXERS.length);
    for (const { ruleIds, tiers, title, note } of FIXERS) {
      expect(title.length).toBeGreaterThan(5);
      expect(note.length).toBeGreaterThan(20);
      expect(tiers.length).toBeGreaterThan(0);
      for (const rule of ruleIds) expect([...Object.keys(RULES), 'web/missing-headers', 'iac/container-root']).toContain(rule);
    }
  });
});

describe('JavaScript and TypeScript hashes', () => {
  it('replaces MD5 and SHA-1 and says so in a comment', () => {
    expect(safe('a.ts', `${IMPORT}createHash('md5');\n`)).toBe(`${IMPORT}createHash('sha256' /* qrypsol: was md5 */);\n`);
    expect(safe('a.js', 'const crypto = require("crypto");\ncrypto.createHash("sha1").update(x);\n')).toBe('const crypto = require("crypto");\ncrypto.createHash("sha256" /* qrypsol: was sha1 */).update(x);\n');
  });

  it('follows renamed imports, and leaves the formatting alone', () => {
    const source = "import { createHash as digest } from 'node:crypto'\nimport * as c from 'crypto'\n\n\tconst a   =  digest( `MD5` ) ;; const b = c\n   .createHash (\n 'SHA-1'\n)\r\n// é ✓ end";
    expect(safe('a.mjs', source)).toBe(source.replace('`MD5`', "`sha256` /* qrypsol: was md5 */").replace("'SHA-1'", "'sha256' /* qrypsol: was sha1 */"));
  });

  it('knows WebCrypto', () => {
    expect(safe('a.ts', "await crypto.subtle.digest('SHA-1', data);\n")).toBe("await crypto.subtle.digest('SHA-256' /* qrypsol: was sha1 */, data);\n");
  });

  it.each([
    ['a function with the same name', "function createHash(a) { return a; }\ncreateHash('md5');\n"],
    ['text in strings and comments', "// createHash('md5')\nconst s = \"createHash('md5')\";\n"],
    ['a variable', `${IMPORT}const algorithm = 'md5';\ncreateHash(algorithm);\n`],
    ['a strong hash', `${IMPORT}createHash('sha384');\n`],
    ['an HMAC, because both sides must agree', "import { createHmac } from 'node:crypto';\ncreateHmac('sha1', key);\n"],
  ])('leaves %s alone', (_, source) => unchanged('a.ts', source));

  it('asks before it changes a password hash, because stored hashes would stop matching', () => {
    for (const source of [`${IMPORT}const h = createHash('sha1').update(password).digest('hex');\n`, `${IMPORT}export function passwordHash(value) {\n  return createHash('md5').update(value).digest('hex');\n}\n`, `${IMPORT}const checkPwd = (v) => createHash('md5').update(v);\n`]) {
      expect(plan('a.js', source).map(({ tier }) => tier)).toEqual(['review-required']);
      expect(plan('a.js', source)[0]?.note).toMatch(/scrypt|Argon2/);
      expect(safe('a.js', source)).toBe(source);
      expect(fixed('a.js', source)).toContain('sha256');
    }
  });

  it.each([
    ['a.js', 'WebSocket', `${IMPORT}const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';\nconst accept = createHash('sha1').update(key + GUID).digest('base64');\n`],
    ['a.js', 'HTTP digest login', `${IMPORT}const ha1 = createHash('md5').update(a1).digest('hex');\nconst header = \`Digest qop=auth, response=\${ha1}\`;\n`],
    ['a.js', 'Content-MD5', `${IMPORT}headers['Content-MD5'] = createHash('md5').update(body).digest('base64');\n`],
    ['a.py', 'UUID version 5', 'import hashlib\ndef uuid5(namespace, name):\n    return hashlib.sha1(namespace + name)\n'],
  ])('asks first in %s when a standard asks for the old hash: %s', (path, _, source) => {
    expect(plan(path, source).map(({ tier }) => tier)).toEqual(['review-required']);
    expect(plan(path, source)[0]?.note).toMatch(/standard/);
    expect(safe(path, source)).toBe(source);
  });

  it('works inside the scripts of a page', () => {
    const page = `<template><p>createHash('md5')</p></template>\n<script>\n${IMPORT}createHash('md5');\n</script>\n`;
    expect(safe('a.vue', page)).toBe(page.replace("\ncreateHash('md5')", "\ncreateHash('sha256' /* qrypsol: was md5 */)"));
  });

  it('changes nothing in a file that does not parse', () => unchanged('a.js', `${IMPORT}createHash('md5'); function ( {\n`));
});

describe('JavaScript and TypeScript TLS', () => {
  it.each(['TLSv1', 'TLSv1.1', 'TLSv1.2'])('raises a minimum of %s', (version) => {
    expect(safe('a.ts', `https.createServer({ minVersion: '${version}', key });\n`)).toBe("https.createServer({ minVersion: 'TLSv1.3', key });\n");
    expect(safe('a.ts', `tls.DEFAULT_MIN_VERSION = "${version}";\n`)).toBe('tls.DEFAULT_MIN_VERSION = "TLSv1.3";\n');
  });

  it('raises the maximum as well, because a minimum above it stops every connection', () => {
    expect(safe('a.js', "tls.connect({ minVersion: 'TLSv1.1', maxVersion: 'TLSv1.2' });\n")).toBe("tls.connect({ minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' });\n");
    expect(safe('a.js', "options.minVersion = 'TLSv1';\noptions.maxVersion = 'TLSv1.2';\n")).toBe("options.minVersion = 'TLSv1.3';\noptions.maxVersion = 'TLSv1.3';\n");
    expect(plan('a.js', "tls.connect({ minVersion: 'TLSv1.1', maxVersion: 'TLSv1.2' });\n")).toHaveLength(1);
  });

  it('leaves settings alone when it cannot see the maximum', () => {
    unchanged('a.js', "tls.connect({ minVersion: 'TLSv1.1', maxVersion: limit });\n");
    unchanged('a.js', "tls.connect({ minVersion: 'TLSv1.1', // move next year\n  // qrypsol-ignore pqc/tls-1.2 old partner\n  maxVersion: 'TLSv1.2' });\n");
    expect(plan('a.js', "tls.connect({ ...defaults, minVersion: 'TLSv1.1' });\n")[0]?.tier).toBe('review-required');
  });

  it('does not touch TLS 1.3', () => unchanged('a.js', "tls.connect({ minVersion: 'TLSv1.3' });\n"));
});

describe('CORS', () => {
  it('reads the origin from the environment, after a review', () => {
    const source = "app.use(cors({ origin: '*' }));\n";
    expect(safe('a.ts', source)).toBe(source);
    expect(fixed('a.ts', source)).toBe("app.use(cors({ origin: process.env.ALLOWED_ORIGIN || 'https://example.com' }));\n");
    unchanged('a.ts', "cors({ origin: 'https://shop.example' });\n");
  });
});

describe('Python', () => {
  it('replaces hashes in code, not in strings, comments or docstrings', () => {
    const source = '"""hashlib.md5() is old."""\nimport hashlib\n# hashlib.sha1(x)\nnote = "hashlib.md5(x)"\na = hashlib.md5(x)\nb = hashlib.sha1( y ).hexdigest()\nc = hashlib.new("md5", z)\n';
    expect(safe('a.py', source)).toBe(source.replace('a = hashlib.md5(', 'a = hashlib.sha256(').replace('b = hashlib.sha1(', 'b = hashlib.sha256(').replace('new("md5"', 'new("sha256"'));
  });

  it('follows aliases', () => {
    expect(safe('a.py', 'import hashlib as h\nh.md5(x)\n')).toBe('import hashlib as h\nh.sha256(x)\n');
    expect(safe('a.py', 'from hashlib import sha1 as fingerprint\nfingerprint(x)\n')).toBe('from hashlib import sha256 as fingerprint\nfingerprint(x)\n');
    expect(safe('a.py', 'from hashlib import blake2b, md5\nmd5(x)\nmd5(y)\nz.md5(q)\n')).toBe('from hashlib import blake2b, sha256\nsha256(x)\nsha256(y)\nz.md5(q)\n');
  });

  it.each([
    ['passed as a value', 'from hashlib import md5\nrun(md5)\nmd5(x)\n'],
    ['a parameter with the same name', 'from hashlib import md5\ndef f(md5):\n    return md5(x)\n'],
    ['the new name is taken', 'from hashlib import md5\ndef sha256(x):\n    return x\nmd5(x)\n'],
  ])('leaves an imported name alone when it is %s', (_, source) => unchanged('a.py', source));

  it('asks first when the author said that the hash is not for security, or when it is for passwords', () => {
    expect(plan('a.py', 'import hashlib\nhashlib.md5(x, usedforsecurity=False)\n').map(({ tier }) => tier)).toEqual(['review-required']);
    expect(plan('a.py', 'import hashlib\ndef password_digest(value):\n    return hashlib.md5(value)\n').map(({ tier }) => tier)).toEqual(['review-required']);
    expect(plan('a.py', 'import hashlib\nhashlib.sha1(password)\n').map(({ tier }) => tier)).toEqual(['review-required']);
  });

  it('moves a TLS context to TLS 1.3', () => {
    expect(safe('a.py', 'import ssl\n\ndef f():\n    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n    return ctx\n')).toBe(
      'import ssl\n\ndef f():\n    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n    return ctx\n',
    );
    expect(safe('a.py', 'import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\r\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\r\nctx.maximum_version = ssl.TLSVersion.TLSv1_2\r\n')).toBe(
      'import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\r\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\r\nctx.maximum_version = ssl.TLSVersion.TLSv1_3\r\n',
    );
    expect(safe('a.py', 'ctx.minimum_version = ssl.TLSVersion.TLSv1_1\n')).toBe('ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n');
  });

  it('uses the server protocol for a server, after a review', () => {
    const source = 'import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nctx.wrap_socket(s, server_side=True)\n';
    expect(safe('a.py', source)).toBe(source);
    expect(fixed('a.py', source)).toContain('ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n');
  });

  it.each([
    ['certificate checks are off, because Python would raise an error', 'import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\nctx.verify_mode = ssl.CERT_NONE\n'],
    ['the context is not a plain variable', 'import ssl\nserve(ssl.SSLContext(ssl.PROTOCOL_TLSv1))\n'],
    ['the maximum is not known', 'import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_1\nctx.maximum_version = limit\n'],
  ])('leaves TLS alone when %s', (_, source) => unchanged('a.py', source));
});

describe('Nginx', () => {
  const server = (body: string): string => `server {\n    listen 443 ssl;\n${body}}\n`;
  const HEADERS = '    add_header Strict-Transport-Security "max-age=31536000" always;\n    add_header X-Content-Type-Options "nosniff" always;\n    add_header X-Frame-Options "SAMEORIGIN" always;\n';

  it('allows only TLS 1.3', () => {
    expect(safe('nginx.conf', server('    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n'))).toContain('    ssl_protocols TLSv1.3;\n');
    expect(safe('nginx.conf', server('    # ssl_protocols TLSv1;\n    ssl_protocols SSLv3 TLSv1\n                  TLSv1.2;\n    root /srv;\n'))).toContain('    # ssl_protocols TLSv1;\n    ssl_protocols TLSv1.3;\n    root /srv;\n');
  });

  it('asks before it removes TLS 1.2 next to 1.3, or changes the connection to another server', () => {
    const tier = (body: string): string | undefined => plan('nginx.conf', server(body)).find(({ ruleId }) => ruleId.startsWith('pqc/'))?.tier;
    expect(tier('    ssl_protocols TLSv1.2 TLSv1.3;\n')).toBe('review-required');
    expect(tier('    proxy_ssl_protocols TLSv1.2;\n')).toBe('review-required');
  });

  it('adds the missing security headers to a server', () => {
    expect(safe('nginx.conf', server('    root /srv;\n'))).toBe(`server {\n${HEADERS}    listen 443 ssl;\n    root /srv;\n}\n`);
    const partly = safe('nginx.conf', server('    add_header x-frame-options DENY;\n'));
    expect(partly.match(/X-Frame-Options/gi)).toHaveLength(1);
    expect(partly).toContain('nosniff');
  });

  it('adds HSTS only where the server speaks HTTPS', () => {
    const plain = safe('nginx.conf', 'http {\n\tserver {\n\t\tlisten 80;\n\t}\n}\n');
    expect(plain).toBe('http {\n\tserver {\n\t\tadd_header X-Content-Type-Options "nosniff" always;\n\t\tadd_header X-Frame-Options "SAMEORIGIN" always;\n\t\tlisten 80;\n\t}\n}\n');
  });

  it.each([
    ['all headers are there', server(HEADERS)],
    ['the block above sets headers, which new ones would switch off', 'http {\n  add_header X-Test 1;\n  server {\n    listen 80;\n  }\n}\n'],
    ['it is not an HTTP server', 'stream {\n  server {\n    listen 53;\n    proxy_pass dns;\n  }\n}\n'],
    ['it looks like a stream server', 'server {\n    listen 53;\n    proxy_pass dns;\n}\n'],
    ['the word is part of an upstream', 'upstream api {\n  server 10.0.0.1;\n}\n'],
    ['the braces do not match', 'server {\n  listen 80;\n'],
  ])('adds nothing when %s', (_, source) => unchanged('nginx.conf', source));

  it('asks first when headers may come from an included file', () => {
    expect(plan('nginx.conf', server('    include snippets/headers.conf;\n')).map(({ tier }) => tier)).toEqual(['review-required']);
  });

  it('can be turned off like a rule', () => {
    const source = server('    root /srv;\n');
    expect(fixed('nginx.conf', source, { rc: '{"disabledRuleIds":["web/missing-headers"]}' })).toBe(source);
    unchanged('nginx.conf', source.replace('server {', '# qrypsol-ignore web/missing-headers set by the proxy\nserver {'));
  });
});

describe('Dockerfile', () => {
  it('runs as another user, after a review', () => {
    const source = 'FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nCMD ["node", "a.js"]\n';
    expect(safe('Dockerfile', source)).toBe(source);
    expect(fixed('Dockerfile', source)).toBe('FROM node:22-alpine\nWORKDIR /app\nCOPY . .\nUSER node\nCMD ["node", "a.js"]\n');
  });

  it('creates the user when the image has none', () => {
    expect(fixed('Dockerfile', 'FROM python:3.13-alpine\nRUN pip install x')).toBe('FROM python:3.13-alpine\nRUN pip install x\nRUN addgroup -S appuser && adduser -S -G appuser appuser\nUSER appuser\n');
    expect(fixed('Dockerfile', 'FROM golang AS build\nCMD ["x"]\nFROM debian:12\nENTRYPOINT ["/app"]\nCMD ["-v"]\n')).toBe(
      'FROM golang AS build\nCMD ["x"]\nFROM debian:12\nRUN groupadd --system appuser && useradd --system --gid appuser --no-create-home appuser\nUSER appuser\nENTRYPOINT ["/app"]\nCMD ["-v"]\n',
    );
  });

  it('replaces USER root', () => {
    expect(fixed('Dockerfile', 'FROM node:22\nUSER root\nRUN x\nCMD y\n')).toBe('FROM node:22\nUSER root\nRUN x\nUSER node\nCMD y\n');
  });

  it('leaves a Dockerfile with a user alone', () => unchanged('Dockerfile', 'FROM node:22\nUSER node\nCMD x\n'));
});

describe('secrets', () => {
  const stripe = fake('sk_live_', '7mQ2xVb9TkR4wLz8Nc3P');
  const github = fake('ghp_', 'R7kT2mWq9ZxV4bNc8YdP1sLf6HgJ3aUe5QoK');

  it('reads the value from the environment, after a review', () => {
    const source = `const stripeSecret = '${stripe}';\nconst config = { apiToken: "${github}" };\nconnect('${stripe}');\n`;
    expect(safe('a.ts', source)).toBe(source);
    // The same key keeps one name, wherever it is used.
    expect(fixed('a.ts', source)).toBe('const stripeSecret = process.env.STRIPE_SECRET_KEY;\nconst config = { apiToken: process.env.GITHUB_TOKEN };\nconnect(process.env.STRIPE_SECRET_KEY);\n');
  });

  it('names an unknown secret after its variable', () => {
    const source = `const sessionSecret = '${fake('q8Rk2vXp9L', 'mTz4Wc7NbY')}';\n`;
    expect(fixed('a.js', source)).toBe('const sessionSecret = process.env.SESSION_SECRET;\n');
  });

  it('gives different secrets different names', () => {
    const other = fake('sk_live_', '4zKq8WnY2vXt6RbM9sJd');
    expect(fixed('a.js', `const a = '${stripe}';\nconst b = '${other}';\n`)).toBe('const a = process.env.STRIPE_SECRET_KEY;\nconst b = process.env.STRIPE_SECRET_KEY_2;\n');
  });

  it('removes a fallback behind a variable', () => {
    expect(fixed('a.js', `const key = process.env.PAY_KEY || '${stripe}';\n`)).toBe('const key = process.env.PAY_KEY;\n');
    expect(fixed('a.py', `import os\nkey = os.environ.get("PAY_KEY", "${stripe}")\nother = os.getenv('X_KEY', '${github}')\n`)).toBe('import os\nkey = os.environ.get("PAY_KEY")\nother = os.getenv(\'X_KEY\')\n');
  });

  it('works in Python, and imports os where it is missing', () => {
    expect(fixed('a.py', `import os\nTOKEN = "${github}"\nsettings = {"key": '${stripe}'}\n`)).toBe('import os\nTOKEN = os.environ["GITHUB_TOKEN"]\nsettings = {"key": os.environ["STRIPE_SECRET_KEY"]}\n');
    expect(fixed('a.py', `#!/usr/bin/env python\n"""Docs."""\nfrom __future__ import annotations\n\nimport json\nA = "${github}"\nB = "${stripe}"\n`)).toBe(
      '#!/usr/bin/env python\n"""Docs."""\nfrom __future__ import annotations\n\nimport os\nimport json\nA = os.environ["GITHUB_TOKEN"]\nB = os.environ["STRIPE_SECRET_KEY"]\n',
    );
  });

  it.each([
    ['a.ts', 'part of a longer text', `const h = 'Bearer ${github}';\n`],
    ['a.ts', 'a type', `type Key = '${github}';\n`],
    ['a.ts', 'a constant assertion', `const k = '${github}' as const;\n`],
    ['a.ts', 'an enum', `enum Keys { A = '${github}' }\n`],
    ['a.js', 'the name of a property', `const k = { '${github}': 1 };\n`],
    ['a.html', 'a page, where the browser has no environment', `<script>const k = '${github}';</script>\n`],
    ['a.py', 'part of a longer text', `h = "Bearer ${github}"\n`],
    ['a.py', 'an f-string', `h = f"${github}"\n`],
    ['a.py', 'bytes', `h = b"${github}"\n`],
    ['a.py', 'one of several joined strings', `h = ("${github}"\n     "x")\n`],
    ['config.yml', 'in a format without variables', `token: ${github}\n`],
  ])('leaves a secret in %s alone when it is %s', (path, _, source) => unchanged(path, source));

  it('adds only the name to .env.example', () => {
    const files = [{ path: 'a.js', content: `const a = '${stripe}';\nconst b = '${github}';\n` }];
    const at = (example?: string): string | undefined => {
      const all = example === undefined ? files : [...files, { path: '.env.example', content: example }];
      const { patches } = patchesFor(planFiles(all, new Set()), () => true);
      expect(JSON.stringify(patches.map(({ after }) => after))).not.toContain(stripe);
      return patches.find(({ path }) => path === '.env.example')?.after;
    };
    expect(at()).toBe('# Added by qrypsol fix. Real values belong in .env, which must stay out of Git.\nSTRIPE_SECRET_KEY=\nGITHUB_TOKEN=\n');
    expect(at('PORT=1\nexport GITHUB_TOKEN=x')).toMatch(/^PORT=1\nexport GITHUB_TOKEN=x\n# Added.*\nSTRIPE_SECRET_KEY=\n$/);
    expect(at('GITHUB_TOKEN=\nSTRIPE_SECRET_KEY=\n')).toBeUndefined();
    expect(patchesFor(planFiles(files, new Set()), ({ tier }) => tier === 'safe').patches).toEqual([]);
  });
});

describe('lines that are ignored on purpose', () => {
  it.each([
    ['a.ts', `${IMPORT}createHash('md5'); // qrypsol-ignore pqc/md5 cache key\n`],
    ['a.ts', `${IMPORT}// qrypsol-ignore\ncreateHash('md5');\n`],
    // The comment is about another rule. The line still stays as it is.
    ['a.ts', `${IMPORT}createHash('md5').update(eval(x)); // qrypsol-ignore web/eval\n`],
    ['a.py', 'import hashlib\nhashlib.md5(x)  # qrypsol-ignore\n'],
    ['a.py', 'from hashlib import md5  # qrypsol-ignore\nmd5(x)\n'],
    ['nginx.conf', 'http {\n  # qrypsol-ignore\n  ssl_protocols TLSv1;\n}\n'],
    ['Dockerfile', '# qrypsol-ignore iac/container-root needs port 80\nFROM node:22\nCMD x\n'],
  ])('never change: %s', (path, source) => unchanged(path, source));

  it('do not protect their neighbours', () => {
    expect(safe('a.ts', `${IMPORT}createHash('md5'); // qrypsol-ignore\ncreateHash('md5');\n`)).toBe(`${IMPORT}createHash('md5'); // qrypsol-ignore\ncreateHash('sha256' /* qrypsol: was md5 */);\n`);
  });

  it('includes rules that are turned off', () => {
    const source = `${IMPORT}createHash('md5');\ncreateHash('sha1');\n`;
    expect(fixed('a.ts', source, { rc: '{"disabledRuleIds":["pqc/md5"]}' })).toBe(source.replace("'sha1'", "'sha256' /* qrypsol: was sha1 */"));
  });
});

describe('safety gate', () => {
  const broken = (text: string): Fixer => ({ id: 'broken', title: 'Breaks the file', ruleIds: ['pqc/md5'], tiers: ['safe'], note: 'Only for this test, to see the gate work.', find: ({ file }) => [{ fixer: 'broken', ruleId: 'pqc/md5', tier: 'safe', line: 2, title: 'x', edits: [{ start: file.content.indexOf("'md5'"), end: file.content.indexOf("'md5'") + 5, text }], targets: [{ ruleId: 'pqc/md5', line: 2 }] }] });
  const gate = (text: string): ReturnType<typeof patchesFor> => patchesFor(planFiles([{ path: 'a.ts', content: `${IMPORT}createHash('md5');\n` }], new Set(), [broken(text)]), () => true);

  it('drops a patch that would break the syntax, and says why', () => {
    const { patches, problems } = gate("'sha256");
    expect(patches).toEqual([]);
    expect(problems).toEqual([{ path: 'a.ts', reason: expect.stringMatching(/would not parse.*\(2:/) as string }]);
  });

  it('drops a patch that does not solve the problem, or adds a new one', () => {
    expect(gate("'md5' /* same */").problems[0]?.reason).toMatch(/still/);
    expect(gate("eval('1')").problems[0]?.reason).toMatch(/new finding.*web\/eval/);
  });

  it('accepts files that were not perfect before', () => {
    const before = `${IMPORT}const a = 1; const a = 2;\ncreateHash('md5');\n`;
    expect(verifyPatch('a.js', before, before.replace("'md5'", "'sha256'"), [])).toBeNull();
  });

  it('gives JavaScript that parses, for every fixer together', () => {
    const source = `${IMPORT}const key = '${fake('sk_live_', '7mQ2xVb9TkR4wLz8Nc3P')}';\nserve({ minVersion: 'TLSv1', cors: { origin: '*' } }, createHash('md5'), createHash('sha1').update(password));\n`;
    const after = fixed('a.ts', source);
    expect(after).not.toMatch(/'md5'|'sha1'|'\*'|TLSv1'|sk_live/);
    expect(() => parse(after, { sourceType: 'module', plugins: ['typescript'] })).not.toThrow();
  });

  it('gives the same result when it runs again', () => {
    for (const [path, source] of [['a.ts', `${IMPORT}createHash('md5');\n`], ['nginx.conf', 'server {\n  listen 443 ssl;\n  ssl_protocols TLSv1;\n}\n'], ['Dockerfile', 'FROM debian\nCMD x\n'], ['a.py', 'import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n']] as const) {
      const once = fixed(path, source);
      expect(once).not.toBe(source);
      expect(fixed(path, once)).toBe(once);
    }
  });

  it.runIf(spawnSync('python3', ['--version']).status === 0)('gives Python that compiles', () => {
    const source = `"""Docs."""\nimport ssl, hashlib\nfrom hashlib import sha1 as f\nK = "${fake('ghp_', 'R7kT2mWq9ZxV4bNc8YdP1sLf6HgJ3aUe5QoK')}"\ndef g():\n    c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n    return c, f(b""), hashlib.md5(b"")\n`;
    const after = fixed('a.py', source);
    expect(after).not.toMatch(/ghp_|md5|sha1|PROTOCOL_TLSv1/);
    const run = spawnSync('python3', ['-c', 'import sys,os; os.environ["GITHUB_TOKEN"]="x"; scope={}; exec(compile(sys.stdin.read(), "a.py", "exec"), scope); print(scope["g"]()[0].minimum_version.name)'], { input: after, encoding: 'utf8' });
    expect(run.stderr).toBe('');
    expect(run.stdout.trim()).toBe('TLSv1_3');
  });

  it('stays fast on hostile input', () => {
    const inputs: [string, string][] = [
      ['a.py', 'hashlib.md5('.repeat(40_000)],
      ['a.py', `from hashlib import md5\n${'md5(\n'.repeat(40_000)}`],
      ['a.py', `import ssl\n${'c = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n'.repeat(8_000)}`],
      ['nginx.conf', `server ${'{'.repeat(100_000)}`],
      ['nginx.conf', 'server { listen 80; }\n'.repeat(15_000)],
      ['nginx.conf', `server {\n${'ssl_protocols TLSv1 '.repeat(20_000)}`],
      ['Dockerfile', `FROM node\n${'CMD x\n'.repeat(60_000)}`],
      ['a.js', `${IMPORT}${"createHash('md5');\n".repeat(8_000)}`],
    ];
    for (const [path, content] of inputs) {
      const started = performance.now();
      patchesFor(planFiles([{ path, content }], new Set()), () => true);
      expect(performance.now() - started, `${path}: ${content.slice(0, 30)}`).toBeLessThan(8_000);
    }
  }, 60_000);
});

describe('edits and diffs', () => {
  it('applies edits in order, whatever the order they come in', () => {
    expect(applyEdits('abcdef', [{ start: 4, end: 5, text: 'X' }, { start: 0, end: 1, text: '' }, { start: 2, end: 2, text: '-' }])).toBe('b-cdXf');
    expect(() => applyEdits('abc', [{ start: 0, end: 2, text: '' }, { start: 1, end: 3, text: '' }])).toThrow(/overlap/);
  });

  const show = (before: string, edits: Parameters<typeof applyEdits>[1]): string =>
    unifiedDiff(before, edits)
      .map((hunk) => [`@@ -${hunk.oldStart},${hunk.oldCount} +${hunk.newStart},${hunk.newCount} @@`, ...hunk.lines.map(({ kind, text, noNewline }) => `${kind}${text}${noNewline ? '\n\\ No newline at end of file' : ''}`)].join('\n'))
      .join('\n');

  it('writes unified hunks with three lines around a change', () => {
    const before = '1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n';
    expect(show(before, [{ start: before.indexOf('5'), end: before.indexOf('5') + 1, text: 'five' }])).toBe('@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8');
    expect(show(before, [{ start: 0, end: 0, text: 'new\n' }])).toBe('@@ -1,3 +1,4 @@\n+new\n 1\n 2\n 3');
    // Neighbours are shown as one change, as Git does.
    expect(show('1\n2\n3\n', [{ start: 0, end: 1, text: 'a' }, { start: 2, end: 3, text: 'b' }])).toBe('@@ -1,3 +1,3 @@\n-1\n-2\n+a\n+b\n 3');
    // Changes close to each other share a hunk, others do not.
    expect(show(before, [{ start: 0, end: 1, text: 'a' }, { start: 6, end: 7, text: 'b' }]).match(/@@ -/g)).toHaveLength(1);
    expect(show(before, [{ start: 0, end: 1, text: 'a' }, { start: before.indexOf('12'), end: before.indexOf('12') + 2, text: 'b' }]).match(/@@ -/g)).toHaveLength(2);
  });

  it('marks a missing line break at the end', () => {
    expect(show('a\nb', [{ start: 3, end: 3, text: '\nc\n' }])).toBe('@@ -1,2 +1,3 @@\n a\n-b\n\\ No newline at end of file\n+b\n+c');
    expect(show('', [{ start: 0, end: 0, text: 'a\n' }])).toBe('@@ -0,0 +1,1 @@\n+a');
  });
});
