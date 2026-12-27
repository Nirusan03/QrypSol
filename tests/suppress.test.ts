import { describe, expect, it } from 'vitest';
import { scanFile } from '../src/engine/file.js';
import { insertSuppression } from '../src/engine/suppress-edit.js';
import { fake } from './helpers.js';

const KEY = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');

/** Applies the edit for the first finding of a rule. Checks that it hides that finding and nothing else. */
function suppress(path: string, content: string, ruleId: string): string | null {
  const before = scanFile({ path, content }).findings;
  const finding = before.find((candidate) => candidate.ruleId === ruleId);
  if (!finding) throw new Error(`No ${ruleId} in ${path}: ${before.map((candidate) => candidate.ruleId).join()}`);
  const text = insertSuppression({ path, content }, finding.line, ruleId);
  if (text === null) return null;
  const lines = content.split('\n');
  lines.splice(finding.line - 1, 0, text);
  const after = scanFile({ path, content: lines.join('\n') });
  expect(after.parseFailed).toBe(false);
  expect(after.suppressed).toBe(1);
  expect(after.findings).toHaveLength(before.length - 1);
  return text;
}

describe('insertSuppression', () => {
  it.each([
    ['a.ts', "import { createHash } from 'node:crypto';\nfunction f() {\n\treturn createHash('md5');\n}\n", 'pqc/md5', '\t// qrypsol-ignore pqc/md5'],
    ['a.py', 'import hashlib\ndef f():\n    return hashlib.md5(b"x")\n', 'pqc/md5', '    # qrypsol-ignore pqc/md5'],
    ['main.go', 'package main\n\nimport "crypto/md5"\n\nfunc f() {\n\tmd5.New()\n}\n', 'pqc/md5', '\t// qrypsol-ignore pqc/md5'],
    ['Dockerfile', `FROM node:24\nENV STRIPE=${KEY}\n`, 'secret/stripe-live-key', '# qrypsol-ignore secret/stripe-live-key'],
    ['app.yml', `stripe:\n  key: ${KEY}\n`, 'secret/stripe-live-key', '  # qrypsol-ignore secret/stripe-live-key'],
    ['page.html', `<p>hi</p>\n<p>${KEY}</p>\n`, 'secret/stripe-live-key', '<!-- qrypsol-ignore secret/stripe-live-key -->'],
    ['page.html', '<script>\n  eval(x);\n</script>\n', 'web/eval', '  // qrypsol-ignore web/eval'],
    ['App.vue', '<template><b/></template>\n<script>\neval(x);\n</script>\n', 'web/eval', '// qrypsol-ignore web/eval'],
    ['requirements.txt', 'pycrypto==2.6.1\n', 'deps/unmaintained', '# qrypsol-ignore deps/unmaintained'],
    ['go.mod', 'module x\n\nrequire github.com/dgrijalva/jwt-go v3.2.0+incompatible\n', 'deps/unmaintained', '// qrypsol-ignore deps/unmaintained'],
    ['Cargo.toml', '[dependencies]\nopenssl = "=0.10.55"\n', 'deps/vulnerable-version', '# qrypsol-ignore deps/vulnerable-version'],
    ['notes.md', `# Notes\n\nKey: ${KEY}\n`, 'secret/stripe-live-key', '<!-- qrypsol-ignore secret/stripe-live-key -->'],
    ['dump.sql', `SELECT 1;\nINSERT INTO k VALUES ('${KEY}');\n`, 'secret/stripe-live-key', '-- qrypsol-ignore secret/stripe-live-key'],
  ])('uses the comment style of %s', (path, content, ruleId, comment) => {
    expect(suppress(path, content, ruleId)).toBe(comment);
  });

  it('uses an expression between JSX children, where a line comment would be shown on the page', () => {
    const child = 'export const A = ({ h }) => (\n  <div>\n    <p dangerouslySetInnerHTML={{ __html: h }} />\n  </div>\n);\n';
    expect(suppress('A.tsx', child, 'web/dangerous-html')).toBe('    {/* qrypsol-ignore web/dangerous-html */}');
    const attribute = 'export const A = ({ h }) => (\n  <p\n    dangerouslySetInnerHTML={{ __html: h }}\n  />\n);\n';
    expect(suppress('A.tsx', attribute, 'web/dangerous-html')).toBe('    // qrypsol-ignore web/dangerous-html');
  });

  it.each([
    ['package.json', '{\n  "dependencies": {\n    "node-rsa": "1.1.1"\n  }\n}\n', 'deps/quantum-vulnerable'],
    ['a.ts', `const config = \`\nkey: ${KEY}\n\`;\n`, 'secret/stripe-live-key'],
    ['a.py', `config = """\nkey: ${KEY}\n"""\n`, 'secret/stripe-live-key'],
    ['main.go', `package main\n\nvar c = \`\nkey: ${KEY}\n\`\n`, 'secret/stripe-live-key'],
    ['app.yml', `data:\n  app.conf: |\n    [pay]\n    key=${KEY}\n`, 'secret/stripe-live-key'],
    ['run.sh', `#!/bin/sh\ncurl \\\n  -u ${KEY}: https://api.stripe.com\n`, 'secret/stripe-live-key'],
    ['page.html', `<a\n  data-key="${KEY}">x</a>\n`, 'secret/stripe-live-key'],
    ['login.php', `<h1>Hi</h1>\n<?php $k = '${KEY}'; ?>\n`, 'secret/stripe-live-key'],
    ['key.txt', `${KEY}\n`, 'secret/stripe-live-key'],
  ])('offers nothing where a comment would become part of the value (%s)', (path, content, ruleId) => {
    expect(suppress(path, content, ruleId)).toBeNull();
  });

  it('works on code that does not parse', () => {
    const content = `const a = ;\nconst key = '${KEY}';\n`;
    expect(insertSuppression({ path: 'a.ts', content }, 2, 'secret/stripe-live-key')).toBe('// qrypsol-ignore secret/stripe-live-key');
  });
});
