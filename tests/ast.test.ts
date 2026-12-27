import { describe, expect, it } from 'vitest';
import { analyzeSource, extractScripts } from '../src/engine/ast.js';
import { hits, scanText } from './helpers.js';

const names = (code: string, file = 'a.ts'): string[] => scanText(file, code).assets.map((asset) => asset.name);

describe('import tracking', () => {
  it.each([
    ['default import', "import c from 'crypto'; c.createHash('md5');"],
    ['node: prefix', "import * as c from 'node:crypto'; c.createHash('md5');"],
    ['renamed import', "import { createHash as h } from 'crypto'; h('md5');"],
    ['require', "const c = require('crypto'); c.createHash('md5');"],
    ['destructured require', "const { createHash: h } = require('crypto'); h('md5');"],
    ['direct require', "require('crypto').createHash('md5');"],
    ['dynamic import', "const { createHash } = await import('node:crypto'); createHash('md5');"],
    ['variable alias', "import c from 'crypto'; const make = c.createHash; const again = make; again('md5');"],
    ['computed member', "import c from 'crypto'; c['createHash']('md5');"],
    ['optional call', "import c from 'crypto'; c?.createHash?.('md5');"],
    ['import equals', "import c = require('crypto'); c.createHash('md5');"],
    ['crypto-js', "import CryptoJS from 'crypto-js'; CryptoJS.MD5('x');"],
    ['crypto-js submodule', "import md5 from 'crypto-js/md5'; md5('x');"],
    ['md5 package', "import hash from 'md5'; hash('x');"],
  ])('%s', (_, code) => {
    expect(hits('a.ts', code)).toEqual(['pqc/md5@1']);
  });

  it('ignores functions with the same name from other places', () => {
    expect(hits('a.ts', "import { createHash } from './my-hash'; createHash('md5');")).toEqual([]);
    expect(hits('a.ts', "function createHash(x: string) { return x; } createHash('md5');")).toEqual([]);
    expect(hits('a.ts', "// crypto.createHash('md5')\nconst doc = \"crypto.createHash('md5')\";")).toEqual([]);
  });
});

describe('value tracking', () => {
  it.each([
    ['constant', "const A = 'md5'; c.createHash(A);"],
    ['template literal', 'c.createHash(`md5`);'],
    ['object member', "const CFG = { hash: { name: 'md5' } } as const; c.createHash(CFG.hash.name);"],
    ['frozen object', "const CFG = Object.freeze({ h: 'md5' }); c.createHash(CFG.h);"],
    ['destructured constant', "const { h } = { h: 'md5' }; c.createHash(h);"],
    ['enum', "enum H { Old = 'md5' } c.createHash(H.Old);"],
    ['conditional', "c.createHash(legacy ? 'md5' : 'sha256');"],
    ['environment fallback', "c.createHash(process.env.HASH ?? 'md5');"],
    ['parameter default', "function f(alg = 'md5') { return c.createHash(alg); }"],
  ])('%s', (_, code) => {
    expect(hits('a.ts', `import c from 'crypto'; ${code}`)).toEqual(['pqc/md5@1']);
  });
});

describe('key generation', () => {
  it('reads a multi-line call and reports the line of the method', () => {
    const code = "import crypto from 'node:crypto';\nconst keys = crypto\n  .generateKeyPairSync(\n    'rsa',\n    {\n      modulusLength: 4096,\n    },\n  );";
    expect(hits('a.ts', code)).toEqual(['pqc/rsa-keygen@3']);
    expect(names(code)).toEqual(['RSA-4096']);
  });

  it('follows promisify', () => {
    expect(names("import { promisify } from 'util'; import { generateKeyPair } from 'crypto'; const g = promisify(generateKeyPair); g('ec', { namedCurve: 'P-256' });")).toEqual(['EC key P-256']);
  });

  it('treats RSA below 2048 bits as critical', () => {
    const { findings } = scanText('a.js', "require('crypto').generateKeyPairSync('rsa', { modulusLength: 1024 })");
    expect(findings[0]).toMatchObject({ severity: 'CRITICAL', subject: 'RSA-1024' });
  });

  it.each([
    ['ed25519', 'pqc/eddsa'],
    ['x25519', 'pqc/ecdh'],
    ['dsa', 'pqc/dsa'],
    ['dh', 'pqc/dh'],
    ['ec', 'pqc/ec-keygen'],
  ])('%s maps to %s', (type, rule) => {
    expect(hits('a.js', `require('crypto').generateKeyPairSync('${type}')`)).toEqual([`${rule}@1`]);
  });

  it('records post-quantum keys without a finding', () => {
    const report = scanText('a.js', "const c = require('crypto'); c.generateKeyPairSync('ml-kem-768'); c.generateKeyPairSync('ml-dsa-65');");
    expect(report.findings).toEqual([]);
    expect(report.assets.map((asset) => asset.name)).toEqual(['ML-KEM-768', 'ML-DSA-65']);
  });
});

describe('WebCrypto', () => {
  it('reads algorithm objects and strings', () => {
    const code = [
      "await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, hash: 'SHA-1' }, true, ['encrypt']);",
      "await window.crypto.subtle.digest('SHA-1', data);",
      "const { subtle } = globalThis.crypto; await subtle.deriveBits({ name: 'ECDH', public: k }, p, 256);",
      "import { webcrypto } from 'node:crypto'; await webcrypto.subtle.sign('Ed25519', k, d);",
      "await crypto.subtle.importKey('jwk', k, { name: 'ECDSA', namedCurve: 'P-384' }, false, ['verify']);",
    ].join('\n');
    expect(hits('a.ts', code)).toEqual(['pqc/rsa-keygen@1', 'pqc/sha1@1', 'pqc/sha1@2', 'pqc/ecdh@3', 'pqc/eddsa@4', 'pqc/classical-signature@5']);
  });
});

describe('JWT', () => {
  it('finds algorithms in options, headers and shared settings', () => {
    const code = [
      "import jwt from 'jsonwebtoken'; import { SignJWT, importPKCS8 } from 'jose';",
      "jwt.sign(p, k, { algorithm: 'RS256' });",
      "jwt.verify(t, k, { algorithms: ['ES256', 'PS512'] });",
      "new SignJWT(p).setProtectedHeader({ alg: 'ES384' });",
      "importPKCS8(pem, 'RS512');",
      "export const JWT_ALGORITHM = 'ES512';",
    ].join('\n');
    expect(hits('a.ts', code)).toEqual([2, 3, 4, 5, 6].map((line) => `pqc/jwt-classical@${line}`));
  });

  it('merges several algorithms on one line into one finding', () => {
    expect(scanText('a.ts', "verify(t, k, { algorithms: ['ES256', 'PS512'] });").findings[0]?.subject).toBe('ES256, PS512');
  });

  it('accepts HS256 and ML-DSA-65', () => {
    expect(hits('a.ts', "sign(p, k, { algorithm: 'HS256' }); sign(p, k, { alg: 'ML-DSA-65' });")).toEqual([]);
  });
});

describe('TLS options and ciphers', () => {
  it('distinguishes a minimum version from a cap', () => {
    const severity = (code: string): string | undefined => scanText('a.ts', code).findings[0]?.severity;
    expect(severity("const o = { minVersion: 'TLSv1.2' };")).toBe('LOW');
    expect(severity("const o = { maxVersion: 'TLSv1.2' };")).toBe('MEDIUM');
    expect(severity("const o = { secureProtocol: 'TLSv1_method' };")).toBe('HIGH');
    expect(severity("tls.DEFAULT_MIN_VERSION = 'TLSv1.1';")).toBe('HIGH');
    expect(severity("const o = { minVersion: 'TLSv1.3' };")).toBeUndefined();
  });

  it('separates broken ciphers from modern ones', () => {
    expect(hits('a.js', "const c = require('crypto'); c.createCipheriv('des-ede3-cbc', k, i);\nc.createCipheriv('aes-256-gcm', k, i);")).toEqual(['pqc/weak-cipher@1']);
  });

  it('rates HMAC-SHA1 lower than plain SHA-1', () => {
    const { findings } = scanText('a.js', "const c = require('crypto');\nc.createHmac('sha1', k);\nc.createHash('sha1');");
    expect(findings.map((finding) => finding.severity).sort()).toEqual(['LOW', 'MEDIUM']);
  });
});

describe('parsing', () => {
  it.each([
    ['a.tsx', "const f = <T,>(x: T) => <b>{x as any}</b>; require('crypto').createHash('md5')"],
    ['a.mts', "@dec class A { accessor x = 1 } require('crypto').createHash('md5')"],
    ['a.js', "// @flow\ntype A = {| x: number |};\nrequire('crypto').createHash('md5')"],
    ['a.cjs', "#!/usr/bin/env node\nreturn require('crypto').createHash('md5')"],
  ])('handles %s', (file, code) => {
    expect(hits(file, code)).toEqual([`pqc/md5@${code.split('\n').length}`]);
  });

  it('falls back to line rules when a file cannot be parsed', () => {
    const report = scanText('broken.js', "const = ) {{{ `\ncrypto.createHash('md5');\ncrypto.generateKeyPairSync('rsa', {\n  modulusLength: 1024 });");
    expect(report.parseFailed).toBe(true);
    expect(report.findings.map((finding) => finding.ruleId).sort()).toEqual(['pqc/md5', 'pqc/rsa-keygen']);
  });

  it('reads script blocks in Vue and HTML files at the right line', () => {
    const vue = '<template>\n  <p>eval(x)</p>\n</template>\n<script setup lang="ts">\nimport { createHash } from \'crypto\';\ncreateHash(\'md5\');\n</script>\n';
    expect(hits('A.vue', vue)).toEqual(['pqc/md5@6']);
    expect(extractScripts(vue)).toHaveLength(vue.length);
  });

  it('survives cyclic references', () => {
    expect(analyzeSource('const a = b; const b = a; a(); const o = { ...o }; f(o.x);', 'a.js').parsed).toBe(true);
  });

  it('reports a file with invalid scopes as not parsed instead of stopping', () => {
    expect(analyzeSource('const a = 1; const a = 2; let b; let b;', 'a.js').parsed).toBe(false);
  });
});
