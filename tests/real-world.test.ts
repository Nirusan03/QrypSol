// False alarms from scans of popular open source projects. docs/BENCHMARKS.md has the numbers.
// Each case has a similar one next to it that has to be reported.
import { describe, expect, it } from 'vitest';
import { fake, hits, scanText } from './helpers.js';

const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
/** A signed token. The signature is made up. */
const jwt = (payload: object): string => [encode({ alg: 'HS256', typ: 'JWT' }), encode(payload), fake('3aR3vocmgRpG05', 'rfI5k1Ybe1n8SQ7wYc2Zk0uNxXy4M')].join('.');

describe('web patterns', () => {
  it('knows a Python method called eval from a call (Django)', () => {
    expect(hits('smartif.py', 'class Operator:\n    def eval(self, context):\n        return self.first.eval(context)\n')).toEqual([]);
    expect(hits('smartif.py', 'def run(code):\n    return eval(code)\n')).toEqual(['web/eval@2']);
  });

  it('knows a test of the CORS header from code that sets it (NestJS)', () => {
    expect(hits('cors.spec.ts', "request(server).get('/').expect('access-control-allow-origin', '*');\n")).toEqual([]);
    expect(hits('cors.spec.ts', "expect(res.setHeader).toHaveBeenCalledWith('Access-Control-Allow-Origin', '*');\n")).toEqual([]);
    expect(hits('server.ts', "res.setHeader('Access-Control-Allow-Origin', '*');\n")).toEqual(['web/cors-wildcard@1']);
    expect(hits('server.ts', "res.header('Access-Control-Allow-Origin', '*');\n")).toEqual(['web/cors-wildcard@1']);
  });

  it('knows a response that was pasted from curl from a setting (GitHub CLI)', () => {
    expect(hits('prompts.yml', 'input: |\n  < HTTP/2.0 200 OK\n  < Access-Control-Allow-Origin: *\n')).toEqual([]);
    expect(hits('prompts.yml', 'input: "200 OK\\r\\n< Access-Control-Allow-Origin: *\\r\\n"\n')).toEqual([]);
    expect(hits('headers.yml', 'headers:\n  Access-Control-Allow-Origin: "*"\n')).toEqual(['web/cors-wildcard@2']);
  });
});

describe('secrets', () => {
  it('ignores tokens that have expired, because nobody can use them (jsonwebtoken, golang-jwt)', () => {
    expect(hits('a.js', `const token = '${jwt({ foo: 'bar', exp: 1437018592 })}';\n`)).toEqual([]);
    expect(hits('a.js', `const token = '${jwt({ foo: 'bar', exp: 4102444800 })}';\n`)).toEqual(['secret/generic@1']);
    expect(hits('a.js', `const token = '${jwt({ foo: 'bar' })}';\n`)).toEqual(['secret/generic@1']);
    expect(hits('a.js', `const token = '${jwt({ foo: 'bar', exp: '123' })}';\n`)).toEqual(['secret/generic@1']);
  });

  it('ignores values that somebody typed along the alphabet (Django, GitHub CLI)', () => {
    expect(hits('a.py', 'CSRF_TOKEN = "1bcdefghij2bcdefghij3bcdefghij4bcdefghij"\n')).toEqual([]);
    expect(hits('a.go', 'package a\nvar token = "github_pat_abc_123456"\n')).toEqual([]);
    expect(hits('a.go', 'package a\nvar token = "github_pat_abc123"\n')).toEqual([]);
    expect(hits('a.py', `CSRF_TOKEN = "${fake('q7Rk2vXp9L', 'mTz4Wc8NbY')}"\n`)).toEqual(['secret/generic@1']);
  });

  it('ignores names of constants (Django)', () => {
    expect(hits('a.py', 'data = {"password1": "FORBIDDEN_VALUE2"}\n')).toEqual([]);
    expect(hits('a.py', `data = {"password1": "${fake('K7QZ_M4XW', '9RT2_PLV8')}"}\n`)).toEqual(['secret/generic@1']);
  });

  it('looks into Base64 for a user name and password that stand for themselves (OkHttp)', () => {
    const encoded = (text: string): string => Buffer.from(text).toString('base64');
    expect(hits('a.kt', `const val BASE_64_CREDENTIALS = "${encoded('username:password')}"\n`)).toEqual([]);
    expect(hits('a.kt', `const val BASE_64_CREDENTIALS = "${encoded('admin:Tr0ub4dor&3x')}"\n`)).toEqual(['secret/generic@1']);
  });

  it('copes with every length of a value, because Base64 has only some', () => {
    const text = fake('q7Rk2vXp9L', 'mTz4Wc8NbYd3Hs');
    for (let length = 16; length <= text.length; length++) expect(hits('a.js', `const token = '${text.slice(0, length)}';\n`)).toEqual(['secret/generic@1']);
  });

  it('still masks what it does not report', () => {
    const token = jwt({ exp: 1437018592 });
    const report = scanText('a.js', `const token = '${token}'; eval(x);\n`);
    expect(JSON.stringify(report.findings)).toContain('web/eval');
    expect(JSON.stringify(report)).not.toContain(token);
  });
});

describe('cryptography', () => {
  it('accepts X25519 as one half of a hybrid with ML-KEM (Paramiko)', () => {
    const hybrid = 'class KexHybrid:\n    def start(self):\n        self.x = X25519PrivateKey.generate()\n        self.m = mlkem.MLKEM768PrivateKey.generate()\n';
    expect(hits('kex.py', hybrid)).toEqual([]);
    expect(scanText('kex.py', hybrid).assets.map(({ algorithm }) => algorithm).sort()).toEqual(['HYBRID-KEM', 'ML-KEM']);
    // Another class in the same file is not protected by it.
    expect(hits('kex.py', `${hybrid}\nclass KexClassic:\n    def start(self):\n        self.x = X25519PrivateKey.generate()\n`)).toEqual(['pqc/ecdh@8']);
  });

  it('knows the size of a hash from its use (Paramiko, Django)', () => {
    expect(hits('a.py', 'from hashlib import sha1\nsalt = os.urandom(sha1().digest_size)\n')).toEqual([]);
    expect(hits('a.py', 'import hashlib\nkey = "x" * hashlib.sha1().block_size\n')).toEqual([]);
    expect(hits('a.py', 'from hashlib import sha1\nsha1(data).digest()\nh = sha1()\n')).toEqual(['pqc/sha1@2', 'pqc/sha1@3']);
  });

  it('accepts SHA-1 in the WebSocket handshake, which the standard asks for (Caddy)', () => {
    const go = 'package a\nimport "crypto/sha1"\nfunc accept(key string) {\n';
    expect(hits('ws.go', `${go}\th := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))\n}\n`)).toEqual([]);
    expect(hits('ws.go', `${go}\th := sha1.Sum([]byte(key + "salt"))\n}\n`)).toEqual(['pqc/sha1@4']);
    expect(hits('ws.js', "import { createHash } from 'node:crypto';\ncreateHash('sha1')\n  .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')\n  .digest('base64');\n")).toEqual([]);
  });
});
