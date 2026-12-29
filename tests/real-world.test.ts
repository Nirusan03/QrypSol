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
