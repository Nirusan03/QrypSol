import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { type HTMLElement, type HTMLTextAreaElement, Window } from 'happy-dom';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { bundle } from '../playground/build.mjs';
import { analyze, FILE_TYPES, guessType } from '../playground/engine.js';
import { createPrivateKey, createPublicKey } from '../playground/keys.js';
import { PRESETS } from '../playground/presets.js';
import { scan } from '../src/engine/index.js';

const read = (file: string): string => readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
const rules = (type: string, code: string): string[] => analyze(type, code).findings.map(({ ruleId, line }) => `${ruleId}:${line}`);

describe('examples', () => {
  const found = Object.fromEntries(PRESETS.map(({ id, type, code }) => [id, analyze(type, code)]));

  it('shows the problem that each name promises', () => {
    expect(PRESETS.map(({ id }) => id)).toEqual(['node', 'python', 'nginx', 'docker']);
    const subjects = (id: string): (string | undefined)[] => found[id]?.findings.map(({ subject }) => subject) ?? [];
    expect(subjects('node')).toEqual(expect.arrayContaining(['RS256', 'MD5']));
    expect(subjects('python')).toEqual(expect.arrayContaining(['RSA-2048', 'MD5']));
    expect(subjects('nginx')).toEqual(expect.arrayContaining(['TLS 1.2']));
    const docker = found['docker']?.findings.map(({ ruleId }) => ruleId) ?? [];
    expect(docker.some((id) => id.startsWith('iac/') && id.includes('root'))).toBe(true);
    expect(docker.some((id) => /secret/.test(id))).toBe(true);
  });

  it('never reports one line twice for the same secret', () => {
    for (const report of Object.values(found)) {
      const secrets = report.findings.filter(({ ruleId }) => /secret|credential/.test(ruleId)).map(({ line }) => line);
      expect(new Set(secrets).size).toBe(secrets.length);
    }
  });

  it('keeps secrets out of everything that can be copied', () => {
    for (const { code, type } of PRESETS) {
      const report = analyze(type, code);
      for (const secret of ['m4nzanita-Lodge-Cobalt-58', 'q7Rk2vXp9LmTz4Wc8NbY']) {
        expect(report.prompt).not.toContain(secret);
        expect(report.cbom).not.toContain(secret);
        expect(JSON.stringify(report.findings)).not.toContain(secret);
      }
    }
  });
});

describe('analyze', () => {
  it('agrees with the command line', async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-playground-'));
    for (const { type, code } of PRESETS) writeFileSync(path.join(dir, FILE_TYPES[type]?.file as string), code);
    const run = await scan(dir);
    rmSync(dir, { recursive: true });
    const strip = (list: { ruleId: string; line: number; file: string }[]): string[] => list.filter(({ ruleId }) => !ruleId.startsWith('iac/')).map(({ ruleId, file, line }) => `${file} ${line} ${ruleId}`).sort();
    expect(strip(PRESETS.flatMap(({ type, code }) => analyze(type, code).findings))).toEqual(strip(run.findings));
  });

  it('reads JSX in the same file type as TypeScript', () => {
    const report = analyze('js', "const a = <div dangerouslySetInnerHTML={{ __html: x }} />;\ncreateHash('md5');");
    expect(report.parseFailed).toBe(false);
    expect(report.findings.map(({ ruleId }) => ruleId)).toContain('web/dangerous-html');
  });

  it('says when code could not be parsed, and still applies the simple rules', () => {
    const report = analyze('js', "const = ;\ncrypto.createHash('md5')");
    expect(report.parseFailed).toBe(true);
    expect(report.findings.map(({ ruleId }) => ruleId)).toEqual(['pqc/md5']);
  });

  it('gives empty and clean input full marks and no prompt', () => {
    expect(analyze('js', '')).toMatchObject({ findings: [], prompt: '', scores: { security: { score: 100 }, quantum: { score: 100 } } });
    expect(JSON.parse(analyze('js', '1').cbom)).toMatchObject({ specVersion: '1.6', components: [] });
  });

  it('checks dependencies and infrastructure', () => {
    expect(rules('package', '{\n"dependencies": {\n"node-rsa": "1.1.1"\n}}')).toEqual(['deps/quantum-vulnerable:3']);
    expect(rules('yaml', 'services:\n  db:\n    image: postgres:17\n    privileged: true\n').some((rule) => rule.endsWith(':4'))).toBe(true);
    expect(rules('terraform', 'resource "aws_db_instance" "a" {\n  publicly_accessible = true\n}\n').some((rule) => rule.endsWith(':2'))).toBe(true);
  });
});

describe('file types', () => {
  it.each([
    ['js', "import { x } from 'y';\nconst a = 1;"],
    ['js', "const jwt = require('jsonwebtoken');"],
    ['python', 'import hashlib\n\ndef f(x):\n    return 1'],
    ['python', 'from Crypto.PublicKey import RSA\nkey = RSA.generate(2048)'],
    ['go', 'package main\n\nimport "crypto/md5"'],
    ['java', 'package com.example;\n\npublic class A {}'],
    ['kotlin', 'import java.security.MessageDigest\n\nfun main() {\n  val a = 1\n}'],
    ['rust', 'use rsa::RsaPrivateKey;\n\nfn main() {}'],
    ['php', '<?php\necho md5($x);'],
    ['ruby', "require 'openssl'\n\ndef sign(x)\n  1\nend"],
    ['nginx', 'server {\n  listen 443 ssl;\n}'],
    ['docker', '# syntax=docker/dockerfile:1\nFROM node:20\nRUN npm ci'],
    ['yaml', 'apiVersion: v1\nkind: Pod'],
    ['yaml', 'services:\n  web:\n    image: nginx'],
    ['terraform', 'resource "aws_s3_bucket" "a" {\n}'],
    ['package', '{\n  "name": "a",\n  "dependencies": {}\n}'],
    ['requirements', 'pycrypto==2.6.1\nrequests>=2.0'],
    ['gomod', 'module example.com/a\n\ngo 1.24'],
    ['cargo', '[package]\nname = "a"\n\n[dependencies]\nmd5 = "0.7"'],
    ['shell', '#!/bin/bash\nset -e'],
    ['env', 'API_KEY=abc\nDEBUG=1'],
  ])('recognises %s', (type, code) => {
    expect(guessType(code)).toBe(type);
    expect(FILE_TYPES[type]).toBeDefined();
  });

  it('admits that it does not know', () => {
    expect(guessType('hello world')).toBeNull();
    expect(guessType('')).toBeNull();
  });

  it('stays fast on hostile input', () => {
    const start = performance.now();
    for (const piece of [' ', '\n', 'a=', 'import ', '{"', 'services:\n', '#', 'a: ', '\t\n', 'FROM ']) guessType(piece.repeat(100_000));
    expect(performance.now() - start).toBeLessThan(500);
  });
});

describe('keys without Node.js', () => {
  const pem = (type: string, options: object): { publicKey: string; privateKey: string } =>
    (generateKeyPairSync as unknown as (type: string, options: object) => { publicKey: string; privateKey: string })(type, { ...options, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });

  it.each([
    ['rsa', { modulusLength: 1024 }, { asymmetricKeyType: 'rsa', asymmetricKeyDetails: { modulusLength: 1024 } }],
    ['rsa', { modulusLength: 2048 }, { asymmetricKeyType: 'rsa', asymmetricKeyDetails: { modulusLength: 2048 } }],
    ['ec', { namedCurve: 'prime256v1' }, { asymmetricKeyType: 'ec', asymmetricKeyDetails: { namedCurve: 'prime256v1' } }],
    ['ec', { namedCurve: 'secp384r1' }, { asymmetricKeyType: 'ec', asymmetricKeyDetails: { namedCurve: 'secp384r1' } }],
    ['ed25519', {}, { asymmetricKeyType: 'ed25519' }],
    ['x25519', {}, { asymmetricKeyType: 'x25519' }],
  ])('reads %s %o', (type, options, expected) => {
    const { publicKey, privateKey } = pem(type, options);
    expect(createPublicKey(publicKey)).toMatchObject(expected);
    expect(createPrivateKey(privateKey)).toMatchObject(expected);
  });

  it('reads the older RSA format', () => {
    const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'pkcs1', format: 'pem' }, privateKeyEncoding: { type: 'pkcs1', format: 'pem' } });
    expect(createPublicKey(publicKey)).toMatchObject({ asymmetricKeyType: 'rsa', asymmetricKeyDetails: { modulusLength: 2048 } });
  });

  it('throws for anything else, like Node.js', () => {
    for (const text of ['', 'hello', '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----', '-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----']) expect(() => createPublicKey(text)).toThrow();
  });
});

describe('page', () => {
  const page = read('docs/playground.html');
  const script = read('docs/playground.js');

  it('cannot open a connection or load anything else', () => {
    const policy = /http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(page)?.[1] ?? '';
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("connect-src 'none'");
    expect(policy).toContain("form-action 'none'");
    expect([...page.matchAll(/<(?:script|img|iframe|link)\b[^>]*?\b(?:src|href)=["']([^"']+)/g)].map((match) => match[1]).filter((source) => !source?.startsWith('data:'))).toEqual(['playground.js']);
    expect(script).not.toMatch(/\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|localStorage|indexedDB/);
  });

  it('is linked from the landing page and back', () => {
    expect(read('docs/index.html')).toContain('href="playground.html"');
    expect(page).toContain('href="index.html"');
  });

  it('has a bundle that matches the source. Run "npm run playground" if this fails', async () => {
    expect(await bundle()).toEqual({ code: script, licenses: read('docs/playground.licenses.txt') });
  });

  it('runs without Node.js', () => {
    const context = vm.createContext({ atob, TextDecoder });
    expect(vm.runInContext('typeof process + typeof require', context)).toBe('undefinedundefined');
    expect(() => vm.runInContext(script, context)).toThrow(/document is not defined/);
  });
});

describe('interface', () => {
  let window: Window;
  let copied = '';
  const $ = (selector: string): HTMLElement => window.document.querySelector(selector) as HTMLElement;
  const all = (selector: string): HTMLElement[] => [...window.document.querySelectorAll(selector)] as HTMLElement[];
  const value = (selector: string): string => ($(selector) as HTMLTextAreaElement).value;
  const type = async (code: string): Promise<void> => {
    ($('#code') as HTMLTextAreaElement).value = code;
    $('#code').dispatchEvent(new window.Event('input'));
    await new Promise((resolve) => setTimeout(resolve, 300));
  };

  beforeAll(() => {
    window = new Window({ url: 'https://example.test/playground.html', settings: { enableJavaScriptEvaluation: true, suppressInsecureJavaScriptEnvironmentWarning: true } });
    window.document.write(read('docs/playground.html').replace(/<script src[^>]*><\/script>/, ''));
    Object.defineProperty(window.navigator, 'clipboard', { value: { writeText: async (text: string) => void (copied = text) } });
    window.eval(read('docs/playground.js'));
  });
  afterEach(() => (copied = ''));

  it('starts with an example, its grades and its marked lines', () => {
    expect(value('#code')).toBe(PRESETS[0]?.code);
    expect(all('.grade [role="img"]').map((ruler) => ruler.getAttribute('aria-label'))).toEqual([expect.stringMatching(/^Security hygiene: grade \S+, \d+ out of 100$/), expect.stringMatching(/^Quantum readiness: grade/)]);
    expect(all('#findings > li').length).toBe(analyze('js', PRESETS[0]?.code ?? '').findings.length);
    expect(all('#mirror .hit').length).toBeGreaterThan(2);
  });

  it('switches examples', () => {
    $('[data-preset="docker"]').click();
    expect(value('#code')).toContain('FROM ');
    expect(value('#type')).toBe('docker');
    expect($('[data-preset="docker"]').getAttribute('aria-pressed')).toBe('true');
    expect($('[data-preset="node"]').getAttribute('aria-pressed')).toBe('false');
  });

  it('checks pasted code, and shows it as text', async () => {
    $('[data-preset="node"]').click();
    await type('import hashlib\n\nhashlib.md5(b"<img src=x onerror=alert(1)>")\n');
    expect(value('#type')).toBe('python');
    expect(all('#findings > li')).toHaveLength(1);
    expect($('#findings').textContent).toContain('MD5');
    expect($('#findings').textContent).toContain('How to fix it');
    expect($('#findings').textContent).toContain('What can happen');
    expect(all('#mirror .hit')).toHaveLength(1);
    expect(all('#mirror img, #findings img')).toHaveLength(0);
    expect(all('[data-preset][aria-pressed="true"]')).toHaveLength(0);
  });

  it('copies the prompt for everything, and for one finding', async () => {
    $('[data-preset="node"]').click();
    $('#copy-prompt').click();
    await Promise.resolve();
    expect(copied).toContain('You are Claude Code');
    expect(copied).toContain('RS256');
    copied = '';
    $('#findings .copy-one').click();
    await Promise.resolve();
    expect(copied).toMatch(/^Fix this \w+ security finding in `auth\.ts` at line \d+/);
  });

  it('shows and copies the CBOM', async () => {
    $('[data-preset="python"]').click();
    expect($('#algorithms').textContent).toContain('RSA-2048');
    expect(JSON.parse($('#cbom').textContent ?? '')).toMatchObject({ bomFormat: 'CycloneDX' });
    $('#copy-cbom').click();
    await Promise.resolve();
    expect(JSON.parse(copied)).toMatchObject({ specVersion: '1.6' });
  });

  it('says so when nothing is wrong, and when there is nothing to check', async () => {
    await type('const a = 1;\n');
    expect($('#summary').textContent).toContain('No problems found');
    expect($('#copy-prompt').hasAttribute('disabled')).toBe(true);
    $('#clear').click();
    expect($('#summary').textContent).toContain('Paste code');
  });

  it('refuses text that is too long for the page', async () => {
    await type('a\n'.repeat(150_000));
    expect($('#summary').textContent).toContain('command line');
    expect(all('#mirror .hit')).toHaveLength(0);
  });
});
