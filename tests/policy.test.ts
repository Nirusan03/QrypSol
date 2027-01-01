import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { BUILT_IN_PACKS, loadPacks } from '../src/commands/rules.js';
import { runScan } from '../src/commands/scan.js';
import { createBaseline, parseBaseline, applyBaseline } from '../src/engine/baseline.js';
import { parseConfig } from '../src/engine/config.js';
import { scan, scanFile } from '../src/engine/index.js';
import { compilePattern, MAX_REPEAT } from '../src/engine/policy/pattern.js';
import { Policy } from '../src/engine/policy/policy.js';
import { parseRules } from '../src/engine/policy/rules.js';
import { Project } from '../src/engine/project.js';
import { assess } from '../src/compliance/posture.js';
import { FRAMEWORK_IDS } from '../src/compliance/frameworks.js';
import { buildHtml } from '../src/reporters/html.js';
import { buildPlan } from '../src/reporters/markdown.js';
import { coverageNotes } from '../src/reporters/notes.js';
import { buildSarif } from '../src/reporters/sarif.js';
import { scanWorkspace } from '../src/workspace/scan.js';
import { fake, TestRepo } from './helpers.js';
import { scanDiff } from '../src/diff/diff.js';
import { validateSarif } from './sarif-schema.js';

const rule = (changes: Record<string, string> = {}): string => {
  const settings: Record<string, string> = {
    id: 'no-foo',
    title: 'Foo is not allowed',
    severity: 'high',
    category: 'security',
    pattern: "'\\bfoo\\('",
    fileGlobs: "['*.ts']",
    message: 'Foo is old.',
    remediation: 'Use bar.',
    ...changes,
  };
  return `  - ${Object.entries(settings).filter(([, value]) => value !== '').map(([key, value]) => `${key}: ${value}`).join('\n    ')}\n`;
};
const file = (...rules: string[]): string => `rules:\n${rules.join('')}`;
const problem = (text: string): string => {
  try {
    parseRules(text, 'my.yml');
  } catch (error) {
    return (error as Error).message;
  }
  return '';
};

describe('patterns', () => {
  it.each([
    ['(a+)+$', /repeat contains another repeat/],
    ['([a-zA-Z]+)*x', /repeat contains another repeat/],
    ['(\\w+\\s?)+$', /repeat contains another repeat/],
    ['(x+x+)+y', /repeat contains another repeat/],
    ['(a|a)*b', /same character/],
    ['(a|ab)+c', /same character/],
    ['(\\w|\\d)+x', /same character/],
    ['(.*)*x', /can be empty/],
    ['(a?){20}a', /can be empty/],
    ['a?'.repeat(25) + 'a'.repeat(25), /compete/],
    ['.*.*.*x', /compete/],
    ['.*a.*b.*c', /compete/],
    ['(?=(a+)+$)a', /repeat contains another repeat/],
    ['(["\'])x\\1', /refers back/],
    ['(?<q>x)\\k<q>', /refers back/],
    ['x*', /empty text/],
    ['a|', /empty text/],
    ['a{5000}', /repeats too often/],
    ['(?i)secret', /ignoreCase/],
    ['\\Asecret', /no meaning/],
    ['(x', /not closed/],
    ['x)', /closing bracket/],
    ['[a-', /not closed/],
    ['[z-a]', /wrong order/],
    ['[]', /match nothing/],
    ['+x', /nothing to repeat/],
    ['', /is empty/],
    ['x'.repeat(501), /longer than/],
  ])('refuses %s', (pattern, message) => expect(() => compilePattern(pattern)).toThrow(message));

  it.each([
    ['\\bmd5\\(', 'x = md5(y)'],
    ['["\'`]SELECT\\b[^"\'`]*\\$\\{', '`SELECT * FROM t WHERE id = ${id}`'],
    ['SELECT .* FROM .* WHERE', 'SELECT a FROM b WHERE c'],
    ['(?:\\w|-)+@\\w+\\.com', 'jane-doe@example.com'],
    ['https?://[^/\\s]+/admin', 'see https://example.com/admin'],
    ['(?:(?!end).)*end', 'the end'],
    ['[\\w.-]{1,30}\\.internal', 'db.internal'],
    ['(?:ab|cd){2,}', 'abcdab'],
    ['\\x41\\u0042\\t', 'AB\t'],
    ['[^\\]a-c]z', 'xz'],
    ['a{2}b{1,}?', 'aab'],
    ['x{y}', 'x{y}'],
  ])('accepts %s', (pattern, text) => expect(compilePattern(pattern).test(text)).toBe(true));

  it('gives every open repeat a limit', () => {
    expect(compilePattern('a.*b').source).toBe(`a.{0,${MAX_REPEAT}}b`);
    expect(compilePattern('[+*]\\*x+y{3,}').source).toBe(`[+*]\\*x{1,${MAX_REPEAT + 1}}y{3,${MAX_REPEAT + 3}}`);
  });

  it('ignores the case only on request, also in its safety check', () => {
    expect(compilePattern('secret').test('SECRET')).toBe(false);
    expect(compilePattern('secret', true).test('SECRET')).toBe(true);
    expect(() => compilePattern('(a|A)+x')).not.toThrow();
    expect(() => compilePattern('(a|A)+x', true)).toThrow(/same character/);
  });

  it('is quick for every pattern it accepts, on text that is made to be slow', () => {
    // A fixed seed, so a failure can be repeated.
    let seed = 7;
    const random = (max: number): number => (seed = (seed * 48271) % 2147483647) % max;
    const pick = <T>(items: readonly T[]): T => items[random(items.length)] as T;
    const atom = (depth: number): string => (depth > 0 && random(3) === 0 ? `(?:${sequence(depth - 1)}${random(2) ? `|${sequence(depth - 1)}` : ''})` : pick(['a', 'b', '.', '\\w', '[ab]', '[^b]', '\\s', '(?=a)', '\\b']));
    const sequence = (depth: number): string => Array.from({ length: 1 + random(4) }, () => atom(depth) + pick(['', '', '*', '+', '?', '{2,}', '{0,9}'])).join('');
    const texts = ['a'.repeat(200), 'ab'.repeat(100), 'b'.repeat(199), `${'a '.repeat(99)}!`];
    let accepted = 0;
    let slowest = 0;
    for (let i = 0; i < 20_000 && accepted < 800; i++) {
      let pattern: RegExp;
      try {
        pattern = compilePattern(`${sequence(2)}z`);
      } catch {
        continue;
      }
      accepted++;
      for (const text of texts) {
        const started = performance.now();
        pattern.lastIndex = 0;
        pattern.test(text);
        slowest = Math.max(slowest, performance.now() - started);
      }
    }
    expect(accepted).toBe(800);
    // An unsafe pattern takes minutes here, or years.
    expect(slowest).toBeLessThan(1500);
  });
});

describe('rules files', () => {
  it('reads every setting', () => {
    const pack = parseRules(
      `name: Ours\ndescription: x\nversion: 1\n${file(rule({ remediation: '[Use bar., Then test it.]', replacement: 'bar', cwe: 'CWE-79', ignoreCase: 'true', includeComments: 'true', secret: 'true', fileGlobs: "['src/**/*.{js,ts}', '!*.test.ts']" }))}`,
      'my.yml',
    );
    expect(pack).toMatchObject({ name: 'Ours', source: 'my.yml', rules: [{ id: 'no-foo', severity: 'HIGH', category: 'security', message: 'Foo is old.', remediation: ['Use bar.', 'Then test it.'], replacement: 'bar', cwe: 'CWE-79', includeComments: true, secret: true, fileGlobs: ['src/**/*.js', 'src/**/*.ts', '!*.test.ts'] }] });
    expect(pack.rules[0]?.pattern.flags).toBe('gi');
  });

  it('reads JSON as well', () => {
    const json = JSON.stringify({ rules: [{ id: 'no-foo', title: 'x', severity: 'LOW', category: 'quantum', pattern: '\\bfoo\\(', fileGlobs: ['**'], message: 'm', remediation: ['r'] }] }, null, 2);
    expect(parseRules(json, 'my.json').rules[0]?.pattern.source).toBe('\\bfoo\\(');
  });

  it.each([
    ['', /my\.yml:1: the file has to start with "rules:"/],
    ['- a\n- b\n', /has to start with "rules:"/],
    ['rules: []\n', /at least one rule/],
    ['name: x\n', /"rules" is missing/],
    ['rules:\n  - just text\n', /my\.yml:2: each rule has to be a group/],
    [file(rule({ severty: 'low' })), /my\.yml:10: there is no setting "severty"/],
    [`extra: 1\n${file(rule())}`, /my\.yml:1: there is no setting "extra"/],
    [`version: 2\n${file(rule())}`, /"version" is the version of this file format/],
    [file(rule({ id: '' })), /"id" is missing/],
    [file(rule({ pattern: '' })), /"pattern" is missing/],
    [file(rule({ remediation: '' })), /"remediation" is missing/],
    [file(rule({ id: 'No Foo' })), /the id "No Foo" may only have small letters/],
    [file(rule({ id: 'secret/x' })), /may only have small letters/],
    [file(rule({ severity: 'urgent' })), /critical, high, medium or low, not "urgent"/],
    [file(rule({ category: 'style' })), /security or quantum, not "style"/],
    [file(rule({ pattern: "'(a+)+$'" })), /my\.yml:6: the pattern is not safe to run: a repeat contains another repeat/],
    [file(rule({ pattern: '"\\bfoo"' })), /my\.yml:6: the pattern is in double quotes/],
    [file(rule({ pattern: '[a, b]' })), /"pattern" has to be a text/],
    [file(rule({ fileGlobs: '[]' })), /"fileGlobs" has to be a text or a list/],
    [file(rule({ fileGlobs: "['!*.ts']" })), /only excludes files/],
    [file(rule({ fileGlobs: `['${'{a,b}'.repeat(8)}']` })), /more than 200 patterns/],
    [file(rule({ ignoreCase: 'maybe' })), /"ignoreCase" has to be true or false/],
    [file(rule({ cwe: '79' })), /has to look like CWE-79/],
    [file(rule({ message: 'x'.repeat(1001) })), /longer than 1000/],
    [file(rule(), rule()), /the id "no-foo" is already used in line 2/],
    [`${file(rule())}broken line\n`, /does not belong to the rules above it/],
    [`rules:\n${rule().replace('    title:', '    id: again\n    title:')}`, /"id" is set twice/],
    [`# ${'x'.repeat(300_000)}`, /larger than 256 KB/],
  ])('refuses a file that is not valid (%#)', (text, message) => expect(problem(text)).toMatch(message));

  it('lists every problem at once, and never prints control characters', () => {
    const text = problem(file(rule({ severity: 'urgent', category: 'style' }), rule({ id: 'other', 'bad\u001b[31m': 'x' })));
    expect(text.split('\n')).toHaveLength(4);
    expect(text).not.toContain('\u001b');
  });

  it('refuses two files with the same rule', () => {
    const [a, b] = [parseRules(file(rule()), 'a.yml'), parseRules(file(rule()), 'b.yml')];
    expect(() => new Policy([a, b])).toThrow(/"no-foo" is in a\.yml and in b\.yml/);
  });
});

describe('running rules', () => {
  const run = (text: string, name: string, content: string, disabled: string[] = []): string[] =>
    scanFile({ path: name, content }, new Set(disabled), { policy: new Policy([parseRules(text, 'my.yml')]) }).findings.filter(({ ruleId }) => ruleId.startsWith('policy/')).map(({ ruleId, line }) => `${ruleId}@${line}`);

  it('checks the files that match, one line at a time', () => {
    const text = file(rule({ fileGlobs: "['src/**/*.ts', '!*.test.ts']" }));
    expect(run(text, 'src/a/b.ts', 'foo();\nbar();\nfoo(); foo();\n')).toEqual(['policy/no-foo@1', 'policy/no-foo@3']);
    expect(run(text, 'lib/b.ts', 'foo();\n')).toEqual([]);
    expect(run(text, 'src/b.test.ts', 'foo();\n')).toEqual([]);
  });

  it('skips comments, unless the rule asks for them', () => {
    const everywhere = rule({ fileGlobs: "['**']" });
    for (const [name, content] of [['a.ts', '// foo()\n/* foo() */ x = `http://y` + foo();\n'], ['a.py', '# foo()\nfoo()\n'], ['a.go', '// foo()\nfoo()\n'], ['a.yml', '# foo()\nrun: foo()\n'], ['a.rb', '# foo()\nfoo()\n']] as const) expect(run(file(everywhere), name, content), name).toEqual(['policy/no-foo@2']);
    expect(run(file(rule({ includeComments: 'true' })), 'a.ts', '// foo()\n')).toEqual(['policy/no-foo@1']);
  });

  it('can be silenced in a comment or in the settings', () => {
    expect(run(file(rule()), 'a.ts', '// qrypsol-ignore policy/no-foo the old API of a partner\nfoo();\n')).toEqual([]);
    expect(run(file(rule()), 'a.ts', '// qrypsol-ignore policy/other\nfoo();\n')).toEqual(['policy/no-foo@2']);
    expect(run(file(rule()), 'a.ts', 'foo();\n', ['policy/no-foo'])).toEqual([]);
  });

  it('never shows the match of a secret, or what looks like one', () => {
    const token = fake('acme_', 'q7Rk2vXp9LmTz4Wc8NbY');
    const text = (changes: Record<string, string>): string => file(rule({ id: 'acme', pattern: "'acme_\\w+'", ...changes }));
    for (const changes of [{}, { secret: 'true' }] as Record<string, string>[]) {
      const report = scanFile({ path: 'a.ts', content: `call("${token}");\n` }, new Set(), { policy: new Policy([parseRules(text(changes), 'my.yml')]) });
      expect(report.findings).toHaveLength(1);
      expect(JSON.stringify(report)).not.toContain(token);
      expect(report.findings[0]?.snippet.lines[0]).toContain('[REDACTED]');
    }
    const word = scanFile({ path: 'a.ts', content: 'call("acme_internal");\n' }, new Set(), { policy: new Policy([parseRules(text({ secret: 'true' }), 'my.yml')]) });
    expect(JSON.stringify(word)).not.toContain('acme_internal');
  });

  it('reads the start of very long lines, says so, and stops when a file takes too long', () => {
    const policy = new Policy([parseRules(file(rule()), 'my.yml')]);
    const { findings } = policy.check({ path: 'a.ts', content: `foo();${' '.repeat(3000)}\n${' '.repeat(3000)}foo();\n` }, 'js', new Set());
    expect(findings.map(({ line }) => line)).toEqual([1]);
    expect(policy.summary.cutLines).toEqual(['a.ts']);

    const slow = new Policy([parseRules(file(rule({ pattern: "'.*b.*c'", fileGlobs: "'**'" })), 'my.yml')]);
    const started = performance.now();
    slow.check({ path: 'b.txt', content: `${'b'.repeat(700)}\n`.repeat(1000) }, 'text', new Set());
    expect(performance.now() - started).toBeLessThan(6000);
    expect(slow.summary.stopped).toEqual(['policy/no-foo in b.txt']);
  });
});

describe('projects', () => {
  let root: string;
  let output: string[];
  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-policy-'));
    output = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await fs.rm(root, { recursive: true, force: true });
  });
  const write = async (files: Record<string, string>): Promise<void> => {
    for (const [name, content] of Object.entries(files)) {
      await fs.mkdir(path.dirname(path.join(root, name)), { recursive: true });
      await fs.writeFile(path.join(root, name), content);
    }
  };
  const options = { agent: 'claude' as const, output: '' };

  it('runs --rules, and lists the findings in every report without changing the grades', async () => {
    await write({ 'project/a.ts': 'foo();\n', 'my.yml': file(rule()) });
    const { result, failed } = await runScan(path.join(root, 'project'), { ...options, output: path.join(root, 'out'), rules: [path.join(root, 'my.yml')], sarif: true, failOn: 'HIGH' });
    expect(failed).toBe(true);
    expect(result.findings).toMatchObject([{ ruleId: 'policy/no-foo', title: 'Foo is not allowed', severity: 'HIGH', why: 'Foo is old.', fix: ['Use bar.'], file: 'a.ts', line: 1 }]);
    expect(result.scores).toMatchObject({ security: { grade: 'A+' }, quantum: { grade: 'A+' } });
    for (const name of ['CLAUDE_SECURITY_FIX.md', 'qrypsol-report.html', 'qrypsol.sarif']) expect(await fs.readFile(path.join(root, 'out', name), 'utf8'), name).toContain('Foo is not allowed');
    const text = output.join('\n');
    expect(text).toContain('policy/no-foo');
    expect(text.replace(/\s+/g, ' ')).toMatch(/1 rule from \S*my\.yml ran as well\. Their findings count for --fail-on, but not for the grades/);
  });

  it('writes valid SARIF, and works with compliance and baselines', async () => {
    await write({ 'a.ts': 'foo();\n' });
    const packs = [parseRules(file(rule({ cwe: 'CWE-79' })), 'my.yml')];
    const result = await scan(root, { packs, infrastructure: true });
    expect(validateSarif(buildSarif(result))).toEqual([]);
    expect(JSON.stringify(buildSarif(result))).toContain('external/cwe/cwe-079');
    result.compliance = assess(result, FRAMEWORK_IDS);
    expect(validateSarif(buildSarif(result))).toEqual([]);
    expect(buildHtml(result, buildPlan(result, 'claude'))).toContain('policy/no-foo');
    const known = applyBaseline(result, parseBaseline(createBaseline(result), 'b'));
    expect(known.findings).toEqual([]);
  });

  it('reads the rules file of a project, from a folder and from an archive', async () => {
    const files = { '.qrypsolrc.json': '{"rulesFile":"./security/rules.yml"}', 'security/rules.yml': file(rule({ fileGlobs: "['/src/*.ts']" })), 'src/a.ts': 'foo();\n' };
    await write(files);
    expect((await scan(root)).findings.map(({ ruleId }) => ruleId)).toEqual(['policy/no-foo']);
    const zip = new AdmZip();
    for (const [name, content] of Object.entries(files)) zip.addFile(`app/${name}`, Buffer.from(content));
    const archive = path.join(root, 'app.zip');
    zip.writeZip(archive);
    expect((await scan(archive)).findings.map(({ ruleId, file: name }) => `${ruleId} ${name}`)).toEqual(['policy/no-foo app/src/a.ts']);
  });

  it('stops when the rules file is missing, broken or outside of the project', async () => {
    await write({ 'a.ts': 'x\n', '.qrypsolrc.json': '{"rulesFile":"rules.yml"}' });
    await expect(scan(root)).rejects.toThrow(/names the rules file rules\.yml, but there is no such file/);
    await write({ 'rules.yml': 'rules: 5\n' });
    await expect(scan(root)).rejects.toThrow(/rules\.yml:1/);
    await fs.rm(path.join(root, 'rules.yml'));
    if (process.platform !== 'win32') {
      await write({ '../outside.yml': file(rule()) }).catch(() => undefined);
      await fs.symlink(path.join(root, 'a.ts'), path.join(root, 'rules.yml'));
      await expect(scan(root)).rejects.toThrow(/no such file/);
      await fs.rm(path.join(path.dirname(root), 'outside.yml'), { force: true });
    }
    for (const name of ['../x.yml', '/etc/x.yml', 'C:\\x.yml', 'a/../../x.yml', '']) expect(() => parseConfig(JSON.stringify({ rulesFile: name }), null), name).toThrow(/inside the project/);
  });

  it('applies to the editor, to diffs and to every project of a workspace', async () => {
    const rc = '{"rulesFile":"rules.yml"}';
    await write({ '.qrypsolrc.json': rc, 'rules.yml': file(rule()), 'packages/one/a.ts': 'foo();\n', 'packages/two/a.ts': 'bar();\n', 'a.ts': 'foo();\n' });
    const project = new Project(root);
    expect((await project.check('a.ts', 'x;\nfoo();\n')).map(({ ruleId, line }) => `${ruleId}@${line}`)).toEqual(['policy/no-foo@2']);
    const { projects } = await scanWorkspace(root);
    expect(Object.fromEntries(projects.map(({ path: name, result }) => [name, result.findings.length]))).toMatchObject({ 'packages/one': 1, 'packages/two': 0 });

    const repo = new TestRepo();
    try {
      repo.commit({ '.qrypsolrc.json': rc, 'rules.yml': file(rule()), 'a.ts': 'foo();\n' });
      repo.write({ 'a.ts': 'foo();\nfoo(1);\n' });
      expect((await scanDiff(repo.dir)).findings.map(({ ruleId, line }) => `${ruleId}@${line}`)).toEqual(['policy/no-foo@2']);
    } finally {
      repo.remove();
    }
  });

  it('says which rules files it cannot find', async () => {
    await expect(loadPacks([path.join(root, 'none.yml')])).rejects.toThrow(/There is no rules file at .*none\.yml.*cnsa-2\.0, agent-safety, sql-injection-lite/);
    await expect(loadPacks([root])).rejects.toThrow(/There is no rules file/);
    expect(await loadPacks()).toEqual([]);
    expect(coverageNotes(await scan(root)).join()).not.toContain('ran as well');
  });
});

/** For each rule: a file name, lines that it has to report, and similar lines that it must not. */
type Cases = Record<string, readonly (readonly [name: string, bad: readonly string[], good: readonly string[]])[]>;

const CNSA: Cases = {
  'cnsa-rsa': [
    ['a.ts', ["generateKeyPairSync('rsa', { modulusLength: 4096 });", "jwt.sign(data, key, { algorithm: 'PS384' });"], ["generateKeyPairSync('ml-dsa-87');", '// RSA was removed: rsa.sign(x)', "const name = 'rsaquo';"]],
    ['a.py', ['key = rsa.generate_private_key(65537, 4096)', 'k = RSA.generate(3072)'], ['key = mldsa.MLDSA87PrivateKey.generate()', '# rsa.newkeys(2048)']],
    ['a.go', ['k, err := rsa.GenerateKey(rand.Reader, 4096)'], ['k, err := mldsa.GenerateKey(mldsa.MLDSA87())']],
    ['make.sh', ['openssl genrsa -out key.pem 4096'], ['openssl genpkey -algorithm ML-DSA-87']],
  ],
  'cnsa-elliptic-curve': [
    ['a.ts', ["createECDH('secp384r1');", "generateKeyPairSync('ed25519');", "{ alg: 'ES384' }"], ["generateKeyPairSync('ml-kem-1024');", "const group = 'X25519MLKEM768';"]],
    ['a.go', ['k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)'], ['k, _ := mlkem.GenerateKey1024()']],
    ['a.md', [], ['ECDSA is explained here.']],
  ],
  'cnsa-diffie-hellman': [
    ['a.ts', ['const dh = createDiffieHellman(4096);'], ['const width = grid.columns;']],
    ['nginx.conf', ['ssl_dhparam /etc/nginx/dh.pem;'], ['ssl_protocols TLSv1.3;']],
  ],
  'cnsa-ml-kem-level': [['a.ts', ["generateKeyPairSync('ml-kem-768');", "ecdhCurve: 'X25519MLKEM768'"], ["generateKeyPairSync('ml-kem-1024');", "ecdhCurve: 'SecP384r1MLKEM1024'"]]],
  'cnsa-ml-dsa-level': [['a.py', ['k = MLDSA65PrivateKey.generate()', "alg = 'ML-DSA-44'"], ['k = MLDSA87PrivateKey.generate()', "alg = 'ML-DSA-87'"]]],
  'cnsa-slh-dsa': [['a.ts', ["generateKeyPairSync('slh-dsa-sha2-192s');"], ["generateKeyPairSync('ml-dsa-87');"]]],
  'cnsa-aes-key-size': [['a.ts', ["createCipheriv('aes-128-gcm', key, iv);"], ["createCipheriv('aes-256-gcm', key, iv);", "const size = 'aes-1280';"]]],
  'cnsa-hash-size': [
    ['a.ts', ["createHash('sha256');", "createHmac('SHA-1', key);"], ["createHash('sha384');", "createHash('sha512');"]],
    ['a.py', ['h = hashlib.sha256(data)'], ['h = hashlib.sha384(data)']],
    ['A.java', ['MessageDigest.getInstance("SHA-256");'], ['MessageDigest.getInstance("SHA-512");']],
  ],
  'cnsa-chacha20': [['a.ts', ["createCipheriv('chacha20-poly1305', key, iv);"], ["createCipheriv('aes-256-gcm', key, iv);"]]],
  'cnsa-tls-version': [
    ['nginx.conf', ['ssl_protocols TLSv1.2 TLSv1.3;', 'ssl_protocols TLSv1;'], ['ssl_protocols TLSv1.3;']],
    ['a.go', ['MinVersion: tls.VersionTLS12,'], ['MinVersion: tls.VersionTLS13,']],
  ],
};

const AGENT: Cases = {
  'agent-skip-permissions': [
    ['ci.yml', ['run: claude --dangerously-skip-permissions -p "fix it"'], ['run: claude -p "fix it"']],
    ['.claude/settings.json', ['{ "defaultMode": "bypassPermissions" }'], ['{ "defaultMode": "acceptEdits" }']],
  ],
  'agent-auto-approve-all': [['.cursor/mcp.json', ['"autoApprove": ["*"]', '"alwaysAllow": true'], ['"autoApprove": ["read_file"]', '"alwaysAllow": false']]],
  'agent-dangerous-flag': [
    ['a.py', ['tool = PythonTool(allow_dangerous_code=True)'], ['tool = PythonTool(allow_dangerous_code=False)']],
    ['a.ts', ['new RequestsTool({ allowDangerousRequests: true });'], ['new RequestsTool({ allowDangerousRequests: false });']],
  ],
  'agent-code-execution': [
    ['a.py', ['tools = [ShellTool()]', "Agent(code_execution_mode='unsafe')"], ['tools = [SearchTool()]', "Agent(code_execution_mode='safe')"]],
    ['agents.yaml', ['  code_execution_mode: unsafe'], ['  code_execution_mode: safe']],
  ],
  'agent-eval-output': [
    ['a.ts', ['eval(response.output_text);', 'eval(completion);'], ['evaluate(response);', 'const x = JSON.parse(response.output_text);', 'eval(config);']],
    ['a.py', ['exec(message.content[0].text)'], ['execute(message.content)']],
  ],
  'agent-shell-true': [['a.py', ['subprocess.run(command, shell=True)', 'subprocess.check_output(f"ls {x}", text=True, shell = True)'], ['subprocess.run(["ls", path])', 'subprocess.run(command, shell=False)']]],
  'agent-filesystem-root': [['mcp.json', ['"args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]', '"args": ["-y", "@modelcontextprotocol/server-filesystem@2.1.0", "~"]'], ['"args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/me/project"]', '"args": ["-y", "@modelcontextprotocol/server-filesystem", "."]']]],
  'agent-public-bind': [
    ['src/mcp-server.ts', ["app.listen(3000, '0.0.0.0');"], ["app.listen(3000, '127.0.0.1');", "const version = '10.0.0.0';"]],
    ['src/web.ts', [], ["app.listen(3000, '0.0.0.0');"]],
  ],
  'agent-plain-http': [['mcp.json', ['"url": "http://tools.example.com/sse"'], ['"url": "https://tools.example.com/sse"', '"url": "http://localhost:3000/sse"', '"url": "http://127.0.0.1:3000/mcp"']]],
  'agent-hardcoded-key': [['a.ts', [`new OpenAI({ apiKey: '${fake('sk-', 'proj-a8Kd72mVx91LpQz40TnB')}' });`], ['new OpenAI({ apiKey: process.env.OPENAI_API_KEY });', "new OpenAI({ apiKey: 'your-key' });"]]],
};

const SQL: Cases = {
  'sql-js-template': [
    [
      'a.ts',
      ['db.query(`SELECT * FROM users WHERE id = ${id}`);', 'db.run(`insert into logs values (${text})`);', 'db.run(`UPDATE users SET name = ${name}`);', 'db.run(`DELETE FROM users WHERE id = ${id}`);'],
      ["db.query('SELECT * FROM users WHERE id = $1', [id]);", 'const rows = await sql`SELECT * FROM users WHERE id = ${id}`;', 'await prisma.$queryRaw<User[]>`SELECT * FROM users WHERE id = ${id}`;', 'console.log(`Select ${count} items`);', 'show(`Update ${name}`);', 'db.query(`SELECT * FROM users`);'],
    ],
  ],
  'sql-concatenation': [
    ['a.js', ['db.query("SELECT * FROM users WHERE id = " + id);', "db.query('DELETE FROM users WHERE id = ' + req.params.id);"], ['db.query("SELECT * FROM " + TABLE_NAME);', 'db.query("SELECT a " + "FROM b");', 'alert("Select a file from " + folder);']],
    ['A.java', ['stmt.executeQuery("SELECT * FROM users WHERE name = \'" + name + "\'");'], ['conn.prepareStatement("SELECT * FROM users WHERE name = ?");']],
  ],
  'sql-python-fstring': [['a.py', ['cur.execute(f"SELECT * FROM users WHERE id = {user_id}")', "cur.execute(f'DELETE FROM users WHERE id = {user_id}')", 'q = f"""UPDATE users SET name = {name}"""'], ['cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))', 'print(f"Updated {count} rows")', 'cur.execute(f"SELECT * FROM users")']]],
  'sql-python-format': [['a.py', ['cur.execute("SELECT * FROM users WHERE id = %s" % user_id)', 'cur.execute("SELECT * FROM users WHERE id = {}".format(user_id))'], ['cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))', 'print("%s rows" % count)']]],
  'sql-sprintf': [
    ['a.go', ['db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))'], ['db.Query("SELECT * FROM users WHERE id = $1", id)', 'fmt.Sprintf("%d rows", n)']],
    ['a.rs', ['sqlx::query(&format!("DELETE FROM users WHERE id = {}", id));'], ['sqlx::query("DELETE FROM users WHERE id = $1").bind(id);']],
  ],
  'sql-php-variable': [['a.php', ['<?php $db->query("SELECT * FROM users WHERE id = $id");', '<?php $db->query("SELECT * FROM users WHERE id = " . $id);'], ['<?php $db->prepare("SELECT * FROM users WHERE id = ?");', "<?php echo \"$count rows\";"]]],
  'sql-ruby-interpolation': [['a.rb', ['db.execute("SELECT * FROM users WHERE id = #{id}")', 'User.where("name = \'#{name}\'")'], ['User.where("name = ?", name)', 'puts "#{count} rows"']]],
  'sql-string-template': [
    ['a.kt', ['db.rawQuery("SELECT * FROM users WHERE id = $id", null)', 'db.execSQL("DELETE FROM users WHERE id = ${user.id}")'], ['db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(id))', 'println("$count rows")']],
    ['A.cs', ['var q = $"SELECT * FROM users WHERE id = {id}";'], ['var q = "SELECT * FROM users WHERE id = @id";']],
  ],
};

describe.each([
  ['cnsa-2.0', CNSA],
  ['agent-safety', AGENT],
  ['sql-injection-lite', SQL],
] as const)('the pack %s', (name, cases) => {
  const only = async (id: string): Promise<Policy> => {
    const [pack] = await loadPacks([name]);
    return new Policy([{ name, source: name, sha256: '', rules: (pack?.rules ?? []).filter((candidate) => candidate.id === id) }]);
  };

  it('has a test for every rule', async () => {
    const [pack] = await loadPacks([name]);
    expect(pack?.rules.map(({ id }) => id).sort()).toEqual(Object.keys(cases).sort());
  });

  it.each(Object.entries(cases).flatMap(([id, files]) => files.map(([file_, bad, good]) => [id, file_, bad, good] as const)))('%s finds the problem in %s, and accepts the safe form', async (id, file_, bad, good) => {
    const policy = await only(id);
    const findings = (content: string): number => scanFile({ path: file_, content: `${content}\n` }, new Set(), { policy }).findings.filter(({ ruleId }) => ruleId === `policy/${id}`).length;
    for (const line of bad) expect(findings(line), line).toBe(1);
    for (const line of good) expect(findings(line), line).toBe(0);
  });
});

it('runs all packs together', async () => {
  const packs = await loadPacks(BUILT_IN_PACKS);
  expect(new Policy(packs).ruleIds.length).toBe(packs.reduce((sum, { rules }) => sum + rules.length, 0));
});

describe('the README', () => {
  it('has an example that works', async () => {
    const readme = await fs.readFile(new URL('../README.md', import.meta.url), 'utf8');
    const example = /```yaml\n(rules:\n[\s\S]*?)```/.exec(readme)?.[1] ?? '';
    const pack = parseRules(example, 'README.md');
    const policy = new Policy([pack]);
    expect(policy.check({ path: 'src/a.ts', content: "console.log('token', user.token);\nconsole.log('ready');\n" }, 'js', new Set()).findings.map(({ ruleId, line }) => [ruleId, line])).toEqual([['policy/no-console-token', 1]]);
  });

  it('refuses the pattern that it calls dangerous', () => {
    expect(() => compilePattern('(a+)+', false)).toThrow(/nested|repeat/i);
  });
});
