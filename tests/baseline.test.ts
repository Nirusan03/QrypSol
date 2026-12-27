import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { applyBaseline, BASELINE_FILE, createBaseline, parseBaseline } from '../src/engine/baseline.js';
import { scan } from '../src/engine/index.js';
import { coverageNotes } from '../src/reporters/notes.js';
import { CLI, fake, TestRepo } from './helpers.js';

const STRIPE = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');
const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n";
const SHA1_LINE = "export const old = (s) => createHash('sha1').update(s).digest('hex');\n";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-baseline-'));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const write = (name: string, content: string): void => writeFileSync(path.join(dir, name), content);
const cli = (args: string[], cwd = dir, env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: '1' }): { status: number | null; stdout: string } => {
  const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, ...args], { cwd, env, encoding: 'utf8' });
  return { status, stdout: stdout + stderr };
};
const fresh = async (text: string): Promise<string[]> => {
  const result = await scan(dir);
  return applyBaseline(result, parseBaseline(text, BASELINE_FILE)).findings.map(({ ruleId, file, line }) => `${ruleId} ${file}:${line}`);
};
const snapshot = async (): Promise<string> => createBaseline(await scan(dir));

describe('fingerprints', () => {
  it('survive code that moves or is indented differently', async () => {
    write('a.js', MD5);
    const baseline = await snapshot();
    write('a.js', `// one\n// two\n${MD5.replace('export const', '   export   const')}`);
    expect(await fresh(baseline)).toEqual([]);
  });

  it('change with the file, the rule and the code', async () => {
    write('a.js', MD5);
    const baseline = await snapshot();
    write('b.js', MD5);
    write('a.js', MD5.replace('md5', 'sha1'));
    expect(await fresh(baseline)).toEqual(['pqc/md5 b.js:2', 'pqc/sha1 a.js:2']);
  });

  it('count copies of the same line', async () => {
    const line = 'eval(input);\n';
    write('a.js', line.repeat(2));
    const baseline = await snapshot();
    expect(await fresh(baseline)).toEqual([]);
    write('a.js', line.repeat(3));
    expect(await fresh(baseline)).toHaveLength(1);
  });

  it('notice a finding that got worse on the same line', async () => {
    const key = (bits: number): string => `import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', {\n  modulusLength: ${bits},\n});\n`;
    write('key.js', key(3072));
    const baseline = await snapshot();
    write('key.js', key(1024));
    expect(await fresh(baseline)).toEqual(['pqc/rsa-keygen key.js:2']);
  });

  it('notice another issued key in the same place, but say nothing about the content of a password', async () => {
    const other = fake('sk_', 'live_', 'Zq81LmPw37TcVn52RbXe');
    write('a.js', `const key = '${STRIPE}';\nconst password = 'tr0ub4dor-Horse-Staple-91';\n`);
    const baseline = await snapshot();
    const before = (await scan(dir)).findings.map(({ ruleId }) => ruleId).sort();
    expect(before).toEqual(['secret/generic', 'secret/stripe-live-key']);
    write('a.js', `const key = '${other}';\nconst password = 'm4nzanita-Lodge-Cobalt-58';\n`);
    // A hash that depends on a weak password would let anyone with the baseline guess it.
    expect(await fresh(baseline)).toEqual(['secret/stripe-live-key a.js:1']);
  });

  it('tell packages apart that share a line in a lockfile', async () => {
    const lock = (...names: string[]): string => JSON.stringify({ packages: Object.fromEntries(names.map((name) => [`node_modules/${name}`, { version: '1.0.0' }])) }, null, 1);
    write('package-lock.json', lock('elliptic'));
    const baseline = await snapshot();
    write('package-lock.json', lock('elliptic', 'node-rsa'));
    expect((await fresh(baseline)).map((finding) => finding.split(' ')[0])).toEqual(['deps/quantum-vulnerable']);
  });

  it('do not change when a neighbour is added to package.json', async () => {
    write('package.json', '{\n "dependencies": {\n  "node-rsa": "1.1.1"\n }\n}');
    const baseline = await snapshot();
    write('package.json', '{\n "dependencies": {\n  "node-rsa": "1.1.1",\n  "zod": "4.0.0"\n }\n}');
    expect(await fresh(baseline)).toEqual([]);
  });
});

describe('the baseline file', () => {
  it('is stable, sorted and free of code and secrets', async () => {
    write('a.js', `const key = '${STRIPE}';\n${MD5}`);
    const [first, second] = [await snapshot(), await snapshot()];
    const strip = (text: string): string => text.replace(/"created": "[^"]*"/, '');
    expect(strip(second)).toBe(strip(first));
    expect(first).not.toContain(STRIPE);
    expect(first).not.toContain('createHash');
    const { findings } = JSON.parse(first) as { findings: { ruleId: string; file: string }[] };
    expect(findings.map(({ ruleId }) => ruleId)).toEqual(['pqc/md5', 'secret/stripe-live-key']);
  });

  it.each([
    ['not json', /not valid JSON/],
    ['[]', /not a QrypSol baseline/],
    ['{"version":99,"findings":[]}', /version 99/],
    ['{"version":1,"findings":[{"fingerprint":5}]}', /not a QrypSol baseline/],
  ])('rejects %s', (text, message) => {
    expect(() => parseBaseline(text, 'x.json')).toThrow(message);
  });
});

describe('a scan with a baseline', () => {
  it('reports only new findings, says how many it knows, and keeps the grade of the whole project', async () => {
    write('a.js', MD5);
    const baseline = parseBaseline(await snapshot(), 'x');
    write('b.js', SHA1_LINE.replace('export', "import { createHash } from 'node:crypto';\nexport"));
    const full = await scan(dir);
    const result = applyBaseline(await scan(dir), baseline);
    expect(result.findings).toHaveLength(1);
    expect(result.coverage.baseline).toEqual({ known: 1, fixed: 0 });
    expect(result.scores).toEqual(full.scores);
    rmSync(path.join(dir, 'a.js'));
    expect(applyBaseline(await scan(dir), baseline).coverage.baseline).toEqual({ known: 0, fixed: 1 });
  });

  it('works end to end: legacy findings pass the gate, and a new one fails it', () => {
    write('legacy.js', MD5);
    expect(cli(['scan', '.', '-o', 'out', '--fail-on', 'high']).status).toBe(1);

    const created = cli(['baseline', 'create']);
    expect(created.status).toBe(0);
    expect(created.stdout).toContain(BASELINE_FILE);

    const passed = cli(['scan', '.', '-o', 'out', '--baseline', BASELINE_FILE, '--fail-on', 'low']);
    expect(passed.stdout).toContain('1 known finding');
    expect(passed.status).toBe(0);

    write('new.js', MD5);
    const failed = cli(['scan', '.', '-o', 'out', '--baseline', BASELINE_FILE, '--sarif', '--fail-on', 'high']);
    expect(failed.status).toBe(1);
    const plan = readFileSync(path.join(dir, 'out/CLAUDE_SECURITY_FIX.md'), 'utf8');
    expect(plan).toContain('new.js');
    expect(plan).not.toContain('legacy.js');
    const { runs } = JSON.parse(readFileSync(path.join(dir, 'out/qrypsol.sarif'), 'utf8')) as { runs: { results: unknown[] }[] };
    expect(runs[0]?.results).toHaveLength(1);
  });

  it('replaces an old baseline, but never another file', () => {
    write('a.js', MD5);
    expect(cli(['baseline', 'create']).status).toBe(0);
    write('b.js', MD5);
    expect(cli(['baseline', 'create']).stdout).toContain('2 findings');
    write('package.json', '{"name":"x"}');
    const { status, stdout } = cli(['baseline', 'create', '--output', 'package.json']);
    expect(status).toBe(1);
    expect(stdout).toContain('not a QrypSol baseline');
    expect(readFileSync(path.join(dir, 'package.json'), 'utf8')).toBe('{"name":"x"}');
  });

  it('hints at a baseline that was made for another folder', async () => {
    write('a.js', MD5);
    const baseline = parseBaseline((await snapshot()).replaceAll(/"fingerprint": "./g, '"fingerprint": "0'), 'x');
    const result = applyBaseline(await scan(dir), baseline);
    expect(coverageNotes(result).join(' ')).toMatch(/same folder/);
  });

  it('takes a folder and a file name', () => {
    write('a.js', MD5);
    const target = path.join(dir, 'custom.json');
    expect(cli(['baseline', 'create', dir, '--output', target], os.tmpdir()).status).toBe(0);
    expect(parseBaseline(readFileSync(target, 'utf8'), target).size).toBe(1);
  });

  it('warns when the baseline hides a live credential', () => {
    write('a.js', `const key = '${STRIPE}';\n`);
    const { stdout } = cli(['baseline', 'create']);
    expect(stdout).toMatch(/1 critical secret/);
    expect(stdout).not.toContain(STRIPE);
  });

  it('explains a missing baseline instead of passing', () => {
    write('a.js', '1;\n');
    const { status, stdout } = cli(['scan', '.', '--baseline', 'missing.json']);
    expect(status).toBe(1);
    expect(stdout).toContain('qrypsol baseline create');
  });

  it('works in a Git repository across branches', () => {
    const repo = new TestRepo();
    try {
      repo.commit({ 'legacy.js': MD5 });
      expect(cli(['baseline', 'create'], repo.dir, repo.env).status).toBe(0);
      repo.commit({});
      repo.git('switch', '-q', '-c', 'feature');
      repo.commit({ 'legacy.js': `\n\n${MD5}` });
      const gate = ['scan', '.', '-o', '../out', '--baseline', BASELINE_FILE, '--fail-on', 'low'];
      expect(cli(gate, repo.dir, repo.env).status).toBe(0);
      repo.commit({ 'legacy.js': `\n\n${MD5}${SHA1_LINE}` });
      const { status, stdout } = cli(gate, repo.dir, repo.env);
      expect(status).toBe(1);
      expect(stdout).toContain('legacy.js:5');
    } finally {
      repo.remove();
    }
  });
});
