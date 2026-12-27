import { execFile } from 'node:child_process';
import { existsSync, promises as fs, readFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Ajv } from 'ajv';
import addFormatsModule from 'ajv-formats';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { runScan } from '../src/commands/scan.js';
import { parseThreshold } from '../src/commands/gate.js';
import { scan } from '../src/engine/index.js';
import type { Finding, ScanResult, Severity } from '../src/engine/types.js';
import { buildSarif } from '../src/reporters/sarif.js';
import { FIXTURE, scanText } from './helpers.js';

interface Sarif {
  version: string;
  runs: [
    {
      tool: { driver: { name: string; version: string; rules: { id: string; shortDescription: { text: string }; fullDescription: { text: string }; help: { text: string; markdown: string }; properties: { tags: string[]; precision: string; 'security-severity': string } }[] } };
      invocations: [{ toolExecutionNotifications: { message: { text: string } }[] }];
      results: {
        ruleId: string;
        ruleIndex: number;
        level: string;
        message: { text: string };
        partialFingerprints: Record<string, string>;
        locations: [{ physicalLocation: { artifactLocation: { uri: string; uriBaseId: string }; region: { startLine: number; snippet: { text: string } } } }];
      }[];
    },
  ];
}

let result: ScanResult;
let sarif: Sarif;
let dir: string;
beforeAll(async () => {
  result = await scan(FIXTURE);
  sarif = buildSarif(result, { base: 'test-fixtures/vulnerable-app' }) as Sarif;
});
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-sarif-'));
});
afterEach(async () => {
  vi.restoreAllMocks();
  await fs.rm(dir, { recursive: true, force: true });
});

/** The OASIS schema is written in draft 4, which differs only in the name of its ID for what it uses. */
function validate(log: unknown): string[] {
  const { $schema: _, id: __, ...schema } = JSON.parse(readFileSync(new URL('schemas/sarif-2.1.0.json', import.meta.url), 'utf8')) as Record<string, unknown>;
  const ajv = new Ajv({ strict: false, allErrors: true, unicodeRegExp: false });
  (addFormatsModule as unknown as (instance: Ajv) => void)(ajv);
  const check = ajv.compile(schema);
  return check(log) ? [] : (check.errors ?? []).map((error) => `${error.instancePath} ${error.message}`);
}

const withFindings = (findings: Partial<Finding>[]): ScanResult => ({ ...result, findings: findings.map((finding) => ({ ...(result.findings[0] as Finding), ...finding })) });

describe('SARIF', () => {
  it('is valid against the official 2.1.0 schema', () => {
    expect(validate(sarif)).toEqual([]);
    expect(validate(buildSarif({ ...result, findings: [] }))).toEqual([]);
    expect(validate({ version: '2.1.0' })).not.toEqual([]);
  });

  it('has one result per finding, each pointing at its rule', () => {
    const [{ results, tool }] = sarif.runs;
    expect(results).toHaveLength(result.findings.length);
    for (const entry of results) expect(tool.driver.rules[entry.ruleIndex]?.id).toBe(entry.ruleId);
    expect(new Set(tool.driver.rules.map(({ id }) => id)).size).toBe(tool.driver.rules.length);
  });

  it('gives GitHub what it needs to rank and explain a rule', () => {
    for (const rule of sarif.runs[0].tool.driver.rules) {
      expect(rule.properties.tags).toContain('security');
      expect(rule.properties.tags.length).toBeLessThanOrEqual(10);
      expect(rule.properties.tags.some((tag) => /^external\/cwe\/cwe-\d{3,}$/.test(tag)), rule.id).toBe(true);
      expect(Number(rule.properties['security-severity'])).toBeGreaterThan(0);
      expect(rule.shortDescription.text.length).toBeGreaterThan(5);
      expect(rule.fullDescription.text.length).toBeLessThanOrEqual(1024);
      expect(rule.help.markdown).toContain('How to fix it');
    }
    const tags = (id: string): string[] => sarif.runs[0].tool.driver.rules.find((rule) => rule.id === id)?.properties.tags ?? [];
    expect(tags('pqc/ecdh')).toEqual(expect.arrayContaining(['post-quantum', 'external/cwe/cwe-327', 'nist/fips-203', 'nist/ir-8547']));
    expect(tags('secret/stripe-live-key')).toEqual(expect.arrayContaining(['secrets', 'external/cwe/cwe-798']));
  });

  it('maps severities to levels and to the scores GitHub uses', () => {
    const log = buildSarif(withFindings((['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as Severity[]).map((severity, index) => ({ severity, ruleId: ['web/eval', 'pqc/md5', 'pqc/sha1', 'pqc/weak-hash'][index] as string })))) as Sarif;
    expect(log.runs[0].results.map(({ level }) => level)).toEqual(['error', 'error', 'warning', 'note']);
    const score = (id: string): number => Number(log.runs[0].tool.driver.rules.find((rule) => rule.id === id)?.properties['security-severity']);
    expect(score('web/eval')).toBeGreaterThan(9);
    expect(score('pqc/md5')).toBeGreaterThanOrEqual(7);
    expect(score('pqc/md5')).toBeLessThan(9);
    expect(score('pqc/sha1')).toBeGreaterThanOrEqual(4);
    expect(score('pqc/sha1')).toBeLessThan(7);
    expect(score('pqc/weak-hash')).toBeLessThan(4);
  });

  it('uses file paths that start at the repository root, and never absolute ones', () => {
    const location = (log: Sarif) => log.runs[0].results[0]?.locations[0].physicalLocation;
    expect(location(sarif)?.artifactLocation).toMatchObject({ uri: expect.stringMatching(/^test-fixtures\/vulnerable-app\/\w/), uriBaseId: '%SRCROOT%' });
    expect(location(buildSarif(withFindings([{ file: 'a b/ü#?.ts' }])) as Sarif)?.artifactLocation.uri).toBe('a%20b/%C3%BC%23%3F.ts');
    expect(JSON.stringify(sarif)).not.toContain(os.homedir());
  });

  it('keeps fingerprints when code moves, and tells equal lines apart', () => {
    const prints = (content: string): string[] =>
      (buildSarif({ ...result, findings: scanText('a.js', content).findings }) as Sarif).runs[0].results.map(({ partialFingerprints }) => partialFingerprints['qrypsolFinding/v1'] as string);
    const line = "require('crypto').createHash('md5');\n";
    expect(prints(`// moved\n\n${line}`)).toEqual(prints(line));
    expect(new Set(prints(line + line)).size).toBe(2);
  });

  it('contains no secret from the fixture', () => {
    const text = JSON.stringify(sarif);
    expect(text).toContain('[REDACTED]');
    for (const secret of ['q7Rk2vXp9LmTz4Wc8NbY', 'Tr8vK2qLx9Wz4Mf7', 'Vb7nQ2xKd9', 'Zk4Tn8Wq2Lx7Vb3Rm9Pd', 'Hq8Zt3Nw6Kc1Xv5J']) expect(text).not.toContain(secret);
  });

  it('stays within the limit of GitHub, and says what it left out', () => {
    const log = buildSarif(withFindings(Array.from({ length: 25_003 }, (_, line) => ({ line: line + 1 })))) as Sarif;
    expect(log.runs[0].results).toHaveLength(25_000);
    expect(log.runs[0].invocations[0].toolExecutionNotifications.at(-1)?.message.text).toMatch(/^3 less severe findings are left out/);
  });
});

describe('gate', () => {
  const run = async (options: { failOn?: Severity; sarif?: boolean; format?: 'sarif' }, target = FIXTURE): Promise<{ failed: boolean; output: string; files: string[] }> => {
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((text: string) => void lines.push(text));
    const { failed } = await runScan(target, { agent: 'claude', output: path.join(dir, 'out'), ...options });
    return { failed, output: lines.join('\n'), files: (await fs.readdir(path.join(dir, 'out'))).sort() };
  };

  it('is off by default, however bad the findings are', async () => {
    expect(await run({})).toMatchObject({ failed: false, files: expect.not.arrayContaining(['qrypsol.sarif']), output: expect.not.stringContaining('Gate') });
  });

  it.each([
    ['CRITICAL', "eval(x);", false],
    ['HIGH', "eval(x);", true],
    ['MEDIUM', "eval(x);", true],
    ['MEDIUM', "require('crypto').createHash('sha224');", false],
    ['LOW', "require('crypto').createHash('sha224');", true],
    ['LOW', 'ok();', false],
  ] as const)('%s with %s: fails = %s', async (failOn, code, expected) => {
    await fs.mkdir(path.join(dir, 'app'));
    await fs.writeFile(path.join(dir, 'app/a.js'), code);
    expect((await run({ failOn }, path.join(dir, 'app'))).failed).toBe(expected);
  });

  it('takes the threshold from .qrypsolrc.json, and lets the option override it', async () => {
    await fs.mkdir(path.join(dir, 'app'));
    await fs.writeFile(path.join(dir, 'app/a.js'), 'eval(x);');
    await fs.writeFile(path.join(dir, 'app/.qrypsolrc.json'), '{"failOn":"high"}');
    expect((await run({}, path.join(dir, 'app'))).failed).toBe(true);
    expect((await run({ failOn: 'CRITICAL' }, path.join(dir, 'app'))).failed).toBe(false);
  });

  it('writes the SARIF file even when the gate fails', async () => {
    const { failed, files, output } = await run({ sarif: true, failOn: 'CRITICAL' });
    expect(failed).toBe(true);
    expect(files).toContain('qrypsol.sarif');
    expect(output).toMatch(/Gate failed.*: \d+ findings are critical/);
    const log = JSON.parse(await fs.readFile(path.join(dir, 'out/qrypsol.sarif'), 'utf8')) as Sarif;
    expect(validate(log)).toEqual([]);
    expect(log.runs[0].results[0]?.locations[0].physicalLocation.artifactLocation.uri).toMatch(/^test-fixtures\/vulnerable-app\//);
    expect((await run({ format: 'sarif' })).files).toContain('qrypsol.sarif');
  });

  it('accepts thresholds in any case, and nothing else', () => {
    expect(parseThreshold('Critical')).toBe('CRITICAL');
    expect(() => parseThreshold('severe')).toThrow('Use critical, high, medium or low');
  });

  describe.runIf(existsSync('dist/cli.js'))('in the built command', () => {
    const cli = path.resolve('dist/cli.js');
    const exitCode = (...args: string[]): Promise<number> => new Promise((resolve) => execFile(process.execPath, [cli, ...args], { cwd: dir }, (error) => resolve(error ? Number(error.code) : 0)));

    it('sets the exit code', async () => {
      const codes = await Promise.all([
        exitCode('scan', FIXTURE, '--sarif', '--fail-on', 'critical'),
        exitCode('scan', FIXTURE, '-o', 'plain'),
        exitCode('harden', FIXTURE, '--fail-on', 'critical'),
        exitCode('harden', FIXTURE),
        exitCode('scan', FIXTURE, '--fail-on', 'severe'),
      ]);
      expect(codes).toEqual([1, 0, 1, 0, 1]);
      expect(existsSync(path.join(dir, 'qrypsol.sarif'))).toBe(true);
    });
  });
});
