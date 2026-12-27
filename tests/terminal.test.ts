import { stripVTControlCharacters } from 'node:util';
import { beforeAll, describe, expect, it } from 'vitest';
import { scan, scanFile } from '../src/engine/index.js';
import { SEVERITIES, type ScanResult } from '../src/engine/types.js';
import { banner, renderTerminal, wrapText } from '../src/reporters/terminal.js';
import { gradeScale, gradeTicks, nistTimeline, steps, symbolsFor } from '../src/ui/terminal.js';
import { VERSION } from '../src/version.js';
import { FIXTURE } from './helpers.js';

const plain = (text: string): string => stripVTControlCharacters(text);
let result: ScanResult;
beforeAll(async () => {
  result = await scan(FIXTURE);
});

describe('banner', () => {
  it('is one line with the name, the version and the privacy promise', () => {
    const lines = plain(banner()).split('\n').filter((line) => line.trim());
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(new RegExp(`QrypSol +${VERSION.replaceAll('.', '\\.')} .*never uploaded`));
  });
});

describe('grade scale', () => {
  const position = (score: number): number => plain(gradeScale(score, 40)).indexOf('●');

  it('puts the marker where the score is', () => {
    expect([0, 50, 100].map(position)).toEqual([0, 20, 39]);
    for (const score of [0, 1, 59, 60, 64, 79, 99, 100]) expect(plain(gradeScale(score, 40))).toHaveLength(40);
  });

  it('puts the letter of each grade where its range starts', () => {
    const ticks = gradeTicks(40);
    for (const [letter, start] of [['F', 0], ['D', 60], ['C', 70], ['B', 80], ['A', 90]] as const) expect(ticks.indexOf(letter), letter).toBe(position(start));
  });
});

describe('NIST timeline', () => {
  const marker = (date: string, width = 60): number => (plain(nistTimeline(new Date(date), width)).split('\n')[0] ?? '').indexOf('●');

  it('moves with the date and names both limits', () => {
    expect(marker('2026-01-01')).toBe(0);
    expect(marker('2028-06-01')).toBeGreaterThan(marker('2026-12-27'));
    const text = plain(nistTimeline(new Date('2026-12-27'), 60));
    for (const word of ['today', 'end of 2030', 'deprecated', 'end of 2035', 'disallowed']) expect(text).toContain(word);
  });

  it('stays inside its width, also after 2035', () => {
    for (const date of ['2026-12-27', '2030-12-31', '2031-02-01', '2036-01-01', '2050-01-01']) {
      for (const line of plain(nistTimeline(new Date(date), 60)).split('\n')) expect(line.length, date).toBeLessThanOrEqual(60);
    }
  });
});

it('lines up the commands of a list of steps', () => {
  const lines = plain(steps([['Short', 'qrypsol a'], ['A longer sentence', 'qrypsol b']])).split('\n');
  expect(new Set(lines.map((line) => line.indexOf('qrypsol'))).size).toBe(1);
  expect(lines[0]).toMatch(/^ {2}1 {2}Short/);
});

it('uses plain characters on an old Windows console', () => {
  expect(symbolsFor('win32', {}).ok).toBe('√');
  expect(symbolsFor('win32', { WT_SESSION: 'x' }).ok).toBe('✓');
  expect(symbolsFor('win32', { TERM_PROGRAM: 'vscode' }).ok).toBe('✓');
  expect(symbolsFor('linux', { TERM: 'linux' }).ok).toBe('√');
  expect(symbolsFor('darwin', {}).ok).toBe('✓');
});

describe('scan result', () => {
  it('fits in the terminal, from narrow to wide', () => {
    for (const columns of [60, 80, 100, 200]) {
      const width = Math.min(columns, 100);
      for (const line of plain(renderTerminal(result, [{ label: 'Dashboard', path: 'qrypsol-report.html' }], 8, columns)).split('\n')) expect(line.length, `${columns}: ${line}`).toBeLessThanOrEqual(width);
    }
  });

  it('counts every severity', () => {
    const text = plain(renderTerminal(result, []));
    for (const severity of SEVERITIES) {
      const total = result.findings.filter((finding) => finding.severity === severity).length;
      expect(text).toMatch(new RegExp(`${severity[0]}${severity.slice(1).toLowerCase()} +${total}\\b`));
    }
  });

  it('lists each problem once, the most severe first, and says how many more there are', () => {
    const text = plain(renderTerminal(result, [], 3));
    const listed = [...text.matchAll(/(?:secret|pqc|web|iac|deps)\/[\w.-]+/g)].map(([rule]) => rule);
    const inList = listed.slice(0, 3);
    expect(new Set(inList).size).toBe(3);
    for (const rule of inList) expect(result.findings.some(({ ruleId, severity }) => ruleId === rule && severity === 'CRITICAL')).toBe(true);
    const problems = new Set(result.findings.map(({ ruleId, severity }) => `${severity} ${ruleId}`)).size;
    expect(text).toContain(`${problems - 3} more`);
  });

  it('puts what an attacker can use today before what a quantum computer breaks later', () => {
    const rules = [...plain(renderTerminal(result, [], 99)).matchAll(/ Critical {2}.+? {2}((?:secret|pqc|web)\/\S+)/g)].map(([, rule = '']) => rule.startsWith('pqc/'));
    expect(rules.length).toBeGreaterThan(5);
    expect(rules).toEqual([...rules].sort((a, b) => Number(a) - Number(b)));
  });

  it('ends with commands that go on from here', () => {
    const text = plain(renderTerminal(result, [{ label: 'Fix plan', path: 'my plans/FIX.md' }, { label: 'Dashboard', path: 'my plans/qrypsol-report.html' }]));
    const first = /((?:secret|pqc|web)\/[\w.-]+)/.exec(text)?.[1];
    expect(text).toContain(`qrypsol explain ${first}`);
    expect(text).toMatch(/(?:open|start ""|xdg-open) "my plans\/qrypsol-report\.html"/);
    expect(text).toContain('my plans/FIX.md');
  });

  it('is short and friendly when nothing was found', () => {
    const { findings, assets } = scanFile({ path: 'a.js', content: 'const a = 1;\n' });
    const clean = plain(renderTerminal({ ...result, findings, assets, libraries: [], scores: { security: { score: 100, grade: 'A+' }, quantum: { score: 100, grade: 'A+' } }, coverage: { ...result.coverage, secretsOnly: {}, parseFailures: [] } }, []));
    expect(clean).toContain('No findings');
    expect(clean).not.toMatch(/Fix first|disallowed|explain/);
    expect(clean.split('\n').length).toBeLessThan(16);
  });
});

it('wraps at spaces and indents the following lines', () => {
  expect(wrapText('one two three', 7, '  ')).toBe('one two\n  three');
});
