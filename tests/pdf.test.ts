import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { runScan } from '../src/commands/scan.js';
import { FRAMEWORK_IDS } from '../src/compliance/frameworks.js';
import { assess } from '../src/compliance/posture.js';
import { buildRoadmap } from '../src/compliance/roadmap.js';
import { verdictFor } from '../src/compliance/verdict.js';
import { scan, type ScanRun } from '../src/engine/index.js';
import type { Finding } from '../src/engine/types.js';
import { PdfDocument, textWidth, wrapWidth } from '../src/pdf/document.js';
import { buildPdf } from '../src/reporters/pdf.js';
import { FIXTURE } from './helpers.js';
import { type ParsedPdf, parsePdf } from './pdf-text.js';

const SECRETS = ['Zk3vQ9xLm2Rt7Yb4', '9aB3cD7eF1gH5jK2', 'Q7R2T9W4X6Y1Z8B3', 'f4K9z1Qw8Xr3Tn6V', 'a8Kd02mZqL4xVt7R', '9f8e7d6c5b4a3928', 'QwxpsJ005CzJrCER', 'q7Rk2vXp9LmTz4Wc', 'Vb7nQ2xKd9'];

let run: ScanRun;
let file: Buffer;
let pdf: ParsedPdf;
beforeAll(async () => {
  run = await scan(FIXTURE, { infrastructure: true });
  file = buildPdf(run, assess(run, FRAMEWORK_IDS));
  pdf = parsePdf(file);
});

describe('PDF writer', () => {
  const make = (draw: (doc: PdfDocument) => void): ParsedPdf => {
    const doc = new PdfDocument({ title: 'Test', created: new Date('2026-12-27T10:00:00Z') });
    draw(doc);
    return parsePdf(doc.toBuffer());
  };

  it('writes pages, a title and an outline that a viewer can follow', () => {
    const parsed = make((doc) => {
      doc.addPage();
      doc.text(50, 50, 'First');
      doc.bookmark('Part one', 40);
      doc.addPage();
      doc.text(50, 50, 'Second');
      doc.bookmark('Part two', 40);
    });
    expect(parsed.pages).toEqual(['First', 'Second']);
    expect(parsed.everything).toContain('/Title (Test)');
    expect(parsed.everything).toMatch(/\/Type \/Outlines[^>]*\/Count 2/);
    expect(parsed.everything).toContain('(D:20261227100000Z)');
  });

  it('cannot be broken by text', () => {
    const nasty = 'a) Tj ET (b \\ ( \\) %%EOF\nendstream';
    const parsed = make((doc) => {
      doc.addPage();
      doc.text(50, 50, nasty);
      doc.text(50, 70, 'Größe “quoted” – 5 €');
    });
    expect(parsed.pages[0]).toBe('a) Tj ET (b \\ ( \\) %%EOF endstream\nGröße “quoted” – 5 €');
  });

  it('replaces characters that the built-in fonts do not have', () => {
    const parsed = make((doc) => {
      doc.addPage();
      doc.text(50, 50, 'a → b ≥ c ✓ நிரு Łódź');
    });
    expect(parsed.pages[0]).toMatch(/^a -> b >= c \? \?+ \?ódz$/);
  });

  it('measures and wraps text by its real width', () => {
    expect(textWidth('i', 'regular', 1000)).toBe(222);
    expect(textWidth('W', 'bold', 1000)).toBe(944);
    expect(textWidth('ab', 'mono', 10)).toBe(12);
    const lines = wrapWidth('the quick brown fox jumps over src/a/very/long/path/that/does/not/fit/anywhere.ts', 'regular', 10, 100);
    expect(lines.every((line) => textWidth(line, 'regular', 10) <= 100)).toBe(true);
    expect(lines.join('').replace(/\s/g, '')).toBe('thequickbrownfoxjumpsoversrc/a/very/long/path/that/does/not/fit/anywhere.ts');
  });

  it('is fast on long text', () => {
    const started = performance.now();
    wrapWidth('x'.repeat(200_000), 'regular', 10, 100);
    wrapWidth('x '.repeat(100_000), 'regular', 10, 100);
    expect(performance.now() - started).toBeLessThan(2000);
  });
});

describe('migration roadmap', () => {
  it('sorts the work by what NIST and an attacker make urgent', () => {
    const [now, soon, later] = buildRoadmap(run);
    const rules = (phase: typeof now): string[] => phase?.items.map(({ ruleId }) => ruleId) ?? [];
    expect([now?.name, soon?.name, later?.name]).toEqual(['Immediate', 'Short-term', 'Pre-2030']);
    // Broken or already disallowed.
    expect(rules(now)).toEqual(expect.arrayContaining(['pqc/md5', 'pqc/sha1', 'pqc/tls-1.0', 'pqc/rsa-keygen']));
    // Traffic recorded today can be read later.
    expect(rules(soon)).toEqual(expect.arrayContaining(['pqc/ecdh', 'pqc/tls-1.2']));
    // A signature cannot be forged in the past.
    expect(rules(later)).toEqual(expect.arrayContaining(['pqc/jwt-classical']));
  });

  it('counts every finding about cryptography once', () => {
    const total = buildRoadmap(run).flatMap(({ items }) => items).reduce((sum, item) => sum + item.count, 0);
    expect(total).toBe(run.findings.filter(({ category }) => category === 'quantum').length);
  });

  it('has three empty phases for a project without cryptography', () => {
    expect(buildRoadmap({ ...run, findings: [] }).map(({ items }) => items.length)).toEqual([0, 0, 0]);
  });
});

describe('risk verdict', () => {
  const only = (...findings: Partial<Finding>[]): ScanRun => ({ ...run, findings: findings.map((finding) => ({ ...(run.findings[0] as Finding), ...finding })), infrastructure: { findings: [], suppressed: 0, formats: {} } });
  it('follows the worst open finding', () => {
    expect(verdictFor(run).level).toBe('Critical risk');
    expect(verdictFor(only({ ruleId: 'web/eval', severity: 'HIGH' })).level).toBe('High risk');
    expect(verdictFor(only({ ruleId: 'web/eval', severity: 'MEDIUM' })).level).toBe('Moderate risk');
    expect(verdictFor(only({ ruleId: 'web/eval', severity: 'LOW' })).level).toBe('Low risk');
    expect(verdictFor(only()).level).toBe('No problems found');
  });
  it('does not call cryptography that is still allowed a high risk', () => {
    const verdict = verdictFor(only({ ruleId: 'pqc/ecdh', subject: 'ECDH P-256', severity: 'HIGH', category: 'quantum' }));
    expect(verdict.level).toBe('Migration needed');
    expect(verdict.text.join(' ')).toMatch(/2030.*2035/);
  });
  it('says nothing about safety when nothing was scanned', () => {
    expect(verdictFor({ ...only(), coverage: { ...run.coverage, filesScanned: 0 } }).level).toBe('Nothing was checked');
  });
});

describe('audit report', () => {
  const all = (): string => pdf.pages.join('\n');

  it('is a valid PDF', () => {
    expect(file.subarray(0, 5).toString()).toBe('%PDF-');
    expect(file.length).toBeGreaterThan(5000);
    expect(pdf.pages.length).toBeGreaterThanOrEqual(4);
  });

  it('opens with the project, the time, both grades and the verdict', () => {
    const [cover = ''] = pdf.pages;
    const { security, quantum } = run.scores;
    for (const text of ['Executive Security & PQC Audit Report', 'vulnerable-app', run.scannedAt.slice(0, 10), 'Security hygiene', 'Quantum readiness', security.grade, `${quantum.score} of 100`, 'Critical risk']) expect(cover).toContain(text);
  });

  it('has the compliance matrix, the roadmap and the top findings', () => {
    for (const text of ['Compliance matrix', 'NIST IR 8547', 'SOC 2 Trust Services Criteria', 'ISO/IEC 27001:2022 Annex A', 'OWASP Top 10:2021', 'CC6.1', 'A.8.24', 'Quantum migration roadmap', 'Immediate', 'Short-term', 'Pre-2030', '2030', '2035', 'Critical and high findings', 'Business impact', 'Recommended fix', 'FIPS 203']) expect(all()).toContain(text);
    expect(all()).toMatch(/src\/\S+:\d+|server\.ts:\d+/);
  });

  it('shows high findings too when there are many critical ones, and names the kinds it leaves out', () => {
    const [, part = ''] = all().split('Critical and high findings');
    expect(part).toMatch(/High, \d+ places?/);
    expect(part).toContain('Other critical and high findings');
    const kinds = new Set([...run.findings, ...(run.infrastructure?.findings ?? [])].filter(({ severity }) => severity === 'CRITICAL' || severity === 'HIGH').map(({ title }) => title));
    const flat = part.replace(/\s+/g, ' ');
    for (const title of kinds) expect(flat).toContain(title);
  });

  it('names the algorithm to move to, and what a short key means today', () => {
    for (const text of ['ML-KEM (FIPS 203)', 'ML-DSA (FIPS 204)', 'TLS 1.3 with ML-KEM']) expect(all().replace(/\n/g, ' ')).toContain(text);
    expect(all().replace(/\n/g, ' ')).toContain('can be broken with computers of today');
  });

  it('numbers its pages', () => {
    pdf.pages.forEach((page, index) => expect(page).toContain(`Page ${index + 1} of ${pdf.pages.length}`));
  });

  it('contains no secret', () => {
    for (const secret of SECRETS) {
      expect(pdf.everything).not.toContain(secret);
      // Text can be split over lines, so look without line breaks too.
      expect(all().replace(/\s/g, '')).not.toContain(secret);
    }
    expect(pdf.everything).not.toContain(os.homedir());
    expect(all()).toContain('REDACTED');
  });

  it('is the same file for the same scan', () => {
    expect(buildPdf(run, assess(run, FRAMEWORK_IDS)).equals(file)).toBe(true);
  });

  it('works for a clean project, and for a huge one', () => {
    const clean = { ...run, findings: [], assets: [], libraries: [], infrastructure: { findings: [], suppressed: 0, formats: {} }, scores: { security: { score: 100, grade: 'A+' }, quantum: { score: 100, grade: 'A+' } } };
    expect(parsePdf(buildPdf(clean, assess(clean, FRAMEWORK_IDS))).pages.join('\n')).toContain('No problems found');
    const long = { ...run, target: 'a-very-long-project-name-'.repeat(12), findings: Array.from({ length: 5000 }, (_, index) => ({ ...(run.findings[index % run.findings.length] as Finding), file: `${'deep/'.repeat(40)}file${index}.ts` })) };
    const started = performance.now();
    expect(parsePdf(buildPdf(long, assess(long, FRAMEWORK_IDS))).pages.length).toBeLessThan(40);
    expect(performance.now() - started).toBeLessThan(5000);
  });
});

describe('scan --pdf and --compliance', () => {
  let dir: string;
  let output: string[];
  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-pdf-'));
    output = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await fs.rm(dir, { recursive: true, force: true });
  });
  const text = (): string => output.join('\n').replace(/\u001b\[[\d;]*m/g, '');
  const read = (name: string): Promise<string> => fs.readFile(path.join(dir, name), 'utf8');

  it('writes the PDF only when asked', async () => {
    await runScan(FIXTURE, { agent: 'claude', output: dir });
    expect(await fs.readdir(dir)).not.toContain('qrypsol-audit-report.pdf');
    expect(text()).not.toContain('Compliance');
    await runScan(FIXTURE, { agent: 'claude', output: dir, pdf: true });
    const written = parsePdf(await fs.readFile(path.join(dir, 'qrypsol-audit-report.pdf')));
    expect(written.pages.join('\n')).toContain('OWASP Top 10:2021');
    expect(text()).toContain('qrypsol-audit-report.pdf');
    // Without --compliance, the other reports stay as they were.
    expect(await read('qrypsol-cbom.json')).not.toContain('compliance');
  });

  it('puts the chosen frameworks into every report', async () => {
    await runScan(FIXTURE, { agent: 'claude', output: dir, compliance: ['soc2'], sarif: true, pdf: true });
    expect(text()).toContain('SOC 2 Trust Services Criteria');
    expect(text()).not.toContain('OWASP');
    expect(await read('qrypsol-cbom.json')).toContain('qrypsol:compliance:soc2');
    expect(await read('qrypsol.sarif')).toContain('"taxonomies"');
    expect(await read('qrypsol-report.html')).toContain('compliance-title');
    const pages = parsePdf(await fs.readFile(path.join(dir, 'qrypsol-audit-report.pdf'))).pages.join('\n');
    expect(pages).toContain('CC6.7');
    expect(pages).not.toContain('OWASP Top 10:2021');
  });

  it('does not let a baseline turn a failed control into a passed one', async () => {
    const { createBaseline } = await import('../src/engine/baseline.js');
    const baseline = path.join(dir, 'baseline.json');
    await fs.writeFile(baseline, createBaseline(await scan(FIXTURE)));
    const { result } = await runScan(FIXTURE, { agent: 'claude', output: dir, compliance: ['owasp'], baseline });
    expect(result.findings).toEqual([]);
    expect(result.compliance?.frameworks[0]?.controls.find(({ id }) => id === 'A02')?.status).toBe('fail');
  });

  it('does not scan its own PDF', async () => {
    await fs.writeFile(path.join(dir, 'a.js'), 'export {};');
    await runScan(dir, { agent: 'claude', output: dir, pdf: true });
    const { result } = await runScan(dir, { agent: 'claude', output: dir, pdf: true });
    expect(result.coverage).toMatchObject({ filesScanned: 1, skippedBinary: 0 });
  });
});
