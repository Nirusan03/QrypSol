import { Validation } from '@cyclonedx/cyclonedx-library';
import { beforeAll, describe, expect, it } from 'vitest';
import { FRAMEWORK_IDS, FRAMEWORKS } from '../src/compliance/frameworks.js';
import { controlsFor, RULE_CONTROLS } from '../src/compliance/mapping.js';
import { transitionFor } from '../src/compliance/nist.js';
import { assess, type ControlResult, type Posture } from '../src/compliance/posture.js';
import { scan, type ScanRun } from '../src/engine/index.js';
import { RULES } from '../src/engine/rules/catalog.js';
import type { Finding, Severity } from '../src/engine/types.js';
import { buildCbom } from '../src/reporters/cbom.js';
import { renderPosture } from '../src/reporters/compliance.js';
import { buildHtml } from '../src/reporters/html.js';
import { buildSarif } from '../src/reporters/sarif.js';
import { FIXTURE, scanText } from './helpers.js';
import { validateSarif } from './sarif-schema.js';

const NOW = new Date('2026-12-27T00:00:00Z');
let run: ScanRun;
let all: Posture;
beforeAll(async () => {
  run = await scan(FIXTURE, { infrastructure: true });
  all = assess(run, FRAMEWORK_IDS);
});

const control = (posture: Posture, framework: string, id: string): ControlResult => {
  const found = posture.frameworks.find((entry) => entry.id === framework)?.controls.find((entry) => entry.id === id);
  if (!found) throw new Error(`${framework} ${id} is missing`);
  return found;
};
const withFindings = (...findings: [ruleId: string, severity: Severity, subject?: string][]): ScanRun => ({
  ...run,
  findings: findings.map(([ruleId, severity, subject]) => ({ ...(run.findings[0] as Finding), ruleId, severity, ...(subject ? { subject } : {}) })),
  infrastructure: { findings: [], suppressed: 0, formats: {} },
});

describe('control mapping', () => {
  it('covers every rule in every framework, with controls that exist', () => {
    expect(Object.keys(RULE_CONTROLS).sort()).toEqual(Object.keys(RULES).sort());
    for (const [rule, mapped] of Object.entries(RULE_CONTROLS)) {
      for (const framework of ['soc2', 'iso27001', 'owasp'] as const) {
        expect(mapped[framework].length, `${rule} has no ${framework} control`).toBeGreaterThan(0);
        for (const id of mapped[framework]) expect(FRAMEWORKS[framework].controls.map((entry) => entry.id), `${rule} ${framework}`).toContain(id);
      }
    }
  });

  it.each([
    ['secret/stripe-live-key', ['CC6.1'], ['A.5.17', 'A.8.28'], ['A07']],
    ['secret/private-key', ['CC6.1'], ['A.5.17', 'A.8.24'], ['A02']],
    ['web/command-injection', ['CC6.6'], ['A.8.28'], ['A03']],
    ['web/cors-wildcard', ['CC6.6'], ['A.8.9', 'A.8.28'], ['A05']],
    ['pqc/md5', ['CC6.1'], ['A.8.24'], ['A02']],
    ['pqc/ecdh', ['CC6.1', 'CC6.7'], ['A.8.24'], ['A02']],
    ['pqc/tls-1.0', ['CC6.6', 'CC6.7'], ['A.8.21', 'A.8.24'], ['A02']],
    ['deps/vulnerable-version', ['CC7.1'], ['A.8.8'], ['A06']],
    ['iac/open-ingress', ['CC6.6'], ['A.8.20', 'A.8.22'], ['A01', 'A05']],
    ['iac/container-root', ['CC6.1', 'CC7.1'], ['A.8.2', 'A.8.9'], ['A05']],
  ])('maps %s to the controls an auditor would look at', (rule, soc2, iso27001, owasp) => {
    expect(RULE_CONTROLS[rule as keyof typeof RULE_CONTROLS]).toMatchObject({ soc2, iso27001, owasp });
  });

  it('follows the CWE lists that OWASP publishes for 2021', () => {
    // From "List of Mapped CWEs" on the category pages. CWEs that are in no 2021 list are left out.
    const official: Record<string, string> = { 'CWE-78': 'A03', 'CWE-79': 'A03', 'CWE-95': 'A03', 'CWE-284': 'A01', 'CWE-295': 'A07', 'CWE-311': 'A04', 'CWE-321': 'A02', 'CWE-326': 'A02', 'CWE-327': 'A02', 'CWE-328': 'A02', 'CWE-494': 'A08', 'CWE-668': 'A01', 'CWE-798': 'A07', 'CWE-942': 'A05', 'CWE-1104': 'A06' };
    for (const [id, { cwe }] of Object.entries(RULES)) {
      const category = official[cwe ?? ''];
      if (category) expect(RULE_CONTROLS[id as keyof typeof RULE_CONTROLS].owasp, `${id} (${cwe})`).toContain(category);
    }
  });

  it('uses the names of the current standards', () => {
    expect(FRAMEWORK_IDS).toEqual(['nist', 'soc2', 'iso27001', 'owasp']);
    const title = (framework: keyof typeof FRAMEWORKS, id: string): string | undefined => FRAMEWORKS[framework].controls.find((entry) => entry.id === id)?.title;
    expect(title('iso27001', 'A.8.24')).toBe('Use of cryptography');
    expect(title('iso27001', 'A.8.28')).toBe('Secure coding');
    expect(title('iso27001', 'A.8.9')).toBe('Configuration management');
    expect(title('owasp', 'A02')).toBe('Cryptographic Failures');
    expect(title('owasp', 'A05')).toBe('Security Misconfiguration');
    expect(FRAMEWORKS.owasp.controls).toHaveLength(10);
    expect(FRAMEWORKS.soc2.controls.map(({ id }) => id)).toEqual(['CC6.1', 'CC6.6', 'CC6.7', 'CC7.1']);
  });
});

describe('NIST IR 8547', () => {
  it.each([
    ['pqc/ecdh', 'ECDH P-256', ['FIPS 203']],
    ['pqc/dh', 'Diffie-Hellman', ['FIPS 203']],
    ['pqc/rsa-encryption', 'RSA', ['FIPS 203']],
    ['pqc/classical-signature', 'ECDSA', ['FIPS 204', 'FIPS 205']],
    ['pqc/jwt-classical', 'RS256', ['FIPS 204', 'FIPS 205']],
    ['pqc/eddsa', 'Ed25519', ['FIPS 204', 'FIPS 205']],
    ['pqc/rsa-keygen', 'RSA-4096', ['FIPS 203', 'FIPS 204', 'FIPS 205']],
    ['pqc/tls-1.2', 'TLS 1.2', ['FIPS 203']],
  ])('gives %s (%s) both dates and a target', (rule, subject, targets) => {
    expect(transitionFor(rule, subject, NOW)).toEqual({ document: 'NIST IR 8547', status: 'acceptable', deprecatedAfter: 2030, disallowedAfter: 2035, targets, controls: expect.any(Array) as unknown });
  });

  it('moves with the calendar', () => {
    const status = (date: string): string | undefined => transitionFor('pqc/ecdh', 'ECDH', new Date(date))?.status;
    expect(status('2030-12-31T23:59:59Z')).toBe('acceptable');
    expect(status('2031-01-01T00:00:00Z')).toBe('deprecated');
    expect(status('2035-12-31T23:59:59Z')).toBe('deprecated');
    expect(status('2036-01-01T00:00:00Z')).toBe('disallowed');
  });

  it('knows what is already disallowed, whatever the calendar says', () => {
    expect(transitionFor('pqc/rsa-keygen', 'RSA-1024', NOW)?.status).toBe('disallowed');
    expect(transitionFor('pqc/rsa-keygen', 'RSA-2048', NOW)?.status).toBe('acceptable');
    expect(transitionFor('pqc/dsa', 'DSA', NOW)?.status).toBe('disallowed');
    expect(transitionFor('pqc/md5', 'MD5', NOW)).toMatchObject({ status: 'disallowed', targets: ['FIPS 180-4'] });
    expect(transitionFor('pqc/sha1', 'SHA-1', NOW)).toMatchObject({ status: 'deprecated', disallowedAfter: 2030 });
    expect(transitionFor('pqc/sha1', 'SHA-1', new Date('2031-01-01T00:00:00Z'))?.status).toBe('disallowed');
  });

  it('says nothing about findings that are not cryptography', () => {
    for (const rule of ['web/eval', 'secret/generic', 'iac/open-ingress', 'deps/unpinned']) expect(transitionFor(rule, undefined, NOW), rule).toBeNull();
    expect(controlsFor('web/eval', undefined, NOW).nist).toEqual([]);
  });

  it('counts a legal algorithm with an end date as a warning, not as a failure', () => {
    const posture = assess(withFindings(['pqc/ecdh', 'HIGH', 'ECDH P-256']), ['nist']);
    expect(control(posture, 'nist', 'Key establishment').status).toBe('warn');
    expect(control(posture, 'nist', 'Digital signatures').status).toBe('pass');
    expect(control(assess(withFindings(['pqc/rsa-keygen', 'CRITICAL', 'RSA-1024']), ['nist']), 'nist', 'Key establishment').status).toBe('fail');
  });
});

describe('posture', () => {
  it('fails on critical and high, warns on medium and low, and passes otherwise', () => {
    const status = (severity: Severity): string => control(assess(withFindings(['web/eval', severity]), ['owasp']), 'owasp', 'A03').status;
    expect((['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map(status)).toEqual(['fail', 'fail', 'warn', 'warn']);
    expect(control(assess(withFindings(), ['owasp']), 'owasp', 'A03')).toMatchObject({ status: 'pass', total: 0, rules: [] });
  });

  it('only warns about cryptography that is still allowed', () => {
    // An auditor does not fail a company for ECDH today, although it needs a migration plan.
    const status = (ruleId: string, subject: string): string => control(assess(withFindings([ruleId, 'HIGH', subject]), ['soc2']), 'soc2', 'CC6.1').status;
    expect(status('pqc/ecdh', 'ECDH P-256')).toBe('warn');
    expect(status('pqc/rsa-keygen', 'RSA-1024')).toBe('fail');
    expect(status('pqc/md5', 'MD5')).toBe('fail');
  });

  it('counts the fixture the same way as the scan', () => {
    const everything = [...run.findings, ...(run.infrastructure?.findings ?? [])];
    const expected = everything.filter(({ ruleId }) => (RULE_CONTROLS[ruleId as keyof typeof RULE_CONTROLS].soc2 as readonly string[]).includes('CC6.1'));
    const { total, counts, status, rules } = control(all, 'soc2', 'CC6.1');
    expect(total).toBe(expected.length);
    expect(counts.CRITICAL).toBe(expected.filter(({ severity }) => severity === 'CRITICAL').length);
    expect(status).toBe('fail');
    expect(rules).toContain('secret/stripe-live-key');
    // Infrastructure files count too, although a plain scan does not list them.
    expect(control(all, 'soc2', 'CC6.6').rules).toContain('iac/open-ingress');
  });

  it('does not rate packages of a project that has no manifests', () => {
    const none = { ...withFindings(), coverage: { ...run.coverage, manifests: 0 } };
    expect(control(assess(none, ['owasp']), 'owasp', 'A06').status).toBe('not-assessed');
    expect(control(assess(withFindings(), ['owasp']), 'owasp', 'A06').status).toBe('pass');
  });

  it('never calls something passed that was not checked', () => {
    expect(control(all, 'owasp', 'A09').status).toBe('not-assessed');
    expect(control(all, 'owasp', 'A10').status).toBe('not-assessed');
    const off = { ...withFindings(), coverage: { ...run.coverage, disabledRules: Object.keys(RULES).filter((id) => id.startsWith('web/')) } };
    expect(control(assess(off, ['owasp']), 'owasp', 'A03').status).toBe('not-assessed');
    const empty = { ...withFindings(), coverage: { ...run.coverage, filesScanned: 0 } };
    expect(assess(empty, ['soc2']).frameworks[0]?.controls.every(({ status }) => status === 'not-assessed')).toBe(true);
  });

  it('leaves findings, scores and the gate of the scan alone', async () => {
    const plain = await scan(FIXTURE);
    expect(run.findings).toEqual(plain.findings);
    expect(run.scores).toEqual(plain.scores);
    expect(plain.infrastructure).toBeUndefined();
  });
});

describe('reports with --compliance', () => {
  const only = (...ids: (typeof FRAMEWORK_IDS)[number][]): ScanRun => ({ ...run, compliance: assess(run, ids) });

  it('prints a table per framework', () => {
    const text = renderPosture(all).replace(/\u001b\[[\d;]*m/g, '');
    for (const { label } of all.frameworks) expect(text).toContain(label);
    for (const word of ['CC6.1', 'A.8.24', 'A02', 'Key establishment', 'FAIL', 'NOT CHECKED', 'not a certification']) expect(text).toContain(word);
    for (const line of text.split('\n')) expect(line.length).toBeLessThanOrEqual(100);
  });

  it('puts the mapping into the CBOM, and the CBOM stays valid', async () => {
    const cbom = buildCbom(only('nist', 'soc2', 'iso27001', 'owasp')) as { components: { name: string; properties: { name: string; value: string }[] }[]; metadata: { properties: { name: string; value: string }[] } };
    const of = (name: string, property: string): string | undefined => cbom.components.find((entry) => entry.name === name)?.properties.find((entry) => entry.name === `qrypsol:compliance:${property}`)?.value;
    expect(of('ECDH P-384', 'nist:deprecatedAfter')).toBe('2030');
    expect(of('ECDH P-384', 'nist:disallowedAfter')).toBe('2035');
    expect(of('ECDH P-384', 'nist:target')).toBe('FIPS 203');
    expect(of('RSA-1024', 'nist:status')).toBe('disallowed');
    expect(of('MD5', 'iso27001')).toBe('A.8.24');
    expect(of('TLS 1.2', 'soc2')).toBe('CC6.6, CC6.7');
    expect(of('AES-256-GCM', 'soc2')).toBeUndefined();
    expect(cbom.metadata.properties).toContainEqual({ name: 'qrypsol:compliance:soc2:CC6.1', value: expect.stringMatching(/^fail, \d+ findings$/) as unknown });
    const validator = new Validation.JsonStrictValidator('1.6' as ConstructorParameters<typeof Validation.JsonStrictValidator>[0]);
    expect(await validator.validate(JSON.stringify(cbom))).toBeNull();
    expect(JSON.stringify(buildCbom(only('soc2')))).not.toMatch(/compliance:(?:nist|iso27001|owasp)/);
    expect(JSON.stringify(buildCbom(run))).not.toContain('compliance');
  });

  it('puts the mapping into SARIF as taxonomies, and the file stays valid', () => {
    const log = buildSarif(only('soc2', 'owasp', 'nist')) as {
      runs: [{ taxonomies: { name: string; taxa: { id: string }[] }[]; tool: { driver: { rules: { id: string; relationships: { target: { id: string; toolComponent: { name: string } } }[]; properties: { tags: string[] } }[] } }; results: { ruleId: string; properties: { compliance: Record<string, unknown> } }[] }];
    };
    expect(validateSarif(log)).toEqual([]);
    const [{ taxonomies, tool, results }] = log.runs;
    expect(taxonomies.map(({ name }) => name)).toEqual(['NIST IR 8547', 'SOC 2', 'OWASP Top 10']);
    const md5 = tool.driver.rules.find(({ id }) => id === 'pqc/md5');
    expect(md5?.relationships.map(({ target }) => `${target.toolComponent.name} ${target.id}`)).toContain('OWASP Top 10 A02');
    expect(md5?.properties.tags).toEqual(expect.arrayContaining(['soc2/CC6.1', 'owasp-2021/A02']));
    for (const { properties } of tool.driver.rules) expect(properties.tags.length).toBeLessThanOrEqual(20);
    expect(results.find(({ ruleId }) => ruleId === 'pqc/ecdh')?.properties.compliance).toMatchObject({ soc2: ['CC6.1', 'CC6.7'], owasp: ['A02'], nist: { deprecatedAfter: 2030, disallowedAfter: 2035, targets: ['FIPS 203'] } });
    // The evidence for the controls is complete, so it has the infrastructure findings as well.
    expect(results.some(({ ruleId }) => ruleId === 'iac/open-ingress')).toBe(true);
    // Every relationship points at something that exists.
    for (const { relationships } of tool.driver.rules) for (const { target } of relationships) expect(taxonomies.find(({ name }) => name === target.toolComponent.name)?.taxa.map(({ id }) => id)).toContain(target.id);
    expect(JSON.stringify(buildSarif(run))).not.toMatch(/taxonomies|compliance/);
  });

  it('adds a section and the controls of each finding to the dashboard', () => {
    const html = buildHtml(only('soc2', 'iso27001'), '');
    expect(html).toContain('id="compliance-title"');
    expect(html).toContain('A.8.24');
    expect(html).toContain('SOC 2 CC6.1');
    expect(html).not.toContain('OWASP');
    expect(buildHtml(run, '')).not.toContain('compliance-title');
  });

  it('contains no secret, also not from infrastructure files', () => {
    const complete = only(...FRAMEWORK_IDS);
    const everything = [renderPosture(all), buildHtml(complete, ''), JSON.stringify(buildCbom(complete)), JSON.stringify(buildSarif(complete))].join('\n');
    for (const secret of ['Zk3vQ9xLm2Rt7Yb4', '9aB3cD7eF1gH5jK2', 'Q7R2T9W4X6Y1Z8B3', 'f4K9z1Qw8Xr3Tn6V', 'a8Kd02mZqL4xVt7R', '9f8e7d6c5b4a3928', 'QwxpsJ005CzJrCER', 'q7Rk2vXp9LmTz4Wc', 'Vb7nQ2xKd9']) expect(everything).not.toContain(secret);
  });

  it('works for a single file without infrastructure', () => {
    const { findings, assets } = scanText('a.ts', "import { createHash } from 'node:crypto'; createHash('md5');");
    const { infrastructure: _, ...rest } = run;
    const posture = assess({ ...rest, findings, assets }, ['owasp']);
    expect(control(posture, 'owasp', 'A02')).toMatchObject({ status: 'fail', total: 1 });
  });
});
