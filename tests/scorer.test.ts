import { describe, expect, it } from 'vitest';
import { RULES } from '../src/engine/rules/catalog.js';
import { dedupe, findingId, grade, score } from '../src/engine/scorer.js';
import type { Severity } from '../src/engine/types.js';

const many = (severity: Severity, count: number, ruleId = 'r'): { ruleId: string; severity: Severity }[] => Array.from({ length: count }, () => ({ ruleId, severity }));

describe('score', () => {
  it('gives a clean project 100 and A+', () => {
    expect(score([])).toEqual({ score: 100, grade: 'A+' });
  });

  it('caps the score by the worst open finding', () => {
    expect(score(many('CRITICAL', 1))).toEqual({ score: 59, grade: 'F' });
    expect(score(many('HIGH', 1)).score).toBe(79);
    expect(score(many('MEDIUM', 1)).score).toBe(92);
    expect(score(many('LOW', 1)).score).toBe(98);
  });

  it('never improves when findings are added, and stays between 0 and 100', () => {
    let previous = 100;
    for (let count = 1; count <= 300; count += 13) {
      const current = score([...many('HIGH', count), ...many('MEDIUM', count, 'other')]).score;
      expect(current).toBeLessThanOrEqual(previous);
      previous = current;
    }
    const mixed = Object.keys(RULES).flatMap((ruleId) => many('CRITICAL', 50, ruleId));
    expect(score(mixed)).toEqual({ score: 0, grade: 'F' });
  });

  it('counts repeats of one rule less than different rules', () => {
    expect(score(many('HIGH', 4)).score).toBeGreaterThan(score(['a', 'b', 'c', 'd'].flatMap((id) => many('HIGH', 1, id))).score);
  });

  it('maps scores to grades', () => {
    expect([100, 97, 96, 90, 85, 80, 75, 70, 65, 60, 59, 0].map(grade)).toEqual(['A+', 'A+', 'A', 'A-', 'B', 'B-', 'C', 'C-', 'D', 'D-', 'F', 'F']);
  });
});

describe('dedupe', () => {
  it('merges by file, line and rule, and keeps the worst severity', () => {
    const base = { ruleId: 'pqc/jwt-classical', file: 'a.ts', line: 3 };
    const result = dedupe(
      [{ ...base, subject: 'RS256' }, { ...base, subject: 'ES256', severity: 'HIGH' }, { ...base, subject: 'RS256' }, { ...base, line: 4 }, { ...base, file: 'b.ts' }],
      () => 'MEDIUM',
    );
    expect(result).toHaveLength(3);
    expect(result[0]).toMatchObject({ subject: 'RS256, ES256', severity: 'HIGH' });
  });

  it('gives stable, distinct ids', () => {
    const finding = { ruleId: 'a', file: 'x', line: 1 };
    expect(findingId(finding)).toBe(findingId({ ...finding }));
    expect(findingId(finding)).not.toBe(findingId({ ...finding, line: 2 }));
  });
});

describe('catalog', () => {
  it.each(Object.entries(RULES))('%s explains the problem and how to fix it', (_, rule) => {
    expect(rule.why.length).toBeGreaterThan(40);
    expect(rule.fix.length).toBeGreaterThan(1);
    expect(rule.cwe).toMatch(/^CWE-\d+$/);
    if (rule.category === 'quantum') expect(rule).toHaveProperty('replacement');
  });
});
