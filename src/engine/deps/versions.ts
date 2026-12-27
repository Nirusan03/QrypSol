/** Release numbers, then pre-release identifiers. Numbers stay strings, so their size does not matter. */
export interface Version {
  release: readonly string[];
  /** Empty for a release. */
  pre: readonly string[];
  /** A post-release such as `1.7.1.post3`. */
  post: boolean;
}

/** Versions from `min` up to, but not including, `max`. Null means there is no limit. */
export interface VersionRange {
  min: Version | null;
  max: Version | null;
  /** Only `min` itself matches. */
  exact: boolean;
}

export type Dialect = 'npm' | 'pip' | 'cargo';

const MAX_LENGTH = 200;

export function parseVersion(text: string): Version | null {
  const match = text.length <= MAX_LENGTH ? /^v?(\d+(?:\.\d+)*)([^+]*)/i.exec(text.trim()) : null;
  if (!match) return null;
  const suffix = (match[2] ?? '').replace(/^[-._]/, '');
  const release = (match[1] as string).split('.').map((part) => part.replace(/^0+(?=\d)/, ''));
  if (suffix === '') return { release, pre: [], post: false };
  if (/^(?:post|rev|r)[-_.]?\d*$/i.test(suffix)) return { release, pre: [], post: true };
  // PyPI writes 2.0.0a1 where semver has 2.0.0-a.1.
  return { release, pre: suffix.replace(/^([a-z]+)(\d+)$/i, '$1.$2').split('.'), post: false };
}

const compareNumbers = (a: string, b: string): number => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0);

export function compareVersions(a: Version, b: Version): number {
  for (let i = 0; i < Math.max(a.release.length, b.release.length); i++) {
    const order = compareNumbers(a.release[i] ?? '0', b.release[i] ?? '0');
    if (order !== 0) return order;
  }
  if (a.post !== b.post) return a.post ? 1 : -1;
  if (a.pre.length === 0 || b.pre.length === 0) return (a.pre.length === 0 ? 1 : 0) - (b.pre.length === 0 ? 1 : 0);
  for (let i = 0; i < Math.max(a.pre.length, b.pre.length); i++) {
    const x = a.pre[i];
    const y = b.pre[i];
    if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
    const [xNumber, yNumber] = [/^\d+$/.test(x), /^\d+$/.test(y)];
    if (xNumber !== yNumber) return xNumber ? -1 : 1;
    const order = xNumber ? compareNumbers(x.replace(/^0+(?=\d)/, ''), y.replace(/^0+(?=\d)/, '')) : x < y ? -1 : x > y ? 1 : 0;
    if (order !== 0) return order;
  }
  return 0;
}

const release = (parts: readonly string[]): Version => ({ release: parts, pre: [], post: false });

/** The first version after every version that starts with the first `count` numbers. */
function bump(parts: readonly string[], count: number): Version {
  const kept = parts.slice(0, count);
  kept[count - 1] = String(BigInt(kept[count - 1] ?? '0') + 1n);
  return release(kept);
}

/** `^1.2.3`: everything up to the next change of the first number that is not zero. */
function caret(version: Version): Version {
  const parts = version.release;
  const first = parts.findIndex((part) => part !== '0');
  return bump(parts, first === -1 ? parts.length : first + 1);
}

interface Bounds {
  min: Version | null;
  max: Version | null;
  exact: boolean;
}

const ANY: Bounds = { min: null, max: null, exact: false };

function comparator(text: string, dialect: Dialect): Bounds | null {
  const [, operator = '', rest = ''] = /^(~=|===?|!=|<=|>=|[<>=^~])?[ \t]*(\S*)$/.exec(text) ?? [];
  if (rest === '' || rest === '*' || /^[xX]$/.test(rest)) return operator === '!=' || text === operator ? null : ANY;
  const wildcard = /^v?(\d+(?:\.\d+)*)\.[*xX](?:\.[*xX])*$/.exec(rest);
  const version = parseVersion(wildcard?.[1] ?? rest);
  if (!version) return null;
  const parts = version.release;
  if (operator === '!=') return ANY;
  if (wildcard && !/^[<>]/.test(operator)) return { min: version, max: bump(parts, parts.length), exact: false };
  switch (operator) {
    case '>':
    case '>=':
      return { min: version, max: null, exact: false };
    case '<':
      return { min: null, max: version, exact: false };
    case '<=':
      return { min: null, max: { ...release([...parts, '0']), post: true }, exact: false };
    case '^':
      return { min: version, max: caret(version), exact: false };
    case '~':
      return { min: version, max: bump(parts, Math.min(2, parts.length)), exact: false };
    case '~=':
      return { min: version, max: bump(parts, Math.max(1, parts.length - 1)), exact: false };
  }
  if (operator === '' && dialect === 'cargo') return { min: version, max: caret(version), exact: false };
  // npm reads "4" and "4.1" as "any 4.x" and "any 4.1.x".
  if (dialect === 'npm' && parts.length < 3) return { min: version, max: bump(parts, parts.length), exact: false };
  return { min: version, max: null, exact: true };
}

/** Reads a version range. Alternatives are merged into the smallest range that holds them all. */
export function parseRange(spec: string, dialect: Dialect): VersionRange | null {
  if (spec.length > 1000) return null;
  let result: Bounds | null = null;
  for (const alternative of spec.split('||')) {
    const text = alternative.trim().replace(/^(\S+)[ \t]+-[ \t]+(\S+)$/, '>=$1 <=$2');
    // "> 1.0" and ">1.0" mean the same.
    const items = text.replace(/([<>=^~!])[ \t]+/g, '$1').split(/[\s,]+/).filter(Boolean);
    let bounds: Bounds = ANY;
    for (const item of items) {
      const next = comparator(item, dialect);
      if (!next) return null;
      if (next.exact) {
        bounds = next;
        break;
      }
      bounds = {
        min: !bounds.min || (next.min && compareVersions(next.min, bounds.min) > 0) ? next.min : bounds.min,
        max: !bounds.max || (next.max && compareVersions(next.max, bounds.max) < 0) ? next.max : bounds.max,
        exact: false,
      };
    }
    if (!result) {
      result = bounds;
      continue;
    }
    const a: Version | null = upper(result);
    const b: Version | null = upper(bounds);
    result = {
      min: result.min && bounds.min ? (compareVersions(result.min, bounds.min) < 0 ? result.min : bounds.min) : null,
      max: a && b ? (compareVersions(a, b) > 0 ? a : b) : null,
      exact: false,
    };
  }
  return result;
}

const upper = ({ min, max, exact }: Bounds): Version | null => (exact && min ? { ...min, release: [...min.release, '0'], post: true } : max);

interface Interval {
  min: Version | null;
  max: Version | null;
  /** The upper end is a fixed version, not the last affected one. */
  fixed: boolean;
}

const parsed = new Map<string, readonly Interval[]>();

/** Reads the ranges in advisories.ts, such as `<3.2.3 || >=4.0.0 <4.0.1`. */
export function intervals(affected: string): readonly Interval[] {
  let result = parsed.get(affected);
  if (!result) {
    result = affected.split(' || ').map((part) => {
      const [, min, last, max] = /^\*?(?:>=(\S+))?(?: ?<(=?)(\S+))?$/.exec(part) ?? [];
      const end = max ? parseVersion(max) : null;
      return { min: min ? parseVersion(min) : null, max: end && last ? { ...end, release: [...end.release, '0'], post: true } : end, fixed: !last && end !== null };
    });
    parsed.set(affected, result);
  }
  return result;
}

const inside = ({ min, max }: Interval, version: Version): boolean => (!min || compareVersions(version, min) >= 0) && (!max || compareVersions(version, max) < 0);

export const containsVersion = (affected: string, version: Version): boolean => intervals(affected).some((interval) => inside(interval, version));

/** `all`: nothing in the range is safe. `some`: the lowest version is affected, but newer ones are not. */
export function coverage(affected: string, range: VersionRange): 'all' | 'some' | 'none' {
  const { min, max, exact } = range;
  if (!min) return 'none';
  const interval = intervals(affected).find((candidate) => inside(candidate, min));
  if (!interval) return 'none';
  return exact || !interval.max || (max && compareVersions(max, interval.max) <= 0) ? 'all' : 'some';
}

/** The lowest fixed version from `from` upwards that none of the given ranges cover. */
export function firstSafeVersion(affected: readonly string[], from: Version): string | null {
  let best: { version: Version; text: string } | null = null;
  for (const range of affected) {
    for (const part of range.split(' || ')) {
      const text = / ?<(?!=)(\S+)$/.exec(part)?.[1];
      const version = text ? parseVersion(text) : null;
      if (!text || !version || compareVersions(version, from) < 0) continue;
      if (best && compareVersions(version, best.version) >= 0) continue;
      if (!affected.some((other) => containsVersion(other, version))) best = { version, text };
    }
  }
  return best?.text ?? null;
}
