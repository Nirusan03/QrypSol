/**
 * Matches paths against gitignore patterns. Written without regular expressions, because the patterns
 * come from the scanned project and a pattern such as `*a*a*a*a*b` must not be able to stall a scan.
 */

type Token = { type: 'star' } | { type: 'any' } | { type: 'char'; value: string } | { type: 'set'; negated: boolean; ranges: [string, string][] };

/** `**` stands for any number of folders. */
type Segment = '**' | Token[];

interface Pattern {
  negated: boolean;
  directoryOnly: boolean;
  segments: Segment[];
}

/** Returns null for an unclosed `[`, which Git treats as a pattern that never matches. */
function parseSegment(source: string): Token[] | null {
  const chars = [...source];
  const tokens: Token[] = [];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i] as string;
    if (ch === '*') {
      if (tokens.at(-1)?.type !== 'star') tokens.push({ type: 'star' });
    } else if (ch === '?') {
      tokens.push({ type: 'any' });
    } else if (ch === '\\' && i + 1 < chars.length) {
      tokens.push({ type: 'char', value: chars[++i] as string });
    } else if (ch === '[') {
      let j = i + 1;
      const negated = chars[j] === '!' || chars[j] === '^';
      if (negated) j++;
      const first = j;
      const ranges: [string, string][] = [];
      while (j < chars.length && (chars[j] !== ']' || j === first)) {
        if (chars[j] === '\\' && j + 1 < chars.length) j++;
        const from = chars[j] as string;
        if (chars[j + 1] === '-' && j + 2 < chars.length && chars[j + 2] !== ']') {
          j += 2;
          if (chars[j] === '\\' && j + 1 < chars.length) j++;
          ranges.push([from, chars[j] as string]);
        } else {
          ranges.push([from, from]);
        }
        j++;
      }
      if (j >= chars.length) return null;
      tokens.push({ type: 'set', negated, ranges });
      i = j;
    } else {
      tokens.push({ type: 'char', value: ch });
    }
  }
  return tokens;
}

function matchesOne(token: Token, ch: string): boolean {
  if (token.type === 'char') return token.value === ch;
  if (token.type === 'set') return token.ranges.some(([from, to]) => from <= ch && ch <= to) !== token.negated;
  return true;
}

/** Wildcard matching that only ever returns to the latest star, so the worst case is pattern length times name length. */
function matchWildcard<P, V>(pattern: readonly P[], values: readonly V[], isStar: (item: P) => boolean, matches: (item: P, value: V) => boolean): boolean {
  let p = 0;
  let v = 0;
  let star = -1;
  let resume = 0;
  while (v < values.length) {
    const item = pattern[p];
    if (item !== undefined && isStar(item)) {
      star = p++;
      resume = v;
    } else if (item !== undefined && matches(item, values[v] as V)) {
      p++;
      v++;
    } else if (star !== -1) {
      p = star + 1;
      v = ++resume;
    } else {
      return false;
    }
  }
  while (p < pattern.length && isStar(pattern[p] as P)) p++;
  return p === pattern.length;
}

const matchesName = (tokens: readonly Token[], name: string): boolean =>
  matchWildcard(tokens, [...name], (token) => token.type === 'star', matchesOne);

function parsePattern(line: string): Pattern | null {
  // Trailing spaces do not count unless they are escaped.
  let source = line.replace(/\r$/, '');
  while (source.endsWith(' ') && !source.endsWith('\\ ')) source = source.slice(0, -1);
  if (source === '' || source.startsWith('#')) return null;
  const negated = source.startsWith('!');
  if (negated) source = source.slice(1);
  const directoryOnly = source.endsWith('/');
  if (directoryOnly) source = source.slice(0, -1);
  if (source === '') return null;

  const anchored = source.includes('/');
  const parts = source.replace(/^\//, '').split('/');
  const segments: Segment[] = anchored ? [] : ['**'];
  for (const [index, part] of parts.entries()) {
    if (/^\*{2,}$/.test(part) && anchored) {
      if (segments.at(-1) !== '**') segments.push('**');
      // `a/**` means everything inside a, so at least one more name has to follow.
      if (index === parts.length - 1) segments.push([{ type: 'star' }]);
      continue;
    }
    const tokens = parseSegment(part);
    if (!tokens) return null;
    segments.push(tokens);
  }
  return { negated, directoryOnly, segments };
}

/** Longer than any real path. Together these keep the work per folder bounded, whatever the project contains. */
const MAX_PATTERN_LENGTH = 1000;
const MAX_DEPTH = 100;

export class PathFilter {
  private readonly patterns: Pattern[];
  /** Files in one folder share its answer. */
  private readonly folders = new Map<string, boolean>();

  /** Later patterns win, as in a .gitignore file. */
  constructor(lines: readonly string[]) {
    this.patterns = lines.map((line) => (line.length > MAX_PATTERN_LENGTH ? null : parsePattern(line))).filter((pattern) => pattern !== null);
  }

  /** Tests one path on its own. `path` is relative to the project root and uses `/`. */
  ignores(path: string, isDirectory: boolean): boolean {
    const names = path.split('/');
    for (let i = this.patterns.length - 1; i >= 0; i--) {
      const pattern = this.patterns[i] as Pattern;
      if (pattern.directoryOnly && !isDirectory) continue;
      if (matchWildcard(pattern.segments, names, (segment) => segment === '**', (segment, name) => segment !== '**' && matchesName(segment, name))) {
        return !pattern.negated;
      }
    }
    return false;
  }

  /** The outermost ignored folder that contains a file, or the file itself, or null. A file cannot be brought back from an ignored folder. */
  ignoredBy(file: string): string | null {
    if (this.patterns.length === 0) return null;
    let depth = 0;
    for (let slash = file.indexOf('/'); slash !== -1 && depth < MAX_DEPTH; slash = file.indexOf('/', slash + 1), depth++) {
      const folder = file.slice(0, slash);
      let ignored = this.folders.get(folder);
      if (ignored === undefined) this.folders.set(folder, (ignored = this.ignores(folder, true)));
      if (ignored) return folder;
    }
    return this.ignores(file, false) ? file : null;
  }
}

/** The patterns of a project together with those of the workspace around it. A path that either of them ignores is ignored. */
export class NestedFilter extends PathFilter {
  /** `prefix` is the path from the workspace to the project. */
  constructor(
    private readonly own: PathFilter,
    private readonly parent: PathFilter,
    private readonly prefix: string,
  ) {
    super([]);
  }

  override ignores(path: string, isDirectory: boolean): boolean {
    return this.own.ignores(path, isDirectory) || this.parent.ignores(`${this.prefix}/${path}`, isDirectory);
  }

  override ignoredBy(file: string): string | null {
    const own = this.own.ignoredBy(file);
    if (own !== null) return own;
    const found = this.parent.ignoredBy(`${this.prefix}/${file}`);
    return found === null ? null : found.startsWith(`${this.prefix}/`) ? found.slice(this.prefix.length + 1) : file;
  }
}
