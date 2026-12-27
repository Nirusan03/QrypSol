/** Called for every string in a document. `path` is reused between calls, so copy it to keep it. */
export type EntryVisitor = (path: readonly string[], value: string, offset: number) => void;

const MAX_DEPTH = 200;

/** Offset of the closing quote of a string that starts at `start`, or -1. */
function stringEnd(text: string, start: number, multiline: boolean): number {
  const quote = text[start] as string;
  for (let i = start + 1; i < text.length; i++) {
    const ch = text[i];
    if (ch === quote) return i;
    if (ch === '\\' && quote === '"') i++;
    else if (ch === '\n' && !multiline) return -1;
  }
  return -1;
}

function unescape(raw: string): string {
  if (!raw.includes('\\')) return raw;
  try {
    return JSON.parse(`"${raw.replace(/[\u0000-\u001f]/g, ' ')}"`) as string;
  } catch {
    return raw;
  }
}

/** Walks JSON without recursion and stops quietly at the first syntax error. */
export function visitJson(text: string, visit: EntryVisitor): void {
  const path: string[] = [];
  const arrays: boolean[] = [];
  const space = /\s*/y;
  const literal = /-?\d[\d.eE+-]*|true|false|null/y;
  let expectKey = false;
  let i = 0;
  const skip = (): void => {
    space.lastIndex = i;
    space.exec(text);
    i = space.lastIndex;
  };

  for (;;) {
    skip();
    if (i >= text.length) return;
    const ch = text[i] as string;
    if (expectKey && ch !== '}') {
      if (ch !== '"') return;
      const end = stringEnd(text, i, false);
      if (end === -1) return;
      path[path.length - 1] = unescape(text.slice(i + 1, end));
      i = end + 1;
      skip();
      if (text[i] !== ':') return;
      i++;
      expectKey = false;
      continue;
    }
    if (ch === '{' || ch === '[') {
      if (arrays.length >= MAX_DEPTH) return;
      arrays.push(ch === '[');
      path.push(ch === '[' ? '0' : '');
      expectKey = ch === '{';
      i++;
      if (ch === '[') {
        skip();
        if (text[i] !== ']') continue;
      } else continue;
    }
    if (text[i] === '}' || text[i] === ']') {
      if (arrays.pop() !== (text[i] === ']')) return;
      path.pop();
      i++;
    } else if (ch === '"') {
      const end = stringEnd(text, i, false);
      if (end === -1) return;
      visit(path, unescape(text.slice(i + 1, end)), i);
      i = end + 1;
    } else {
      literal.lastIndex = i;
      if (!literal.test(text)) return;
      i = literal.lastIndex;
    }
    // A value has ended. A comma leads to the next one, and a closing bracket is handled by the next round.
    expectKey = false;
    skip();
    if (arrays.length === 0) return;
    if (text[i] === ',') {
      i++;
      if (arrays.at(-1)) path[path.length - 1] = String(Number(path.at(-1)) + 1);
      else expectKey = true;
    } else if (text[i] !== '}' && text[i] !== ']') return;
  }
}

/** Walks the parts of TOML that manifests use. A line it cannot read is skipped. */
export function visitToml(text: string, visit: EntryVisitor): void {
  let i = 0;
  const blanks = /[ \t]*/y;
  const filler = /(?:[ \t\r\n]+|#[^\n]*)*/y;
  const bare = /[A-Za-z0-9_-]+/y;
  const plain = /[^,\]}\s#]+/y;
  const eat = (pattern: RegExp): string => {
    pattern.lastIndex = i;
    const match = pattern.exec(text);
    if (match) i = pattern.lastIndex;
    return match?.[0] ?? '';
  };
  const nextLine = (): void => {
    const end = text.indexOf('\n', i);
    i = end === -1 ? text.length : end + 1;
  };

  const string = (): string | null => {
    const quote = text[i] as string;
    const triple = quote.repeat(3);
    if (text.startsWith(triple, i)) {
      const end = text.indexOf(triple, i + 3);
      if (end === -1) return null;
      const raw = text.slice(i + 3, end).replace(/^\r?\n/, '');
      i = end + 3;
      return raw;
    }
    const end = stringEnd(text, i, false);
    if (end === -1) return null;
    const raw = text.slice(i + 1, end);
    i = end + 1;
    return quote === '"' ? unescape(raw) : raw;
  };

  const key = (): string[] | null => {
    const parts: string[] = [];
    for (;;) {
      eat(blanks);
      const part = text[i] === '"' || text[i] === "'" ? string() : eat(bare) || null;
      if (part === null || parts.length >= MAX_DEPTH) return null;
      parts.push(part);
      eat(blanks);
      if (text[i] !== '.') return parts;
      i++;
    }
  };

  const value = (path: string[], depth: number): boolean => {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      const start = i;
      const content = string();
      if (content === null) return false;
      visit(path, content, start);
      return true;
    }
    if (ch === '[' || ch === '{') {
      if (depth >= MAX_DEPTH) return false;
      const close = ch === '[' ? ']' : '}';
      i++;
      for (let index = 0; ; index++) {
        eat(filler);
        if (text[i] === close) {
          i++;
          return true;
        }
        let parts: string[] | null = [String(index)];
        if (ch === '{') {
          parts = key();
          if (!parts || text[i] !== '=') return false;
          i++;
          eat(blanks);
        }
        if (!value([...path, ...parts], depth + 1)) return false;
        eat(filler);
        if (text[i] === ',') i++;
        else if (text[i] !== close) return false;
      }
    }
    return eat(plain) !== '';
  };

  let table: string[] = [];
  while (i < text.length) {
    eat(filler);
    if (i >= text.length) return;
    if (text[i] === '[') {
      i += text[i + 1] === '[' ? 2 : 1;
      const header = key();
      if (header && text[i] === ']') table = header;
      nextLine();
      continue;
    }
    const start = i;
    const name = key();
    if (name && text[i] === '=') {
      i++;
      eat(blanks);
      if (value([...table, ...name], 0)) {
        nextLine();
        continue;
      }
    }
    // Go on after the line where the problem started, unless a value has already moved past it.
    i = Math.max(i, start);
    nextLine();
  }
}
