import { LineIndex } from '../text.js';

/**
 * A reader for Terraform files. It keeps literals and structure, and treats every other expression as opaque text.
 * Each character is read once, so the time is linear, and broken files give as much as could be read.
 */

interface Position {
  line: number;
  start: number;
  end: number;
}
export type HclValue = Position &
  (
    | { kind: 'literal'; value: string; quoted: boolean }
    /** Also the arguments of a function call such as `concat` or `jsonencode`. */
    | { kind: 'list'; items: HclValue[] }
    | { kind: 'object'; entries: HclEntry[] }
    /** Everything that is only known when Terraform runs. */
    | { kind: 'expression'; text: string }
  );
export interface HclEntry {
  key: string;
  line: number;
  value: HclValue;
}
export interface HclBlock {
  type: string;
  labels: string[];
  line: number;
  entries: HclEntry[];
  blocks: HclBlock[];
}

const MAX_DEPTH = 100;
const isWord = (ch: string | undefined): boolean => ch !== undefined && /[\w-]/.test(ch);

class Reader {
  private i = 0;
  private readonly index: LineIndex;

  constructor(private readonly text: string) {
    this.index = new LineIndex(text);
  }

  file(): HclBlock {
    const root: HclBlock = { type: '', labels: [], line: 1, entries: [], blocks: [] };
    // A stray closing brace ends the body early.
    while (this.i < this.text.length) this.body(root, 0);
    return root;
  }

  private at(start: number): Position {
    return { line: this.index.lineAt(start), start, end: this.i };
  }

  /** Skips spaces and comments, and line breaks unless told otherwise. */
  private space(lineBreaks = true): void {
    const { text } = this;
    for (;;) {
      const ch = text[this.i];
      if (ch === ' ' || ch === '\t' || ch === '\r' || (lineBreaks && ch === '\n')) this.i++;
      else if (ch === '#' || (ch === '/' && text[this.i + 1] === '/')) this.skipTo('\n', 0);
      else if (ch === '/' && text[this.i + 1] === '*') {
        this.i += 2;
        this.skipTo('*/', 2);
      } else return;
    }
  }

  private skipTo(mark: string, extra: number): void {
    const found = this.text.indexOf(mark, this.i);
    this.i = found === -1 ? this.text.length : found + extra;
  }

  private word(): string {
    const start = this.i;
    while (isWord(this.text[this.i])) this.i++;
    return this.text.slice(start, this.i);
  }

  private body(block: HclBlock, depth: number): void {
    const { text } = this;
    for (;;) {
      this.space();
      const ch = text[this.i];
      if (ch === undefined) return;
      if (ch === '}') {
        this.i++;
        return;
      }
      const start = this.i;
      const line = this.index.lineAt(start);
      const name = isWord(ch) ? this.word() : ch === '"' ? this.string().text : '';
      if (this.i === start) {
        this.i++;
        continue;
      }
      const labels: string[] = [];
      for (;;) {
        this.space(false);
        const next = text[this.i];
        if (next === '"') labels.push(this.string().text);
        else if (isWord(next)) labels.push(this.word());
        else break;
      }
      if (text[this.i] === '{') {
        this.i++;
        const child: HclBlock = { type: name, labels, line, entries: [], blocks: [] };
        block.blocks.push(child);
        if (depth >= MAX_DEPTH) this.i = text.length;
        else this.body(child, depth + 1);
      } else if (text[this.i] === '=' && labels.length === 0) {
        this.i++;
        block.entries.push({ key: name, line, value: this.expression(depth + 1) });
      }
    }
  }

  /** Reads one value. When an operator follows, the whole expression becomes opaque. */
  private expression(depth: number): HclValue {
    this.space(false);
    const start = this.i;
    const value = this.term(depth);
    this.space(false);
    const next = this.text[this.i];
    if (next === undefined || '\n,]})'.includes(next)) return value;
    this.skipRest();
    return { kind: 'expression', text: this.text.slice(start, Math.min(this.i, start + 300)).trim(), ...this.at(start) };
  }

  private term(depth: number): HclValue {
    const { text } = this;
    const start = this.i;
    const ch = text[start];
    if (depth > MAX_DEPTH) {
      this.i = text.length;
      return { kind: 'expression', text: '', ...this.at(start) };
    }
    if (ch === '"') {
      const { text: value, literal } = this.string();
      return literal ? { kind: 'literal', value, quoted: true, ...this.at(start) } : { kind: 'expression', text: value.slice(0, 300), ...this.at(start) };
    }
    if (ch === '<' && text[start + 1] === '<') return this.heredoc();
    if (ch === '[') {
      this.i++;
      return this.collection(start, ']', depth);
    }
    if (ch === '{') return this.object(depth);
    const word = this.word();
    if (word && text[this.i] === '(') {
      this.i++;
      return this.collection(start, ')', depth);
    }
    if (/^(?:true|false|null|-?\d[\w-]*)$/.test(word) && text[this.i] !== '.') return { kind: 'literal', value: word, quoted: false, ...this.at(start) };
    while (isWord(text[this.i]) || (text[this.i] === '.' && this.i > start)) this.i++;
    return { kind: 'expression', text: text.slice(start, Math.min(this.i, start + 300)), ...this.at(start) };
  }

  private collection(start: number, close: string, depth: number): HclValue {
    const items: HclValue[] = [];
    for (;;) {
      this.space();
      const ch = this.text[this.i];
      if (ch === undefined) break;
      if (ch === close) {
        this.i++;
        break;
      }
      if (ch === ',') {
        this.i++;
        continue;
      }
      const from = this.i;
      items.push(this.expression(depth + 1));
      if (this.i === from) this.i++;
    }
    return { kind: 'list', items, ...this.at(start) };
  }

  private object(depth: number): HclValue {
    const { text } = this;
    const start = this.i++;
    const entries: HclEntry[] = [];
    for (;;) {
      this.space();
      const ch = text[this.i];
      if (ch === undefined) break;
      if (ch === '}') {
        this.i++;
        break;
      }
      const from = this.i;
      const line = this.index.lineAt(from);
      const key = isWord(ch) ? this.word() : ch === '"' ? this.string().text : '';
      this.space(false);
      if (key && (text[this.i] === '=' || text[this.i] === ':')) {
        this.i++;
        entries.push({ key, line, value: this.expression(depth + 1) });
      } else if (ch !== ',') {
        // A computed key or a `for` expression.
        this.skipRest();
      }
      if (this.i === from) this.i++;
    }
    return { kind: 'object', entries, ...this.at(start) };
  }

  /** Moves to the end of the current expression: a line break, comma or closing bracket outside of any bracket. */
  private skipRest(): void {
    const { text } = this;
    let depth = 0;
    while (this.i < text.length) {
      const ch = text[this.i] as string;
      if (ch === '"') {
        this.string();
        continue;
      }
      if (ch === '<' && text[this.i + 1] === '<') {
        this.heredoc();
        continue;
      }
      if (depth === 0 && '\n,]})'.includes(ch)) return;
      if ('[{('.includes(ch)) depth++;
      else if (']})'.includes(ch)) depth--;
      const before = this.i;
      if (ch === '#' || ch === '/') this.space(false);
      if (this.i === before) this.i++;
    }
  }

  /** Reads a quoted string. It is a literal unless it contains `${` or `%{`. */
  private string(): { text: string; literal: boolean } {
    const { text } = this;
    let value = '';
    let literal = true;
    let from = ++this.i;
    // Each open template remembers how many braces are open inside it. Strings can contain templates and the other way round.
    const templates: number[] = [];
    let inString = true;
    for (; this.i < text.length; this.i++) {
      const ch = text[this.i] as string;
      if (inString) {
        if (ch === '\\') {
          if (templates.length === 0) {
            const next = text[this.i + 1] ?? '';
            value += text.slice(from, this.i) + ({ n: '\n', t: '\t', r: '\r' }[next] ?? next);
            from = this.i + 2;
          }
          this.i++;
        } else if (ch === '"') {
          if (templates.length === 0) {
            value += text.slice(from, this.i);
            this.i++;
            return { text: value, literal };
          }
          inString = false;
        } else if (ch === '\n') break;
        else if ((ch === '$' || ch === '%') && text[this.i + 1] === '{') {
          if (text[this.i - 1] === ch) continue;
          literal = false;
          templates.push(0);
          inString = false;
          this.i++;
        }
      } else if (ch === '"') inString = true;
      else if (ch === '{') templates[templates.length - 1] = (templates.at(-1) ?? 0) + 1;
      else if (ch === '}') {
        const open = templates.pop() ?? 0;
        if (open > 0) templates.push(open - 1);
        else inString = true;
      }
    }
    return { text: value + text.slice(from, this.i), literal };
  }

  private heredoc(): HclValue {
    const { text } = this;
    const start = this.i;
    this.i += text[this.i + 2] === '-' ? 3 : 2;
    const mark = this.word();
    if (!mark) return { kind: 'expression', text: '<<', ...this.at(start) };
    this.skipTo('\n', 1);
    const from = this.i;
    let to = text.length;
    while (this.i < text.length) {
      const lineStart = this.i;
      this.skipTo('\n', 0);
      if (text.slice(lineStart, this.i).trim() === mark) {
        to = lineStart;
        break;
      }
      this.i++;
    }
    this.i = Math.min(this.i, text.length);
    const value = text.slice(from, to);
    return /[$%]\{/.test(value) ? { kind: 'expression', text: '', ...this.at(start) } : { kind: 'literal', value, quoted: true, ...this.at(start) };
  }
}

export const parseHcl = (text: string): HclBlock => new Reader(text).file();

export const entryOf = (entries: readonly HclEntry[], key: string): HclEntry | undefined => entries.findLast((entry) => entry.key === key);

/** Blocks of one type, including those that a `dynamic` block creates. */
export const blocksOf = (block: HclBlock, type: string): HclBlock[] =>
  block.blocks.flatMap((child) => (child.type === type ? [child] : child.type === 'dynamic' && child.labels[0] === type ? child.blocks.filter(({ type: inner }) => inner === 'content') : []));

/** Visits every entry of a block, at any depth. `path` holds the names around it. */
export function visitEntries(block: HclBlock, visit: (entry: HclEntry, path: readonly string[], siblings: readonly HclEntry[]) => void): void {
  const pending: { entries: readonly HclEntry[]; path: string[] }[] = [];
  const addBlock = (child: HclBlock, path: string[]): void => {
    pending.push({ entries: child.entries, path });
    for (const inner of child.blocks) addBlock(inner, [...path, inner.type === 'dynamic' ? (inner.labels[0] ?? '') : inner.type]);
  };
  addBlock(block, []);
  while (pending.length > 0) {
    const { entries, path } = pending.pop() as { entries: readonly HclEntry[]; path: string[] };
    for (const entry of entries) {
      visit(entry, path, entries);
      const values: HclValue[] = [entry.value];
      while (values.length > 0) {
        const value = values.pop() as HclValue;
        if (value.kind === 'list') for (const item of value.items) values.push(item);
        else if (value.kind === 'object') pending.push({ entries: value.entries, path: [...path, entry.key] });
      }
    }
  }
}
