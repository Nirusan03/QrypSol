import { LineIndex } from '../text.js';

/**
 * A YAML reader for deployment files. It keeps the position of every value, reads past Helm templates and broken
 * lines instead of giving up, and takes linear time on any input. General parsers are quadratic on some inputs, and
 * deep nesting can end the process. Scalars stay strings, because the rules only compare text.
 */

export interface YamlScalar {
  kind: 'scalar';
  value: string;
  quoted: boolean;
  line: number;
  /** Offsets of the value in the file, including quotes. */
  start: number;
  end: number;
}
export interface YamlEntry {
  key: string;
  line: number;
  value: YamlNode;
}
export interface YamlMap {
  kind: 'map';
  line: number;
  entries: YamlEntry[];
}
export interface YamlSeq {
  kind: 'seq';
  line: number;
  items: YamlNode[];
}
export type YamlNode = YamlScalar | YamlMap | YamlSeq;

/** Stands in for `{{ ... }}`, so a rule can tell that the real value is filled in later. */
export const TEMPLATE = '\ue000';
const MAX_DEPTH = 100;

/** Replaces template expressions with a marker of the same length. A line with nothing else becomes blank. */
export function maskTemplates(text: string): string {
  if (!text.includes('{{')) return text;
  return text
    .split('\n')
    .map((line) => {
      let out = '';
      let cursor = 0;
      for (let open = line.indexOf('{{'); open !== -1; open = line.indexOf('{{', cursor)) {
        const close = line.indexOf('}}', open + 2);
        if (close === -1) break;
        out += line.slice(cursor, open) + TEMPLATE.repeat(close + 2 - open);
        cursor = close + 2;
      }
      if (cursor === 0) return line;
      out += line.slice(cursor);
      return /[^\s\ue000]/.test(out) ? out : ' '.repeat(line.length);
    })
    .join('\n');
}

const isSpace = (ch: string | undefined): boolean => ch === ' ' || ch === '\t';
const ESCAPES: Record<string, string> = { n: '\n', t: '\t', r: '\r', '0': '\0', ' ': ' ' };

class Reader {
  /** Per line: where its text ends, where its content starts, and how far that is indented. */
  private readonly starts: number[] = [];
  private readonly ends: number[] = [];
  private readonly contents: number[] = [];
  private readonly indents: number[] = [];
  private readonly index: LineIndex;
  private readonly anchors = new Map<string, YamlNode>();
  /** The current line. */
  private p = 0;

  constructor(private readonly text: string) {
    this.index = new LineIndex(text);
    for (let start = 0; start <= text.length; ) {
      let end = text.indexOf('\n', start);
      if (end === -1) end = text.length;
      const next = end + 1;
      if (text[end - 1] === '\r' && end > start) end--;
      let content = start;
      while (content < end && text[content] === ' ') content++;
      this.starts.push(start);
      this.ends.push(end);
      this.indents.push(content - start);
      while (content < end && text[content] === '\t') content++;
      this.contents.push(content);
      start = next;
    }
  }

  documents(): YamlNode[] {
    const documents: YamlNode[] = [];
    while (this.p < this.ends.length) {
      if (this.isMarker(this.p)) {
        // `--- value` starts a document on the marker line.
        const rest = this.skipSpaces((this.starts[this.p] as number) + 3, this.ends[this.p] as number);
        if (this.text[this.starts[this.p] as number] === '-' && rest < (this.ends[this.p] as number) && this.text[rest] !== '#') {
          this.indents[this.p] = rest - (this.starts[this.p] as number);
          this.contents[this.p] = rest;
          this.starts[this.p] = rest;
        } else {
          this.p++;
        }
        this.anchors.clear();
        continue;
      }
      if (this.peek()) documents.push(this.block(0));
    }
    return documents;
  }

  /** `---` or `...` at the start of a line. */
  private isMarker(line: number): boolean {
    const start = this.starts[line] as number;
    if (!this.text.startsWith('---', start) && !this.text.startsWith('...', start)) return false;
    const after = this.text[start + 3];
    return after === undefined || after === '\n' || after === '\r' || isSpace(after);
  }

  private isBlank(line: number): boolean {
    const content = this.contents[line] as number;
    return content >= (this.ends[line] as number) || this.text[content] === '#';
  }

  /** Moves to the next line with content. False at the end of the document. */
  private peek(): boolean {
    while (this.p < this.ends.length && this.isBlank(this.p)) this.p++;
    return this.p < this.ends.length && !this.isMarker(this.p);
  }

  private skipSpaces(from: number, end: number): number {
    let i = from;
    while (i < end && isSpace(this.text[i])) i++;
    return i;
  }

  private isDash(line: number): boolean {
    const content = this.contents[line] as number;
    return this.text[content] === '-' && (content + 1 >= (this.ends[line] as number) || isSpace(this.text[content + 1]));
  }

  private empty(at: number): YamlScalar {
    return { kind: 'scalar', value: '', quoted: false, line: this.index.lineAt(at), start: at, end: at };
  }

  /** Reads `key:` at the start of a line. Returns the key and the offset after the colon. */
  private keyAt(line: number): { key: string; after: number } | null {
    const end = this.ends[line] as number;
    let i = this.contents[line] as number;
    // An anchor or tag in front of a key belongs to the key.
    while ((this.text[i] === '&' || this.text[i] === '!') && i < end) {
      while (i < end && !isSpace(this.text[i])) i++;
      i = this.skipSpaces(i, end);
    }
    const first = this.text[i];
    if (first === undefined || i >= end || '[{|>#*%@`'.includes(first)) return null;
    if (first === '"' || first === "'") {
      const close = this.closingQuote(i, end);
      if (close === -1) return null;
      const colon = this.skipSpaces(close + 1, end);
      if (this.text[colon] !== ':' || (colon + 1 < end && !isSpace(this.text[colon + 1]))) return null;
      return { key: this.text.slice(i + 1, close), after: colon + 1 };
    }
    for (let j = i; j < end; j++) {
      const ch = this.text[j];
      if (ch === '#' && isSpace(this.text[j - 1])) return null;
      if (ch === ':' && (j + 1 >= end || isSpace(this.text[j + 1]))) return { key: this.text.slice(i, j).trimEnd(), after: j + 1 };
    }
    return null;
  }

  private closingQuote(open: number, end: number): number {
    const quote = this.text[open];
    for (let i = open + 1; i < end; i++) {
      if (quote === '"' && this.text[i] === '\\') i++;
      else if (this.text[i] === quote) {
        if (quote === "'" && this.text[i + 1] === "'") i++;
        else return i;
      }
    }
    return -1;
  }

  /** Reads the list, map or value that starts on the current line. Always moves past at least that line. */
  private block(depth: number): YamlNode {
    const start = this.contents[this.p] as number;
    if (depth > MAX_DEPTH) {
      this.p++;
      return this.empty(start);
    }
    if (this.isDash(this.p)) return this.sequence(depth);
    if (this.keyAt(this.p)) return this.map(depth);
    return this.inline(start, (this.indents[this.p] as number) - 1, depth, false);
  }

  private sequence(depth: number): YamlSeq {
    const indent = this.indents[this.p] as number;
    const node: YamlSeq = { kind: 'seq', line: this.p + 1, items: [] };
    while (this.peek() && this.indents[this.p] === indent && this.isDash(this.p)) {
      const dash = this.contents[this.p] as number;
      const content = this.skipSpaces(dash + 1, this.ends[this.p] as number);
      if (content >= (this.ends[this.p] as number) || this.text[content] === '#') {
        this.p++;
        node.items.push(this.peek() && (this.indents[this.p] as number) > indent ? this.block(depth + 1) : this.empty(dash + 1));
      } else {
        // The rest of the line is read as if it stood on its own.
        this.indents[this.p] = indent + content - dash;
        this.contents[this.p] = content;
        node.items.push(this.block(depth + 1));
      }
    }
    return node;
  }

  private map(depth: number): YamlMap {
    const indent = this.indents[this.p] as number;
    const node: YamlMap = { kind: 'map', line: this.p + 1, entries: [] };
    while (this.peek() && (this.indents[this.p] as number) >= indent) {
      if ((this.indents[this.p] as number) > indent) {
        // Left over from a template line above. The entries most likely belong here.
        const extra = this.block(depth + 1);
        if (extra.kind === 'map') for (const entry of extra.entries) node.entries.push(entry);
        continue;
      }
      const found = this.keyAt(this.p);
      if (!found) break;
      const line = this.p + 1;
      node.entries.push({ key: found.key, line, value: this.inline(found.after, indent, depth, true) });
    }
    return node;
  }

  /** Reads a value that starts at an offset in the current line. `parent` is the indentation it has to exceed. */
  private inline(from: number, parent: number, depth: number, inMap: boolean): YamlNode {
    const end = this.ends[this.p] as number;
    let i = this.skipSpaces(from, end);
    let anchor: string | undefined;
    while (i < end && (this.text[i] === '&' || this.text[i] === '!')) {
      const start = i;
      while (i < end && !isSpace(this.text[i])) i++;
      if (this.text[start] === '&') anchor = this.text.slice(start + 1, i);
      i = this.skipSpaces(i, end);
    }
    const node = this.content(i, end, parent, depth, inMap);
    if (anchor) this.anchors.set(anchor, node);
    return node;
  }

  private content(i: number, end: number, parent: number, depth: number, inMap: boolean): YamlNode {
    const ch = this.text[i];
    if (i >= end || ch === '#') {
      this.p++;
      const nested = this.peek() && ((this.indents[this.p] as number) > parent || (inMap && this.indents[this.p] === parent && this.isDash(this.p)));
      return nested ? this.block(depth + 1) : this.empty(i);
    }
    if (ch === '|' || ch === '>') return this.blockScalar(i, parent);
    if (ch === '"' || ch === "'") return this.quotedScalar(i, parent);
    if (ch === '[' || ch === '{') {
      const [node, after] = this.flow(i, 0);
      this.p = Math.max(this.p, this.index.lineAt(Math.max(i, after - 1)) - 1) + 1;
      return node;
    }
    if (ch === '*') {
      this.p++;
      let stop = i;
      while (stop < end && !isSpace(this.text[stop])) stop++;
      return this.anchors.get(this.text.slice(i + 1, stop)) ?? this.empty(i);
    }
    return this.plainScalar(i, end, parent);
  }

  private plainEnd(from: number, end: number): number {
    for (let i = from; i < end; i++) {
      if (this.text[i] === '#' && isSpace(this.text[i - 1])) return i;
    }
    return end;
  }

  private plainScalar(start: number, lineEnd: number, parent: number): YamlScalar {
    const line = this.p + 1;
    const parts: string[] = [];
    let end = this.plainEnd(start, lineEnd);
    let value = this.text.slice(start, end).trimEnd();
    end = start + value.length;
    parts.push(value);
    this.p++;
    // Continuation lines are indented further. A line that looks like a key is not part of the text.
    while (this.p < this.ends.length && (this.indents[this.p] as number) > parent && !this.isBlank(this.p) && !this.isMarker(this.p) && !this.keyAt(this.p)) {
      const from = this.contents[this.p] as number;
      value = this.text.slice(from, this.plainEnd(from, this.ends[this.p] as number)).trimEnd();
      parts.push(value);
      end = from + value.length;
      this.p++;
    }
    return { kind: 'scalar', value: parts.join(' '), quoted: false, line, start, end };
  }

  private blockScalar(start: number, parent: number): YamlScalar {
    const line = this.p + 1;
    const lines: string[] = [];
    let strip: number | undefined;
    let end = this.ends[this.p] as number;
    this.p++;
    for (; this.p < this.ends.length && !this.isMarker(this.p); this.p++) {
      const hasText = (this.contents[this.p] as number) < (this.ends[this.p] as number);
      if (hasText && (this.indents[this.p] as number) <= parent) break;
      if (hasText) {
        strip ??= this.indents[this.p] as number;
        end = this.ends[this.p] as number;
      }
      const from = Math.min((this.starts[this.p] as number) + (strip ?? 0), this.ends[this.p] as number);
      lines.push(this.text.slice(from, this.ends[this.p]));
    }
    return { kind: 'scalar', value: lines.join('\n').trimEnd(), quoted: true, line, start, end };
  }

  /** A string can span lines that are indented further than its parent. Without a closing quote it ends there. */
  private quotedScalar(open: number, parent: number): YamlScalar {
    const line = this.p + 1;
    const quote = this.text[open];
    let end = this.ends[this.p] as number;
    let i = open + 1;
    for (;;) {
      if (i >= end) {
        const next = this.p + 1;
        if (next >= this.ends.length || this.isMarker(next) || ((this.indents[next] as number) <= parent && (this.contents[next] as number) < (this.ends[next] as number))) break;
        this.p = next;
        i = this.starts[next] as number;
        end = this.ends[next] as number;
        continue;
      }
      if (quote === '"' && this.text[i] === '\\') i += 2;
      else if (this.text[i] !== quote) i++;
      else if (quote === "'" && this.text[i + 1] === "'") i += 2;
      else break;
    }
    this.p++;
    const stop = Math.min(i, end);
    return { kind: 'scalar', value: unquote(this.text.slice(open + 1, stop), quote as string), quoted: true, line, start: open, end: Math.min(stop + 1, end) };
  }

  /** `[a, b]` and `{a: b}`, over any number of lines. Returns the node and the offset after it. */
  private flow(from: number, depth: number): [YamlNode, number] {
    const { text } = this;
    const line = this.index.lineAt(from);
    const isMap = text[from] === '{';
    const entries: YamlEntry[] = [];
    const items: YamlNode[] = [];
    const node: YamlNode = isMap ? { kind: 'map', line, entries } : { kind: 'seq', line, items };
    let i = from + 1;
    if (depth > MAX_DEPTH) return [node, text.length];
    for (;;) {
      i = this.skipFlowSpace(i);
      const ch = text[i];
      if (ch === undefined) return [node, i];
      if (ch === ']' || ch === '}') return [node, i + 1];
      if (ch === ',') {
        i++;
        continue;
      }
      const at = i;
      let value: YamlNode;
      [value, i] = this.flowValue(i, depth);
      const colon = this.skipFlowSpace(i);
      const isPair = text[colon] === ':' && value.kind === 'scalar';
      if (!isPair) {
        if (isMap) entries.push({ key: value.kind === 'scalar' ? value.value : '', line: this.index.lineAt(at), value: this.empty(i) });
        else items.push(value);
        continue;
      }
      const key = (value as YamlScalar).value;
      i = this.skipFlowSpace(colon + 1);
      let inner: YamlNode = this.empty(i);
      if (i < text.length && !',]}'.includes(text[i] as string)) [inner, i] = this.flowValue(i, depth);
      const entry: YamlEntry = { key, line: this.index.lineAt(at), value: inner };
      if (isMap) entries.push(entry);
      else items.push({ kind: 'map', line: entry.line, entries: [entry] });
    }
  }

  private skipFlowSpace(from: number): number {
    let i = from;
    for (; i < this.text.length; i++) {
      const ch = this.text[i];
      if (ch === '#' && (i === 0 || /\s/.test(this.text[i - 1] as string))) {
        const end = this.text.indexOf('\n', i);
        i = end === -1 ? this.text.length : end;
      } else if (ch !== ' ' && ch !== '\t' && ch !== '\n' && ch !== '\r') break;
    }
    return Math.min(i, this.text.length);
  }

  /** One value inside brackets. Always moves forward. */
  private flowValue(from: number, depth: number): [YamlNode, number] {
    const { text } = this;
    const first = text[from] as string;
    if (first === '[' || first === '{') return this.flow(from, depth + 1);
    const line = this.index.lineAt(from);
    if (first === '"' || first === "'") {
      const close = this.closingQuote(from, text.length);
      const end = close === -1 ? text.length : close + 1;
      return [{ kind: 'scalar', value: unquote(text.slice(from + 1, close === -1 ? end : close), first), quoted: true, line, start: from, end }, end];
    }
    let i = from;
    for (; i < text.length; i++) {
      const ch = text[i] as string;
      if (',[]{}\n'.includes(ch)) break;
      if (ch === ':' && (i + 1 >= text.length || /[\s,[\]{}]/.test(text[i + 1] as string))) break;
      if (ch === '#' && isSpace(text[i - 1])) break;
    }
    const value = text.slice(from, i).trimEnd();
    if (first === '*') {
      const target = this.anchors.get(value.slice(1));
      if (target) return [target, Math.max(i, from + 1)];
    }
    return [{ kind: 'scalar', value, quoted: false, line, start: from, end: from + value.length }, i === from && text[i] !== ':' ? i + 1 : i];
  }
}

function unquote(raw: string, quote: string): string {
  const folded = raw.includes('\n') ? raw.replace(/[ \t]*\r?\n[ \t]*/g, ' ') : raw;
  if (quote === "'") return folded.replace(/''/g, "'");
  return folded.includes('\\')
    ? folded.replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|(.))/g, (_, hex: string, unicode: string, ch: string) => (hex ?? unicode ? String.fromCharCode(parseInt(hex ?? unicode, 16)) : (ESCAPES[ch] ?? ch)))
    : folded;
}

export const parseYaml = (text: string): YamlNode[] => new Reader(maskTemplates(text)).documents();
/** For files that are not templates, where `{{` is ordinary text. */
export const parsePlainYaml = (text: string): YamlNode[] => new Reader(text).documents();

/** Limits how many maps one map can pull in with `<<`, so a crafted chain cannot make every lookup slow. */
const MAX_MERGES = 20;

/** The map itself, followed by the maps it merges in with `<<`. Earlier ones win. */
export function mergedMaps(node: YamlNode | undefined): YamlMap[] {
  if (node?.kind !== 'map') return [];
  const maps = [node];
  for (let i = 0; i < maps.length && maps.length < MAX_MERGES; i++) {
    const merge = ownEntry(maps[i] as YamlMap, '<<')?.value;
    for (const source of merge?.kind === 'seq' ? merge.items.slice(0, MAX_MERGES) : [merge]) if (source?.kind === 'map' && !maps.includes(source)) maps.push(source);
  }
  return maps;
}

const indexes = new WeakMap<YamlMap, Map<string, YamlEntry>>();

/** Anchors let thousands of places share one large map, so each map is indexed once. */
function ownEntry(map: YamlMap, key: string): YamlEntry | undefined {
  let index = indexes.get(map);
  if (!index) indexes.set(map, (index = new Map(map.entries.map((entry) => [entry.key, entry]))));
  return index.get(key);
}

/** Finds a key, also in maps that are merged in with `<<`. */
export function find(node: YamlNode | undefined, key: string): YamlEntry | undefined {
  for (const map of mergedMaps(node)) {
    const entry = ownEntry(map, key);
    if (entry) return entry;
  }
  return undefined;
}

/** Follows a path of keys. */
export function dig(node: YamlNode | undefined, ...path: string[]): YamlNode | undefined {
  return path.reduce<YamlNode | undefined>((current, key) => find(current, key)?.value, node);
}

export const itemsOf = (node: YamlNode | undefined): YamlNode[] => (node?.kind === 'seq' ? node.items : []);
export const entriesOf = (node: YamlNode | undefined): YamlEntry[] => (node?.kind === 'map' ? node.entries : []);
export const textOf = (node: YamlNode | undefined): string | undefined => (node?.kind === 'scalar' && (node.quoted || node.value !== '') ? node.value : undefined);
export const isTrue = (node: YamlNode | undefined): boolean => node?.kind === 'scalar' && !node.quoted && /^(?:true|yes|on)$/i.test(node.value);

/** Visits every node once, even when anchors make it appear in many places. */
export function walk(roots: readonly YamlNode[], visit: (node: YamlNode) => void): void {
  const seen = new Set<YamlNode>();
  const pending = [...roots].reverse();
  while (pending.length > 0) {
    const node = pending.pop() as YamlNode;
    if (seen.has(node)) continue;
    seen.add(node);
    visit(node);
    const children = node.kind === 'map' ? node.entries.map((entry) => entry.value) : node.kind === 'seq' ? node.items : [];
    for (let i = children.length - 1; i >= 0; i--) pending.push(children[i] as YamlNode);
  }
}
