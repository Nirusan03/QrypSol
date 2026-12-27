import type { Edit } from './types.js';

const key = ({ start, end, text }: Edit): string => `${start}:${end}:${text}`;

/** In file order, each edit once. Fixes can share one, such as an import that both need. */
function ordered(edits: readonly Edit[]): Edit[] {
  const unique = [...new Map(edits.map((edit) => [key(edit), edit])).values()].sort((a, b) => a.start - b.start || a.end - b.end);
  for (const [index, edit] of unique.entries()) if (edit.start < (unique[index - 1]?.end ?? 0)) throw new Error('Edits overlap');
  return unique;
}

export function applyEdits(content: string, edits: readonly Edit[]): string {
  let out = '';
  let cursor = 0;
  for (const { start, end, text } of ordered(edits)) {
    out += content.slice(cursor, start) + text;
    cursor = end;
  }
  return out + content.slice(cursor);
}

/** Moves edits to where their text is after other edits were applied. */
export function rebase(edits: readonly Edit[], applied: readonly Edit[]): Edit[] {
  const done = ordered(applied);
  const known = new Set(done.map(key));
  let index = 0;
  let shift = 0;
  return ordered(edits)
    .filter((edit) => !known.has(key(edit)))
    .map(({ start, end, text }) => {
      for (let next = done[index]; next && next.end <= start; next = done[++index]) shift += next.text.length - (next.end - next.start);
      return { start: start + shift, end: end + shift, text };
    });
}

/** Remembers which characters are taken, so that every set of accepted fixes can be applied together. */
export class Claims {
  private readonly taken: Uint8Array;
  private readonly points: Uint8Array;
  private readonly known = new Set<string>();

  constructor(length: number) {
    this.taken = new Uint8Array(length + 1);
    this.points = new Uint8Array(length + 1);
  }

  /** False, and nothing claimed, when an edit touches text that another fix changes. */
  claim(edits: readonly Edit[]): boolean {
    const fresh = edits.filter((edit) => !this.known.has(key(edit)));
    const conflict = fresh.some(({ start, end }) =>
      start === end ? this.taken[start] === 1 && this.taken[start - 1] === 1 : this.taken.subarray(start, end).includes(1) || this.points.subarray(start + 1, end).includes(1),
    );
    if (conflict) return false;
    for (const edit of fresh) {
      this.known.add(key(edit));
      if (edit.start === edit.end) this.points[edit.start] = 1;
      else this.taken.fill(1, edit.start, edit.end);
    }
    return true;
  }
}

export interface HunkLine {
  kind: ' ' | '-' | '+';
  text: string;
  /** Line number in the new file for `+`, and in the old file otherwise. */
  line: number;
  noNewline?: boolean;
}

export interface Hunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  lines: HunkLine[];
}

const CONTEXT = 3;
/** Lines with their line break. The last one may have none. */
const linesOf = (text: string): string[] => text.match(/[^\n]*\n|[^\n]+$/g) ?? [];

interface Change {
  /** Index of the first replaced line. */
  at: number;
  removed: string[];
  added: string[];
}

/** The changed lines, taken from the edits themselves. That is exact, and needs no search for a shortest difference. */
function changesOf(content: string, lines: readonly string[], edits: readonly Edit[]): Change[] {
  const starts: number[] = [];
  let offset = 0;
  for (const line of lines) {
    starts.push(offset);
    offset += line.length;
  }
  const changes: Change[] = [];
  const sorted = ordered(edits);
  let line = 0;
  for (let i = 0; i < sorted.length; ) {
    const first = sorted[i] as Edit;
    while (line + 1 < starts.length && (starts[line + 1] as number) <= first.start) line++;
    let last = line;
    const group: Edit[] = [];
    for (let edit = sorted[i]; edit && (group.length === 0 || edit.start < (starts[last + 1] ?? Infinity)); edit = sorted[++i]) {
      group.push(edit);
      // The line break at the end of a replaced text belongs to the last line, not to the next one.
      while (last + 1 < starts.length && (starts[last + 1] as number) < edit.end) last++;
    }
    const from = starts[line] ?? 0;
    const to = starts[last + 1] ?? content.length;
    const removed = lines.slice(line, last + 1);
    const added = linesOf(applyEdits(content.slice(from, to), group.map(({ start, end, text }) => ({ start: start - from, end: end - from, text }))));
    let head = 0;
    while (head < removed.length && head < added.length && removed[head] === added[head]) head++;
    let tail = 0;
    while (tail < removed.length - head && tail < added.length - head && removed.at(-1 - tail) === added.at(-1 - tail)) tail++;
    const change = { at: line + head, removed: removed.slice(head, removed.length - tail), added: added.slice(head, added.length - tail) };
    const previous = changes.at(-1);
    if (previous && previous.at + previous.removed.length === change.at) {
      previous.removed.push(...change.removed);
      previous.added.push(...change.added);
    } else if (change.removed.length + change.added.length > 0) changes.push(change);
    line = last;
  }
  return changes;
}

export function unifiedDiff(content: string, edits: readonly Edit[]): Hunk[] {
  const lines = linesOf(content);
  const changes = changesOf(content, lines, edits);
  const hunks: Hunk[] = [];
  let shift = 0;
  const entry = (kind: HunkLine['kind'], text: string, line: number): HunkLine => ({ kind, text: text.replace(/\n$/, ''), line, ...(text.endsWith('\n') ? {} : { noNewline: true }) });
  for (let i = 0; i < changes.length; ) {
    const first = changes[i] as Change;
    const start = Math.max(0, first.at - CONTEXT);
    const hunk: Hunk = { oldStart: 0, oldCount: 0, newStart: 0, newCount: 0, lines: [] };
    const newStart = start + shift;
    let cursor = start;
    const keepUntil = (end: number): void => {
      for (; cursor < end; cursor++) hunk.lines.push(entry(' ', lines[cursor] as string, cursor + 1));
    };
    for (let change = changes[i]; change && (change === first || change.at - cursor <= CONTEXT * 2); change = changes[++i]) {
      keepUntil(change.at);
      for (const text of change.removed) hunk.lines.push(entry('-', text, ++cursor));
      change.added.forEach((text, index) => hunk.lines.push(entry('+', text, (change as Change).at + shift + index + 1)));
      shift += change.added.length - change.removed.length;
    }
    keepUntil(Math.min(lines.length, cursor + CONTEXT));
    hunk.oldCount = hunk.lines.filter(({ kind }) => kind !== '+').length;
    hunk.newCount = hunk.lines.filter(({ kind }) => kind !== '-').length;
    // An empty side starts at the line before it, as in Git.
    hunk.oldStart = hunk.oldCount === 0 ? start : start + 1;
    hunk.newStart = hunk.newCount === 0 ? newStart : newStart + 1;
    hunks.push(hunk);
  }
  return hunks;
}
