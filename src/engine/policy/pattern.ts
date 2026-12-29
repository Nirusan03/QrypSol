/**
 * Checks that a pattern from a rules file cannot stall a scan, and compiles it. JavaScript tries every way to match a
 * text, so a pattern such as (a+)+$ takes years on thirty letters. This module reads the pattern itself and refuses
 * what can multiply its work. What is left runs on one line at a time, with a limit for each repeat.
 */

export class PatternError extends Error {}

/** An open repeat such as `*` stops after this many characters. */
export const MAX_REPEAT = 256;
export const MAX_PATTERN_LENGTH = 500;
/** The most routes that a match may try from one place in a line. Enough for two open repeats that compete, and not for three. */
const MAX_WORK = 140_000;
/** Longest text that the fixed parts of a pattern can ask for. */
const MAX_SIZE = 5_000;

/** One bit for each ASCII character, and bit 128 for everything else. */
type CharSet = bigint;
const OTHER = 1n << 128n;
const ALL = (1n << 129n) - 1n;
const LINE_BREAKS = (1n << 10n) | (1n << 13n);

const setOf = (code: number): CharSet => (code < 128 ? 1n << BigInt(code) : OTHER);
function range(from: number, to: number): CharSet {
  if (to < from) throw new PatternError('a range in square brackets is in the wrong order');
  let set = to >= 128 ? OTHER : 0n;
  for (let code = from; code <= Math.min(to, 127); code++) set |= 1n << BigInt(code);
  return set;
}
const DIGIT = range(48, 57);
const WORD = DIGIT | range(65, 90) | range(97, 122) | setOf(95);
const SPACE = range(9, 13) | setOf(32) | OTHER;
const CLASSES: Record<string, CharSet> = { d: DIGIT, D: ALL ^ DIGIT, w: WORD, W: ALL ^ WORD, s: SPACE, S: (ALL ^ SPACE) | OTHER };
const CONTROL: Record<string, number> = { t: 9, n: 10, v: 11, f: 12, r: 13, '0': 0 };

type Node =
  | { kind: 'char'; set: CharSet }
  | { kind: 'sequence'; items: Node[] }
  | { kind: 'choice'; branches: Node[] }
  | { kind: 'repeat'; body: Node; min: number; max: number }
  /** Looks at the text without using it up. */
  | { kind: 'look'; body: Node }
  /** `^`, `$`, `\b` and `\B`. */
  | { kind: 'anchor' };

interface OpenRepeat {
  start: number;
  end: number;
  min: number;
}

class PatternReader {
  private i = 0;
  readonly open: OpenRepeat[] = [];

  constructor(
    private readonly source: string,
    private readonly ignoreCase: boolean,
  ) {}

  read(): Node {
    const node = this.choice();
    if (this.i < this.source.length) throw new PatternError('there is a closing bracket without an opening one');
    return node;
  }

  private choice(): Node {
    const branches = [this.sequence()];
    while (this.source[this.i] === '|') {
      this.i++;
      branches.push(this.sequence());
    }
    return branches.length === 1 ? (branches[0] as Node) : { kind: 'choice', branches };
  }

  private sequence(): Node {
    const items: Node[] = [];
    while (this.i < this.source.length && !'|)'.includes(this.source[this.i] as string)) {
      const atom = this.atom();
      items.push(this.quantified(atom));
    }
    return items.length === 1 ? (items[0] as Node) : { kind: 'sequence', items };
  }

  private quantified(atom: Node): Node {
    const start = this.i;
    const ch = this.source[this.i];
    let min: number;
    let max: number;
    if (ch === '*') [min, max] = [0, Infinity];
    else if (ch === '+') [min, max] = [1, Infinity];
    else if (ch === '?') [min, max] = [0, 1];
    else {
      const counted = ch === '{' ? /^\{(\d{1,6})(,(\d{0,6}))?\}/.exec(this.source.slice(this.i, this.i + 20)) : null;
      if (!counted) return atom;
      min = Number(counted[1]);
      max = counted[2] === undefined ? min : counted[3] ? Number(counted[3]) : Infinity;
      if (max < min) throw new PatternError(`${counted[0]} asks for more than it allows`);
      if (min > 1000 || (max !== Infinity && max > 1000)) throw new PatternError(`${counted[0]} repeats too often. The limit is 1000`);
      this.i += counted[0].length - 1;
    }
    this.i++;
    if (atom.kind === 'look' || atom.kind === 'anchor') throw new PatternError('a position such as ^, \\b or (?=...) cannot be repeated');
    if (max === Infinity) this.open.push({ start, end: this.i, min });
    // The question mark after a quantifier only changes which match is tried first.
    if (this.source[this.i] === '?') this.i++;
    return { kind: 'repeat', body: atom, min, max: max === Infinity ? min + MAX_REPEAT : max };
  }

  private atom(): Node {
    const ch = this.source[this.i++] as string;
    if (ch === '(') return this.group();
    if (ch === '[') return { kind: 'char', set: this.charClass() };
    if (ch === '.') return { kind: 'char', set: ALL ^ LINE_BREAKS };
    if (ch === '^' || ch === '$') return { kind: 'anchor' };
    if ('*+?'.includes(ch)) throw new PatternError(`there is nothing to repeat before ${ch}`);
    if (ch !== '\\') return { kind: 'char', set: this.fold(setOf(ch.charCodeAt(0))) };
    const next = this.source[this.i];
    if (next === 'b' || next === 'B') {
      this.i++;
      return { kind: 'anchor' };
    }
    return { kind: 'char', set: this.fold(this.escape()) };
  }

  private group(): Node {
    const rest = this.source.slice(this.i, this.i + 60);
    const opener = /^\?(?:[:=!]|<[=!]|<[A-Za-z_$][\w$]*>)/.exec(rest)?.[0];
    if (rest.startsWith('?') && !opener) throw new PatternError(/^\?[ims-]/.test(rest) ? 'flags such as (?i) are not supported. Set ignoreCase: true in the rule' : 'this kind of group is not supported');
    this.i += opener?.length ?? 0;
    const body = this.choice();
    if (this.source[this.i] !== ')') throw new PatternError('a bracket is not closed');
    this.i++;
    return opener && /^\?<?[=!]$/.test(opener) ? { kind: 'look', body } : body;
  }

  /** Reads what follows a backslash. */
  private escape(inClass = false): CharSet {
    const ch = this.source[this.i++];
    if (ch === undefined) throw new PatternError('it ends with a backslash');
    if (Object.hasOwn(CLASSES, ch)) return CLASSES[ch] as CharSet;
    if (inClass && ch === 'b') return setOf(8);
    if (/[1-9]/.test(ch) || ch === 'k') throw new PatternError('it refers back to an earlier group, which cannot be checked in linear time');
    if (Object.hasOwn(CONTROL, ch) && !(ch === '0' && /\d/.test(this.source[this.i] ?? ''))) return setOf(CONTROL[ch] as number);
    const hex = ch === 'x' ? 2 : ch === 'u' ? 4 : 0;
    if (hex > 0) {
      const digits = this.source.slice(this.i, this.i + hex);
      if (!/^[0-9a-fA-F]+$/.test(digits) || digits.length < hex) throw new PatternError(`\\${ch} needs ${hex} hexadecimal digits`);
      this.i += hex;
      return setOf(parseInt(digits, 16));
    }
    if (/[A-Za-z0-9]/.test(ch)) throw new PatternError(`\\${ch} has no meaning in JavaScript patterns`);
    return setOf(ch.charCodeAt(0));
  }

  private charClass(): CharSet {
    const negated = this.source[this.i] === '^';
    if (negated) this.i++;
    let set = 0n;
    for (;;) {
      const from = this.classItem();
      if (from === null) break;
      if (this.source[this.i] === '-' && this.source[this.i + 1] !== ']' && this.i + 1 < this.source.length && from.code !== undefined) {
        this.i++;
        const to = this.classItem();
        if (to?.code === undefined) throw new PatternError('a range in square brackets needs a character on both sides');
        set |= range(from.code, to.code);
      } else {
        set |= from.set;
      }
    }
    set = this.fold(set);
    if (negated) set = (ALL ^ set) | OTHER;
    if (set === 0n) throw new PatternError('empty square brackets match nothing');
    return set;
  }

  /** One character or class inside square brackets. Null at the closing bracket. */
  private classItem(): { set: CharSet; code?: number } | null {
    const ch = this.source[this.i];
    if (ch === undefined) throw new PatternError('a square bracket is not closed');
    this.i++;
    if (ch === ']') return null;
    if (ch !== '\\') return { set: setOf(ch.charCodeAt(0)), code: ch.charCodeAt(0) };
    const isClass = Object.hasOwn(CLASSES, this.source[this.i] ?? '');
    const start = this.i;
    const set = this.escape(true);
    if (isClass) return { set };
    const text = this.source.slice(start, this.i);
    const code = /^[xu]/.test(text) && text.length > 1 ? parseInt(text.slice(1), 16) : text === 'b' ? 8 : Object.hasOwn(CONTROL, text) ? (CONTROL[text] as number) : text.charCodeAt(0);
    return { set, code };
  }

  private fold(set: CharSet): CharSet {
    if (!this.ignoreCase) return set;
    const upper = range(65, 90);
    return set | ((set & upper) << 32n) | ((set & (upper << 32n)) >> 32n);
  }
}

const isEmptyable = (node: Node): boolean => {
  if (node.kind === 'char') return false;
  if (node.kind === 'sequence') return node.items.every(isEmptyable);
  if (node.kind === 'choice') return node.branches.some(isEmptyable);
  return node.kind === 'repeat' ? node.min === 0 || isEmptyable(node.body) : true;
};

/** Characters that a match of this part can start with. */
function firstOf(node: Node): CharSet {
  if (node.kind === 'char') return node.set;
  if (node.kind === 'choice') return node.branches.reduce((set, branch) => set | firstOf(branch), 0n);
  if (node.kind === 'repeat') return firstOf(node.body);
  if (node.kind !== 'sequence') return 0n;
  let set = 0n;
  for (const item of node.items) {
    set |= firstOf(item);
    if (!isEmptyable(item)) break;
  }
  return set;
}

/** Every character that this part can use up. */
function charsOf(node: Node): CharSet {
  if (node.kind === 'char') return node.set;
  if (node.kind === 'choice') return node.branches.reduce((set, branch) => set | charsOf(branch), 0n);
  if (node.kind === 'sequence') return node.items.reduce((set, item) => set | charsOf(item), 0n);
  return node.kind === 'repeat' ? charsOf(node.body) : 0n;
}

function sizeOf(node: Node): number {
  if (node.kind === 'char') return 1;
  if (node.kind === 'choice') return Math.max(...node.branches.map(sizeOf));
  if (node.kind === 'sequence') return node.items.reduce((sum, item) => sum + sizeOf(item), 0);
  return node.kind === 'repeat' ? sizeOf(node.body) * node.max : node.kind === 'look' ? sizeOf(node.body) : 0;
}

/** The body of a repeat must have one way to match a text. Otherwise every round multiplies the ways. */
function checkRepeated(node: Node): void {
  if (node.kind === 'repeat') {
    if (node.min !== node.max) throw new PatternError('a repeat contains another repeat, as in (a+)+. Such patterns can take years. Write one repeat over the characters, as in [\\w ]+');
    checkRepeated(node.body);
  } else if (node.kind === 'sequence') {
    node.items.forEach(checkRepeated);
  } else if (node.kind === 'look') {
    checkRepeated(node.body);
  } else if (node.kind === 'choice') {
    let seen = 0n;
    for (const branch of node.branches) {
      const first = firstOf(branch);
      if (isEmptyable(branch) || (seen & first) !== 0n) throw new PatternError('a repeated choice has options that can start with the same character, as in (a|ab)+. Such patterns can take years');
      seen |= first;
      checkRepeated(branch);
    }
  }
}

/** A part whose end is not certain: it could still give characters to what follows, or take some back. */
interface Rival {
  chars: CharSet;
  /** In how many places it can end. */
  ends: number;
}

/**
 * What is known at one point of a pattern, for a match that started in one place. `ways` is the most routes by which
 * the matcher can arrive at the same point of the pattern and the same character of the text. It walks every route
 * again when the rest does not match, so this number multiplies the work of everything that follows.
 */
interface State {
  ways: number;
  rivals: Rival[];
}

const placesOf = (rivals: readonly Rival[]): number => rivals.reduce((sum, { ends }) => sum + ends - 1, 1);

function checked(state: State): State {
  if (state.ways * placesOf(state.rivals) > MAX_WORK) throw new PatternError('several repeats compete for the same characters, as in .*.*.*. Replace the dot with the characters you expect, as in [^"]*');
  return state;
}

const overlapping = (rivals: readonly Rival[], chars: CharSet): Rival[] => rivals.filter((rival) => (rival.chars & chars) !== 0n);

function merge(states: readonly State[]): Rival[] {
  const merged = new Map<CharSet, number>();
  for (const { rivals } of states) for (const { chars, ends } of rivals) merged.set(chars, Math.max(merged.get(chars) ?? 1, ends));
  return [...merged].map(([chars, ends]) => ({ chars, ends }));
}

function lengthsOf(node: Node): [min: number, max: number] {
  if (node.kind === 'char') return [1, 1];
  if (node.kind === 'look' || node.kind === 'anchor') return [0, 0];
  if (node.kind === 'repeat') {
    const [min, max] = lengthsOf(node.body);
    return [min * node.min, max * node.max];
  }
  const parts = (node.kind === 'choice' ? node.branches : node.items).map(lengthsOf);
  if (node.kind === 'sequence') return parts.reduce(([a, b], [min, max]) => [a + min, b + max], [0, 0]);
  return [Math.min(...parts.map(([min]) => min)), Math.max(...parts.map(([, max]) => max))];
}

/** Whether every text leads into at most one of the branches. */
function isDecided(branches: readonly Node[]): boolean {
  let seen = 0n;
  for (const branch of branches) {
    const first = firstOf(branch);
    if (isEmptyable(branch) || (seen & first) !== 0n) return false;
    seen |= first;
  }
  return true;
}

/** Walks through a pattern from left to right, and keeps an upper limit for the work of a match. */
function follow(node: Node, state: State): State {
  const { ways, rivals } = state;
  switch (node.kind) {
    case 'anchor':
      return state;
    case 'char':
      // Behind a character that a rival cannot match, there is only one place where it can have ended.
      return { ways, rivals: overlapping(rivals, node.set) };
    case 'look': {
      const [min, max] = lengthsOf(node.body);
      const inner = follow(node.body, { ways: 1, rivals: [] });
      // It runs again for every route that leads here.
      if (min !== max && ways * placesOf(rivals) * inner.ways * placesOf(inner.rivals) > MAX_WORK) throw new PatternError('it looks ahead with a repeat after another repeat. Put the (?=...) at the start, or limit the repeats, as in {0,30}');
      return state;
    }
    case 'sequence':
      return node.items.reduce((current, item) => follow(item, current), state);
    case 'choice': {
      const ends = node.branches.map((branch) => follow(branch, state));
      const decided = isDecided(node.branches);
      const chars = charsOf(node);
      // From an earlier place, the next character is one that the rival matched. It has to start a branch as well.
      const unique = decided && overlapping(rivals, firstOf(node)).length === 0;
      return checked({
        ways: unique ? Math.max(...ends.map((end) => end.ways)) : ends.reduce((sum, end) => sum + end.ways, 0),
        rivals: [...merge(ends), ...(decided ? [] : [{ chars, ends: node.branches.length }])],
      });
    }
    case 'repeat': {
      if (node.max === 0) return state;
      const chars = charsOf(node.body);
      if (node.max === 1 && node.min === 0) {
        // Either the part is there or it is not, and both can lead to the same place.
        const taken = follow(node.body, state);
        return checked({ ways: taken.ways + ways, rivals: [...merge([taken, state]), { chars, ends: 2 }] });
      }
      if (node.max > 1) {
        if (isEmptyable(node.body)) throw new PatternError('it repeats something that can be empty, as in (a?)*');
        checkRepeated(node.body);
      } else {
        return follow(node.body, state);
      }
      const rounds = node.max - node.min + 1;
      const [min, max] = lengthsOf(node.body);
      const competing = overlapping(rivals, firstOf(node.body));
      const starts = placesOf(competing);
      const routes = rounds === 1 && min === max ? 1 : Math.min(starts, rounds === 1 ? starts : rounds * (max - min + 1));
      const kept = node.min > 0 ? competing : rivals;
      return checked({ ways: ways * routes, rivals: rounds > 1 ? [...kept, { chars, ends: rounds * (min === max ? 1 : max) }] : kept });
    }
  }
}

/** Compiles a pattern. Throws a PatternError that says what to change. */
export function compilePattern(source: string, ignoreCase = false): RegExp {
  if (source === '') throw new PatternError('it is empty');
  if (source.length > MAX_PATTERN_LENGTH) throw new PatternError(`it is longer than ${MAX_PATTERN_LENGTH} characters`);
  const reader = new PatternReader(source, ignoreCase);
  const node = reader.read();
  if (isEmptyable(node)) throw new PatternError('it also matches an empty text, so it would match everywhere');
  if (sizeOf(node) > MAX_SIZE * MAX_REPEAT) throw new PatternError('it asks for a text that is too long');
  follow(node, { ways: 1, rivals: [] });

  // Every open repeat gets a limit, so one place in a text costs a fixed amount of work.
  let limited = '';
  let copied = 0;
  for (const { start, end, min } of [...reader.open].sort((a, b) => a.start - b.start)) {
    limited += `${source.slice(copied, start)}{${min},${min + MAX_REPEAT}}`;
    copied = end;
  }
  limited += source.slice(copied);
  try {
    return new RegExp(limited, ignoreCase ? 'gi' : 'g');
  } catch (error) {
    throw new PatternError((error as Error).message.replace(/^Invalid regular expression: /, ''));
  }
}
