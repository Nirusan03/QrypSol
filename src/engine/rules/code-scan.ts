import { type CodeLanguage, maskCode } from '../lexer.js';
import { LineIndex } from '../text.js';
import type { SourceFile } from '../types.js';
import { type Collector, LOOKAHEAD } from './collector.js';

export interface Hit {
  /** Capture groups, without the full match. */
  groups: (string | undefined)[];
  line: number;
  /** Offset of the first character after the match. */
  end: number;
}

/** One source file with comments removed. Matches inside strings and inside claimed ranges are skipped. */
export class CodeScan {
  readonly text: string;
  private readonly inString: Uint8Array;
  private readonly claimed: Uint8Array;
  private readonly lines: LineIndex;

  constructor(
    file: SourceFile,
    language: CodeLanguage,
    readonly out: Collector,
  ) {
    const { text, inString } = maskCode(file.content, language);
    this.text = text;
    this.inString = inString;
    this.claimed = new Uint8Array(text.length);
    this.lines = new LineIndex(text);
  }

  each(pattern: RegExp, visit: (hit: Hit) => void, { includeClaimed = false } = {}): void {
    for (const match of this.text.matchAll(pattern)) {
      if (this.inString[match.index] || (this.claimed[match.index] && !includeClaimed)) continue;
      visit({ groups: match.slice(1), line: this.lines.lineAt(match.index), end: match.index + match[0].length });
    }
  }

  /** Source text after a match. */
  after(hit: Hit, length = LOOKAHEAD): string {
    return this.text.slice(hit.end, hit.end + length);
  }

  /** The arguments of a call whose opening parenthesis ends the match. */
  args(hit: Hit): string {
    let depth = 1;
    const limit = Math.min(this.text.length, hit.end + LOOKAHEAD);
    for (let i = hit.end; i < limit; i++) {
      if (this.inString[i]) continue;
      const ch = this.text[i];
      if (ch === '(') depth++;
      else if (ch === ')' && --depth === 0) return this.text.slice(hit.end, i);
    }
    return this.text.slice(hit.end, limit);
  }

  /** Stops later rules from reporting the same code again, such as the hash inside an HMAC call. */
  claim(hit: Hit, length: number): void {
    this.claimed.fill(1, hit.end, hit.end + length);
  }

  /** Names of string constants and their values, so `getInstance(ALGORITHM)` can be resolved. */
  constants(pattern: RegExp): Map<string, string> {
    const values = new Map<string, string>();
    this.each(pattern, ({ groups: [name, value] }) => {
      if (name && value !== undefined) values.set(name, value);
    });
    return values;
  }
}
