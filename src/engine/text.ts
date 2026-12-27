/** Maps character offsets to 1-based line numbers. */
export class LineIndex {
  private readonly starts: number[] = [0];

  constructor(text: string) {
    for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) this.starts.push(i + 1);
  }

  lineAt(offset: number): number {
    let low = 0;
    let high = this.starts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((this.starts[mid] ?? 0) <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  }
}

/** Replaces everything except line breaks with spaces, so offsets stay valid. */
export const blank = (text: string): string => text.replace(/[^\r\n]/g, ' ');

/** Joins lines that end in a backslash without changing any offset. */
export const joinContinuations = (text: string): string =>
  text.replace(/\\\r?\n/g, (eol) => ' '.repeat(eol.length));

/** Blanks `#` comments in config and shell files. Quoted `#` characters are kept. */
export function maskHashComments(text: string): string {
  return text.replace(/^.*$/gm, (line) => {
    let quote = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line[i] as string;
      if (quote) {
        if (ch === quote) quote = '';
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '#' && (i === 0 || /\s|;/.test(line[i - 1] as string))) {
        return line.slice(0, i) + ' '.repeat(line.length - i);
      }
    }
    // An apostrophe in prose can leave a quote open, so check for full-line comments too.
    return /^\s*#/.test(line) ? blank(line) : line;
  });
}

/** Blanks Python comments and docstrings. Other string literals are kept, unless `strings` is set. */
export function maskPython(text: string, { strings = false }: { strings?: boolean } = {}): string {
  let out = '';
  let i = 0;
  let statementStart = true;
  while (i < text.length) {
    const ch = text[i] as string;
    if (ch === '#') {
      const end = text.indexOf('\n', i);
      const stop = end === -1 ? text.length : end;
      out += ' '.repeat(stop - i);
      i = stop;
      continue;
    }
    const triple = text.startsWith('"""', i) || text.startsWith("'''", i);
    if (triple || ch === '"' || ch === "'") {
      const quote = triple ? text.slice(i, i + 3) : ch;
      let end = i + quote.length;
      while (end < text.length && !text.startsWith(quote, end)) {
        if (!triple && text[end] === '\n') break;
        end += text[end] === '\\' ? 2 : 1;
      }
      end = Math.min(end + quote.length, text.length);
      const literal = text.slice(i, end);
      out += strings || (triple && statementStart) ? blank(literal) : literal;
      i = end;
      statementStart = false;
      continue;
    }
    if (ch === '\n') statementStart = true;
    else if (!/\s/.test(ch)) statementStart = false;
    out += ch;
    i++;
  }
  return out;
}

export function shannonEntropy(value: string): number {
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** Removes characters that could drive a terminal or break a one-line label. */
export const stripControl = (value: string): string =>
  value.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069]/g, '');

/** Throws when the text is not valid base64. */
export const decodeBase64Url = (text: string): string =>
  new TextDecoder().decode(Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0)));
