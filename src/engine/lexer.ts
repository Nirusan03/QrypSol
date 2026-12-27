/** Source code with its comments blanked. Offsets and line breaks match the original file. */
export interface MaskedCode {
  text: string;
  /** 1 for every character inside a string literal, so a call that is only mentioned in text is not reported. */
  inString: Uint8Array;
}

export type CodeLanguage = 'go' | 'java' | 'kotlin' | 'rust' | 'php' | 'ruby';

interface Syntax {
  slashComments: boolean;
  hashComments: boolean;
  /** Block comments can contain block comments. */
  nestedBlocks: boolean;
  /** Quotes that can contain line breaks. Any other string ends with its line, so one stray quote cannot hide the rest of the file. */
  multiline: string;
  tripleQuotes: boolean;
  /** What opens an expression inside a double-quoted string. The expression is code. */
  interpolation?: string;
  heredoc: boolean;
}

const base: Syntax = { slashComments: true, hashComments: false, nestedBlocks: false, multiline: '', tripleQuotes: false, heredoc: false };
const SYNTAX: Record<CodeLanguage, Syntax> = {
  go: { ...base, multiline: '`' },
  java: { ...base, tripleQuotes: true },
  kotlin: { ...base, nestedBlocks: true, tripleQuotes: true, interpolation: '${' },
  rust: { ...base, nestedBlocks: true, multiline: '"' },
  php: { ...base, hashComments: true, multiline: '"\'', heredoc: true },
  ruby: { ...base, slashComments: false, hashComments: true, multiline: '', interpolation: '#{', heredoc: true },
};

const WORD = /\w/;

/** One pass over the file, whatever it contains. */
export function maskCode(text: string, language: CodeLanguage): MaskedCode {
  const syntax = SYNTAX[language];
  // In Ruby the closing word stands alone on its line.
  const closingWord = language === 'php' ? /^[ \t]*(\w+)/ : /^[ \t]*(\w+)[ \t\r]*$/;
  const { length } = text;
  const inString = new Uint8Array(length);
  const out: string[] = [];
  let copied = 0;
  let i = 0;
  /** Brace depth of each open `#{` or `${`, with the quote to return to. */
  const expressions: { quote: string; depth: number }[] = [];
  /** Names of the heredocs that start on the next line. */
  const heredocs: string[] = [];
  let lineWords: Set<string> | undefined;

  const blankTo = (end: number): void => {
    out.push(text.slice(copied, i), text.slice(i, end).replace(/[^\r\n]/g, ' '));
    copied = i = end;
  };
  const markTo = (end: number): void => {
    inString.fill(1, i, end);
    i = end;
  };
  const lineEnd = (from: number): number => {
    const end = text.indexOf('\n', from);
    return end === -1 ? length : end;
  };

  /** Reads string contents from `i`. Stops after the closing quote, or at an interpolated expression. */
  const readString = (quote: string): void => {
    const start = i;
    const multiline = quote.length === 3 || syntax.multiline.includes(quote);
    const escapes = quote !== '`' && !(language === 'kotlin' && quote.length === 3);
    const interpolates = syntax.interpolation && quote[0] !== "'" ? syntax.interpolation : null;
    while (i < length) {
      const ch = text[i] as string;
      if (ch === '\\' && escapes) {
        i += 2;
      } else if (text.startsWith(quote, i)) {
        i += quote.length;
        break;
      } else if (ch === '\n' && !multiline) {
        break;
      } else if (interpolates && text.startsWith(interpolates, i)) {
        i += interpolates.length;
        expressions.push({ quote, depth: 0 });
        break;
      } else {
        i++;
      }
    }
    i = Math.min(i, length);
    inString.fill(1, start, i);
  };

  if (language === 'php') skipHtml(0);
  if (language === 'ruby') skipRubyBlock();

  /** PHP files are HTML until `<?php` or `<?=`. */
  function skipHtml(from: number): void {
    const open = text.indexOf('<?', from);
    blankTo(open === -1 ? length : open + 2);
  }

  while (i < length) {
    const ch = text[i] as string;
    const next = text[i + 1];

    if (ch === '\n') {
      i++;
      if (heredocs.length > 0) readHeredocs();
      if (language === 'ruby') skipRubyBlock();
      continue;
    }
    if (syntax.slashComments && ch === '/' && next === '/') {
      let end = lineEnd(i);
      if (language === 'php') {
        const close = text.slice(i, end).indexOf('?>');
        if (close !== -1) end = i + close;
      }
      blankTo(end);
      continue;
    }
    if (syntax.slashComments && ch === '/' && next === '*') {
      blankTo(blockEnd(i + 2));
      continue;
    }
    if (syntax.hashComments && ch === '#' && next !== '[' && (i === 0 || /[\s;{})\]]/.test(text[i - 1] as string))) {
      let end = lineEnd(i);
      if (language === 'php') {
        const close = text.slice(i, end).indexOf('?>');
        if (close !== -1) end = i + close;
      }
      blankTo(end);
      continue;
    }
    if (language === 'php' && ch === '?' && next === '>') {
      i += 2;
      skipHtml(i);
      continue;
    }
    if (language === 'rust' && (ch === 'r' || ch === 'b') && !(i > 0 && WORD.test(text[i - 1] as string))) {
      const raw = /^b?r(#{0,64})"/.exec(text.slice(i, i + 70));
      if (raw) {
        const close = `"${raw[1]}`;
        const end = text.indexOf(close, i + raw[0].length);
        markTo(end === -1 ? length : end + close.length);
        continue;
      }
    }
    if (ch === '"' || (ch === '`' && language !== 'java') || ch === "'") {
      // 'a in Rust is a lifetime. 'a' is a character.
      if (ch === "'" && language === 'rust' && next !== '\\' && text[i + 2] !== "'") {
        i++;
        continue;
      }
      // ?" and ?' are characters in Ruby.
      if (language === 'ruby' && text[i - 1] === '?' && !(i > 1 && WORD.test(text[i - 2] as string))) {
        i++;
        continue;
      }
      const quote = syntax.tripleQuotes && ch === '"' && text.startsWith('"""', i) ? '"""' : ch;
      markTo(i + quote.length);
      readString(quote);
      continue;
    }
    if (syntax.heredoc && ch === '<' && next === '<') {
      const open = /^<<<[ \t]{0,8}["']?(\w{1,64})["']?|^<<[~-]["'`]?(\w{1,64})["'`]?|^<<["'`]?([A-Z_]\w{0,63})["'`]?/.exec(text.slice(i, i + 84));
      const id = open && (language === 'php' ? open[1] : (open[2] ?? open[3]));
      if (id && terminators().has(id) && !(language === 'ruby' && i > 0 && /[\w)\]]/.test(text[i - 1] as string))) {
        heredocs.push(id);
        markTo(i + (open as RegExpExecArray)[0].length);
        continue;
      }
    }
    const expression = expressions.at(-1);
    if (expression) {
      if (ch === '{') expression.depth++;
      else if (ch === '}' && expression.depth-- === 0) {
        expressions.pop();
        markTo(i + 1);
        readString(expression.quote);
        continue;
      }
    }
    i++;
  }
  out.push(text.slice(copied));
  return { text: out.join(''), inString };

  /** `=begin` to `=end`, both at the start of a line. */
  function skipRubyBlock(): void {
    if (!text.startsWith('=begin', i)) return;
    const end = text.indexOf('\n=end', i);
    blankTo(end === -1 ? length : lineEnd(end + 1));
  }

  function blockEnd(from: number): number {
    if (!syntax.nestedBlocks) {
      const end = text.indexOf('*/', from);
      return end === -1 ? length : end + 2;
    }
    let depth = 1;
    for (let j = from; j < length; j++) {
      if (text[j] === '*' && text[j + 1] === '/') {
        j++;
        if (--depth === 0) return j + 1;
      } else if (text[j] === '/' && text[j + 1] === '*') {
        j++;
        depth++;
      }
    }
    return length;
  }

  /** Marks the lines up to each terminator, starting at the line `i` points to. */
  function readHeredocs(): void {
    const start = i;
    while (heredocs.length > 0 && i < length) {
      const end = lineEnd(i);
      const [closing, word] = closingWord.exec(text.slice(i, end)) ?? [];
      if (closing !== undefined && word === heredocs[0]) {
        heredocs.shift();
        // PHP continues the statement on the same line.
        if (language === 'php') {
          i += closing.length;
          break;
        }
      }
      i = end + (heredocs.length > 0 ? 1 : 0);
    }
    i = Math.min(i, length);
    heredocs.length = 0;
    inString.fill(1, start, i);
  }

  /** Words that could close a heredoc. Without a matching one, `<<X` is a shift, not a heredoc. */
  function terminators(): Set<string> {
    lineWords ??= new Set(text.split('\n').map((line) => closingWord.exec(line)?.[1] ?? ''));
    return lineWords;
  }
}
