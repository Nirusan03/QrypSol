import { LineIndex, maskPython } from '../engine/text.js';
import { SECRET_NOTE, SECRET_RULES, secretName } from './env.js';
import { hashJudge } from './hashes.js';
import { tlsRule } from './javascript.js';
import type { Edit, Fix, FixContext, Fixer, Target } from './types.js';

/** Code only: comments, docstrings and strings are blanked, and every offset stays the same. */
const codeOf = ({ file }: FixContext): string => maskPython(file.content, { strings: true });
/** The line around an offset. Only its near part, because one line can be as long as the file. */
const lineAround = (text: string, offset: number): string => `${text.slice(Math.max(0, offset - 200), offset).split('\n').at(-1) ?? ''}${text.slice(offset, offset + 200).split('\n')[0] ?? ''}`;

/** Finds the function around an offset, by its `def` line. */
class Functions {
  private readonly starts: number[] = [];
  private readonly names: string[] = [];

  constructor(code: string) {
    for (const match of code.matchAll(/^[ \t]*(?:async[ \t]+)?def[ \t]+(\w+)/gm)) {
      this.starts.push(match.index);
      this.names.push(match[1] as string);
    }
  }

  /** Index of the last `def` before the offset, or -1. */
  indexAt(offset: number): number {
    let low = 0;
    let high = this.starts.length;
    while (low < high) {
      const mid = (low + high) >> 1;
      if ((this.starts[mid] as number) <= offset) low = mid + 1;
      else high = mid;
    }
    return low - 1;
  }

  nameAt(offset: number): string {
    return this.names[this.indexAt(offset)] ?? '';
  }
}

const OLD = /^(?:md5|sha1)$/;
const ruleOf = (name: string): string => (name === 'md5' ? 'pqc/md5' : 'pqc/sha1');
const labelOf = (name: string): string => (name === 'md5' ? 'MD5' : 'SHA-1');

interface ImportedHash {
  /** The function in hashlib. */
  name: string;
  /** What the file calls it. */
  local: string;
  start: number;
  /** The whole import statement. */
  statement: { start: number; end: number };
  /** Everything that it imports. */
  others: string[];
}

function importedHashes(code: string): ImportedHash[] {
  const found: ImportedHash[] = [];
  for (const match of code.matchAll(/^[ \t]*from[ \t]+hashlib[ \t]+import[ \t]+(\([^()]{0,2000}\)|[^\n\\()]{1,2000})/gm)) {
    const names = match[1] as string;
    const start = match.index + match[0].length - names.length;
    const items = [...names.matchAll(/(?<![\w.])(\w+)(?:[ \t]+as[ \t]+(\w+))?/g)];
    for (const item of items) {
      const [, name = '', alias] = item;
      if (OLD.test(name)) found.push({ name, local: alias ?? name, start: start + item.index, statement: { start: match.index, end: match.index + match[0].length }, others: items.map(([, other = '']) => other) });
    }
  }
  return found;
}

export const pythonWeakHash: Fixer = {
  id: 'python-weak-hash',
  title: 'MD5 and SHA-1 to SHA-256 in Python',
  ruleIds: ['pqc/md5', 'pqc/sha1'],
  tiers: ['safe', 'review-required'],
  note: 'SHA-256 gives other values than MD5 and SHA-1. Stored hashes, and checksums from other systems, no longer match.',
  find: (context) => {
    if (context.kind !== 'python') return [];
    const { content } = context.file;
    const code = codeOf(context);
    const lines = new LineIndex(code);
    const functions = new Functions(code);
    const judgeHash = hashJudge(content);
    /** Decides how careful to be with calls at these offsets. */
    const judge = (offsets: readonly number[]): Pick<Fix, 'tier' | 'note'> => {
      const judged = judgeHash(offsets.map((offset) => `${functions.nameAt(offset)} ${lineAround(code, offset)}`).join('\n'));
      if (judged.tier !== 'safe') return judged;
      if (offsets.some((offset) => /usedforsecurity[ \t]*=[ \t]*False/.test(code.slice(offset, offset + 300).split('\n').slice(0, 3).join('\n')))) {
        return { tier: 'review-required', note: 'The code says that this hash is not used for security. If that is right, keep it and add a qrypsol-ignore comment.' };
      }
      return judged;
    };
    const fix = (name: string, offsets: readonly number[], edits: Edit[]): Fix => {
      const ruleId = ruleOf(name);
      const targets = offsets.map((offset) => ({ ruleId, line: lines.lineAt(offset) }));
      return { fixer: 'python-weak-hash', ruleId, line: (targets[0] as Target).line, title: `${labelOf(name)} to SHA-256`, edits, targets, ...judge(offsets) };
    };

    const fixes: Fix[] = [];
    const modules = ['hashlib', ...[...code.matchAll(/^[ \t]*import[ \t]+hashlib[ \t]+as[ \t]+(\w+)/gm)].map(([, alias]) => alias as string)];
    for (const match of code.matchAll(/(?<![\w.])(\w+)\.(md5|sha1|new)[ \t]*\(/g)) {
      const [text, module = '', name = ''] = match;
      if (!modules.includes(module)) continue;
      const at = match.index + module.length + 1;
      if (name !== 'new') {
        fixes.push(fix(name, [match.index], [{ start: at, end: at + name.length, text: 'sha256' }]));
        continue;
      }
      // The name is a string here, so it is read from the original text.
      const argument = /^\s{0,200}(["'])(md5|sha1)\1/.exec(content.slice(match.index + text.length, match.index + text.length + 210));
      if (!argument) continue;
      const end = match.index + text.length + argument[0].length - 1;
      fixes.push(fix(argument[2] as string, [match.index], [{ start: end - (argument[2] as string).length, end, text: 'sha256' }]));
    }

    for (const { name, local, start, statement, others } of importedHashes(code)) {
      const uses = [...code.matchAll(new RegExp(`(?<![\\w.])${local}\\b`, 'g'))].filter(({ index }) => index < statement.start || index >= statement.end);
      const calls = uses.filter(({ index }) => /^[ \t]*\(/.test(code.slice(index + local.length, index + local.length + 20)) && !/\bdef[ \t]+$/.test(code.slice(Math.max(0, index - 10), index)));
      if (calls.length === 0) continue;
      const offsets = calls.map(({ index }) => index);
      if (local !== name) {
        fixes.push(fix(name, offsets, [{ start, end: start + name.length, text: 'sha256' }]));
        continue;
      }
      // Without an alias every use has to change. That is only certain when all of them are calls and the new name is free.
      if (calls.length !== uses.length || others.includes('sha256') || /(?<![\w.])sha256\b/.test(code)) continue;
      fixes.push(fix(name, offsets, [{ start, end: start + name.length, text: 'sha256' }, ...offsets.map((offset) => ({ start: offset, end: offset + name.length, text: 'sha256' }))]));
    }
    return fixes;
  },
};

interface TlsUse {
  edits: Edit[];
  targets: Target[];
  /** Ends of the lines that create a context, with the text to insert there. */
  created: { offset: number; text: string }[];
  hasMinimum: boolean;
  unknownMaximum: boolean;
}

export const pythonLegacyTls: Fixer = {
  id: 'python-legacy-tls',
  title: 'TLS 1.3 as the oldest version in Python',
  ruleIds: ['pqc/tls-1.0', 'pqc/tls-1.1', 'pqc/tls-1.2'],
  tiers: ['safe', 'review-required'],
  note: 'The other side needs TLS 1.3. PROTOCOL_TLS_CLIENT also checks the certificate and the host name, which the old constants did not.',
  find: (context) => {
    if (context.kind !== 'python') return [];
    const code = codeOf(context);
    const lines = new LineIndex(code);
    const functions = new Functions(code);
    // PROTOCOL_TLS_CLIENT refuses these settings with an error, so such a context needs a person.
    const checksAreOff = /\bCERT_(?:NONE|OPTIONAL)\b|\bcheck_hostname\b/.test(code);
    const isServer = /\bserver_side\b/.test(code);
    const protocol = isServer ? 'PROTOCOL_TLS_SERVER' : 'PROTOCOL_TLS_CLIENT';
    const groups = new Map<string, TlsUse>();
    /** A variable means one thing inside one function. */
    const groupOf = (offset: number, name: string): TlsUse => {
      const key = `${functions.indexAt(offset)}:${name}`;
      const group = groups.get(key) ?? { edits: [], targets: [], created: [], hasMinimum: false, unknownMaximum: false };
      groups.set(key, group);
      return group;
    };
    const target = (version: string, offset: number): Target => ({ ruleId: tlsRule(version.replace('_', '.')) as string, line: lines.lineAt(offset) });

    if (!checksAreOff) {
      for (const match of code.matchAll(/^([ \t]*)([A-Za-z_][\w.]{0,100})[ \t]*=[ \t]*ssl\.SSLContext\([ \t]*ssl\.(PROTOCOL_(TLSv1(?:_[12])?))[ \t]*\)[ \t]*(?=\r?$)/gm)) {
        const [text, indent = '', name = '', constant = '', version = ''] = match;
        const at = match.index + text.lastIndexOf(constant);
        const group = groupOf(match.index, name);
        group.edits.push({ start: at, end: at + constant.length, text: protocol });
        group.targets.push(target(version, at));
        const eol = code[match.index + text.length] === '\r' ? '\r\n' : '\n';
        group.created.push({ offset: match.index + text.length, text: `${eol}${indent}${name}.minimum_version = ssl.TLSVersion.TLSv1_3` });
      }
    }
    for (const match of code.matchAll(/(?<![\w.])([A-Za-z_][\w.]{0,100})\.(minimum|maximum)_version[ \t]*=(?!=)[ \t]*((?:ssl\.)?TLSVersion\.(\w+))?/g)) {
      const [text, name = '', bound, value, version = ''] = match;
      const group = groupOf(match.index, name);
      if (bound === 'minimum') group.hasMinimum = true;
      if (tlsRule(version.replace('_', '.'))) {
        const at = match.index + text.length - version.length;
        group.edits.push({ start: at, end: at + version.length, text: 'TLSv1_3' });
        group.targets.push(target(version, at));
      } else if (bound === 'maximum' && (value === undefined || !['TLSv1_3', 'MAXIMUM_SUPPORTED'].includes(version))) {
        group.unknownMaximum = true;
      }
    }

    return [...groups.values()]
      .filter(({ targets, unknownMaximum }) => targets.length > 0 && !unknownMaximum)
      .map(({ edits, targets, created, hasMinimum }) => {
        const needsReview = isServer && created.length > 0;
        return {
          fixer: 'python-legacy-tls',
          ruleId: (targets[0] as Target).ruleId,
          tier: needsReview ? 'review-required' : 'safe',
          line: (targets[0] as Target).line,
          title: 'Old TLS versions to TLS 1.3',
          edits: [...edits, ...(hasMinimum ? [] : created.map(({ offset, text }) => ({ start: offset, end: offset, text })))],
          targets,
          ...(needsReview ? { note: 'This file runs a TLS server, so the fix uses PROTOCOL_TLS_SERVER. If this context is for a client, use PROTOCOL_TLS_CLIENT.' } : {}),
        };
      });
  },
};

/** Where `import os` goes: before the first statement that is not a docstring or a __future__ import. Null when os is imported before `use`. */
function osImport(content: string, use: number): Edit | null {
  const code = maskPython(content, { strings: true });
  for (const match of code.slice(0, use).matchAll(/^import[ \t]+([^\n\\;]{1,2000})/gm)) {
    if ((match[1] as string).split(',').some((item) => /^\s*os(?:\.\w+)*\s*$/.test(item))) return null;
  }
  // Docstrings have to stay visible here as text that is not code.
  let offset = 0;
  while (offset < code.length) {
    const end = code.indexOf('\n', offset);
    const line = code.slice(offset, end === -1 ? code.length : end);
    if (line.trim() !== '' && !/^from[ \t]+__future__\b/.test(line)) break;
    const paren = /^from[ \t]+__future__\b[^\n]*\(/.test(line) ? code.indexOf(')', offset) : offset;
    if (paren === -1) return null;
    const next = code.indexOf('\n', paren);
    if (next === -1) return null;
    offset = next + 1;
  }
  return { start: offset, end: offset, text: content.slice(0, offset + 200).includes('\r\n') ? 'import os\r\n' : 'import os\n' };
}

export const pythonSecret: Fixer = {
  id: 'python-secret',
  title: 'Secrets from environment variables in Python',
  ruleIds: SECRET_RULES,
  tiers: ['review-required'],
  note: SECRET_NOTE,
  find: (context) => {
    if (context.kind !== 'python' || context.secrets.length === 0) return [];
    const { content } = context.file;
    const code = codeOf(context);
    const lines = new LineIndex(content);
    const fixes: Fix[] = [];
    for (const { ruleId, start, end } of context.secrets) {
      if (!SECRET_RULES.includes(ruleId)) continue;
      const quote = content[start - 1];
      if ((quote !== '"' && quote !== "'") || content[end] !== quote) continue;
      // Everything else in the string would be lost: triple quotes, f"", b"" and joined strings.
      if (/["'\w]/.test(content[start - 2] ?? '') || code.slice(start - 1, end + 1).trim() !== '') continue;
      const before = content.slice(Math.max(0, start - 201), start - 1);
      const after = content.slice(end + 1, end + 201);
      if (!/(?:=|[(,:[]|\breturn|\bor|\belse)\s*$/.test(before) || !/^[ \t]*(?:$|[\r\n,)\]}#]|(?:if|or|for)\b)/.test(after)) continue;
      // The next line can continue the string inside brackets.
      if (/^\s*(?:#[^\n]*\s*)*[a-zA-Z]{0,2}["']/.test(after.replace(/^[ \t]*,[\s\S]*/, ','))) continue;
      const line = lines.lineAt(start);
      const base = { fixer: 'python-secret', ruleId, tier: 'review-required' as const, line, targets: [{ ruleId, line }] };
      const fallback = /\bos\.(?:environ\.get|getenv)\(\s*(["'])(\w{1,100})\1(\s*,\s*)$/.exec(before);
      if (fallback && /^\s*\)/.test(after)) {
        const [, , name = '', comma = ''] = fallback;
        fixes.push({ ...base, title: `Built-in fallback for ${name} removed`, edits: [{ start: start - 1 - comma.length, end: end + 1, text: '' }], env: name });
        continue;
      }
      const variable = /([A-Za-z_]\w{0,99})["']?\]?[ \t]*(?::[ \t]*\w+[ \t]*)?[:=][ \t]*$/.exec(before)?.[1];
      const name = context.envName(secretName(ruleId, variable), content.slice(start, end));
      const importEdit = osImport(content, start);
      fixes.push({ ...base, title: `Secret to os.environ["${name}"]`, edits: [...(importEdit ? [importEdit] : []), { start: start - 1, end: end + 1, text: `os.environ["${name}"]` }], env: name });
    }
    return fixes;
  },
};
