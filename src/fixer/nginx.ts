import { LineIndex, maskHashComments } from '../engine/text.js';
import { tlsRule } from './javascript.js';
import type { Fix, Fixer, Target } from './types.js';

export interface Directive {
  name: string;
  args: string;
  start: number;
}

export interface Block {
  name: string;
  args: string;
  parent: Block | null;
  /** Offset of the name. */
  start: number;
  /** Offset after the opening brace. */
  open: number;
  directives: Directive[];
}

/** All blocks of a config, in file order. The first one is the file itself. Null when the braces do not match. */
export function readBlocks(content: string): Block[] | null {
  const text = maskHashComments(content);
  const root: Block = { name: '', args: '', parent: null, start: 0, open: 0, directives: [] };
  const blocks = [root];
  let current = root;
  let from = 0;
  const statement = (end: number): Directive | null => {
    const raw = text.slice(from, end);
    const match = /^\s*([^\s;{}]+)\s*/.exec(raw);
    return match ? { name: match[1] as string, args: raw.slice(match[0].length).trim(), start: from + match[0].indexOf(match[1] as string) } : null;
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\') i++;
    else if (ch === '"' || ch === "'") {
      for (i++; i < text.length && text[i] !== ch; i++) if (text[i] === '\\') i++;
      if (i >= text.length) return null;
    } else if (ch === '$' && text[i + 1] === '{') {
      const end = text.indexOf('}', i);
      if (end === -1) return null;
      i = end;
    } else if (ch === ';') {
      const directive = statement(i);
      if (directive) current.directives.push(directive);
      from = i + 1;
    } else if (ch === '{') {
      const { name = '', args = '', start = i } = statement(i) ?? {};
      current = { name, args, parent: current, start, open: i + 1, directives: [] };
      blocks.push(current);
      from = i + 1;
    } else if (ch === '}') {
      if (!current.parent) return null;
      current = current.parent;
      from = i + 1;
    }
  }
  return current === root ? blocks : null;
}

const VERSIONS = /^(?:SSLv[23]|TLSv1(?:\.[0-3])?)$/;
const ruleOf = (version: string): string => (version.startsWith('SSL') ? 'pqc/sslv3' : (tlsRule(version) as string));

export const nginxTls: Fixer = {
  id: 'nginx-tls',
  title: 'TLS 1.3 only in Nginx',
  ruleIds: ['pqc/sslv3', 'pqc/tls-1.0', 'pqc/tls-1.1', 'pqc/tls-1.2'],
  tiers: ['safe', 'review-required'],
  note: 'Browsers and clients without TLS 1.3 can no longer connect. Every browser since about 2019 has it. Run "nginx -t" before you reload.',
  find: ({ file: { content }, kind }) => {
    if (kind !== 'nginx') return [];
    const text = maskHashComments(content);
    const lines = new LineIndex(text);
    const fixes: Fix[] = [];
    for (const match of text.matchAll(/(?<![\w$])((?:\w{1,30}_)?ssl_protocols)(\s+)([^;{}]{1,1000});/g)) {
      const [, directive = '', gap = '', value = ''] = match;
      const start = match.index + directive.length + gap.length;
      const end = start + value.length;
      const tokens = [...value.matchAll(/\S+/g)];
      // A comment between the versions would be lost.
      if (content.slice(start, end) !== value || !tokens.every(([token]) => VERSIONS.test(token))) continue;
      const has = (version: string): boolean => tokens.some(([token]) => token === version);
      const old = tokens.filter(([token]) => token !== 'TLSv1.3' && token !== 'TLSv1.2');
      // With 1.3 in the list, 1.2 is there for older clients. Versions before that have no excuse.
      const keep12 = has('TLSv1.3') && has('TLSv1.2') && old.length > 0;
      const removed = keep12 ? old : tokens.filter(([token]) => token !== 'TLSv1.3');
      if (removed.length === 0) continue;
      const targets: Target[] = removed.map((token) => ({ ruleId: ruleOf(token[0]), line: lines.lineAt(start + token.index) }));
      const upstream = directive !== 'ssl_protocols';
      const onlyChoice = has('TLSv1.3') && old.length === 0;
      fixes.push({
        fixer: 'nginx-tls',
        ruleId: (targets[0] as Target).ruleId,
        tier: upstream || onlyChoice ? 'review-required' : 'safe',
        line: (targets[0] as Target).line,
        title: keep12 ? 'Versions before TLS 1.2 removed' : 'Old TLS versions to TLS 1.3',
        edits: [{ start, end, text: keep12 ? 'TLSv1.2 TLSv1.3' : 'TLSv1.3' }],
        targets,
        ...(upstream ? { note: 'This is the connection from Nginx to another server. Check that the server supports TLS 1.3.' } : {}),
      });
    }
    return fixes;
  },
};

const HEADERS: [name: string, value: string][] = [
  ['Strict-Transport-Security', '"max-age=31536000"'],
  ['X-Content-Type-Options', '"nosniff"'],
  ['X-Frame-Options', '"SAMEORIGIN"'],
];

export const nginxHeaders: Fixer = {
  id: 'nginx-headers',
  title: 'Security headers in Nginx',
  ruleIds: ['web/missing-headers'],
  tiers: ['safe', 'review-required'],
  note: 'Strict-Transport-Security makes browsers use HTTPS for this host for one year. X-Frame-Options stops other sites from showing yours in a frame. A location with its own add_header needs the lines as well.',
  find: ({ file: { content }, kind }) => {
    if (kind !== 'nginx') return [];
    const fixes: Fix[] = [];
    const lines = new LineIndex(content);
    for (const block of readBlocks(content) ?? []) {
      if (block.name !== 'server' || block.args !== '') continue;
      const { parent, directives } = block;
      if (parent && parent.name !== '' && !(parent.name === 'http' && parent.parent?.name === '')) continue;
      const named = (name: string): Directive[] => directives.filter((directive) => directive.name === name);
      // Only the servers of the stream and mail modules have these here, and they know no headers.
      if (['proxy_pass', 'ssl_preread', 'protocol'].some((name) => named(name).length > 0)) continue;
      const own = named('add_header');
      // One header in a server switches off all headers from the block around it.
      if (own.length === 0 && parent?.directives.some(({ name }) => name === 'add_header')) continue;
      const present = new Set(own.map(({ args }) => args.split(/\s/)[0]?.replace(/["']/g, '').toLowerCase()));
      const isHttps = named('listen').some(({ args }) => /\s(?:ssl|quic)\b/.test(args)) || named('ssl_certificate').length > 0;
      const missing = HEADERS.filter(([name]) => !present.has(name.toLowerCase()) && (isHttps || name !== 'Strict-Transport-Security'));
      if (missing.length === 0) continue;

      const lineStart = content.lastIndexOf('\n', block.start - 1) + 1;
      const outer = /^[ \t]*/.exec(content.slice(lineStart, block.start))?.[0] ?? '';
      const inner = /^[^\n]*\n([ \t]+)\S/.exec(content.slice(block.open, block.open + 400))?.[1] ?? `${outer}    `;
      const eol = content.slice(block.open).startsWith('\r') || content.slice(0, block.open).includes('\r\n') ? '\r\n' : '\n';
      const elsewhere = named('include').length > 0 || [...directives, ...(parent?.directives ?? [])].some(({ name }) => name === 'more_set_headers');
      const line = lines.lineAt(block.start);
      fixes.push({
        fixer: 'nginx-headers',
        ruleId: 'web/missing-headers',
        tier: elsewhere ? 'review-required' : 'safe',
        line,
        title: `Added ${missing.map(([name]) => name).join(', ')}`,
        edits: [{ start: block.open, end: block.open, text: missing.map(([name, value]) => `${eol}${inner}add_header ${name} ${value} always;`).join('') }],
        targets: [],
        ...(elsewhere ? { note: 'This server includes other files or sets headers in another way. Check that the headers are not there already.' } : {}),
      });
    }
    return fixes;
  },
};
