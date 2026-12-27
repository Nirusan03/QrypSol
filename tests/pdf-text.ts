import { inflateSync } from 'node:zlib';

const ASCII_ESCAPES: Record<string, string> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f' };
/** Windows-1252 differs from Latin-1 in these bytes. Some versions of Node decode both the same way, so TextDecoder cannot be used. */
const CP1252: Record<number, string> = { 0x80: '€', 0x85: '…', 0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—' };
const decodeString = (raw: string): string =>
  raw
    .replace(/\\(?:([0-7]{1,3})|([\s\S]))/g, (_, octal: string | undefined, ch: string | undefined) => (octal ? String.fromCharCode(parseInt(octal, 8)) : (ASCII_ESCAPES[ch as string] ?? (ch as string))))
    .replace(/[\x80-\x9f]/g, (byte) => CP1252[byte.charCodeAt(0)] ?? '\ufffd');

export interface ParsedPdf {
  /** Text of each page, one line per text operation. */
  pages: string[];
  /** The whole file with every stream decompressed, to search for anything that must not be there. */
  everything: string;
}

/** Reads a PDF through its cross-reference table, as a viewer does, so a wrong offset or length fails here. */
export function parsePdf(file: Buffer): ParsedPdf {
  const text = file.toString('latin1');
  if (!/^%PDF-1\.\d\n/.test(text)) throw new Error('no header');
  if (!text.trimEnd().endsWith('%%EOF')) throw new Error('no end marker');
  const start = Number(/startxref\n(\d+)\n%%EOF\s*$/.exec(text)?.[1]);
  const table = /^xref\n0 (\d+)\n0000000000 65535 f \n((?:\d{10} 00000 n \n)+)trailer\n/.exec(text.slice(start));
  if (!table) throw new Error('no cross-reference table where startxref points');
  const offsets = [...(table[2] as string).matchAll(/(\d{10}) 00000 n /g)].map(([, offset]) => Number(offset));
  if (offsets.length !== Number(table[1]) - 1) throw new Error('wrong number of objects');
  const streams = new Map<number, string>();
  const objects = new Map<number, string>();
  offsets.forEach((offset, index) => {
    const id = index + 1;
    if (!text.startsWith(`${id} 0 obj\n`, offset)) throw new Error(`object ${id} is not at its offset`);
    const end = text.indexOf('endobj', offset);
    const stream = /^\d+ 0 obj\n(<<[\s\S]*?>>)\nstream\n/.exec(text.slice(offset, offset + 2000));
    if (stream) {
      const from = offset + stream[0].length;
      const length = Number(/\/Length (\d+)/.exec(stream[1] as string)?.[1]);
      if (!text.startsWith('\nendstream\nendobj', from + length)) throw new Error(`wrong length of stream ${id}`);
      const bytes = file.subarray(from, from + length);
      streams.set(id, ((stream[1] as string).includes('/FlateDecode') ? inflateSync(bytes) : bytes).toString('latin1'));
      objects.set(id, stream[1] as string);
    } else objects.set(id, text.slice(offset, end));
  });
  const kids = [...objects.values()].find((object) => /\/Type \/Pages\b/.test(object));
  const pageIds = [...(/\/Kids \[([^\]]*)\]/.exec(kids ?? '')?.[1] ?? '').matchAll(/(\d+) 0 R/g)].map(([, id]) => Number(id));
  const pages = pageIds.map((id) => {
    const contents = Number(/\/Contents (\d+) 0 R/.exec(objects.get(id) ?? '')?.[1]);
    return [...(streams.get(contents) ?? '').matchAll(/\(((?:\\[\s\S]|[^\\)])*)\) Tj/g)].map(([, raw]) => decodeString(raw as string)).join('\n');
  });
  return { pages, everything: [text, ...streams.values(), ...pages].join('\n') };
}
