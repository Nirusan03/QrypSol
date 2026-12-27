import { deflateSync } from 'node:zlib';
import { sha256 } from '../engine/hash.js';

// A small PDF 1.7 writer. It uses the fonts that every PDF viewer has built in, so it needs no font files, no browser
// and no package. Positions are in points (1/72 inch) from the top left corner.

export type Font = 'regular' | 'bold' | 'mono';

/** A4. */
export const PAGE = { width: 595.28, height: 841.89 } as const;

const FONT_NAMES: Record<Font, string> = { regular: 'Helvetica', bold: 'Helvetica-Bold', mono: 'Courier' };
const FONT_IDS: Record<Font, string> = { regular: 'F1', bold: 'F2', mono: 'F3' };

/** Characters 128 to 159 of Windows-1252. The rest of the set equals Latin-1. */
const CP1252 = '€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ';
const SUBSTITUTES: Record<string, string> = { '→': '->', '←': '<-', '≥': '>=', '≤': '<=', '≠': '!=', '−': '-', '‑': '-', '\u2028': ' ', '\u2029': ' ', '\u00a0': ' ', '\t': '  ', '\n': ' ', '\r': '' };

/** Widths of characters 32 to 255 in 1/1000 of the font size, from the metrics Adobe publishes for these fonts. */
const widths = (table: string): readonly number[] => table.trim().split(/\s+/).map(Number);
const WIDTHS: Record<Exclude<Font, 'mono'>, readonly number[]> = {
  regular: widths(`278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 278 278 584 584 584 556
    1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556
    333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584 0
    556 0 222 556 333 1000 556 556 333 1000 667 333 1000 0 611 0 0 222 222 333 333 350 556 1000 333 1000 500 333 944 0 500 667
    278 333 556 556 556 556 260 556 333 737 370 556 584 333 737 333 400 584 333 333 333 556 537 278 333 333 365 556 834 834 834 611
    667 667 667 667 667 667 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611
    556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278 556 556 556 556 556 556 556 584 611 556 556 556 556 500 556 500`),
  bold: widths(`278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 333 584 584 584 611
    975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556
    333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584 0
    556 0 278 556 500 1000 556 556 333 1000 667 333 1000 0 611 0 0 278 278 500 500 350 556 1000 333 1000 556 333 944 0 500 667
    278 333 556 556 556 556 280 556 333 737 370 556 584 333 737 333 400 584 333 333 333 611 556 278 333 333 365 556 834 834 834 611
    722 722 722 722 722 722 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722 722 722 722 667 667 611
    556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278 611 611 611 611 611 611 611 584 611 611 611 611 611 556 611 556`),
};
const MONO_WIDTH = 600;

function encodeChar(ch: string): string {
  const code = ch.codePointAt(0) as number;
  if ((code >= 32 && code < 127) || (code >= 160 && code < 256)) return ch;
  const position = CP1252.indexOf(ch);
  if (position >= 0 && code > 255) return String.fromCharCode(128 + position);
  return code < 32 || (code >= 127 && code < 160) ? '' : '?';
}

/** One byte per character, in the encoding of the built-in fonts. Letters they do not have become a question mark. */
export function encodeText(text: string): string {
  let out = '';
  for (const ch of text) {
    const plain = SUBSTITUTES[ch] ?? ch;
    const encoded = [...plain].map(encodeChar).join('');
    // Without its accent, a letter often exists.
    out += encoded === '?' && plain !== '?' ? encodeChar(plain.normalize('NFKD').charAt(0) || '?') : encoded;
  }
  return out;
}

const charWidth = (byte: string, font: Font): number => (font === 'mono' ? MONO_WIDTH : (WIDTHS[font][byte.charCodeAt(0) - 32] ?? 0));

function encodedWidth(encoded: string, font: Font, size: number): number {
  let total = 0;
  for (const byte of encoded) total += charWidth(byte, font);
  return (total * size) / 1000;
}

export const textWidth = (text: string, font: Font, size: number): number => encodedWidth(encodeText(text), font, size);

/** Joins the words of a term, so that it is never split over two lines. */
export const keep = (text: string): string => text.replace(/ /g, '\u00a0');

/** Breaks text at spaces. A word that is too long for a line, such as a path, is cut after a slash or where it has to be. */
export function wrapWidth(text: string, font: Font, size: number, width: number): string[] {
  const lines: string[] = [];
  let line = '';
  let used = 0;
  const space = textWidth(' ', font, size);
  for (const word of text.split(/[ \t\r\n]+/).filter(Boolean)) {
    const length = textWidth(word, font, size);
    if (line && used + space + length <= width) {
      line += ` ${word}`;
      used += space + length;
      continue;
    }
    if (line) lines.push(line);
    [line, used] = [word, length];
    if (length <= width) continue;
    let part = '';
    let taken = 0;
    for (const ch of word) {
      const step = textWidth(ch, font, size);
      if (part && taken + step > width) {
        const slash = part.lastIndexOf('/') + 1;
        const cut = slash > part.length / 2 ? slash : part.length;
        lines.push(part.slice(0, cut));
        part = part.slice(cut);
        taken = textWidth(part, font, size);
      }
      part += ch;
      taken += step;
    }
    [line, used] = [part, taken];
  }
  return line ? [...lines, line] : lines;
}

/** Shortens text to one line. */
export function fitWidth(text: string, font: Font, size: number, width: number): string {
  if (textWidth(text, font, size) <= width) return text;
  let used = textWidth('…', font, size);
  let kept = '';
  for (const ch of text) {
    used += textWidth(ch, font, size);
    if (used > width) break;
    kept += ch;
  }
  return `${kept.trimEnd()}…`;
}

export interface TextStyle {
  font?: Font;
  size?: number;
  color?: string;
}
export interface ShapeStyle {
  fill?: string;
  stroke?: string;
  lineWidth?: number;
}

const number = (value: number): string => String(Math.round(value * 100) / 100);
const literal = (encoded: string): string => `(${encoded.replace(/[\\()]/g, '\\$&').replace(/[^\x20-\x7e]/g, (byte) => `\\${byte.charCodeAt(0).toString(8).padStart(3, '0')}`)})`;
const string = (text: string): string => literal(encodeText(text));
/** `#rrggbb` as three numbers from 0 to 1. */
const color = (hex: string): string => [1, 3, 5].map((at) => number(parseInt(hex.slice(at, at + 2), 16) / 255)).join(' ');
/** How far the control points of a quarter circle are from its ends. */
const ARC = 0.5523;

export class PdfDocument {
  private readonly pages: string[][] = [];
  private readonly bookmarks: { title: string; page: number; y: number }[] = [];

  constructor(private readonly info: { title: string; created: Date }) {}

  get pageCount(): number {
    return this.pages.length;
  }

  addPage(): void {
    this.pages.push([]);
  }

  /** Draws on an earlier page, for example a footer with the final number of pages. */
  onPage(index: number, draw: () => void): void {
    const page = this.pages[index];
    if (!page) return;
    this.pages.push(page);
    draw();
    this.pages.pop();
  }

  private write(operation: string): void {
    this.pages.at(-1)?.push(operation);
  }

  /** `y` is the baseline of the text. */
  text(x: number, y: number, text: string, { font = 'regular', size = 10, color: ink = '#000000' }: TextStyle = {}): void {
    if (text !== '') this.write(`BT /${FONT_IDS[font]} ${number(size)} Tf ${color(ink)} rg 1 0 0 1 ${number(x)} ${number(PAGE.height - y)} Tm ${string(text)} Tj ET`);
  }

  rect(x: number, y: number, width: number, height: number, style: ShapeStyle, radius = 0): void {
    if (width <= 0 || height <= 0) return;
    if (radius <= 0) return this.paint(`${number(x)} ${number(PAGE.height - y - height)} ${number(width)} ${number(height)} re`, style);
    const r = Math.min(radius, width / 2, height / 2);
    const [left, right, top, bottom] = [x, x + width, PAGE.height - y, PAGE.height - y - height];
    const k = r * (1 - ARC);
    const point = (px: number, py: number): string => `${number(px)} ${number(py)}`;
    this.paint(
      [
        `${point(left + r, top)} m ${point(right - r, top)} l ${point(right - k, top)} ${point(right, top - k)} ${point(right, top - r)} c`,
        `${point(right, bottom + r)} l ${point(right, bottom + k)} ${point(right - k, bottom)} ${point(right - r, bottom)} c`,
        `${point(left + r, bottom)} l ${point(left + k, bottom)} ${point(left, bottom + k)} ${point(left, bottom + r)} c`,
        `${point(left, top - r)} l ${point(left, top - k)} ${point(left + k, top)} ${point(left + r, top)} c h`,
      ].join(' '),
      style,
    );
  }

  circle(x: number, y: number, radius: number, style: ShapeStyle): void {
    this.rect(x - radius, y - radius, radius * 2, radius * 2, style, radius);
  }

  /** A line through all points, or a filled shape. */
  polygon(points: readonly (readonly [number, number])[], style: ShapeStyle, closed = true): void {
    const path = points.map(([x, y], index) => `${number(x)} ${number(PAGE.height - y)} ${index === 0 ? 'm' : 'l'}`).join(' ');
    this.paint(`${path}${closed ? ' h' : ''}`, style);
  }

  line(x1: number, y1: number, x2: number, y2: number, stroke: string, lineWidth = 0.6): void {
    this.polygon([[x1, y1], [x2, y2]], { stroke, lineWidth }, false);
  }

  private paint(path: string, { fill, stroke, lineWidth = 0.6 }: ShapeStyle): void {
    const setup = `${fill ? `${color(fill)} rg ` : ''}${stroke ? `${color(stroke)} RG ${number(lineWidth)} w 1 J 1 j ` : ''}`;
    this.write(`${setup}${path} ${fill && stroke ? 'B' : fill ? 'f' : 'S'}`);
  }

  /** Adds an entry to the table of contents in the sidebar of the viewer. */
  bookmark(title: string, y: number): void {
    this.bookmarks.push({ title, page: this.pages.length - 1, y });
  }

  toBuffer(): Buffer {
    const objects: (string | Buffer)[] = [];
    const add = (body: string | Buffer): number => objects.push(body);
    const stream = (content: string): Buffer => {
      const packed = deflateSync(Buffer.from(content, 'latin1'));
      return Buffer.concat([Buffer.from(`<< /Length ${packed.length} /Filter /FlateDecode >>\nstream\n`), packed, Buffer.from('\nendstream')]);
    };

    const catalog = add('');
    const tree = add('');
    const fonts = (Object.keys(FONT_NAMES) as Font[]).map((font) => `/${FONT_IDS[font]} ${add(`<< /Type /Font /Subtype /Type1 /BaseFont /${FONT_NAMES[font]} /Encoding /WinAnsiEncoding >>`)} 0 R`);
    const pageIds = this.pages.map((operations) => {
      const contents = add(stream(operations.join('\n')));
      return add(`<< /Type /Page /Parent ${tree} 0 R /MediaBox [0 0 ${number(PAGE.width)} ${number(PAGE.height)}] /Resources << /Font << ${fonts.join(' ')} >> >> /Contents ${contents} 0 R >>`);
    });
    objects[tree - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;

    let outline = '';
    if (this.bookmarks.length > 0) {
      const root = add('');
      const first = root + 1;
      const last = root + this.bookmarks.length;
      this.bookmarks.forEach(({ title, page, y }, index) => {
        const id = first + index;
        add(
          `<< /Title ${string(title)} /Parent ${root} 0 R${index > 0 ? ` /Prev ${id - 1} 0 R` : ''}${id < last ? ` /Next ${id + 1} 0 R` : ''} /Dest [${pageIds[page]} 0 R /XYZ 0 ${number(PAGE.height - y)} 0] >>`,
        );
      });
      objects[root - 1] = `<< /Type /Outlines /First ${first} 0 R /Last ${last} 0 R /Count ${this.bookmarks.length} >>`;
      outline = ` /Outlines ${root} 0 R /PageMode /UseOutlines`;
    }
    objects[catalog - 1] = `<< /Type /Catalog /Pages ${tree} 0 R /Lang (en) /ViewerPreferences << /DisplayDocTitle true >>${outline} >>`;
    const date = `D:${this.info.created.toISOString().replace(/\D/g, '').slice(0, 14)}Z`;
    const info = add(`<< /Title ${string(this.info.title)} /Creator (QrypSol) /Producer (QrypSol) /CreationDate (${date}) >>`);

    // The comment with bytes above 127 tells other programs that this is not a text file.
    const parts: Buffer[] = [Buffer.from('%PDF-1.7\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
    let size = (parts[0] as Buffer).length;
    const offsets = objects.map((body, index) => {
      const offset = size;
      const object = Buffer.concat([Buffer.from(`${index + 1} 0 obj\n`), typeof body === 'string' ? Buffer.from(body, 'latin1') : body, Buffer.from('\nendobj\n')]);
      parts.push(object);
      size += object.length;
      return offset;
    });
    const id = sha256(Buffer.concat(parts).toString('latin1')).slice(0, 32);
    const table = offsets.map((offset) => `${String(offset).padStart(10, '0')} 00000 n \n`).join('');
    parts.push(Buffer.from(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${table}trailer\n<< /Size ${objects.length + 1} /Root ${catalog} 0 R /Info ${info} 0 R /ID [<${id}> <${id}>] >>\nstartxref\n${size}\n%%EOF\n`));
    return Buffer.concat(parts);
  }
}
