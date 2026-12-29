/** One element of a DER file: a tag, and the bytes that belong to it. */
export interface DerElement {
  tag: number;
  content: Buffer;
  /** The element with its tag and length. */
  whole: Buffer;
}

const SEQUENCE = 0x30;
const OBJECT_ID = 0x06;

/** Reads the element at an offset. Undefined when the bytes are not DER. */
function elementAt(data: Buffer, at: number): DerElement | undefined {
  const tag = data[at];
  const first = data[at + 1];
  // Tags above 30 take several bytes, and nothing in a certificate needs them.
  if (tag === undefined || first === undefined || (tag & 0x1f) === 0x1f) return undefined;
  let length = first;
  let start = at + 2;
  if (first & 0x80) {
    const count = first & 0x7f;
    if (count === 0 || count > 4 || start + count > data.length) return undefined;
    length = data.readUIntBE(start, count);
    start += count;
  }
  return start + length > data.length ? undefined : { tag, content: data.subarray(start, start + length), whole: data.subarray(at, start + length) };
}

export const readDer = (data: Buffer): DerElement | undefined => elementAt(data, 0);

/** The elements inside a sequence. Empty when it is something else. */
export function childrenOf(element: DerElement | undefined): DerElement[] {
  if (!element || (element.tag & 0x20) === 0) return [];
  const children: DerElement[] = [];
  for (let at = 0; at < element.content.length; ) {
    const child = elementAt(element.content, at);
    if (!child) return [];
    children.push(child);
    at += child.whole.length;
  }
  return children;
}

/** `1.2.840.113549.1.1.11` */
export function objectId(element: DerElement | undefined): string | undefined {
  if (element?.tag !== OBJECT_ID || element.content.length === 0) return undefined;
  const parts: number[] = [];
  let value = 0;
  for (const byte of element.content) {
    value = value * 128 + (byte & 0x7f);
    if (value > Number.MAX_SAFE_INTEGER / 128) return undefined;
    if ((byte & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  const first = parts[0] as number | undefined;
  if (first === undefined) return undefined;
  const root = Math.min(2, Math.floor(first / 40));
  return [root, first - root * 40, ...parts.slice(1)].join('.');
}

/** `SEQUENCE { OBJECT IDENTIFIER, parameters }` */
export function algorithmOf(element: DerElement | undefined): { id: string; parameters: DerElement | undefined } | undefined {
  if (element?.tag !== SEQUENCE) return undefined;
  const [name, parameters] = childrenOf(element);
  const id = objectId(name);
  return id === undefined ? undefined : { id, parameters };
}

/** The parts of a certificate that Node.js does not show in every version: how it was signed, and the kind of its key. */
export function certificateAlgorithms(raw: Buffer): { signature: ReturnType<typeof algorithmOf>; key: ReturnType<typeof algorithmOf>; keyInfo: Buffer | undefined } {
  const [body, signature] = childrenOf(readDer(raw));
  const fields = childrenOf(body);
  // The version comes first, in a tag of its own, and is missing in version 1.
  const info = fields[fields[0]?.tag === 0xa0 ? 6 : 5];
  return { signature: algorithmOf(signature), key: algorithmOf(childrenOf(info)[0]), keyInfo: info?.whole };
}
