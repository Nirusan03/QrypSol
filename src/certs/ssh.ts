import { classifyKeyType, type CryptoMatch } from '../engine/algorithms.js';

export interface SshKey {
  key: CryptoMatch;
  /** The rest of the line, usually `name@computer`. */
  comment: string;
}

/** Reads the length-prefixed fields of an SSH key. */
class Fields {
  private at = 0;

  constructor(private readonly data: Buffer) {}

  next(): Buffer {
    if (this.at + 4 > this.data.length) throw new RangeError('too short');
    const length = this.data.readUInt32BE(this.at);
    const start = this.at + 4;
    if (length > this.data.length - start) throw new RangeError('too short');
    this.at = start + length;
    return this.data.subarray(start, this.at);
  }

  number(): number {
    if (this.at + 4 > this.data.length) throw new RangeError('too short');
    this.at += 4;
    return this.data.readUInt32BE(this.at - 4);
  }
}

/** Length of a number in bits. SSH puts a zero byte in front when the first bit is set. */
function bitsOf(number: Buffer): number {
  let start = 0;
  while (start < number.length && number[start] === 0) start++;
  const first = number[start];
  return first === undefined ? 0 : (number.length - start - 1) * 8 + (32 - Math.clz32(first));
}

/** Names of public keys, also for hardware keys (`sk-`) and SSH certificates (`-cert-v01`). */
const SSH_TYPE = /^(?:sk-)?(?:ssh-(rsa|dss|ed25519|ed448)|ecdsa-sha2-(nistp256|nistp384|nistp521))(-cert-v01)?(?:@openssh\.com)?$/;

/** The key inside the Base64 part of a line, or undefined when it is not one. */
export function readSshBlob(blob: Buffer): CryptoMatch | undefined {
  try {
    const fields = new Fields(blob);
    const type = SSH_TYPE.exec(fields.next().toString('latin1'));
    if (!type) return undefined;
    // An SSH certificate has a random value in front of the key.
    if (type[3]) fields.next();
    if (type[2]) return classifyKeyType('ecdsa', { curve: `P-${type[2].slice(5)}` }) ?? undefined;
    if (type[1] === 'dss') return classifyKeyType('dsa', {}) ?? undefined;
    if (type[1] !== 'rsa') return classifyKeyType(type[1] as string) ?? undefined;
    fields.next();
    return classifyKeyType('rsa', { bits: bitsOf(fields.next()) }) ?? undefined;
  } catch (error) {
    if (error instanceof RangeError) return undefined;
    throw error;
  }
}

/** `ssh-ed25519 AAAA... jane@laptop`, also behind options as in authorized_keys. */
export function readSshLine(line: string): SshKey | undefined {
  const match = /(?:^|\s)((?:sk-)?(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d{3})(?:-cert-v01)?(?:@openssh\.com)?)[ \t]+([A-Za-z0-9+/]{16,20000}={0,2})(?:[ \t]+(.{0,200}))?/.exec(line);
  const key = match && readSshBlob(Buffer.from(match[2] as string, 'base64'));
  return key ? { key, comment: (match[3] ?? '').trim() } : undefined;
}

const MAGIC = Buffer.from('openssh-key-v1\0');

/** The public half of an OpenSSH private key, which is readable even when the key has a password. */
export function readSshPrivateKey(data: Buffer): { key?: CryptoMatch; encrypted: boolean } | undefined {
  if (!data.subarray(0, MAGIC.length).equals(MAGIC)) return undefined;
  try {
    const fields = new Fields(data.subarray(MAGIC.length));
    const encrypted = fields.next().toString('latin1') !== 'none';
    fields.next();
    fields.next();
    if (fields.number() < 1) return { encrypted };
    const key = readSshBlob(fields.next());
    return { encrypted, ...(key ? { key } : {}) };
  } catch (error) {
    if (error instanceof RangeError) return undefined;
    throw error;
  }
}
