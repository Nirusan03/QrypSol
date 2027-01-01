// Makes real X.509 certificates, so the tests need no OpenSSL on the computer and no files that expire.
import { generateKeyPairSync, type KeyObject, sign } from 'node:crypto';

const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const content = Buffer.concat(parts);
  const size = content.length < 128 ? Buffer.from([content.length]) : content.length < 256 ? Buffer.from([0x81, content.length]) : Buffer.from([0x82, content.length >> 8, content.length & 255]);
  return Buffer.concat([Buffer.from([tag]), size, content]);
};
export const sequence = (...parts: Buffer[]): Buffer => tlv(0x30, ...parts);
export const tagged = (number: number, ...parts: Buffer[]): Buffer => tlv(0xa0 + number, ...parts);
const NULL = tlv(0x05);

/** `1.2.840.113549.1.1.11` */
export function objectIdentifier(id: string): Buffer {
  const [first = 0, second = 0, ...rest] = id.split('.').map(Number);
  const bytes = [first * 40 + second, ...rest].flatMap((value) => {
    const groups = [value & 127];
    for (let left = Math.floor(value / 128); left > 0; left = Math.floor(left / 128)) groups.unshift((left & 127) | 128);
    return groups;
  });
  return tlv(0x06, Buffer.from(bytes));
}

const name = (common: string): Buffer => sequence(tlv(0x31, sequence(objectIdentifier('2.5.4.3'), tlv(0x0c, Buffer.from(common)))));
/** GeneralizedTime works for every year. */
const time = (date: Date): Buffer => tlv(0x18, Buffer.from(`${date.toISOString().replace(/[-:T]/g, '').slice(0, 14)}Z`));

type Hash = 'md5' | 'sha1' | 'sha256' | 'sha384';
const RSA_SIGNATURE: Record<Hash, string> = { md5: '1.2.840.113549.1.1.4', sha1: '1.2.840.113549.1.1.5', sha256: '1.2.840.113549.1.1.11', sha384: '1.2.840.113549.1.1.12' };
const EC_SIGNATURE: Partial<Record<Hash, string>> = { sha1: '1.2.840.10045.4.1', sha256: '1.2.840.10045.4.3.2', sha384: '1.2.840.10045.4.3.3' };

export interface KeyPair {
  publicKey: KeyObject;
  privateKey: KeyObject;
}
export const rsaPair = (bits = 2048): KeyPair => generateKeyPairSync('rsa', { modulusLength: bits });
export const ecPair = (curve = 'prime256v1'): KeyPair => generateKeyPairSync('ec', { namedCurve: curve });
export const edPair = (): KeyPair => generateKeyPairSync('ed25519');

export interface CertOptions {
  keys: KeyPair;
  subject?: string;
  /** Another name than the subject makes it a certificate from somebody else, signed with the same key. */
  issuer?: string;
  notBefore?: Date;
  notAfter?: Date;
  hash?: Hash;
}

export function makeCertificate({ keys, subject = 'example.com', issuer = subject, notBefore = new Date('2020-01-01T00:00:00Z'), notAfter = new Date('2029-01-01T00:00:00Z'), hash = 'sha256' }: CertOptions): Buffer {
  const type = keys.privateKey.asymmetricKeyType;
  const algorithm = type === 'rsa' ? sequence(objectIdentifier(RSA_SIGNATURE[hash]), NULL) : type === 'ec' ? sequence(objectIdentifier(EC_SIGNATURE[hash] as string)) : sequence(objectIdentifier('1.3.101.112'));
  const body = sequence(tagged(0, tlv(0x02, Buffer.from([2]))), tlv(0x02, Buffer.from([0x12, 0x34])), algorithm, name(issuer), sequence(time(notBefore), time(notAfter)), name(subject), keys.publicKey.export({ type: 'spki', format: 'der' }));
  const signature = sign(type === 'ed25519' ? null : hash, body, keys.privateKey);
  return sequence(body, algorithm, tlv(0x03, Buffer.from([0]), signature));
}

export const toPem = (data: Buffer, label = 'CERTIFICATE'): string => `-----BEGIN ${label}-----\n${data.toString('base64').replace(/.{1,64}/g, '$&\n')}-----END ${label}-----\n`;

// ------------------------------------------------------------------ OpenSSH

const field = (data: Buffer | string): Buffer => {
  const bytes = Buffer.from(data as string);
  const size = Buffer.alloc(4);
  size.writeUInt32BE(bytes.length);
  return Buffer.concat([size, bytes]);
};
const positive = (value: string): Buffer => {
  const bytes = Buffer.from(value, 'base64url');
  return (bytes[0] as number) & 128 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes;
};

/** The binary form of a public key in OpenSSH. */
export function sshBlob({ publicKey }: KeyPair): { type: string; blob: Buffer } {
  const jwk = publicKey.export({ format: 'jwk' }) as Record<string, string>;
  if (jwk['kty'] === 'RSA') return { type: 'ssh-rsa', blob: Buffer.concat([field('ssh-rsa'), field(positive(jwk['e'] as string)), field(positive(jwk['n'] as string))]) };
  if (jwk['kty'] === 'OKP') return { type: 'ssh-ed25519', blob: Buffer.concat([field('ssh-ed25519'), field(Buffer.from(jwk['x'] as string, 'base64url'))]) };
  const curve = `nistp${(jwk['crv'] as string).slice(2)}`;
  const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk['x'] as string, 'base64url'), Buffer.from(jwk['y'] as string, 'base64url')]);
  return { type: `ecdsa-sha2-${curve}`, blob: Buffer.concat([field(`ecdsa-sha2-${curve}`), field(curve), field(point)]) };
}
export const sshLine = (keys: KeyPair, comment = 'jane@laptop'): string => {
  const { type, blob } = sshBlob(keys);
  return `${type} ${blob.toString('base64')} ${comment}\n`;
};

/** The start of an OpenSSH private key, which names the public key. The secret part is random, because nothing reads it. */
export function sshPrivateKey(keys: KeyPair, cipher = 'none'): string {
  const count = Buffer.from([0, 0, 0, 1]);
  return toPem(Buffer.concat([Buffer.from('openssh-key-v1\0'), field(cipher), field(cipher === 'none' ? 'none' : 'bcrypt'), field(''), count, field(sshBlob(keys).blob), field(Buffer.alloc(64, 7))]), 'OPENSSH PRIVATE KEY');
}
