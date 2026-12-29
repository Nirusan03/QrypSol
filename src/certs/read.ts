import { createHash, createPrivateKey, createPublicKey, type KeyObject, X509Certificate } from 'node:crypto';
import { classifyKeyType, type CryptoMatch } from '../engine/algorithms.js';
import { LineIndex, stripControl } from '../engine/text.js';
import { type SignatureInfo, signatureInfo, keyTypeOf } from './algorithms.js';
import { algorithmOf, certificateAlgorithms, childrenOf, readDer } from './der.js';
import { readSshLine, readSshPrivateKey, readSshBlob } from './ssh.js';

export interface CertificateInfo {
  /** Common name, or the first name that the certificate is for. */
  name: string;
  subject: string;
  issuer: string;
  serial: string;
  notBefore: Date;
  notAfter: Date;
  signature: SignatureInfo;
  selfSigned: boolean;
  isAuthority: boolean;
  /** SHA-256 of the public key inside. The same key in another file has the same one. */
  keyFingerprint: string;
}

/** One certificate or key. A file can hold many. */
export interface CertItem {
  kind: 'certificate' | 'public-key' | 'private-key';
  format: 'PEM' | 'DER' | 'OpenSSH';
  file: string;
  line: number;
  /** Missing when the key has a password, or is of a kind that nobody here knows. */
  key?: CryptoMatch;
  /** Set for private keys. */
  encrypted?: boolean;
  certificate?: CertificateInfo;
  /** SHA-256 of the certificate or of the public key. Never of a private key. */
  fingerprint?: string;
}

export interface CertFile {
  items: CertItem[];
  /** Parts that look like a certificate or key, but cannot be read. */
  unreadable: number;
}

const PEM = /-----BEGIN ([A-Z0-9 ]{1,40})-----([^-]*(?:-(?!----)[^-]*)*)-----END \1-----/g;
const SSH2 = /---- BEGIN SSH2 PUBLIC KEY ----([^-]*(?:-(?!---)[^-]*)*)---- END SSH2 PUBLIC KEY ----/g;

const sha256 = (data: Buffer): string => createHash('sha256').update(data).digest('hex');
/** `C=DE\nO=Shop\nCN=example.com` */
const partOf = (name: string, part: string): string | undefined => new RegExp(`(?:^|\\n)${part}=([^\\n]{1,300})`).exec(name)?.[1];
const oneLine = (name: string | undefined): string => stripControl((name ?? '').replace(/\n/g, ', ')).slice(0, 500);

/** Asks Node.js about a key. Null for a kind of key that QrypSol has no name for. */
function describe(key: KeyObject): CryptoMatch | null {
  const { modulusLength, namedCurve } = key.asymmetricKeyDetails ?? {};
  return classifyKeyType(key.asymmetricKeyType ?? '', { ...(modulusLength ? { bits: modulusLength } : {}), ...(namedCurve ? { curve: namedCurve } : {}) });
}

/** Runs one of the readers of Node.js, which throw for everything they do not know. */
function attempt<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch {
    return undefined;
  }
}

type Found = Omit<CertItem, 'file' | 'line' | 'format'>;

function readCertificate(data: Buffer | string): Found | undefined {
  const cert = attempt(() => new X509Certificate(data));
  if (!cert) return undefined;
  const { signature, key: keyAlgorithm, keyInfo } = certificateAlgorithms(cert.raw);
  // Node.js cannot open keys that its OpenSSL does not know, such as ML-DSA in older versions. The certificate still names them.
  const key = attempt(() => describe(cert.publicKey)) ?? classifyKeyType(keyTypeOf(keyAlgorithm?.id) ?? '');
  const [first] = (cert.subjectAltName ?? '').split(', ');
  const [notBefore, notAfter] = [new Date(cert.validFrom), new Date(cert.validTo)];
  if (Number.isNaN(notBefore.getTime()) || Number.isNaN(notAfter.getTime())) return undefined;
  return {
    kind: 'certificate',
    ...(key ? { key } : {}),
    fingerprint: sha256(cert.raw),
    certificate: {
      name: oneLine(partOf(cert.subject ?? '', 'CN') ?? first?.replace(/^[A-Za-z ]+:/, '') ?? partOf(cert.subject ?? '', 'O')) || 'without a name',
      subject: oneLine(cert.subject),
      issuer: oneLine(cert.issuer),
      serial: cert.serialNumber,
      notBefore,
      notAfter,
      signature: signatureInfo(signature),
      selfSigned: cert.subject === cert.issuer,
      isAuthority: cert.ca,
      keyFingerprint: sha256(keyInfo ?? cert.raw),
    },
  };
}

/** Reads the kind of a key from its DER form, for keys that this Node.js cannot open. */
function unknownKey(data: Buffer, isPrivate: boolean): CryptoMatch | null {
  const fields = childrenOf(readDer(data));
  return classifyKeyType(keyTypeOf(algorithmOf(isPrivate ? fields[1] : fields[0])?.id) ?? '');
}

function readPublicKey(source: Buffer | string, der: Buffer): Found | undefined {
  const isDer = typeof source !== 'string';
  const object = attempt(() => createPublicKey(isDer ? { key: source, format: 'der', type: 'spki' } : source)) ?? (isDer ? attempt(() => createPublicKey({ key: source, format: 'der', type: 'pkcs1' })) : undefined);
  const key = object ? describe(object) : unknownKey(der, false);
  if (!key) return undefined;
  return { kind: 'public-key', key, fingerprint: sha256(object ? object.export({ type: 'spki', format: 'der' }) : der) };
}

function readPrivateKey(source: Buffer | string, der: Buffer, label = ''): Found | undefined {
  // RSA and EC name themselves, also when the rest needs a password.
  const encrypted = label === 'ENCRYPTED PRIVATE KEY' || (typeof source === 'string' && source.includes('Proc-Type: 4,ENCRYPTED'));
  if (encrypted) {
    const key = classifyKeyType(label.split(' ')[0] ?? '');
    return { kind: 'private-key', encrypted, ...(key ? { key } : {}) };
  }
  const object = typeof source === 'string' ? attempt(() => createPrivateKey(source)) : (['pkcs8', 'pkcs1', 'sec1'] as const).map((type) => attempt(() => createPrivateKey({ key: source, format: 'der', type }))).find(Boolean);
  const key = object ? describe(object) : unknownKey(der, true);
  if (!key) return undefined;
  const publicKey = object && attempt(() => createPublicKey(object).export({ type: 'spki', format: 'der' }));
  return { kind: 'private-key', encrypted, key, ...(publicKey ? { fingerprint: sha256(publicKey) } : {}) };
}

/** Finds every certificate and key in one file. */
export function readCertFile(file: string, content: string, data: Buffer): CertFile {
  const result: CertFile = { items: [], unreadable: 0 };
  const add = (found: Found | undefined, format: CertItem['format'], line: number): void => {
    if (found) result.items.push({ ...found, format, file, line });
    else result.unreadable++;
  };

  if (content === '') {
    // 0x30 starts every DER file. Node.js would also make a public key out of a private one, so that comes last.
    if (data[0] === 0x30) add(readCertificate(data) ?? readPrivateKey(data, data) ?? readPublicKey(data, data), 'DER', 1);
    return result;
  }
  const lines = new LineIndex(content);
  for (const [block, label = '', body = '', at] of [...content.matchAll(PEM)].map((match) => [match[0], match[1], match[2], match.index] as const)) {
    const line = lines.lineAt(at);
    const bytes = Buffer.from(body.replace(/^[\w-]+:.*$/gm, ''), 'base64');
    if (/^(?:X509 |TRUSTED )?CERTIFICATE$/.test(label)) add(readCertificate(label === 'CERTIFICATE' ? block : block.replaceAll(label, 'CERTIFICATE')) ?? readCertificate(bytes), 'PEM', line);
    else if (label === 'OPENSSH PRIVATE KEY') {
      const found = readSshPrivateKey(bytes);
      add(found && { kind: 'private-key', ...found }, 'OpenSSH', line);
    } else if (label.endsWith('PRIVATE KEY')) add(readPrivateKey(block, bytes, label), 'PEM', line);
    else if (label.endsWith('PUBLIC KEY')) add(readPublicKey(block, bytes), 'PEM', line);
  }
  for (const match of content.matchAll(SSH2)) {
    const blob = Buffer.from((match[1] as string).replace(/^[\w-]+:.*(?:\\\r?\n.*)*$/gm, ''), 'base64');
    const key = readSshBlob(blob);
    add(key && { kind: 'public-key', key, fingerprint: sha256(blob) }, 'OpenSSH', lines.lineAt(match.index));
  }
  if (result.items.length + result.unreadable > 0) return result;

  content.split('\n').forEach((text, index) => {
    if (!text.includes('ssh-') && !text.includes('ecdsa-')) return;
    const found = readSshLine(text);
    if (found) add({ kind: 'public-key', key: found.key, fingerprint: sha256(Buffer.from(text.split(/\s+/).find((word) => word.startsWith('AAAA')) ?? '', 'base64')) }, 'OpenSSH', index + 1);
    else if (!text.trimStart().startsWith('#')) result.unreadable++;
  });
  return result;
}
