import { childrenOf, algorithmOf, type DerElement } from './der.js';

/** How a certificate was signed. */
export interface SignatureInfo {
  /** As OpenSSL writes it, for example `sha256WithRSAEncryption`. */
  name: string;
  /** Missing when the algorithm has no separate hash, as Ed25519 and ML-DSA. */
  hash?: string;
}

const RSA = '1.2.840.113549.1.1';
const NIST_SIGNATURES = '2.16.840.1.101.3.4.3';

const SIGNATURES: Record<string, SignatureInfo> = {
  [`${RSA}.2`]: { name: 'md2WithRSAEncryption', hash: 'MD2' },
  [`${RSA}.3`]: { name: 'md4WithRSAEncryption', hash: 'MD4' },
  [`${RSA}.4`]: { name: 'md5WithRSAEncryption', hash: 'MD5' },
  [`${RSA}.5`]: { name: 'sha1WithRSAEncryption', hash: 'SHA-1' },
  [`${RSA}.11`]: { name: 'sha256WithRSAEncryption', hash: 'SHA-256' },
  [`${RSA}.12`]: { name: 'sha384WithRSAEncryption', hash: 'SHA-384' },
  [`${RSA}.13`]: { name: 'sha512WithRSAEncryption', hash: 'SHA-512' },
  [`${RSA}.14`]: { name: 'sha224WithRSAEncryption', hash: 'SHA-224' },
  '1.3.14.3.2.29': { name: 'sha1WithRSA', hash: 'SHA-1' },
  '1.3.14.3.2.3': { name: 'md5WithRSA', hash: 'MD5' },
  '1.2.840.10045.4.1': { name: 'ecdsa-with-SHA1', hash: 'SHA-1' },
  '1.2.840.10045.4.3.1': { name: 'ecdsa-with-SHA224', hash: 'SHA-224' },
  '1.2.840.10045.4.3.2': { name: 'ecdsa-with-SHA256', hash: 'SHA-256' },
  '1.2.840.10045.4.3.3': { name: 'ecdsa-with-SHA384', hash: 'SHA-384' },
  '1.2.840.10045.4.3.4': { name: 'ecdsa-with-SHA512', hash: 'SHA-512' },
  '1.2.840.10040.4.3': { name: 'dsaWithSHA1', hash: 'SHA-1' },
  [`${NIST_SIGNATURES}.2`]: { name: 'dsa_with_SHA256', hash: 'SHA-256' },
  '1.3.101.112': { name: 'ED25519' },
  '1.3.101.113': { name: 'ED448' },
  [`${NIST_SIGNATURES}.17`]: { name: 'ML-DSA-44' },
  [`${NIST_SIGNATURES}.18`]: { name: 'ML-DSA-65' },
  [`${NIST_SIGNATURES}.19`]: { name: 'ML-DSA-87' },
};

const HASHES: Record<string, string> = {
  '1.3.14.3.2.26': 'SHA-1',
  '1.2.840.113549.2.5': 'MD5',
  '2.16.840.1.101.3.4.2.1': 'SHA-256',
  '2.16.840.1.101.3.4.2.2': 'SHA-384',
  '2.16.840.1.101.3.4.2.3': 'SHA-512',
  '2.16.840.1.101.3.4.2.4': 'SHA-224',
};

/** FIPS 205 numbers its twelve parameter sets from 20 to 31. */
const SLH_DSA = ['SHA2-128S', 'SHA2-128F', 'SHA2-192S', 'SHA2-192F', 'SHA2-256S', 'SHA2-256F', 'SHAKE-128S', 'SHAKE-128F', 'SHAKE-192S', 'SHAKE-192F', 'SHAKE-256S', 'SHAKE-256F'];
const slhDsa = (id: string): string | undefined => (id.startsWith(`${NIST_SIGNATURES}.`) ? SLH_DSA[Number(id.slice(NIST_SIGNATURES.length + 1)) - 20] : undefined);

export function signatureInfo(algorithm: { id: string; parameters: DerElement | undefined } | undefined): SignatureInfo {
  if (!algorithm) return { name: 'unknown' };
  if (algorithm.id === `${RSA}.10`) {
    // RSA-PSS names its hash in the first parameter. Without one it is SHA-1.
    const first = childrenOf(algorithm.parameters).find(({ tag }) => tag === 0xa0);
    const hash = first ? algorithmOf(childrenOf(first)[0])?.id : '1.3.14.3.2.26';
    return { name: 'rsassaPss', ...(hash && HASHES[hash] ? { hash: HASHES[hash] } : {}) };
  }
  const slh = slhDsa(algorithm.id);
  return SIGNATURES[algorithm.id] ?? { name: slh ? `SLH-DSA-${slh}` : algorithm.id };
}

const KEYS: Record<string, string> = {
  [`${RSA}.1`]: 'rsa',
  [`${RSA}.10`]: 'rsa-pss',
  '1.2.840.10045.2.1': 'ec',
  '1.2.840.10040.4.1': 'dsa',
  '1.3.101.110': 'x25519',
  '1.3.101.111': 'x448',
  '1.3.101.112': 'ed25519',
  '1.3.101.113': 'ed448',
  '2.16.840.1.101.3.4.4.1': 'ml-kem-512',
  '2.16.840.1.101.3.4.4.2': 'ml-kem-768',
  '2.16.840.1.101.3.4.4.3': 'ml-kem-1024',
  [`${NIST_SIGNATURES}.17`]: 'ml-dsa-44',
  [`${NIST_SIGNATURES}.18`]: 'ml-dsa-65',
  [`${NIST_SIGNATURES}.19`]: 'ml-dsa-87',
};

/** The key type in the spelling of Node.js. Also for keys that this version of Node.js cannot read. */
export const keyTypeOf = (id: string | undefined): string | undefined => {
  if (id === undefined) return undefined;
  const slh = slhDsa(id);
  return KEYS[id] ?? (slh ? `slh-dsa-${slh.toLowerCase()}` : undefined);
};

export const BROKEN_HASHES: ReadonlySet<string> = new Set(['MD2', 'MD4', 'MD5', 'SHA-1']);
