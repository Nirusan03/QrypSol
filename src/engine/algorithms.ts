import type { AlgorithmId, CryptoUsage, QuantumStatus } from './types.js';

/** Values allowed by CycloneDX 1.6 for `algorithmProperties.primitive`. */
export type CdxPrimitive =
  | 'signature'
  | 'pke'
  | 'key-agree'
  | 'kem'
  | 'hash'
  | 'mac'
  | 'kdf'
  | 'block-cipher'
  | 'stream-cipher'
  | 'ae'
  | 'combiner'
  | 'other';

export interface AlgorithmInfo {
  family: string;
  status: QuantumStatus;
  primitive: CdxPrimitive;
  /** NIST post-quantum security category. 0 means none is met. */
  nistLevel: number;
  replacement?: string;
  note?: string;
}

const SIGN = 'ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)';
const KEX = 'ML-KEM-768 (FIPS 203), hybrid with X25519';
const TLS = 'TLS 1.3 + X25519MLKEM768 (RFC 10024)';
const HASH = 'SHA-256 or SHA-384 (FIPS 180-4)';
const CIPHER = 'AES-256-GCM (FIPS 197, SP 800-38D)';

export const ALGORITHMS: Record<AlgorithmId, AlgorithmInfo> = {
  RSA: {
    family: 'RSA',
    status: 'vulnerable',
    primitive: 'pke',
    nistLevel: 0,
    replacement: `Signing: ${SIGN}. Key transport: ${KEX}`,
  },
  'RSA/ECDSA': {
    family: 'RSA or ECDSA (set by the key)',
    status: 'vulnerable',
    primitive: 'signature',
    nistLevel: 0,
    replacement: SIGN,
  },
  ECDSA: { family: 'Elliptic curve', status: 'vulnerable', primitive: 'signature', nistLevel: 0, replacement: SIGN },
  ECDH: { family: 'Elliptic curve', status: 'vulnerable', primitive: 'key-agree', nistLevel: 0, replacement: KEX },
  EC: {
    family: 'Elliptic curve',
    status: 'vulnerable',
    primitive: 'other',
    nistLevel: 0,
    replacement: `Signing: ${SIGN}. Key agreement: ${KEX}`,
  },
  DSA: { family: 'DSA', status: 'vulnerable', primitive: 'signature', nistLevel: 0, replacement: SIGN },
  DH: { family: 'Finite-field Diffie-Hellman', status: 'vulnerable', primitive: 'key-agree', nistLevel: 0, replacement: KEX },
  EdDSA: { family: 'Edwards curve', status: 'vulnerable', primitive: 'signature', nistLevel: 0, replacement: SIGN },
  XDH: { family: 'Montgomery curve', status: 'vulnerable', primitive: 'key-agree', nistLevel: 0, replacement: KEX },
  MD5: { family: 'MD5', status: 'weak', primitive: 'hash', nistLevel: 0, replacement: HASH },
  'SHA-1': { family: 'SHA-1', status: 'weak', primitive: 'hash', nistLevel: 0, replacement: HASH },
  'SHA-224': { family: 'SHA-2', status: 'weak', primitive: 'hash', nistLevel: 0, replacement: HASH },
  'RIPEMD-160': { family: 'RIPEMD', status: 'weak', primitive: 'hash', nistLevel: 0, replacement: HASH },
  'SHA-2': { family: 'SHA-2', status: 'quantum-safe', primitive: 'hash', nistLevel: 2 },
  'SHA-3': { family: 'SHA-3', status: 'quantum-safe', primitive: 'hash', nistLevel: 2 },
  HMAC: { family: 'HMAC-SHA-2', status: 'quantum-safe', primitive: 'mac', nistLevel: 2 },
  'PASSWORD-KDF': { family: 'Password hashing', status: 'quantum-safe', primitive: 'kdf', nistLevel: 1 },
  DES: { family: 'DES', status: 'weak', primitive: 'block-cipher', nistLevel: 0, replacement: CIPHER },
  '3DES': { family: 'DES', status: 'weak', primitive: 'block-cipher', nistLevel: 0, replacement: CIPHER },
  RC4: { family: 'RC4', status: 'weak', primitive: 'stream-cipher', nistLevel: 0, replacement: CIPHER },
  BLOWFISH: { family: 'Blowfish', status: 'weak', primitive: 'block-cipher', nistLevel: 0, replacement: CIPHER },
  AES: {
    family: 'AES',
    status: 'quantum-safe',
    primitive: 'block-cipher',
    nistLevel: 1,
    note: 'The key sets the strength, and the code does not show its size. Use 256-bit keys.',
  },
  'AES-ECB': { family: 'AES', status: 'weak', primitive: 'block-cipher', nistLevel: 0, replacement: CIPHER, note: 'AES is safe, but ECB mode shows which blocks are equal.' },
  'AES-128': {
    family: 'AES',
    status: 'quantum-safe',
    primitive: 'block-cipher',
    nistLevel: 1,
    note: 'Meets NIST category 1. Prefer AES-256 for data that must stay secret for decades.',
  },
  'AES-192': { family: 'AES', status: 'quantum-safe', primitive: 'block-cipher', nistLevel: 3 },
  'AES-256': { family: 'AES', status: 'quantum-safe', primitive: 'block-cipher', nistLevel: 5 },
  CHACHA20: { family: 'ChaCha20-Poly1305', status: 'quantum-safe', primitive: 'ae', nistLevel: 5 },
  'ML-KEM': { family: 'Module lattice', status: 'quantum-safe', primitive: 'kem', nistLevel: 3 },
  'ML-DSA': { family: 'Module lattice', status: 'quantum-safe', primitive: 'signature', nistLevel: 3 },
  'SLH-DSA': { family: 'Stateless hash-based', status: 'quantum-safe', primitive: 'signature', nistLevel: 1 },
  'HYBRID-KEM': { family: 'Hybrid ML-KEM + ECDH', status: 'quantum-safe', primitive: 'combiner', nistLevel: 3 },
  'TLS-LEGACY': { family: 'TLS', status: 'weak', primitive: 'other', nistLevel: 0, replacement: TLS },
  'TLS-1.2': { family: 'TLS', status: 'vulnerable', primitive: 'other', nistLevel: 0, replacement: TLS },
  'TLS-1.3': {
    family: 'TLS',
    status: 'quantum-safe',
    primitive: 'other',
    nistLevel: 0,
    note: 'Quantum-safe only when an ML-KEM group such as X25519MLKEM768 is negotiated.',
  },
};

/** NIST category for a named parameter set, falling back to the algorithm's default. */
export function nistLevelFor(algorithm: AlgorithmId, parameter?: string): number {
  const p = parameter ?? '';
  if (algorithm === 'ML-KEM') return p.includes('1024') ? 5 : p.includes('512') ? 1 : 3;
  if (algorithm === 'ML-DSA') return p.includes('87') ? 5 : p.includes('44') ? 2 : 3;
  if (algorithm === 'SLH-DSA') return p.includes('256') ? 5 : p.includes('192') ? 3 : 1;
  if (algorithm === 'SHA-2' || algorithm === 'SHA-3' || algorithm === 'HMAC') {
    return p.includes('512') ? 5 : p.includes('384') ? 4 : 2;
  }
  return ALGORITHMS[algorithm].nistLevel;
}

export interface CryptoMatch {
  algorithm: AlgorithmId;
  name: string;
  parameter?: string;
}

const match = (algorithm: AlgorithmId, name: string, parameter?: string): CryptoMatch =>
  parameter === undefined ? { algorithm, name } : { algorithm, name, parameter };

const squash = (value: string): string => value.toLowerCase().replace(/[^a-z0-9]/g, '');

/** Accepts OpenSSL, WebCrypto and hashlib spellings: `sha1`, `SHA-1`, `RSA-SHA1`. */
export function classifyHash(raw: string): CryptoMatch | null {
  const id = squash(raw).replace(/^rsa(?=md|sha|ripemd)/, '').replace(/withrsa(encryption)?$/, '');
  if (id === 'md5' || id === 'md4' || id === 'md2') return match('MD5', id.toUpperCase());
  if (id === 'sha1' || id === 'sha') return match('SHA-1', 'SHA-1');
  if (id === 'sha224' || id === 'sha512224') return match('SHA-224', 'SHA-224');
  if (id === 'ripemd160' || id === 'rmd160' || id === 'ripemd') return match('RIPEMD-160', 'RIPEMD-160');
  const sha2 = /^sha(?:2)?(256|384|512)(?:256)?$/.exec(id);
  if (sha2) return match('SHA-2', `SHA-${sha2[1]}`, sha2[1]);
  const sha3 = /^sha3(256|384|512)$/.exec(id);
  if (sha3) return match('SHA-3', `SHA3-${sha3[1]}`, sha3[1]);
  const shake = /^shake(128|256)$/.exec(id);
  if (shake) return match('SHA-3', `SHAKE${shake[1]}`, shake[1]);
  return null;
}

/** AES in ECB mode, which is weak at every key size. */
export const aesEcb = (bits?: string): CryptoMatch => (bits ? match('AES-ECB', `AES-${bits}-ECB`, bits) : match('AES-ECB', 'AES-ECB'));

export function classifyCipher(raw: string): CryptoMatch | null {
  const id = raw.toLowerCase();
  const aes = /^(?:id-)?aes-?(128|192|256)(?:-?([a-z0-9]+))?/.exec(id);
  if (aes) {
    if (aes[2] === 'ecb') return aesEcb(aes[1]);
    const mode = aes[2] ? `-${aes[2].toUpperCase()}` : '';
    return match(`AES-${aes[1]}` as AlgorithmId, `AES-${aes[1]}${mode}`, aes[1]);
  }
  if (id.startsWith('chacha20')) return match('CHACHA20', 'ChaCha20-Poly1305');
  if (/^(des-?ede|des3|3des|tripledes|des-cbc3)/.test(id)) return match('3DES', '3DES');
  if (/^des(-|$)/.test(id)) return match('DES', 'DES');
  if (/^(rc4|arc4|arcfour)/.test(id)) return match('RC4', 'RC4');
  if (/^(bf(-|$)|blowfish)/.test(id)) return match('BLOWFISH', 'Blowfish');
  return null;
}

/** JOSE `alg` values (RFC 7518, RFC 8037, RFC 9964). */
export function classifyJwa(raw: string): (CryptoMatch & { usage: CryptoUsage }) | null {
  if (/^(RS|PS)(256|384|512)$/.test(raw)) return { ...match('RSA', raw), usage: 'sign' };
  if (/^ES(256K?|384|512)$/.test(raw)) return { ...match('ECDSA', raw), usage: 'sign' };
  if (raw === 'EdDSA') return { ...match('EdDSA', 'EdDSA'), usage: 'sign' };
  if (/^RSA(-OAEP(-\d+)?|1_5)$/.test(raw)) return { ...match('RSA', raw), usage: 'encrypt' };
  if (/^ECDH-ES(\+A\d+KW)?$/.test(raw)) return { ...match('ECDH', raw), usage: 'key-exchange' };
  const hs = /^HS(256|384|512)$/.exec(raw);
  if (hs) return { ...match('HMAC', raw, hs[1]), usage: 'mac' };
  const mldsa = /^ML-DSA-(44|65|87)$/.exec(raw);
  if (mldsa) return { ...match('ML-DSA', raw, mldsa[1]), usage: 'sign' };
  return null;
}

const CURVES: Record<string, string> = {
  prime256v1: 'P-256',
  secp256r1: 'P-256',
  p256: 'P-256',
  secp384r1: 'P-384',
  p384: 'P-384',
  secp521r1: 'P-521',
  p521: 'P-521',
};

export function normalizeCurve(raw: string): string {
  return CURVES[squash(raw)] ?? raw;
}

export function rsa(bits?: number | string): CryptoMatch {
  return bits === undefined || bits === '' ? match('RSA', 'RSA') : match('RSA', `RSA-${bits}`, String(bits));
}

export function ec(algorithm: 'EC' | 'ECDSA' | 'ECDH', curve?: string): CryptoMatch {
  const label = algorithm === 'EC' ? 'EC key' : algorithm;
  if (!curve) return match(algorithm, label);
  const name = normalizeCurve(curve);
  return match(algorithm, `${label} ${name}`, name);
}

/** Classifies key types used by Node, OpenSSL and ssh-keygen: `rsa`, `ec`, `ml-kem-768`... */
export function classifyKeyType(raw: string, options: { bits?: number | string; curve?: string } = {}): CryptoMatch | null {
  const id = raw.toLowerCase();
  if (id === 'rsa' || id === 'rsa-pss') return rsa(options.bits);
  if (id === 'ec') return ec('EC', options.curve);
  if (id === 'ecdsa') return ec('ECDSA', options.curve);
  if (id === 'dsa' || id === 'dss') return match('DSA', 'DSA');
  if (id === 'dh' || id === 'dhx') return match('DH', 'Diffie-Hellman');
  if (id === 'ed25519') return match('EdDSA', 'Ed25519');
  if (id === 'ed448') return match('EdDSA', 'Ed448');
  if (id === 'x25519') return match('XDH', 'X25519');
  if (id === 'x448') return match('XDH', 'X448');
  const mlkem = /^ml-?kem-?(512|768|1024)$/.exec(id);
  if (mlkem) return match('ML-KEM', `ML-KEM-${mlkem[1]}`, mlkem[1]);
  const mldsa = /^ml-?dsa-?(44|65|87)$/.exec(id);
  if (mldsa) return match('ML-DSA', `ML-DSA-${mldsa[1]}`, mldsa[1]);
  if (id.startsWith('slh-dsa')) return match('SLH-DSA', id.toUpperCase(), id.slice('slh-dsa-'.length).toUpperCase());
  return null;
}

export type TlsVersion = 'SSLv2' | 'SSLv3' | 'TLS 1.0' | 'TLS 1.1' | 'TLS 1.2' | 'TLS 1.3';

/** Accepts `TLSv1.2`, `TLSv1_2_method`, `TLS1_2`, `VersionTLS12`, `SSLv3_method`... */
export function classifyTls(raw: string): TlsVersion | null {
  const id = raw.replace(/_(client_|server_)?method$/i, '');
  const ssl = /^SSLv([23])$/i.exec(id);
  if (ssl) return ssl[1] === '2' ? 'SSLv2' : 'SSLv3';
  const go = /^VersionTLS1([0-3])$/.exec(id);
  if (go) return `TLS 1.${go[1]}` as TlsVersion;
  const tls = /^TLS(?:v)?1(?:[._]([0-3]))?$/i.exec(id);
  if (tls) return `TLS 1.${tls[1] ?? '0'}` as TlsVersion;
  return null;
}
