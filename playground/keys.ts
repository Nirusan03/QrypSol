// Stands in for node:crypto in the browser bundle. Reads the algorithm of a key or certificate, and nothing else.

export interface KeyObject {
  asymmetricKeyType: string;
  asymmetricKeyDetails: { modulusLength?: number; namedCurve?: string };
}

/** Object identifiers in DER, as hex, with their tag and length. */
const RSA = '06092a864886f70d010101';
const TYPES: Record<string, string> = {
  '06032b6570': 'ed25519',
  '06032b6571': 'ed448',
  '06032b656e': 'x25519',
  '06032b656f': 'x448',
  '06072a8648ce380401': 'dsa',
  '06092a864886f70d010301': 'dh',
};
const EC = '06072a8648ce3d0201';
const CURVES: Record<string, string> = {
  '06082a8648ce3d030107': 'prime256v1',
  '06052b81040022': 'secp384r1',
  '06052b81040023': 'secp521r1',
  '06052b8104000a': 'secp256k1',
};

function toHex(pem: string): string {
  const base64 = pem.replace(/-----[A-Z0-9 ]{1,60}-----/g, '').replace(/\s/g, '');
  return Array.from(atob(base64), (char) => char.charCodeAt(0).toString(16).padStart(2, '0')).join('');
}

/** The modulus is the first long INTEGER of an RSA key: tag 02, a two-byte length, and a zero byte in front of the number. */
function modulusLength(hex: string): number | undefined {
  for (let at = hex.indexOf('0282'); at !== -1; at = hex.indexOf('0282', at + 1)) {
    if (at % 2 === 0 && hex.startsWith('00', at + 8)) return (parseInt(hex.slice(at + 4, at + 8), 16) - 1) * 8;
  }
  // Up to 1024 bits, the length fits into one byte.
  const short = /^(?:..)*?0281(..)00/.exec(hex.slice(0, 400));
  return short ? (parseInt(short[1] as string, 16) - 1) * 8 : undefined;
}

function read(pem: string): KeyObject {
  const hex = toHex(pem);
  const isPkcs1 = /-----BEGIN RSA /.test(pem);
  const rsa = hex.indexOf(RSA);
  if (rsa !== -1 || isPkcs1) {
    const bits = modulusLength(hex.slice(Math.max(0, rsa)));
    return { asymmetricKeyType: 'rsa', asymmetricKeyDetails: bits ? { modulusLength: bits } : {} };
  }
  if (hex.includes(EC) || /-----BEGIN EC /.test(pem)) {
    const curve = Object.keys(CURVES).find((id) => hex.includes(id));
    return { asymmetricKeyType: 'ec', asymmetricKeyDetails: curve ? { namedCurve: CURVES[curve] as string } : {} };
  }
  const type = Object.keys(TYPES).find((id) => hex.includes(id));
  if (!type) throw new Error('Unknown key type');
  return { asymmetricKeyType: TYPES[type] as string, asymmetricKeyDetails: {} };
}

export const createPrivateKey = read;
export const createPublicKey = read;
export class X509Certificate {
  readonly publicKey: KeyObject;
  constructor(pem: string) {
    // The key comes after the signature algorithm of the issuer, which has other identifiers.
    this.publicKey = read(pem);
  }
}
