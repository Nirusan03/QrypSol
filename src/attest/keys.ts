import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { keyTypeOf } from '../certs/algorithms.js';
import { algorithmOf, childrenOf, readDer } from '../certs/der.js';
import type { NewKeyType } from '../commands/defaults.js';
import { UserError } from '../engine/errors.js';

/** The signature algorithms of an attestation, by their name in Node.js. */
export const SIGNING = {
  ed25519: 'Ed25519',
  'ml-dsa-44': 'ML-DSA-44',
  'ml-dsa-65': 'ML-DSA-65',
  'ml-dsa-87': 'ML-DSA-87',
} as const;
export type SigningType = keyof typeof SIGNING;

export const PASSPHRASE_VARIABLE = 'QRYPSOL_KEY_PASSPHRASE';
const NEEDS_NEWER = `needs Node.js 24.7 or later, and this is ${process.version}`;

/** The kind of a key that Node.js could not read, from the name that is written inside of the file. */
function unreadableType(pem: string, kind: 'PUBLIC' | 'PRIVATE'): SigningType | undefined {
  const body = new RegExp(`-----BEGIN ${kind} KEY-----([A-Za-z0-9+/=\\s]{1,20000})-----END`).exec(pem)?.[1];
  const parts = childrenOf(readDer(Buffer.from(body ?? '', 'base64')));
  const type = keyTypeOf(algorithmOf(parts[kind === 'PUBLIC' ? 0 : 1])?.id) ?? '';
  return Object.hasOwn(SIGNING, type) ? (type as SigningType) : undefined;
}

/** The name of an algorithm, or an error that says which keys can be used. */
export function signingName(key: KeyObject): string {
  const type = key.asymmetricKeyType ?? '';
  if (!Object.hasOwn(SIGNING, type)) throw new UserError(`A key of the type ${type || 'unknown'} cannot sign an attestation. Use Ed25519 or ML-DSA, or leave --key out to get a new key.`);
  return SIGNING[type as SigningType];
}

/** SHA-256 of the public key, which tells two keys apart. */
export const keyId = (key: KeyObject): string => `sha256:${createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex')}`;

export interface SigningKey {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

export function newKey(type: NewKeyType): SigningKey {
  try {
    // The types of Node.js 20 do not know ML-DSA yet.
    return (generateKeyPairSync as unknown as (name: string) => SigningKey)(type);
  } catch (error) {
    if (type !== 'ed25519') throw new UserError(`${SIGNING[type]} ${NEEDS_NEWER}. Use --algorithm ed25519, or start QrypSol with a newer Node.js.`);
    throw error;
  }
}

/** Reads the PEM text of a private key. A password comes from the environment, because commands end up in logs. */
export function readPrivateKey(pem: string, file: string, passphrase = process.env[PASSPHRASE_VARIABLE]): SigningKey {
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({ key: pem, ...(passphrase === undefined ? {} : { passphrase }) });
  } catch {
    // What a wrong password leads to is worded differently in every version of OpenSSL.
    if (/ENCRYPTED/.test(pem)) throw new UserError(`${file} has a password${passphrase === undefined ? '' : ', and the one that was given does not fit'}. Set it in ${PASSPHRASE_VARIABLE}.`);
    const type = unreadableType(pem, 'PRIVATE');
    if (type) throw new UserError(`${file} is a key for ${SIGNING[type]}, which ${NEEDS_NEWER}.`);
    throw new UserError(`${file} is not a private key in PEM format. Make one with: qrypsol attest <path> --generate-key <file>`);
  }
  signingName(privateKey);
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

export function readPublicKey(pem: string, file: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPublicKey(pem);
  } catch {
    const type = unreadableType(pem, 'PUBLIC');
    if (type) throw new UserError(`${file} is a key for ${SIGNING[type]}, which ${NEEDS_NEWER}.`);
    throw new UserError(`${file} is not a public key in PEM format.`);
  }
  signingName(key);
  return key;
}
