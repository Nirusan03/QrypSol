import { sign, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { SEVERITIES, type Score, type Severity } from '../engine/types.js';
import { keyId, type SigningKey, signingName } from './keys.js';

/** What was found, for one commit. It holds counts and hashes, and no code, no file names and no secrets. */
export interface Predicate {
  tool: { name: 'qrypsol'; version: string };
  createdAt: string;
  /** Folder inside the repository. Empty for all of it. */
  path: string;
  grades: { security: Score; quantum: Score };
  findings: Record<Lowercase<Severity>, number>;
  filesScanned: number;
  rules: {
    /** Built-in rules that ran. */
    active: number;
    disabled: string[];
    /** Rules from files, with the hash of each file. */
    packs: { name: string; rules: number; sha256: string }[];
  };
  /** What the settings of the project kept out of the result. A reader has to know. */
  hidden: { suppressed: number; excluded: number };
  cbom: { sha256: string; components: number };
  /** Set when a threshold was asked for. A result that fails it is never signed. */
  gate?: { failOn: Lowercase<Severity>; passed: true };
}

/** An in-toto statement, the common form for claims about software. */
export interface Statement {
  _type: 'https://in-toto.io/Statement/v1';
  subject: [{ name: string; digest: { gitCommit: string } }];
  predicateType: typeof PREDICATE_TYPE;
  predicate: Predicate;
}

export interface Attestation {
  statement: Statement;
  signature: { algorithm: string; keyId: string; value: string };
}

export const STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const PREDICATE_TYPE = 'https://nirusan03.github.io/QrypSol/attestation/v1';
const PAYLOAD_TYPE = 'application/vnd.in-toto+json';

/**
 * The bytes that are signed: the pre-authentication encoding of DSSE over the compact JSON of the statement. Other
 * supply-chain tools sign the same way, so the signature stays valid when the statement is moved into a DSSE envelope.
 */
export function signedBytes(statement: Statement): Buffer {
  const body = Buffer.from(JSON.stringify(statement));
  return Buffer.concat([Buffer.from(`DSSEv1 ${PAYLOAD_TYPE.length} ${PAYLOAD_TYPE} ${body.length} `), body]);
}

/** The only form in which an attestation is written, and the only one that is accepted. */
export const serialize = (attestation: Attestation): string => `${JSON.stringify(attestation, null, 2)}\n`;

export function signStatement(statement: Statement, { privateKey, publicKey }: SigningKey): Attestation {
  // Neither Ed25519 nor ML-DSA takes a separate hash.
  const value = sign(null, signedBytes(statement), privateKey).toString('base64');
  return { statement, signature: { algorithm: signingName(publicKey), keyId: keyId(publicKey), value } };
}

export type Verdict = { valid: true; attestation: Attestation } | { valid: false; reason: string };

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);
const hasOnly = (value: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

/** Checks what the program prints later. A signature says who wrote a statement, and not that it makes sense. */
function isStatement(value: unknown): value is Statement {
  if (!isObject(value) || value['_type'] !== STATEMENT_TYPE || value['predicateType'] !== PREDICATE_TYPE) return false;
  const [subject, ...others] = Array.isArray(value['subject']) ? (value['subject'] as unknown[]) : [];
  if (!isObject(subject) || others.length > 0 || typeof subject['name'] !== 'string' || !isObject(subject['digest']) || !/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(String(subject['digest']['gitCommit']))) return false;
  const predicate = value['predicate'];
  if (!isObject(predicate)) return false;
  const { tool, createdAt, path, grades, findings, filesScanned, rules, hidden, cbom } = predicate;
  const isScore = (score: unknown): boolean => isObject(score) && isCount(score['score']) && typeof score['grade'] === 'string';
  return (
    isObject(tool) && typeof tool['version'] === 'string' &&
    typeof createdAt === 'string' && !Number.isNaN(Date.parse(createdAt)) && typeof path === 'string' && isCount(filesScanned) &&
    isObject(grades) && isScore(grades['security']) && isScore(grades['quantum']) &&
    isObject(findings) && SEVERITIES.every((severity) => isCount(findings[severity.toLowerCase()])) &&
    isObject(rules) && isCount(rules['active']) && Array.isArray(rules['disabled']) && Array.isArray(rules['packs']) &&
    isObject(hidden) && isCount(hidden['suppressed']) && isCount(hidden['excluded']) &&
    isObject(cbom) && /^[0-9a-f]{64}$/.test(String(cbom['sha256']))
  );
}

/** Checks the text of an attestation with a public key. Every character of the file counts, also outside of the signed part. */
export function verifyAttestation(text: string, key: KeyObject): Verdict {
  const no = (reason: string): Verdict => ({ valid: false, reason });
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return no('The file is not valid JSON. It was changed, or it is not an attestation.');
  }
  if (!isObject(parsed) || !hasOnly(parsed, ['statement', 'signature']) || !isObject(parsed['signature']) || !hasOnly(parsed['signature'], ['algorithm', 'keyId', 'value'])) return no('The file is not a QrypSol attestation.');
  const attestation = parsed as unknown as Attestation;
  const { statement, signature } = attestation;

  const algorithm = signingName(key);
  if (signature.keyId !== keyId(key)) return no(`It was signed with another key. The file names ${String(signature.keyId).slice(0, 23)}..., and this key is ${keyId(key).slice(0, 23)}...`);
  if (signature.algorithm !== algorithm) return no(`The file says ${String(signature.algorithm).slice(0, 20)}, but this is a key for ${algorithm}.`);
  // Several Base64 texts can stand for the same bytes, and only one of them is the original.
  const value = Buffer.from(String(signature.value), 'base64');
  if (value.toString('base64') !== signature.value) return no('The signature was changed.');
  let isValid = false;
  try {
    isValid = verify(null, signedBytes(statement), key, value);
  } catch {
    // Node.js throws for some signatures of a wrong length.
  }
  if (!isValid) return no('The signature does not fit the content. The file was changed after it was signed.');
  // Git may turn every line break into the one of Windows. Anything else means that somebody edited the file.
  const unix = text.includes('\r\n') && !/[^\r]\n/.test(text) ? text.replaceAll('\r\n', '\n') : text;
  if (unix !== serialize(attestation)) return no('The signed part is intact, but the file around it was edited.');
  if (!isStatement(statement)) return no('The signature is valid, but the content is not a QrypSol result. A newer version may have written it.');
  return { valid: true, attestation };
}
