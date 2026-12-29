import crypto, { type KeyObject } from 'node:crypto';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { childrenOf, readDer } from '../certs/der.js';
import { DEFAULT_DURATION } from '../commands/defaults.js';
import { VERSION } from '../version.js';

export interface Speed {
  opsPerSecond: number;
  /** Average for one operation. */
  latencyMs: number;
}

export interface BenchRow {
  name: string;
  kind: 'signature' | 'key-exchange';
  quantumSafe: boolean;
  /** False when this Node.js does not have the algorithm. The sizes then come from the standard. */
  supported: boolean;
  keygen?: Speed;
  /** Signing, or making a shared secret for somebody's public key. */
  sign?: Speed;
  /** Verifying, or opening the shared secret. */
  verify?: Speed;
  publicKeyBytes: number;
  /** Size of a signature, or of what is sent to agree on a key. */
  outputBytes: number;
  /** Where the sizes are from when nothing was measured. */
  standard?: string;
}

export interface BenchRun {
  tool: string;
  node: string;
  /** For example `OpenSSL 3.5.4`. */
  library: string;
  platform: string;
  cpu: string;
  createdAt: string;
  /** How long each operation was repeated. */
  durationMs: number;
  rows: BenchRow[];
}

/** The parts of `node:crypto` that a benchmark needs. Tests pass another one. */
export interface Primitives {
  generate: (type: string, options?: object) => { publicKey: KeyObject; privateKey: KeyObject };
  sign: (hash: string | null, data: Buffer, key: KeyObject) => Buffer;
  verify: (hash: string | null, data: Buffer, key: KeyObject, signature: Buffer) => boolean;
  diffieHellman: (options: { privateKey: KeyObject; publicKey: KeyObject }) => Buffer;
  encapsulate?: ((key: KeyObject) => { sharedKey: Buffer; ciphertext: Buffer }) | undefined;
  decapsulate?: ((key: KeyObject, ciphertext: Buffer) => Buffer) | undefined;
}

// The types of Node.js 20 know neither ML-KEM nor the names of the new keys.
const native = crypto as unknown as { generateKeyPairSync: Primitives['generate']; encapsulate?: Primitives['encapsulate']; decapsulate?: Primitives['decapsulate'] };
export const NATIVE: Primitives = {
  generate: (type, options) => native.generateKeyPairSync(type, options),
  sign: (hash, data, key) => crypto.sign(hash, data, key),
  verify: (hash, data, key, signature) => crypto.verify(hash, data, key, signature),
  // qrypsol-ignore pqc/ecdh measured to compare it with ML-KEM
  diffieHellman: (options) => crypto.diffieHellman(options),
  encapsulate: native.encapsulate,
  decapsulate: native.decapsulate,
};

interface Candidate {
  name: string;
  kind: BenchRow['kind'];
  quantumSafe: boolean;
  type: string;
  options?: object;
  hash: string | null;
  /** From the standard, for a Node.js without the algorithm. */
  sizes: { publicKey: number; output: number; standard: string };
}

/** What a program uses today, and the replacement below it. */
export const CANDIDATES: readonly Candidate[] = [
  { name: 'RSA-2048', kind: 'signature', quantumSafe: false, type: 'rsa', options: { modulusLength: 2048 }, hash: 'sha256', sizes: { publicKey: 270, output: 256, standard: 'RFC 8017' } },
  { name: 'ECDSA P-256', kind: 'signature', quantumSafe: false, type: 'ec', options: { namedCurve: 'prime256v1' }, hash: 'sha256', sizes: { publicKey: 65, output: 72, standard: 'FIPS 186-5' } },
  { name: 'Ed25519', kind: 'signature', quantumSafe: false, type: 'ed25519', hash: null, sizes: { publicKey: 32, output: 64, standard: 'RFC 8032' } },
  { name: 'ML-DSA-65', kind: 'signature', quantumSafe: true, type: 'ml-dsa-65', hash: null, sizes: { publicKey: 1952, output: 3309, standard: 'FIPS 204' } },
  { name: 'X25519', kind: 'key-exchange', quantumSafe: false, type: 'x25519', hash: null, sizes: { publicKey: 32, output: 32, standard: 'RFC 7748' } },
  { name: 'ML-KEM-768', kind: 'key-exchange', quantumSafe: true, type: 'ml-kem-768', hash: null, sizes: { publicKey: 1184, output: 1088, standard: 'FIPS 203' } },
];

const MESSAGE = Buffer.from('QrypSol measures how long it takes to sign this sentence.');

/** The public key as it stands in a certificate, without the name of the algorithm around it. */
export function publicKeyBytes(key: KeyObject): number {
  const bits = childrenOf(readDer(key.export({ type: 'spki', format: 'der' })))[1];
  // The first byte counts unused bits.
  return bits ? bits.content.length - 1 : 0;
}

/** Repeats an operation for a while. The first runs are left out, because the engine is still warming up. */
export function measure(operation: () => unknown, durationMs: number, clock: () => number = () => performance.now()): Speed {
  const warmUp = clock() + durationMs / 5;
  do operation();
  while (clock() < warmUp);
  const started = clock();
  let count = 0;
  let elapsed = 0;
  do {
    operation();
    count++;
    elapsed = clock() - started;
  } while (elapsed < durationMs);
  const latencyMs = elapsed / count;
  return { opsPerSecond: latencyMs > 0 ? 1000 / latencyMs : 0, latencyMs };
}

function benchOne(candidate: Candidate, durationMs: number, api: Primitives, clock?: () => number): BenchRow {
  const { name, kind, quantumSafe, type, options, hash, sizes } = candidate;
  const missing: BenchRow = { name, kind, quantumSafe, supported: false, publicKeyBytes: sizes.publicKey, outputBytes: sizes.output, standard: sizes.standard };
  let pair: ReturnType<Primitives['generate']>;
  try {
    pair = api.generate(type, options);
  } catch {
    return missing;
  }
  const { publicKey, privateKey } = pair;
  const time = (operation: () => unknown): Speed => measure(operation, durationMs, clock);
  const keygen = (): Speed => time(() => api.generate(type, options));
  const row = { name, kind, quantumSafe, supported: true, publicKeyBytes: publicKeyBytes(publicKey) };

  if (kind === 'signature') {
    const signature = api.sign(hash, MESSAGE, privateKey);
    if (!api.verify(hash, MESSAGE, publicKey, signature)) throw new Error(`${name} made a signature that does not verify.`);
    return { ...row, keygen: keygen(), sign: time(() => api.sign(hash, MESSAGE, privateKey)), verify: time(() => api.verify(hash, MESSAGE, publicKey, signature)), outputBytes: signature.length };
  }
  if (!quantumSafe) {
    // Both sides do the same step, and send their public key.
    const other = api.generate(type, options);
    const agree = time(() => api.diffieHellman({ privateKey, publicKey: other.publicKey }));
    return { ...row, keygen: keygen(), sign: agree, verify: agree, outputBytes: row.publicKeyBytes };
  }
  const { encapsulate, decapsulate } = api;
  if (!encapsulate || !decapsulate) return missing;
  const { sharedKey, ciphertext } = encapsulate(publicKey);
  if (!decapsulate(privateKey, ciphertext).equals(sharedKey)) throw new Error(`${name} did not agree on a key.`);
  return { ...row, keygen: keygen(), sign: time(() => encapsulate(publicKey)), verify: time(() => decapsulate(privateKey, ciphertext)), outputBytes: ciphertext.length };
}

export interface BenchOptions {
  durationMs?: number;
  api?: Primitives;
  clock?: () => number;
  onProgress?: (name: string) => void;
}

/** Compares the signatures and key exchanges that this Node.js has, on this computer. */
export async function runBenchmark({ durationMs = DEFAULT_DURATION, api = NATIVE, clock, onProgress }: BenchOptions = {}): Promise<BenchRun> {
  const rows: BenchRow[] = [];
  for (const candidate of CANDIDATES) {
    onProgress?.(candidate.name);
    // Lets the spinner turn between two algorithms.
    await new Promise((resolve) => setImmediate(resolve));
    rows.push(benchOne(candidate, durationMs, api, clock));
  }
  return {
    tool: `qrypsol ${VERSION}`,
    node: process.version,
    // Electron and Bun come with BoringSSL, which has no version.
    library: /^[1-9]/.test(process.versions.openssl ?? '') ? `OpenSSL ${process.versions.openssl}` : 'BoringSSL',
    platform: `${process.platform} ${process.arch}`,
    cpu: os.cpus()[0]?.model.trim() ?? 'unknown',
    createdAt: new Date().toISOString(),
    durationMs,
    rows,
  };
}
