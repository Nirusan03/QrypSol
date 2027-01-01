import { stripVTControlCharacters } from 'node:util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { type BenchRun, CANDIDATES, measure, NATIVE, type Primitives, publicKeyBytes, runBenchmark } from '../src/bench/bench.js';
import { runBench } from '../src/commands/bench.js';
import { amount, renderBench } from '../src/reporters/bench.js';

const has = (type: string): boolean => {
  try {
    return Boolean(NATIVE.generate(type));
  } catch {
    return false;
  }
};
const hasPqc = has('ml-dsa-65') && has('ml-kem-768') && Boolean(NATIVE.encapsulate);
const text = (run: BenchRun, columns = 100): string => stripVTControlCharacters(renderBench(run, columns));

/** A Node.js without the new algorithms, whatever this one has. */
const OLD_NODE: Primitives = {
  ...NATIVE,
  generate: (type, options) => {
    if (type.startsWith('ml-')) throw new TypeError(`The argument 'type' must be a supported key type. Received '${type}'`);
    return NATIVE.generate(type, options);
  },
  encapsulate: undefined,
  decapsulate: undefined,
};
/** A Node.js with all of them. The keys are ordinary ones, so only the way through the code is tested. */
const NEW_NODE: Primitives = {
  ...NATIVE,
  generate: (type, options) => NATIVE.generate(type.startsWith('ml-') ? 'ed25519' : type, options),
  encapsulate: () => ({ sharedKey: Buffer.alloc(32, 7), ciphertext: Buffer.alloc(1088) }),
  decapsulate: () => Buffer.alloc(32, 7),
};

afterEach(() => vi.restoreAllMocks());

describe('measuring', () => {
  it('divides the time by the number of runs', () => {
    let now = 0;
    let runs = 0;
    const speed = measure(() => { now += 2; runs++; }, 100, () => now);
    expect(speed).toEqual({ latencyMs: 2, opsPerSecond: 500 });
    // 20 ms to warm up, and 100 ms that count.
    expect(runs).toBe(60);
  });

  it('runs a slow operation once instead of forever, and survives a clock that stands still', () => {
    let now = 0;
    expect(measure(() => { now += 5000; }, 10, () => now)).toEqual({ latencyMs: 5000, opsPerSecond: 0.2 });
    expect(measure(() => undefined, 0, () => 1)).toEqual({ latencyMs: 0, opsPerSecond: 0 });
  });
});

describe('qrypsol bench', () => {
  it('measures what every Node.js has', async () => {
    const run = await runBenchmark({ durationMs: 1, api: OLD_NODE });
    expect(run.rows.map(({ name }) => name)).toEqual(['RSA-2048', 'ECDSA P-256', 'Ed25519', 'ML-DSA-65', 'X25519', 'ML-KEM-768']);
    for (const row of run.rows.filter(({ quantumSafe }) => !quantumSafe)) {
      expect(row, row.name).toMatchObject({ supported: true });
      for (const speed of [row.keygen, row.sign, row.verify]) {
        expect(speed?.opsPerSecond, row.name).toBeGreaterThan(0);
        expect((speed?.opsPerSecond ?? 0) * (speed?.latencyMs ?? 0), row.name).toBeCloseTo(1000);
      }
    }
    const sizes = Object.fromEntries(run.rows.map(({ name, publicKeyBytes: key, outputBytes }) => [name, [key, outputBytes]]));
    expect(sizes['RSA-2048']).toEqual([270, 256]);
    expect(sizes['Ed25519']).toEqual([32, 64]);
    expect(sizes['X25519']).toEqual([32, 32]);
    expect(sizes['ECDSA P-256']?.[0]).toBe(65);
  });

  it('shows the sizes from the standards when an algorithm is missing, and says why', async () => {
    const run = await runBenchmark({ durationMs: 1, api: OLD_NODE });
    const missing = run.rows.filter(({ supported }) => !supported);
    expect(missing).toEqual([
      { name: 'ML-DSA-65', kind: 'signature', quantumSafe: true, supported: false, publicKeyBytes: 1952, outputBytes: 3309, standard: 'FIPS 204' },
      { name: 'ML-KEM-768', kind: 'key-exchange', quantumSafe: true, supported: false, publicKeyBytes: 1184, outputBytes: 1088, standard: 'FIPS 203' },
    ]);
    const shown = text(run);
    expect(shown).toMatch(/ML-DSA-65\s+not in this Node\.js\s+1,952\s+3,309/);
    expect(shown.replace(/\s+/g, ' ')).toContain(`ML-DSA-65 and ML-KEM-768 are not part of this Node.js (${process.version}), so only the sizes from the standards are shown. To measure them, run this with Node.js 24.7 or later.`);
    expect(shown).not.toMatch(/NaN|undefined|Infinity/);
  });

  it('measures the post-quantum algorithms when they are there', async () => {
    const run = await runBenchmark({ durationMs: 1, api: NEW_NODE });
    expect(run.rows.every(({ supported, sign, verify }) => supported && sign && verify)).toBe(true);
    const shown = text(run).replace(/\s+/g, ' ');
    expect(shown).not.toContain('not in this Node.js');
    expect(shown).toMatch(/Agreeing on a key with ML-KEM-768 takes [\d.,]+ ms on one side and [\d.,]+ ms on the other/);
  });

  it('does not report a key exchange that failed', async () => {
    const broken: Primitives = { ...NEW_NODE, decapsulate: () => Buffer.alloc(32) };
    await expect(runBenchmark({ durationMs: 1, api: broken })).rejects.toThrow(/ML-KEM-768 did not agree on a key/);
    await expect(runBenchmark({ durationMs: 1, api: { ...OLD_NODE, verify: () => false } })).rejects.toThrow(/does not verify/);
  });

  it('agrees with the standards about the sizes, also without the algorithms', async () => {
    const run = await runBenchmark({ durationMs: 1 });
    for (const { name, sizes } of CANDIDATES.filter(({ quantumSafe }) => quantumSafe)) {
      expect(run.rows.find((row) => row.name === name), name).toMatchObject({ supported: hasPqc, publicKeyBytes: sizes.publicKey, outputBytes: sizes.output });
    }
  });

  it('reads the size of a key without the name around it', () => {
    expect(publicKeyBytes(NATIVE.generate('ed25519').publicKey)).toBe(32);
  });

  it('prints only JSON with --json, and a table without', async () => {
    const output: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
    await runBench({ json: true, duration: 1 });
    expect(output).toHaveLength(1);
    expect(JSON.parse(output[0] ?? '')).toMatchObject({ node: process.version, durationMs: 1, rows: { length: 6 } });
    output.length = 0;
    await runBench({ duration: 1 });
    expect(stripVTControlCharacters(output.join('\n'))).toMatch(/Signatures[\s\S]*RSA-2048[\s\S]*Key exchange[\s\S]*X25519/);
  });

  it('writes numbers of every size in a short way', () => {
    expect([123456.7, 100, 12.34, 1.234, 0.5, 0.0123].map(amount)).toEqual(['123,457', '100', '12.3', '1.23', '0.50', '0.012']);
  });
});
