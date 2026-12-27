import type { DepsRun } from '../../../../src/engine/deps/index.js';
import type { HardenRun } from '../../../../src/engine/iac/index.js';
import type { ProbeResult } from '../../../../src/engine/probe.js';
import type { CryptoLibrary, CryptoUsage, Finding, ScanCoverage, ScanResult } from '../../../../src/engine/types.js';
import { groupAssets, groupLibraries } from '../../../../src/reporters/cbom.js';
import { libraryLabel, LIBRARY_STATUS } from '../../../../src/reporters/dependencies.js';
import { coverageNotes } from '../../../../src/reporters/notes.js';
import type { DepsView, HardenView, Library, ProbeView, ScanView, Target } from '../shared/api.js';

// Picks what the interface needs from the results of the engine. The interface gets no file contents.

const USAGES: Record<CryptoUsage, string> = {
  keygen: 'Key generation',
  sign: 'Signatures',
  encrypt: 'Encryption',
  'key-exchange': 'Key exchange',
  digest: 'Hashing',
  mac: 'Message authentication',
  cipher: 'Encryption',
  kdf: 'Key derivation',
  library: 'Provided by a package',
  protocol: 'Protocol',
  certificate: 'Certificates',
};

function librariesOf(libraries: readonly CryptoLibrary[], findings: readonly Finding[]): Library[] {
  const flagged = new Set(findings.map(({ file, line }) => `${file}:${line}`));
  return groupLibraries(libraries).map(({ library, locations }) => ({
    label: libraryLabel(library),
    status: LIBRARY_STATUS[library.status],
    vulnerabilities: library.advisories.length,
    isFine: !locations.some(({ file, line }) => flagged.has(`${file}:${line}`)),
    places: locations,
  }));
}

export const scanView = (target: Target, result: ScanResult): ScanView => ({
  target,
  scannedAt: result.scannedAt,
  durationMs: result.durationMs,
  files: result.coverage.filesScanned,
  findings: result.findings,
  scores: result.scores,
  algorithms: groupAssets(result.assets).map(({ name, status, usages, locations }) => ({
    name,
    status,
    usages: [...new Set(usages.map((usage) => USAGES[usage]))],
    hasDeadline: status === 'vulnerable' && !usages.includes('protocol'),
    places: locations,
  })),
  libraries: librariesOf(result.libraries, result.findings),
  notes: coverageNotes(result),
});

/** The checks without scores have the same gaps as a scan, so they share its wording. */
function notesOf(run: Pick<HardenRun, 'skippedLarge' | 'excluded' | 'suppressed' | 'disabledRules'>): string[] {
  const coverage: ScanCoverage = { filesScanned: 1, skippedBinary: 0, secretsOnly: {}, parseFailures: [], skippedLarge: run.skippedLarge, excluded: run.excluded, suppressed: run.suppressed, disabledRules: run.disabledRules };
  return coverageNotes({ coverage } as ScanResult);
}

export const hardenView = (target: Target, run: HardenRun): HardenView => ({ target, durationMs: run.durationMs, formats: run.formats as Record<string, number>, findings: run.findings, notes: notesOf(run) });

export const depsView = (target: Target, run: DepsRun): DepsView => ({
  target,
  durationMs: run.durationMs,
  manifests: run.manifests,
  findings: run.findings,
  libraries: librariesOf(run.libraries, run.findings),
  advisoriesDate: run.advisoriesDate,
  notes: notesOf(run),
});

/** Leaves the response headers out, because they can hold session cookies. */
export const probeView = ({ url, status, redirect, handshake, checks }: ProbeResult): ProbeView => ({
  url,
  status,
  redirect,
  protocol: handshake.protocol,
  cipher: handshake.cipher,
  group: handshake.group,
  certificate: checks.find(({ name }) => name === 'Certificate key')?.value ?? null,
  checks,
});
