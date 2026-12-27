import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { finishManifest } from '../file.js';
import { compareFindings } from '../scorer.js';
import { stripControl } from '../text.js';
import type { CryptoLibrary, Finding, Severity, SourceFile } from '../types.js';
import { loadTarget } from '../walker.js';
import { auditDependencies } from './audit.js';
import { ADVISORIES_DATE } from './advisories.js';
import { manifestKind } from './manifests.js';

export interface DepsRun {
  target: string;
  durationMs: number;
  /** Paths of the manifests and lockfiles that were read. */
  manifests: string[];
  findings: Finding[];
  /** Every known cryptographic package, with and without findings. */
  libraries: CryptoLibrary[];
  /** The day the advisory table was generated. Later advisories are not known. */
  advisoriesDate: string;
  suppressed: number;
  excluded: number;
  skippedLarge: number;
  disabledRules: string[];
  failOn?: Severity;
}

/** Audits the dependency manifests of a project. Uses only the tables that ship with QrypSol, and no network. */
export async function auditProject(target: string, onProgress?: (files: number, file: string) => void): Promise<DepsRun> {
  const started = performance.now();
  const { config, files, stats } = await loadTarget(target, { allowFile: true, accept: (file) => manifestKind(file) !== null });
  const manifests: SourceFile[] = [];
  for await (const source of files) {
    const file = { ...source, path: stripControl(source.path) };
    manifests.push(file);
    onProgress?.(manifests.length, file.path);
  }
  const findings: Finding[] = [];
  const libraries: CryptoLibrary[] = [];
  let suppressed = 0;
  for (const manifest of auditDependencies(manifests)) {
    const report = finishManifest(manifest, config.disabledRules);
    suppressed += report.suppressed;
    for (const finding of report.findings) findings.push(finding);
    for (const library of manifest.libraries) libraries.push(library);
  }
  return {
    target: path.basename(path.resolve(target)),
    durationMs: Math.round(performance.now() - started),
    manifests: manifests.map((file) => file.path),
    findings: findings.sort(compareFindings),
    libraries,
    advisoriesDate: ADVISORIES_DATE,
    suppressed,
    excluded: stats.excluded,
    skippedLarge: stats.skippedLarge,
    disabledRules: [...config.disabledRules].filter((rule) => rule.startsWith('deps/')).sort(),
    ...(config.failOn ? { failOn: config.failOn } : {}),
  };
}
