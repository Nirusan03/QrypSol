import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { auditDependencies } from './deps/audit.js';
import { manifestKind } from './deps/manifests.js';
import { finishManifest, scanFile, scoresFor } from './file.js';
import { extension, fileKind } from './filetype.js';
import { Auditor } from './iac/auditor.js';
import { policyFor } from './policy/load.js';
import type { RulePack } from './policy/rules.js';
import { compareFindings } from './scorer.js';
import { stripControl } from './text.js';
import type { CryptoAsset, CryptoLibrary, Finding, ScanResult, Severity, SourceFile } from './types.js';
import { type LoadedTarget, type LoadOptions, loadTarget, MAX_FILE_BYTES } from './walker.js';

export { type FileReport, scanFile } from './file.js';

export interface ScanOptions extends Pick<LoadOptions, 'allowFile' | 'skipFolder' | 'workspace'> {
  /** Called for each file. When it throws, the scan stops with that error. */
  onProgress?: (filesScanned: number, file: string) => void;
  /** Also audit Dockerfiles, Compose files, Kubernetes manifests and Terraform. Findings, scores and the gate stay as they are. */
  infrastructure?: boolean;
  /** Rules to run on top of the built-in ones and of the project's own rules file. */
  packs?: readonly RulePack[];
  /** Reads the files from somewhere else than the target, such as a commit. */
  load?: () => Promise<LoadedTarget>;
}

export interface ScanRun extends ScanResult {
  /** The threshold set in .qrypsolrc.json, if any. */
  failOn?: Severity;
}

export async function scan(target: string, options: ScanOptions = {}): Promise<ScanRun> {
  const started = performance.now();
  const loaded = await (options.load?.() ?? loadTarget(target, options));
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];
  const libraries: CryptoLibrary[] = [];
  const manifests: SourceFile[] = [];
  const parseFailures: string[] = [];
  const secretsOnly: Record<string, number> = {};
  const { failOn, disabledRules } = loaded.config;
  const policy = await policyFor(loaded.config, loaded.read, { packs: options.packs, root: loaded.root });
  const auditor = options.infrastructure ? new Auditor(disabledRules) : undefined;
  let filesScanned = 0;
  let suppressed = 0;

  for await (const source of loaded.files) {
    const file = { ...source, path: stripControl(source.path) };
    filesScanned++;
    options.onProgress?.(filesScanned, file.path);
    if (manifestKind(file.path)) manifests.push(file);
    // Only lockfiles are read above the size limit, and nothing but their package list matters.
    if (file.content.length > MAX_FILE_BYTES) continue;
    const report = scanFile(file, disabledRules, { dependencies: false, policy });
    suppressed += report.suppressed;
    findings.push(...report.findings);
    assets.push(...report.assets);
    auditor?.add(file);
    if (report.parseFailed) parseFailures.push(file.path);
    if (fileKind(file.path, file.content) === 'code') {
      const ext = `.${extension(file.path)}`;
      secretsOnly[ext] = (secretsOnly[ext] ?? 0) + 1;
    }
  }

  // Together, because package.json needs the versions from its lockfile.
  for (const manifest of auditDependencies(manifests)) {
    const report = finishManifest(manifest, disabledRules);
    suppressed += report.suppressed;
    for (const finding of report.findings) findings.push(finding);
    for (const asset of manifest.assets) assets.push(asset);
    for (const library of manifest.libraries) libraries.push(library);
  }

  findings.sort(compareFindings);
  return {
    target: path.basename(path.resolve(target)),
    targetKind: loaded.kind,
    scannedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started),
    findings,
    assets,
    libraries,
    scores: scoresFor(findings),
    coverage: { filesScanned, manifests: manifests.length, ...loaded.stats, secretsOnly, parseFailures, suppressed, disabledRules: [...disabledRules].sort(), ...(policy ? { policy: policy.summary } : {}) },
    ...(auditor ? { infrastructure: auditor.finish() } : {}),
    ...(failOn ? { failOn } : {}),
  };
}
