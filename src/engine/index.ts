import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { scanFile, scoresFor } from './file.js';
import { extension, fileKind } from './filetype.js';
import { compareFindings } from './scorer.js';
import { stripControl } from './text.js';
import type { CryptoAsset, Finding, ScanResult, Severity } from './types.js';
import { loadTarget } from './walker.js';

export { type FileReport, scanFile } from './file.js';

export interface ScanOptions {
  /** Called for each file. When it throws, the scan stops with that error. */
  onProgress?: (filesScanned: number, file: string) => void;
  /** Also accept the path of a single file. */
  allowFile?: boolean;
}

export interface ScanRun extends ScanResult {
  /** The threshold set in .qrypsolrc.json, if any. */
  failOn?: Severity;
}

export async function scan(target: string, options: ScanOptions = {}): Promise<ScanRun> {
  const started = performance.now();
  const loaded = await loadTarget(target, { allowFile: options.allowFile ?? false });
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];
  const parseFailures: string[] = [];
  const secretsOnly: Record<string, number> = {};
  const { failOn, disabledRules } = loaded.config;
  let filesScanned = 0;
  let suppressed = 0;

  for await (const source of loaded.files) {
    const file = { ...source, path: stripControl(source.path) };
    filesScanned++;
    options.onProgress?.(filesScanned, file.path);
    const report = scanFile(file, disabledRules);
    suppressed += report.suppressed;
    findings.push(...report.findings);
    assets.push(...report.assets);
    if (report.parseFailed) parseFailures.push(file.path);
    if (fileKind(file.path, file.content) === 'code') {
      const ext = `.${extension(file.path)}`;
      secretsOnly[ext] = (secretsOnly[ext] ?? 0) + 1;
    }
  }

  findings.sort(compareFindings);
  return {
    target: path.basename(path.resolve(target)),
    targetKind: loaded.kind,
    scannedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started),
    findings,
    assets,
    scores: scoresFor(findings),
    coverage: { filesScanned, ...loaded.stats, secretsOnly, parseFailures, suppressed, disabledRules: [...disabledRules].sort() },
    ...(failOn ? { failOn } : {}),
  };
}
