import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { IAC_FORMATS } from '../rules/iac-catalog.js';
import { stripControl } from '../text.js';
import type { Severity } from '../types.js';
import { loadTarget } from '../walker.js';
import { Auditor, type HardenReport } from './auditor.js';

export { auditFiles, type HardenReport } from './auditor.js';

export interface HardenRun extends HardenReport {
  target: string;
  durationMs: number;
  skippedLarge: number;
  excluded: number;
  disabledRules: string[];
  failOn?: Severity;
}

export async function harden(target: string, onProgress?: (files: number, file: string) => void): Promise<HardenRun> {
  const started = performance.now();
  const { config, files, stats } = await loadTarget(target, { allowFile: true });
  const auditor = new Auditor(config.disabledRules);
  let count = 0;
  for await (const source of files) {
    const file = { ...source, path: stripControl(source.path) };
    onProgress?.(++count, file.path);
    auditor.add(file);
  }
  const report = auditor.finish();
  return {
    ...report,
    formats: Object.fromEntries(IAC_FORMATS.flatMap((format) => (report.formats[format] ? [[format, report.formats[format]]] : []))),
    target: path.basename(path.resolve(target)),
    durationMs: Math.round(performance.now() - started),
    skippedLarge: stats.skippedLarge,
    excluded: stats.excluded,
    disabledRules: [...config.disabledRules].filter((rule) => rule.startsWith('iac/')).sort(),
    ...(config.failOn ? { failOn: config.failOn } : {}),
  };
}
