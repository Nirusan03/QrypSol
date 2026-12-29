import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { finish } from '../file.js';
import { fileKind } from '../filetype.js';
import type { AgentFileKind } from '../rules/agent-catalog.js';
import { scanSecrets } from '../rules/secrets.js';
import { compareFindings } from '../scorer.js';
import { stripControl } from '../text.js';
import type { Finding, Severity, SourceFile } from '../types.js';
import { loadTarget, MAX_FILE_BYTES } from '../walker.js';
import { auditJavaScript, modulesOf, usesAgentPackage } from './javascript.js';
import { auditPython } from './python.js';
import { auditSettings } from './settings.js';
import type { AgentReport } from './shared.js';

export interface AgentRun {
  target: string;
  durationMs: number;
  findings: Finding[];
  /** Files with agents, tools or MCP servers in them, by kind. */
  files: Record<AgentFileKind, string[]>;
  /** Agent files that could not be parsed, and were not checked. */
  parseFailures: string[];
  suppressed: number;
  skippedLarge: number;
  excluded: number;
  disabledRules: string[];
  failOn?: Severity;
}

/** Checks one file. Null when it has nothing to do with agents. `broken` means that it does, but cannot be parsed. */
export function auditAgentFile(file: SourceFile): { kind: AgentFileKind; report: AgentReport } | 'broken' | null {
  const kind = fileKind(file.path, file.content);
  if (kind === 'js') {
    if (!usesAgentPackage(modulesOf(file.content))) return null;
    const report = auditJavaScript(file);
    return report ? { kind: 'code', report } : 'broken';
  }
  const report = kind === 'python' ? auditPython(file) : kind === 'config' ? auditSettings(file) : null;
  return report && { kind: kind === 'python' ? 'code' : 'config', report };
}

/** The findings of one file, with catalog text and with every secret masked. */
export function finishAgentFile({ file, findings, redactions }: AgentReport, disabledRules: ReadonlySet<string>): { findings: Finding[]; suppressed: number } {
  return finish(file, findings, [...scanSecrets(file, fileKind(file.path, file.content)).redactions, ...redactions], disabledRules);
}

/** Checks the AI agents, tools and MCP servers of a project. */
export async function auditAgents(target: string, onProgress?: (files: number, file: string) => void): Promise<AgentRun> {
  const started = performance.now();
  const { config, files, stats } = await loadTarget(target, { allowFile: true });
  const run: AgentRun = { target: path.basename(path.resolve(target)), durationMs: 0, findings: [], files: { code: [], config: [] }, parseFailures: [], suppressed: 0, skippedLarge: 0, excluded: 0, disabledRules: [...config.disabledRules].filter((rule) => rule.startsWith('agent/')).sort(), ...(config.failOn ? { failOn: config.failOn } : {}) };
  let count = 0;
  for await (const source of files) {
    const file = { ...source, path: stripControl(source.path) };
    onProgress?.(++count, file.path);
    if (file.content.length > MAX_FILE_BYTES) continue;
    const result = auditAgentFile(file);
    if (result === null) continue;
    if (result === 'broken') {
      run.parseFailures.push(file.path);
      continue;
    }
    run.files[result.kind].push(file.path);
    const { findings, suppressed } = finishAgentFile(result.report, config.disabledRules);
    for (const finding of findings) run.findings.push(finding);
    run.suppressed += suppressed;
  }
  run.findings.sort(compareFindings);
  run.skippedLarge = stats.skippedLarge;
  run.excluded = stats.excluded;
  run.durationMs = Math.round(performance.now() - started);
  return run;
}
