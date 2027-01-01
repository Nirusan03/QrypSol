import { promises as fs } from 'node:fs';
import path from 'node:path';
import { applyBaseline, type Baseline, BASELINE_FILE, parseBaseline } from './baseline.js';
import { CONFIG_FILE, IGNORE_FILE } from './config.js';
import { auditProject } from './deps/index.js';
import { manifestKind } from './deps/manifests.js';
import { scanFile, scoresFor } from './file.js';
import { scan, type ScanRun } from './index.js';
import { policyFor } from './policy/load.js';
import type { Policy } from './policy/policy.js';
import { compareFindings } from './scorer.js';
import type { Finding, ScanResult } from './types.js';
import { classifyPath, MAX_FILE_BYTES, readConfig, readProjectFile } from './walker.js';

export type Scores = ScanResult['scores'];

/** Files that change how the whole project is checked. */
const SETTINGS = new Set([CONFIG_FILE, IGNORE_FILE, BASELINE_FILE]);

const NO_RULES: ReadonlySet<string> = new Set();
const isDependency = ({ ruleId }: Finding): boolean => ruleId.startsWith('deps/');

/** Checks one text without knowing the project around it. */
export function checkText(file: string, content: string, disabledRules = NO_RULES, policy?: Policy): Finding[] {
  if (content.length > MAX_FILE_BYTES || classifyPath(file) !== 'source') return [];
  return scanFile({ path: file, content }, disabledRules, { policy }).findings.sort(compareFindings);
}

/**
 * The findings of one project folder. A full scan fills it, and later only the files that change are checked again.
 * Used by the editor extension and by the watch mode of the desktop app.
 */
export class Project {
  private files = new Map<string, Finding[]>();
  private run: ScanRun | undefined;
  private baseline: Baseline | undefined;
  private config: Awaited<ReturnType<typeof readConfig>> | undefined;
  private policy: Policy | undefined;

  constructor(readonly root: string) {}

  /** Undefined until the whole folder has been scanned once. */
  get scores(): Scores | undefined {
    return this.run && scoresFor(this.all());
  }

  all(): Finding[] {
    return [...this.files.values()].flat();
  }

  /** Findings by file, without the ones that the baseline knows. */
  visible(): Map<string, Finding[]> {
    const findings = this.baseline && this.run ? applyBaseline({ ...this.run, findings: this.all() }, this.baseline).findings : this.all();
    const byFile = new Map<string, Finding[]>();
    for (const finding of findings) byFile.set(finding.file, [...(byFile.get(finding.file) ?? []), finding]);
    return byFile;
  }

  /** Reads every file again. Throws when the settings are not valid. */
  async scan(onProgress?: (files: number) => void): Promise<void> {
    await this.readSettings();
    const run = await scan(this.root, { onProgress: (files) => onProgress?.(files) });
    this.files = new Map();
    for (const finding of run.findings) this.files.set(finding.file, [...(this.files.get(finding.file) ?? []), finding]);
    this.run = run;
  }

  private async readSettings(): Promise<void> {
    this.config = await readConfig(this.root);
    this.policy = await policyFor(this.config, (name) => readProjectFile(this.root, name));
    const text = await fs.readFile(path.join(this.root, BASELINE_FILE), 'utf8').catch(() => null);
    this.baseline = text === null ? undefined : parseBaseline(text, BASELINE_FILE);
  }

  /** Checks a text from the editor, which can differ from the file on disk. */
  async check(file: string, content: string): Promise<Finding[]> {
    if (!this.config) await this.readSettings();
    if (this.config?.filter.ignoredBy(file) !== null) return [];
    return checkText(file, content, this.config.disabledRules, this.policy);
  }

  /** Replaces what is known about one file. */
  async update(file: string, content: string): Promise<void> {
    const findings = await this.check(file, content);
    // Lockfile versions make the project-wide audit better than a look at one manifest.
    const keep = this.run && manifestKind(file) ? (this.files.get(file) ?? []).filter(isDependency) : undefined;
    this.files.set(file, keep ? [...findings.filter((finding) => !isDependency(finding)), ...keep] : findings);
  }

  /** To be called when a file was saved. Rereads whatever depends on it. */
  async saved(file: string, content: string): Promise<void> {
    if (SETTINGS.has(file) || file === this.config?.rulesFile) {
      if (this.run) await this.scan();
      else await this.readSettings();
      return;
    }
    await this.update(file, content);
    if (!this.run || !manifestKind(file)) return;
    const { findings } = await auditProject(this.root);
    for (const [name, list] of this.files) this.files.set(name, list.filter((finding) => !isDependency(finding)));
    for (const finding of findings) this.files.set(finding.file, [...(this.files.get(finding.file) ?? []), finding]);
  }

  /** Forgets a file, or a folder with everything in it. */
  remove(name: string): void {
    for (const file of this.files.keys()) if (file === name || file.startsWith(`${name}/`)) this.files.delete(file);
  }
}
