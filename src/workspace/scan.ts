import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { UserError } from '../engine/errors.js';
import { promises as fs } from 'node:fs';
import { scoresFor } from '../engine/file.js';
import { scan, type ScanRun } from '../engine/index.js';
import { projectRules } from '../engine/policy/load.js';
import { compareFindings } from '../engine/scorer.js';
import { stripControl } from '../engine/text.js';
import { type ScanResult, SEVERITIES, type Severity } from '../engine/types.js';
import { readConfig, readProjectFile } from '../engine/walker.js';
import { type DetectedProject, detectProjects, PROJECT_FOLDERS } from './detect.js';

export interface WorkspaceProject {
  rank: number;
  /** Path from the workspace. `.` for the files that belong to no project. */
  path: string;
  kind: DetectedProject['kind'] | 'shared';
  result: ScanRun;
  counts: Record<Severity, number>;
}

export interface WorkspaceRun {
  target: string;
  scannedAt: string;
  durationMs: number;
  /** The best project first. */
  projects: WorkspaceProject[];
  /** Projects without a single text file. A grade for them would mean nothing. */
  empty: string[];
}

export const SHARED = '.';
/** How a project is shown to people. */
export const projectName = ({ path: name }: Pick<WorkspaceProject, 'path'>): string => (name === SHARED ? '(files outside projects)' : stripControl(name));

const total = ({ result: { scores } }: Pick<WorkspaceProject, 'result'>): number => scores.security.score + scores.quantum.score;

/** By both scores together. Two projects with the same scores are told apart by their most severe findings. */
function compareProjects(a: WorkspaceProject, b: WorkspaceProject): number {
  let order = total(b) - total(a);
  for (const severity of SEVERITIES) order ||= a.counts[severity] - b.counts[severity];
  return order || (a.path < b.path ? -1 : 1);
}

export interface WorkspaceOptions {
  onProgress?: (project: string, index: number, count: number, file: string) => void;
}

/** Scans every project of a workspace on its own, and the files around them. */
export async function scanWorkspace(root: string, { onProgress }: WorkspaceOptions = {}): Promise<WorkspaceRun> {
  const started = performance.now();
  const stat = await fs.stat(root).catch(() => null);
  if (!stat) throw new UserError(`Nothing found at ${root}. Check the path and try again.`);
  if (!stat.isDirectory()) throw new UserError(`${root} is not a folder. scan-workspace needs the folder that contains the projects.`);
  const config = await readConfig(root);
  const detected = await detectProjects(root, config);
  if (detected.length === 0) {
    throw new UserError(
      `No projects were found in ${root}. scan-workspace looks for folders in ${PROJECT_FOLDERS.join(', ')}, for the workspaces in package.json and pnpm-workspace.yaml, and for nested Git repositories. For a single project, use qrypsol scan.`,
    );
  }

  // The rules of the workspace apply to every project in it, on top of the project's own.
  const packs = config.rulesFile === undefined ? [] : [await projectRules(config.rulesFile, (name) => readProjectFile(root, name))];
  const paths = new Set(detected.map((project) => project.path));
  const jobs: { path: string; kind: WorkspaceProject['kind'] }[] = [...detected, { path: SHARED, kind: 'shared' }];
  const projects: WorkspaceProject[] = [];
  const empty: string[] = [];
  for (const [index, job] of jobs.entries()) {
    const isShared = job.kind === 'shared';
    const result = await scan(path.join(root, job.path), {
      onProgress: (_, file) => onProgress?.(projectName(job), index + 1, jobs.length, file),
      ...(isShared ? { skipFolder: (folder: string) => paths.has(folder) } : { workspace: { config, prefix: job.path }, packs }),
    });
    if (result.coverage.filesScanned === 0) {
      if (!isShared) empty.push(job.path);
      continue;
    }
    const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, result.findings.filter((finding) => finding.severity === severity).length])) as Record<Severity, number>;
    projects.push({ rank: 0, ...job, result, counts });
  }
  projects.sort(compareProjects).forEach((project, index) => (project.rank = index + 1));
  return { target: path.basename(path.resolve(root)), scannedAt: new Date().toISOString(), durationMs: Math.round(performance.now() - started), projects, empty };
}

/** All projects as one scan, with paths that start at the workspace. */
export function combine({ target, scannedAt, durationMs, projects }: WorkspaceRun): ScanResult {
  const within = <T extends { file: string }>({ path: prefix }: WorkspaceProject, items: readonly T[]): T[] => (prefix === SHARED ? [...items] : items.map((item) => ({ ...item, file: `${prefix}/${item.file}` })));
  const findings = projects.flatMap((project) => within(project, project.result.findings)).sort(compareFindings);
  const sum = (pick: (result: ScanResult) => number): number => projects.reduce((value, { result }) => value + pick(result), 0);
  const secretsOnly: Record<string, number> = {};
  for (const { result } of projects) for (const [ext, count] of Object.entries(result.coverage.secretsOnly)) secretsOnly[ext] = (secretsOnly[ext] ?? 0) + count;
  return {
    target,
    targetKind: 'directory',
    scannedAt,
    durationMs,
    findings,
    assets: projects.flatMap((project) => within(project, project.result.assets)),
    libraries: projects.flatMap((project) => within(project, project.result.libraries)),
    scores: scoresFor(findings),
    coverage: {
      filesScanned: sum(({ coverage }) => coverage.filesScanned),
      skippedLarge: sum(({ coverage }) => coverage.skippedLarge),
      skippedBinary: sum(({ coverage }) => coverage.skippedBinary),
      excluded: sum(({ coverage }) => coverage.excluded),
      suppressed: sum(({ coverage }) => coverage.suppressed),
      secretsOnly,
      parseFailures: projects.flatMap(({ path: prefix, result }) => result.coverage.parseFailures.map((file) => (prefix === SHARED ? file : `${prefix}/${file}`))),
      disabledRules: [...new Set(projects.flatMap(({ result }) => result.coverage.disabledRules))].sort(),
    },
  };
}
