import path from 'node:path';
import chalk from 'chalk';
import { OUTPUT_FILES } from '../engine/outputs.js';
import type { Severity } from '../engine/types.js';
import { buildWorkspaceHtml, renderWorkspace } from '../reporters/workspace.js';
import { banner, color, symbols } from '../ui/terminal.js';
import { buildWorkspaceCbom } from '../workspace/cbom.js';
import { projectName, scanWorkspace, type WorkspaceRun } from '../workspace/scan.js';
import { countAtOrAbove } from './gate.js';
import { openReport, writeFiles } from './output.js';
import { startSpinner } from './spinner.js';

export interface WorkspaceCommandOptions {
  output: string;
  open?: boolean;
  /** Overrides `failOn` in the settings of the workspace and its projects. */
  failOn?: Severity;
}

export async function runScanWorkspace(root: string, options: WorkspaceCommandOptions): Promise<{ run: WorkspaceRun; failed: boolean }> {
  console.log(banner());
  const spinner = startSpinner('Looking for projects', { announce: true });
  let run: WorkspaceRun;
  try {
    let lastUpdate = 0;
    run = await scanWorkspace(root, {
      onProgress: (project, index, count, file) => {
        const now = Date.now();
        if (now - lastUpdate < 80) return;
        lastUpdate = now;
        spinner.text = `Scanning ${project} (${index} of ${count})  ${chalk.dim(file.slice(-50))}`;
      },
    });
  } finally {
    spinner.stop();
  }
  const reports = await writeFiles(options.output, [
    { label: 'Dashboard', name: OUTPUT_FILES.workspaceHtml, content: buildWorkspaceHtml(run) },
    { label: 'CBOM', name: OUTPUT_FILES.workspaceCbom, content: `${JSON.stringify(buildWorkspaceCbom(run), null, 2)}\n` },
  ]);
  console.log(renderWorkspace(run, reports));
  if (options.open) await openReport(path.resolve(options.output, OUTPUT_FILES.workspaceHtml));
  return { run, failed: gate(run, options.failOn) };
}

/** Each project can have a threshold of its own. The command fails when one of them is reached. */
function gate({ projects }: WorkspaceRun, failOn: Severity | undefined): boolean {
  const gated = projects.flatMap((project) => {
    const threshold = failOn ?? project.result.failOn;
    return threshold ? [{ project, count: countAtOrAbove(project.result.findings, threshold) }] : [];
  });
  if (gated.length === 0) return false;
  const failed = gated.filter(({ count }) => count > 0);
  if (failed.length === 0) {
    console.log(`\n${color.good.bold(`${symbols.ok} Gate passed`)}: no project reaches its threshold.`);
    return false;
  }
  const names = failed.map(({ project, count }) => `${projectName(project)} (${count})`);
  console.log(`\n${color.critical.bold(`${symbols.fail} Gate failed`)}: ${failed.length} of ${projects.length} projects ${failed.length === 1 ? 'reaches its' : 'reach their'} threshold: ${names.slice(0, 10).join(', ')}${names.length > 10 ? ` and ${names.length - 10} more` : ''}. Exiting with code 1.`);
  return true;
}
