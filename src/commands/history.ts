import type { Severity } from '../engine/types.js';
import { type HistoryRun, scanHistory } from '../history/scan.js';
import { renderHistory } from '../reporters/history.js';
import { banner } from '../reporters/terminal.js';
import { applyGate } from './gate.js';
import { startSpinner } from './spinner.js';

export interface HistoryCommandOptions {
  maxCommits: number;
  since?: string;
  allBranches?: boolean;
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
}

/** Returns whether a finding reaches the --fail-on threshold. */
export async function runHistory(target: string, { failOn, ...options }: HistoryCommandOptions): Promise<boolean> {
  console.log(banner());
  const spinner = startSpinner('Reading the history');
  let run: HistoryRun;
  try {
    let lastUpdate = 0;
    run = await scanHistory(target, {
      ...options,
      onProgress: (commits, file) => {
        if (Date.now() - lastUpdate < 80) return;
        lastUpdate = Date.now();
        spinner.text = `Reading the history (${commits} commits) ${file}`;
      },
    });
  } finally {
    spinner.stop();
  }
  console.log(renderHistory(run, process.stdout.columns));
  return applyGate(run.findings, failOn ?? run.failOn);
}
