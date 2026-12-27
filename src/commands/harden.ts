import ora from 'ora';
import { harden, type HardenRun } from '../engine/iac/index.js';
import type { Severity } from '../engine/types.js';
import { renderChecklist } from '../reporters/checklist.js';
import { banner } from '../reporters/terminal.js';
import { applyGate } from './gate.js';

export interface HardenCommandOptions {
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
}

/** Returns whether a finding reaches the --fail-on threshold. */
export async function runHarden(target: string, { failOn }: HardenCommandOptions): Promise<boolean> {
  console.log(banner());
  const spinner = ora({ text: 'Reading deployment files', isSilent: !process.stderr.isTTY }).start();
  let run: HardenRun;
  try {
    let lastUpdate = 0;
    run = await harden(target, (files, file) => {
      if (Date.now() - lastUpdate < 80) return;
      lastUpdate = Date.now();
      spinner.text = `Reading deployment files (${files}) ${file}`;
    });
  } finally {
    spinner.stop();
  }
  console.log(renderChecklist(run, process.stdout.columns));
  return applyGate(run.findings, failOn ?? run.failOn);
}
