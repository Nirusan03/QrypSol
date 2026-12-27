import path from 'node:path';
import ora from 'ora';
import type { Agent } from '../agents.js';
import { type DiffRun, scanDiff } from '../diff/diff.js';
import type { Severity } from '../engine/types.js';
import { renderDiff } from '../reporters/diff.js';
import { banner } from '../reporters/terminal.js';
import { applyGate } from './gate.js';
import { writeReports } from './scan.js';

export interface DiffCommandOptions {
  agent: Agent;
  /** Reports are written only when this or `sarif` is set. */
  output?: string;
  sarif?: boolean;
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
}

/** Returns whether a new finding reaches the --fail-on threshold. */
export async function runDiff(base: string | undefined, { agent, output, sarif, failOn }: DiffCommandOptions): Promise<boolean> {
  console.log(banner());
  const spinner = ora({ text: 'Comparing', discardStdin: false, isSilent: !process.stderr.isTTY }).start();
  let run: DiffRun;
  try {
    run = await scanDiff(process.cwd(), base, (files, file) => {
      spinner.text = `Checking ${files} changed files  ${file.slice(-60)}`;
    });
  } finally {
    spinner.stop();
  }
  // Paths already start at the repository root, which is what GitHub needs.
  const reports = output !== undefined || sarif ? await writeReports(run, agent, path.resolve(output ?? '.'), sarif ? { sarifBase: '' } : {}) : [];
  console.log(renderDiff(run, reports));
  return applyGate(run.findings, failOn ?? run.failOn);
}
