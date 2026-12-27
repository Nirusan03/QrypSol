import { auditProject, type DepsRun } from '../engine/deps/index.js';
import type { Severity } from '../engine/types.js';
import { renderDependencies } from '../reporters/dependencies.js';
import { banner } from '../reporters/terminal.js';
import { applyGate } from './gate.js';
import { startSpinner } from './spinner.js';

export interface DepsCommandOptions {
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
}

/** Returns whether a finding reaches the --fail-on threshold. */
export async function runDeps(target: string, { failOn }: DepsCommandOptions): Promise<boolean> {
  console.log(banner());
  const spinner = startSpinner('Reading dependency manifests');
  let run: DepsRun;
  try {
    run = await auditProject(target, (files, file) => {
      spinner.text = `Reading dependency manifests (${files}) ${file}`;
    });
  } finally {
    spinner.stop();
  }
  console.log(renderDependencies(run, process.stdout.columns));
  return applyGate(run.findings, failOn ?? run.failOn);
}
