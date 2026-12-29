import { type AgentRun, auditAgents } from '../engine/agent/index.js';
import type { Severity } from '../engine/types.js';
import { renderAgents } from '../reporters/agents.js';
import { banner } from '../reporters/terminal.js';
import { applyGate } from './gate.js';
import { startSpinner } from './spinner.js';

export interface AgentAuditOptions {
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
}

/** Returns whether a finding reaches the --fail-on threshold. */
export async function runAgentAudit(target: string, { failOn }: AgentAuditOptions): Promise<boolean> {
  console.log(banner());
  const spinner = startSpinner('Looking for AI agents');
  let run: AgentRun;
  try {
    let lastUpdate = 0;
    run = await auditAgents(target, (files, file) => {
      if (Date.now() - lastUpdate < 80) return;
      lastUpdate = Date.now();
      spinner.text = `Looking for AI agents (${files}) ${file}`;
    });
  } finally {
    spinner.stop();
  }
  console.log(renderAgents(run, process.stdout.columns));
  return applyGate(run.findings, failOn ?? run.failOn);
}
