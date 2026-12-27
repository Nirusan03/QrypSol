import { promises as fs } from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import open from 'open';
import ora from 'ora';
import { detectProvider, enrichFindings, NO_KEY_HINT, selectForEnrichment } from '../ai/enrich.js';
import type { Agent } from '../agents.js';
import { applyBaseline } from '../engine/baseline.js';
import { scan, type ScanRun } from '../engine/index.js';
import { OUTPUT_FILES } from '../engine/outputs.js';
import type { ScanResult, Severity } from '../engine/types.js';
import { buildCbom } from '../reporters/cbom.js';
import { buildHtml } from '../reporters/html.js';
import { buildPlan, planFileName } from '../reporters/markdown.js';
import { buildSarif } from '../reporters/sarif.js';
import { banner, renderTerminal, type WrittenReport } from '../reporters/terminal.js';
import { loadBaseline } from './baseline.js';
import { applyGate } from './gate.js';

export interface ScanCommandOptions {
  agent: Agent;
  output: string;
  open?: boolean;
  aiFix?: boolean;
  sarif?: boolean;
  /** Another way to ask for SARIF. */
  format?: 'sarif';
  /** Overrides `failOn` in .qrypsolrc.json. */
  failOn?: Severity;
  /** File with known findings, which are left out of the reports and the gate. */
  baseline?: string;
}

export interface ScanOutcome {
  result: ScanRun;
  /** True when a finding reaches the --fail-on threshold. */
  failed: boolean;
}

export async function runScan(target: string, options: ScanCommandOptions): Promise<ScanOutcome> {
  console.log(banner());
  // Read first, so a wrong path does not cost a scan.
  const baseline = options.baseline === undefined ? undefined : await loadBaseline(options.baseline);
  const spinner = ora({ text: 'Scanning', discardStdin: false }).start();
  let result: ScanRun;
  try {
    let lastUpdate = 0;
    result = await scan(target, {
      onProgress: (count, file) => {
        const now = Date.now();
        if (now - lastUpdate < 80) return;
        lastUpdate = now;
        spinner.text = `Scanning ${count} files  ${chalk.dim(file.slice(-60))}`;
      },
    });
  } finally {
    spinner.stop();
  }
  if (baseline) result = applyBaseline(result, baseline);

  if (options.aiFix) await addPatches(result);
  const sarifBase = options.sarif || options.format === 'sarif' ? repositoryPath(target, result) : undefined;
  const reports = await writeReports(result, options.agent, options.output, sarifBase);
  console.log(renderTerminal(result, reports));

  if (options.open) await openReport(path.resolve(options.output, OUTPUT_FILES.html));
  return { result, failed: applyGate(result.findings, options.failOn ?? result.failOn) };
}

/** Path from the current folder to the scanned one. Empty for archives and for folders somewhere else. */
function repositoryPath(target: string, { targetKind }: ScanResult): string {
  const relative = path.relative(process.cwd(), path.resolve(target));
  return targetKind !== 'directory' || relative.startsWith('..') || path.isAbsolute(relative) ? '' : relative.split(path.sep).join('/');
}

/** Never fails the scan: the plan is complete without patches. */
async function addPatches(result: ScanResult): Promise<void> {
  const provider = detectProvider();
  if (!provider) {
    console.log(`${chalk.yellow(NO_KEY_HINT)}\n`);
    return;
  }
  const count = selectForEnrichment(result.findings).length;
  if (count === 0) {
    console.log(chalk.dim('--ai-fix has nothing to do: there are no critical or high findings.\n'));
    return;
  }
  const snippets = count === 1 ? '1 code snippet' : `${count} code snippets`;
  const spinner = ora({ text: `Sending ${snippets}, with detected secrets redacted, to ${provider.label} (${provider.model})`, discardStdin: false }).start();
  try {
    const { patched, model } = await enrichFindings(result.findings, provider);
    spinner.succeed(`Added ${patched} suggested ${patched === 1 ? 'patch' : 'patches'} from ${model}. Review each one before you apply it.\n`);
  } catch (error) {
    spinner.warn(`No AI patches were added: ${(error as Error).message}. The rest of the plan is complete.\n`);
  }
}

/** Writes SARIF only when `sarifBase` is set. See `SarifOptions.base`. */
export async function writeReports(result: ScanResult, agent: Agent, outputDir: string, sarifBase?: string): Promise<WrittenReport[]> {
  const plan = buildPlan(result, agent);
  const files: { label: string; name: string; content: string }[] = [
    { label: 'Fix plan', name: planFileName(agent), content: plan },
    { label: 'Dashboard', name: OUTPUT_FILES.html, content: buildHtml(result, plan) },
    { label: 'CBOM', name: OUTPUT_FILES.cbom, content: `${JSON.stringify(buildCbom(result), null, 2)}\n` },
    ...(sarifBase === undefined ? [] : [{ label: 'SARIF', name: OUTPUT_FILES.sarif, content: `${JSON.stringify(buildSarif(result, { base: sarifBase }), null, 2)}\n` }]),
  ];
  await fs.mkdir(outputDir, { recursive: true });
  return Promise.all(
    files.map(async ({ label, name, content }) => {
      const file = path.resolve(outputDir, name);
      await fs.writeFile(file, content);
      const relative = path.relative(process.cwd(), file);
      return { label, path: relative.startsWith('..') ? file : relative };
    }),
  );
}

async function openReport(file: string): Promise<void> {
  const failed = (): void => console.log(chalk.yellow(`\nCould not open a browser. Open this file yourself: ${file}`));
  try {
    const child = await open(file);
    child.once('error', failed);
  } catch {
    failed();
  }
}
