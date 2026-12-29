import path from 'node:path';
import chalk from 'chalk';
import { detectProvider, enrichFindings, NO_KEY_HINT, selectForEnrichment } from '../ai/enrich.js';
import type { Agent } from '../agents.js';
import { FRAMEWORK_IDS, type FrameworkId } from '../compliance/frameworks.js';
import { assess, type Posture } from '../compliance/posture.js';
import { applyBaseline } from '../engine/baseline.js';
import { scan, type ScanRun } from '../engine/index.js';
import { OUTPUT_FILES } from '../engine/outputs.js';
import type { ScanResult, Severity } from '../engine/types.js';
import { loadTarget } from '../engine/walker.js';
import { type Notification, type NotifyOptions, resolveNotification } from '../notify/options.js';
import { buildPayload } from '../notify/payload.js';
import { sendNotification } from '../notify/send.js';
import { type NotifySummary, summarize } from '../notify/summary.js';
import { buildCbom } from '../reporters/cbom.js';
import { buildHtml } from '../reporters/html.js';
import { buildPlan, planFileName } from '../reporters/markdown.js';
import { buildPdf } from '../reporters/pdf.js';
import { buildSarif } from '../reporters/sarif.js';
import { banner, renderTerminal, type WrittenReport } from '../reporters/terminal.js';
import { loadBaseline } from './baseline.js';
import { loadPacks } from './rules.js';
import { applyGate } from './gate.js';
import { openReport, type ReportFile, writeFiles } from './output.js';
import { startSpinner } from './spinner.js';

export interface ScanCommandOptions extends NotifyOptions {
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
  /** Rate the controls of these frameworks, and add them to every report. */
  compliance?: FrameworkId[];
  /** Also write the audit report. */
  pdf?: boolean;
  /** Rules files, or the names of packs that come with QrypSol. */
  rules?: string[];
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
  const packs = await loadPacks(options.rules);
  const notification = await notificationFor(target, options);
  const needsPosture = Boolean(options.compliance || options.pdf || notification);
  const spinner = startSpinner('Scanning', { announce: true });
  let result: ScanRun;
  try {
    let lastUpdate = 0;
    result = await scan(target, {
      // Controls also cover servers and containers, which a plain scan leaves to `qrypsol harden`.
      infrastructure: needsPosture,
      packs,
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
  // Rated before the baseline is applied: a known problem is still a problem in an audit.
  const posture = needsPosture ? assess(result, options.compliance ?? FRAMEWORK_IDS) : undefined;
  if (options.compliance && posture) result.compliance = posture;
  if (baseline) result = applyBaseline(result, baseline);

  if (options.aiFix) await addPatches(result);
  const sarifBase = options.sarif || options.format === 'sarif' ? repositoryPath(target, result) : undefined;
  const reports = await writeReports(result, options.agent, options.output, { ...(sarifBase === undefined ? {} : { sarifBase }), ...(options.pdf && posture ? { pdf: posture } : {}) });
  console.log(renderTerminal(result, reports));

  if (options.open) await openReport(path.resolve(options.output, OUTPUT_FILES.html));
  const threshold = options.failOn ?? result.failOn;
  const failed = applyGate(result.findings, threshold);
  if (notification && posture && (failed || notification.on === 'always')) await notify(notification, summarize(result, posture, { ...(threshold ? { threshold } : {}), failed }, process.env));
  return { result, failed };
}

/** Reads the threshold of the project only when it matters, so a mistake shows up before the scan. */
async function notificationFor(target: string, options: ScanCommandOptions): Promise<Notification | undefined> {
  const failOn = options.failOn ?? (options.notifyOn === 'fail' ? (await loadTarget(target)).config.failOn : undefined);
  return resolveNotification({ ...options, ...(failOn ? { failOn } : {}) }, process.env);
}

/** Never fails the scan: a chat that is down must not stop a release. */
async function notify({ url, format }: Notification, summary: NotifySummary): Promise<void> {
  const { host } = new URL(url);
  try {
    await sendNotification(url, buildPayload(summary, format));
    console.log(chalk.dim(`\nSent a summary to ${host}: grades, counts and rule names, without code or file names.`));
  } catch (error) {
    console.log(chalk.yellow(`\nNo message was sent: ${(error as Error).message}. The scan itself is complete.`));
  }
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
  const spinner = startSpinner(`Sending ${snippets}, with detected secrets redacted, to ${provider.label} (${provider.model})`, { announce: true });
  try {
    const { patched, model } = await enrichFindings(result.findings, provider);
    spinner.succeed(`Added ${patched} suggested ${patched === 1 ? 'patch' : 'patches'} from ${model}. Review each one before you apply it.\n`);
  } catch (error) {
    spinner.warn(`No AI patches were added: ${(error as Error).message}. The rest of the plan is complete.\n`);
  }
}

export interface ExtraReports {
  /** Set to write SARIF. See `SarifOptions.base`. */
  sarifBase?: string;
  /** Set to write the audit report with these controls. */
  pdf?: Posture;
}

export async function writeReports(result: ScanResult, agent: Agent, outputDir: string, { sarifBase, pdf }: ExtraReports = {}): Promise<WrittenReport[]> {
  const plan = buildPlan(result, agent);
  const files: ReportFile[] = [
    { label: 'Fix plan', name: planFileName(agent), content: plan },
    { label: 'Dashboard', name: OUTPUT_FILES.html, content: buildHtml(result, plan) },
    { label: 'CBOM', name: OUTPUT_FILES.cbom, content: `${JSON.stringify(buildCbom(result), null, 2)}\n` },
    ...(sarifBase === undefined ? [] : [{ label: 'SARIF', name: OUTPUT_FILES.sarif, content: `${JSON.stringify(buildSarif(result, { base: sarifBase }), null, 2)}\n` }]),
    ...(pdf ? [{ label: 'Audit report', name: OUTPUT_FILES.pdf, content: buildPdf(result, pdf) }] : []),
  ];
  return writeFiles(outputDir, files);
}
