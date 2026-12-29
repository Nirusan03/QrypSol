#!/usr/bin/env node
import chalk from 'chalk';
import { Command, InvalidArgumentError, Option } from 'commander';
import { AGENTS } from './agents.js';
import { parseFrameworks } from './commands/compliance.js';
import { parseThreshold } from './commands/gate.js';
import type { AgentAuditOptions } from './commands/agent-audit.js';
import type { BenchCommandOptions } from './commands/bench.js';
import type { CertsCommandOptions } from './commands/certs.js';
import type { DepsCommandOptions } from './commands/deps.js';
import type { DiffCommandOptions } from './commands/diff.js';
import type { FixCommandOptions } from './commands/fix.js';
import type { AttestCommandOptions } from './commands/attest.js';
import { DEFAULT_COMMITS, DEFAULT_DURATION, NEW_KEYS } from './commands/defaults.js';
import type { HardenCommandOptions } from './commands/harden.js';
import type { HistoryCommandOptions } from './commands/history.js';
import type { ScanCommandOptions } from './commands/scan.js';
import type { VerifyCommandOptions } from './commands/verify.js';
import type { WorkspaceCommandOptions } from './commands/scan-workspace.js';
import { UserError } from './engine/errors.js';
import { BASELINE_FILE } from './engine/outputs.js';
import { NOTIFY_ON, WEBHOOK_VARIABLE } from './notify/options.js';
import { NOTIFY_FORMATS } from './notify/payload.js';
import { banner, color } from './ui/terminal.js';
import { VERSION } from './version.js';

// Commands are imported when they run. The pre-commit hook starts QrypSol on every commit, so startup has to be short.

function seconds(value: string): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 300) throw new InvalidArgumentError('Use a number of seconds from 1 to 300.');
  return parsed;
}

function milliseconds(value: string): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 1 || parsed > 60_000) throw new InvalidArgumentError('Use a number of milliseconds from 1 to 60000.');
  return parsed;
}

const RULES_HELP = 'also run the rules in this YAML file, or a built-in pack: cnsa-2.0, agent-safety or sql-injection-lite. Can be repeated';
const collect = (value: string, values: string[] | undefined): string[] => [...(values ?? []), value];

function wholeNumber(value: string): number {
  const count = Number(value);
  if (!Number.isInteger(count) || count < 1 || count > 10_000_000) throw new InvalidArgumentError('Use a whole number, 1 or more.');
  return count;
}

const program = new Command()
  .name('qrypsol')
  .description('Checks a codebase for leaked secrets, unsafe patterns and quantum-vulnerable cryptography. Runs on your machine.')
  .version(VERSION)
  .showHelpAfterError('Run qrypsol --help to see every option.')
  .addHelpText('beforeAll', ({ error }) => (error ? '' : banner()))
  .addHelpText('after', `\n${color.brand.bold('Examples')}\n  qrypsol scan . --open\n  qrypsol explain pqc/md5\n  qrypsol diff --fail-on high`)
  .configureHelp({
    helpWidth: Math.max(60, Math.min(process.stdout.columns ?? 100, 100)),
    // "Usage" shares its line with the command, so it keeps its colon.
    styleTitle: (text) => color.brand.bold(text === 'Usage:' ? text : text.replace(/:$/, '')),
    styleCommandText: (text) => chalk.bold(text),
    styleSubcommandText: (text) => chalk.bold(text),
    styleOptionText: (text) => chalk.bold(text),
  });

program
  .command('scan')
  .description('scan a project folder or a .zip archive and write the reports')
  .argument('<target>', 'project folder or .zip file')
  .addOption(new Option('-a, --agent <name>', 'AI coding agent the fix plan is written for').choices([...AGENTS]).default('claude'))
  .option('-o, --output <dir>', 'folder to write the reports to', '.')
  .option('--sarif', 'also write qrypsol.sarif (SARIF 2.1.0) for GitHub code scanning')
  .addOption(new Option('--format <name>', 'also write this report format. The same as --sarif').choices(['sarif']))
  .option('--fail-on <severity>', 'exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .option('--baseline <file>', 'leave out the findings in this file, so only new ones are reported and can fail the gate')
  .option('--rules <file>', RULES_HELP, collect)
  .option('--compliance <framework>', 'rate the controls of a framework and add them to every report: nist, soc2, iso27001, owasp or all', parseFrameworks)
  .option('--pdf', 'also write qrypsol-audit-report.pdf, an audit report for managers, auditors and clients')
  .addOption(new Option('--notify <service>', 'send a summary without code or file names to a team channel').choices(NOTIFY_FORMATS))
  .option('--webhook-url <url>', `address of the channel. Better set ${WEBHOOK_VARIABLE}, because commands end up in logs`)
  .addOption(new Option('--notify-format <service>', 'format of the message, when it does not follow from the address').choices(NOTIFY_FORMATS))
  .addOption(new Option('--notify-on <when>', 'always, or only when --fail-on fails the scan (default: always)').choices(NOTIFY_ON))
  .option('--open', 'open the dashboard in your browser when the scan finishes')
  .option('--ai-fix', 'add suggested patches to the top findings, using your own ANTHROPIC_API_KEY or OPENAI_API_KEY. Sends redacted snippets to that provider')
  .action(async (target: string, options: ScanCommandOptions) => {
    const { runScan } = await import('./commands/scan.js');
    const { failed } = await runScan(target, options);
    if (failed) process.exitCode = 1;
  });

program
  .command('scan-workspace')
  .description('scan every project of a monorepo, or of a folder with several repositories, and rank them')
  .argument('<path>', 'folder that contains the projects')
  .option('-o, --output <dir>', 'folder to write the dashboard and the CBOM to', '.')
  .option('--fail-on <severity>', 'exit with code 1 if a project has a finding this severe or worse: critical, high, medium or low', parseThreshold)
  .option('--open', 'open the dashboard in your browser when the scan finishes')
  .action(async (target: string, options: WorkspaceCommandOptions) => {
    const { runScanWorkspace } = await import('./commands/scan-workspace.js');
    if ((await runScanWorkspace(target, options)).failed) process.exitCode = 1;
  });

program
  .command('diff')
  .description('check only what changed since a branch or commit, including changes that are not committed')
  .argument('[base-ref]', 'branch, tag or commit to compare with (default: the main branch, or HEAD when you are on it)')
  .addOption(new Option('-a, --agent <name>', 'AI coding agent the fix plan is written for').choices([...AGENTS]).default('claude'))
  .option('-o, --output <dir>', 'also write the reports for these changes to this folder')
  .option('--sarif', 'also write the reports, with qrypsol.sarif (SARIF 2.1.0) for GitHub code scanning')
  .option('--fail-on <severity>', 'exit with code 1 if a new finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .action(async (base: string | undefined, options: DiffCommandOptions) => {
    const { runDiff } = await import('./commands/diff.js');
    if (await runDiff(base, options)) process.exitCode = 1;
  });

program
  .command('baseline')
  .description('record the findings a project already has, so that scans can report only new ones')
  .command('create')
  .description('scan a project and write its findings to a baseline file')
  .argument('[target]', 'project folder or .zip file', '.')
  .option('-o, --output <file>', 'where to write the baseline', BASELINE_FILE)
  .action(async (target: string, options: { output: string }) => {
    const { runBaselineCreate } = await import('./commands/baseline.js');
    await runBaselineCreate(target, options);
  });

program
  .command('harden')
  .description('check Dockerfiles, Compose files, Kubernetes manifests and Terraform for dangerous settings, and show how to fix them')
  .argument('<path>', 'project folder, .zip file or a single file')
  .option('--fail-on <severity>', 'exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .action(async (target: string, options: HardenCommandOptions) => {
    const { runHarden } = await import('./commands/harden.js');
    if (await runHarden(target, options)) process.exitCode = 1;
  });

program
  .command('deps')
  .description('check dependency manifests for vulnerable, abandoned and quantum-vulnerable crypto packages, without a network')
  .argument('<path>', 'project folder, .zip file or a single manifest')
  .option('--fail-on <severity>', 'exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .action(async (target: string, options: DepsCommandOptions) => {
    const { runDeps } = await import('./commands/deps.js');
    if (await runDeps(target, options)) process.exitCode = 1;
  });

program
  .command('agent-audit')
  .description('check AI agents, their tools and MCP servers for injected commands, open access and shared keys')
  .argument('<path>', 'project folder, .zip file or a single file')
  .option('--fail-on <severity>', 'exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .action(async (target: string, options: AgentAuditOptions) => {
    const { runAgentAudit } = await import('./commands/agent-audit.js');
    if (await runAgentAudit(target, options)) process.exitCode = 1;
  });

program
  .command('certs')
  .description('check certificates, key files and SSH keys for short keys, broken signatures, end dates and quantum-vulnerable algorithms')
  .argument('<path>', 'folder, .zip file or a single certificate or key file')
  .option('--cbom', 'also write qrypsol-certs-cbom.json, a CycloneDX 1.6 list of every certificate and key')
  .option('-o, --output <dir>', 'folder to write the CBOM to', '.')
  .option('--fail-on <severity>', 'exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .action(async (target: string, options: CertsCommandOptions) => {
    const { runCerts } = await import('./commands/certs.js');
    if (await runCerts(target, options)) process.exitCode = 1;
  });

program
  .command('history')
  .description('find secrets in old Git commits, also the ones that were deleted later')
  .argument('[path]', 'folder of a Git repository', '.')
  .option('--max-commits <n>', 'how many commits to read, starting with the newest', wholeNumber, DEFAULT_COMMITS)
  .option('--since <date>', 'only commits after this date, such as 2026-01-01 or "3 months ago"')
  .option('--all-branches', 'read every branch and tag, and not only the current branch')
  .option('--fail-on <severity>', 'exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .action(async (target: string, options: HistoryCommandOptions) => {
    const { runHistory } = await import('./commands/history.js');
    if (await runHistory(target, options)) process.exitCode = 1;
  });

program
  .command('fix')
  .description('fix well-known problems automatically. Shows a diff and changes nothing, unless you add --apply')
  .argument('[path]', 'project folder or a single file', '.')
  .option('--dry-run', 'only show the changes (default)')
  .option('--apply', 'apply the safe fixes, after a backup')
  .option('--include-review', 'with --apply: also apply the fixes that need your review')
  .option('--interactive', 'ask about each fix')
  .option('--rollback', 'restore the files from the latest backup')
  .option('--force', 'with --rollback: also restore files that you changed after the fix')
  .action(async (target: string, options: FixCommandOptions) => {
    const { runFix } = await import('./commands/fix.js');
    if (!(await runFix(target, options))) process.exitCode = 1;
  });

program
  .command('attest')
  .description('scan a commit and sign the result, so that others can check that nobody has changed it')
  .argument('<path>', 'folder of a Git repository, or a folder inside of one')
  .option('--key <file>', 'private key in PEM format to sign with: Ed25519 or ML-DSA')
  .option('--generate-key <file>', 'make a new key, sign with it and keep it in this file')
  .addOption(new Option('--algorithm <name>', 'kind of the new key. ml-dsa-65 is safe against quantum computers and needs Node.js 24.7').choices([...NEW_KEYS]).default('ed25519'))
  .option('--commit <ref>', 'commit, branch or tag to check (default: the newest commit)')
  .option('--rules <file>', RULES_HELP, collect)
  .option('--fail-on <severity>', 'sign nothing and exit with code 1 if a finding is this severe or worse: critical, high, medium or low', parseThreshold)
  .option('-o, --output <dir>', 'folder to write the attestation, the public key and the CBOM to', '.')
  .action(async (target: string, options: AttestCommandOptions) => {
    const { runAttest } = await import('./commands/attest.js');
    if (await runAttest(target, options)) process.exitCode = 1;
  });

program
  .command('verify')
  .description('check a signed attestation, without a network and without the project')
  .argument('<attestation>', 'file that qrypsol attest has written')
  .requiredOption('--key <file>', 'public key of the signer in PEM format')
  .option('--cbom <file>', 'also check that this CBOM is the signed one')
  .action(async (file: string, options: VerifyCommandOptions) => {
    const { runVerify } = await import('./commands/verify.js');
    if (!(await runVerify(file, options))) process.exitCode = 1;
  });

const guard = program.command('guard').description('stop commits that contain critical secrets or new quantum-vulnerable cryptography');
guard
  .command('install')
  .description('add the check to the Git pre-commit hook of this repository')
  .action(async () => (await import('./commands/guard.js')).runGuardInstall());
guard
  .command('uninstall')
  .description('remove the check from the pre-commit hook, and keep everything else in it')
  .action(async () => (await import('./commands/guard.js')).runGuardUninstall());
guard
  .command('run')
  .description('check the staged files now, as the hook does')
  .action(async () => {
    const { runGuardCheck } = await import('./commands/guard.js');
    if (await runGuardCheck()) process.exitCode = 1;
  });

program
  .command('probe')
  .description('check the TLS setup, certificate and security headers of a live server')
  .argument('<https-url>', 'address of the server, for example https://example.com')
  .option('-t, --timeout <seconds>', 'give up after this many seconds', seconds, 10)
  .action(async (url: string, options: { timeout: number }) => {
    const { runProbe } = await import('./commands/probe.js');
    await runProbe(url, { timeout: options.timeout * 1000 });
  });

program
  .command('bench')
  .description('measure how fast classical and post-quantum cryptography is on this computer, and how large keys and signatures get')
  .option('--json', 'print the result as JSON')
  .option('--duration <ms>', 'milliseconds to spend on each operation', milliseconds, DEFAULT_DURATION)
  .action(async (options: BenchCommandOptions) => (await import('./commands/bench.js')).runBench(options));

program
  .command('explain')
  .description('say in plain words what a finding means, why it matters and how to fix it')
  .argument('[topic...]', 'rule from a report, such as pqc/md5, or any word (default: list every topic)')
  .action(async (words: string[]) => (await import('./commands/explain.js')).runExplain(words));

program
  .command('mcp')
  .description('run as a Model Context Protocol server on standard input and output, for Claude, Cursor and other agents')
  .action(async () => (await import('./commands/mcp.js')).runMcp());

try {
  // Most people first start it without a command. A default action would accept wrong command names as well.
  if (process.argv.length <= 2) (await import('./commands/welcome.js')).runWelcome();
  else await program.parseAsync();
} catch (error) {
  const expected = error instanceof UserError;
  const { message, stack, code } = error as NodeJS.ErrnoException;
  console.error(color.critical(expected || code ? message : (stack ?? message)));
  process.exitCode = 1;
}
