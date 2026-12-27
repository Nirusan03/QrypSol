import chalk from 'chalk';
import type { DepsRun } from '../engine/deps/index.js';
import { stripControl } from '../engine/text.js';
import type { CryptoLibrary, Finding, LibraryStatus } from '../engine/types.js';
import { color, command, headline, INDENT, paragraph, remark, severitySummary, symbols, textWidth, wrapText } from '../ui/terminal.js';

export const LIBRARY_STATUS: Record<LibraryStatus, string> = {
  unmaintained: 'No longer maintained',
  broken: 'Broken algorithm',
  classical: 'Quantum-vulnerable',
  review: 'Depends on use',
  'post-quantum': 'Post-quantum ready',
};

const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;
export const libraryLabel = ({ name, version, spec }: CryptoLibrary): string => stripControl(`${name} ${version ?? (/[/@]/.test(spec) ? '' : spec)}`).trim();

function findingBlock(finding: Finding, width: number): string[] {
  const out = [
    headline(finding.severity, finding.subject ?? finding.title, finding.subject ? finding.title : '', width),
    `${INDENT}${color.brand(`${finding.file}:${finding.line}`)}  ${chalk.dim(finding.ruleId)}`,
    paragraph(finding.why, width),
  ];
  if (finding.replacement) out.push(`${INDENT}${chalk.bold('Move to')} ${color.good(wrapText(finding.replacement, width - INDENT.length - 8, INDENT))}`);
  return [...out, ''];
}

export function renderDependencies(run: DepsRun, columns?: number): string {
  const width = textWidth(columns);
  const target = stripControl(run.target);
  if (run.manifests.length === 0) {
    return `${chalk.bold('Nothing to check in')} ${target}. No dependency manifests were found. QrypSol reads package.json, package-lock.json, requirements.txt, pyproject.toml, go.mod and Cargo.toml.`;
  }
  const out = [`${chalk.bold('Checked')} ${target} ${chalk.dim(`(${plural(run.manifests.length, 'manifest')}, ${(run.durationMs / 1000).toFixed(2)}s, no network)`)}`, chalk.dim(wrapText(run.manifests.slice(0, 8).map(stripControl).join(', ') + (run.manifests.length > 8 ? ` and ${run.manifests.length - 8} more` : ''), width)), ''];
  for (const finding of run.findings) out.push(...findingBlock(finding, width));

  // One place can have two problems, so a package counts as fine only when nothing names its line.
  const flagged = new Set(run.findings.map(({ file, line }) => `${file}:${line}`));
  const fine = run.libraries.filter(({ file, line }) => !flagged.has(`${file}:${line}`));
  for (const library of fine) out.push(`${color.good(symbols.ok)} ${libraryLabel(library)}  ${chalk.dim(LIBRARY_STATUS[library.status])}`);
  if (fine.length > 0) out.push('');

  if (run.libraries.length === 0) out.push('No crypto packages that QrypSol knows are listed in these manifests.');
  const summary = severitySummary(run.findings);
  if (run.libraries.length > 0 || summary) {
    out.push(`${chalk.bold(`${plural(run.libraries.length, 'crypto package')}, ${plural(run.findings.length, 'finding')}`)}${summary ? `: ${summary}` : ''}.`);
  }
  const [first] = run.findings;
  if (first) out.push(`To learn what a finding means: ${chalk.bold(command(`explain ${first.ruleId}`))}`);
  out.push('', chalk.dim(wrapText(`Advisory data from ${run.advisoriesDate}. Newer advisories are not included, so also run npm audit, pip-audit, govulncheck or cargo audit.`, width)));

  const notes: string[] = [];
  if (run.suppressed > 0) notes.push(`${plural(run.suppressed, 'finding is', 'findings are')} hidden by qrypsol-ignore comments.`);
  if (run.excluded > 0) notes.push(`${plural(run.excluded, 'file or folder was', 'files or folders were')} excluded by this project's settings.`);
  if (run.disabledRules.length > 0) notes.push(`Turned off in .qrypsolrc.json: ${run.disabledRules.join(', ')}.`);
  if (run.skippedLarge > 0) notes.push(`Skipped ${plural(run.skippedLarge, 'file')} above the size limit.`);
  return [...out, ...notes.map((note) => remark(note, width))].join('\n');
}
