import chalk from 'chalk';
import { fileKind } from '../engine/filetype.js';
import { auditDockerfile } from '../engine/iac/docker.js';
import { redact, scanSecrets } from '../engine/rules/secrets.js';
import { stripControl } from '../engine/text.js';
import type { ScanResult, Score } from '../engine/types.js';
import { rebase, unifiedDiff } from '../fixer/edits.js';
import type { FixPlan, Patch, Problem } from '../fixer/plan.js';
import { ENV_EXAMPLE, patchesFor } from '../fixer/plan.js';
import { FIXERS } from '../fixer/registry.js';
import type { Edit, Fix } from '../fixer/types.js';
import { plural } from './html.js';
import { wrapText } from './terminal.js';

/** The lines of a file without secrets and control characters. Line numbers stay the same. */
function visibleLines(path: string, content: string): string[] {
  const kind = fileKind(path, content);
  const spans = [...scanSecrets({ path, content }, kind).redactions, ...(kind === 'docker' ? auditDockerfile({ path, content }).redactions : [])];
  return redact(content, spans).split('\n').map(stripControl);
}

/** A change to one file, in the format of `git diff`. Secrets are masked on both sides. */
export function renderDiff(path: string, before: string | null, after: string, edits: readonly Edit[]): string {
  const old = visibleLines(path, before ?? '');
  const now = visibleLines(path, after);
  const name = stripControl(path);
  // Git ends names that contain spaces with a tab.
  const tail = name.includes(' ') ? '\t' : '';
  const lines = [
    `diff --git a/${name} b/${name}`,
    ...(before === null ? ['new file mode 100644', '--- /dev/null'] : [`--- a/${name}${tail}`]),
    `+++ b/${name}${tail}`,
  ].map((line) => chalk.bold(line));
  for (const hunk of unifiedDiff(before ?? '', edits)) {
    lines.push(chalk.cyan(`@@ -${hunk.oldStart},${hunk.oldCount} +${hunk.newStart},${hunk.newCount} @@`));
    for (const { kind, line, noNewline } of hunk.lines) {
      const text = `${kind}${(kind === '+' ? now : old)[line - 1] ?? ''}`;
      lines.push(kind === '+' ? chalk.green(text) : kind === '-' ? chalk.red(text) : text);
      if (noNewline) lines.push('\\ No newline at end of file');
    }
  }
  return lines.join('\n');
}

export interface Preview {
  safe: { fixes: { file: string; fix: Fix }[]; diffs: string[] };
  /** On top of the safe fixes. */
  review: { fixes: { file: string; fix: Fix }[]; diffs: string[] };
  problems: Problem[];
}

const withFile = (patches: readonly Patch[], accept: (fix: Fix) => boolean): Preview['safe']['fixes'] => patches.flatMap(({ path: file, fixes }) => fixes.filter(accept).map((fix) => ({ file, fix })));

/** Everything that --apply and --include-review would do. */
export function previewOf(plan: FixPlan): Preview {
  const safe = patchesFor(plan, ({ tier }) => tier === 'safe');
  const all = patchesFor(plan, () => true);
  const isReview = ({ tier }: Fix): boolean => tier !== 'safe';
  const bySafe = new Map(safe.patches.map((patch) => [patch.path, patch]));
  const diffs = all.patches
    .filter(({ path, fixes }) => path === ENV_EXAMPLE || fixes.some(isReview))
    .map(({ path, before, after, fixes, edits }) => {
      const first = bySafe.get(path);
      const own = fixes.length === 0 ? edits : fixes.filter(isReview).flatMap((fix) => fix.edits);
      return renderDiff(path, first?.after ?? before, after, first ? rebase(own, first.edits) : own);
    });
  const problems = [...new Map([...safe.problems, ...all.problems].map((problem) => [`${problem.path}\0${problem.reason}`, problem])).values()];
  return {
    safe: { fixes: withFile(safe.patches, () => true), diffs: safe.patches.map(({ path, before, after, edits }) => renderDiff(path, before, after, edits)) },
    review: { fixes: withFile(all.patches, isReview), diffs },
    problems,
  };
}

export const noteOf = (fix: Fix): string => fix.note ?? FIXERS.find(({ id }) => id === fix.fixer)?.note ?? '';

export function renderFixList(fixes: readonly { file: string; fix: Fix }[]): string {
  const places = fixes.map(({ file, fix }) => `${stripControl(file)}:${fix.line}`);
  const width = Math.min(44, Math.max(0, ...places.map((place) => place.length)));
  return fixes.map(({ fix }, index) => `  ${(places[index] as string).padEnd(width)}  ${stripControl(fix.title)}`).join('\n');
}

/** What to check, once per kind of fix. */
export function renderNotes(fixes: readonly { fix: Fix }[], width = 100): string {
  const notes = [...new Set(fixes.map(({ fix }) => noteOf(fix)))].filter(Boolean);
  return notes.length === 0 ? '' : ['', chalk.bold('Notes'), ...notes.map((note) => `  ${wrapText(note, Math.min(width, 100) - 2, '  ')}`)].join('\n');
}

export const renderProblems = (problems: readonly Problem[]): string =>
  problems.length === 0 ? '' : ['', chalk.bold('Left alone'), ...problems.map(({ path, reason }) => chalk.yellow(`  ${stripControl(path)}: ${stripControl(reason)}.`))].join('\n');

const filesIn = (fixes: readonly { file: string }[]): string => plural(new Set(fixes.map(({ file }) => file)).size, 'file');

export function renderPreview({ safe, review, problems }: Preview, target: string): string {
  const command = `qrypsol fix ${target}`;
  const section = (title: string, how: string, { fixes, diffs }: Preview['safe']): string[] =>
    fixes.length === 0 ? [] : [`${chalk.bold(title)}  ${chalk.dim(`${plural(fixes.length, 'change')} in ${filesIn(fixes)}. ${how}`)}`, renderFixList(fixes), '', diffs.join('\n'), ''];
  const next = [
    ...(safe.fixes.length > 0 ? [`  ${command} --apply                   applies the safe fixes`] : []),
    ...(review.fixes.length > 0 ? [`  ${command} --apply --include-review  applies all of them`] : []),
    `  ${command} --interactive             asks about each one`,
  ];
  return [
    ...section('Safe fixes', 'Applied with --apply.', safe),
    ...section('Fixes to review', 'Applied with --apply --include-review.', review),
    renderNotes([...safe.fixes, ...review.fixes]).trimStart(),
    renderProblems(problems),
    '',
    chalk.bold('Dry run: no file was changed.'),
    ...next,
  ]
    .filter((line, index, all) => line !== '' || all[index - 1] !== '')
    .join('\n');
}

function change(before: Score, after: Score): string {
  const color = after.score > before.score ? chalk.green : after.score < before.score ? chalk.red : chalk.dim;
  return color(`${before.grade} (${before.score}) -> ${after.grade} (${after.score})`);
}

const serious = ({ findings }: ScanResult): number => findings.filter(({ severity }) => severity === 'CRITICAL' || severity === 'HIGH').length;

export function renderScorecard(before: ScanResult, after: ScanResult): string {
  return [
    chalk.bold('Before and after'),
    `  Security hygiene: ${change(before.scores.security, after.scores.security)}`,
    `  Quantum readiness: ${change(before.scores.quantum, after.scores.quantum)}`,
    `  Findings: ${before.findings.length} -> ${after.findings.length}`,
    `  Critical and high: ${serious(before)} -> ${serious(after)}`,
  ].join('\n');
}
