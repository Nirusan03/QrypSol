import path from 'node:path';
import readline from 'node:readline';
import chalk from 'chalk';
import { UserError } from '../engine/errors.js';
import { applyFixes } from '../fixer/apply.js';
import { applyEdits } from '../fixer/edits.js';
import { type FixPlan, planFixes, type Workspace } from '../fixer/plan.js';
import { rollback } from '../fixer/snapshot.js';
import type { Fix } from '../fixer/types.js';
import { noteOf, previewOf, renderDiff, renderFixList, renderNotes, renderPreview, renderProblems, renderScorecard } from '../reporters/fix.js';
import { plural } from '../reporters/html.js';
import { banner, color, symbols, wrapText } from '../ui/terminal.js';
import { startSpinner } from './spinner.js';

export interface FixCommandOptions {
  /** The default. */
  dryRun?: boolean;
  apply?: boolean;
  includeReview?: boolean;
  interactive?: boolean;
  rollback?: boolean;
  force?: boolean;
  /** Asks the user. Null when the input ends. Replaced in tests. */
  ask?: (question: string) => Promise<string | null>;
}

function checkOptions(options: FixCommandOptions): void {
  const { dryRun, apply, interactive, includeReview, force } = options;
  if (options.rollback && (dryRun || apply || interactive || includeReview)) throw new UserError('--rollback works alone. Leave out the other options.');
  if (dryRun && (apply || interactive)) throw new UserError('--dry-run changes nothing, so it does not go together with --apply or --interactive.');
  if (force && !options.rollback) throw new UserError('--force is only for --rollback.');
  if (interactive && !options.ask && !process.stdin.isTTY) throw new UserError('--interactive needs a terminal to ask you questions. Use --apply in scripts.');
}

/** Returns false when a fix could not be applied. */
export async function runFix(target: string, options: FixCommandOptions): Promise<boolean> {
  checkOptions(options);
  console.log(banner());
  if (options.rollback) {
    await undo(path.resolve(target), options.force ?? false);
    return true;
  }
  const spinner = startSpinner('Looking for fixes');
  let workspace: Workspace;
  try {
    let lastUpdate = 0;
    workspace = await planFixes(target, (file) => {
      if (Date.now() - lastUpdate < 80) return;
      lastUpdate = Date.now();
      spinner.text = `Looking for fixes  ${chalk.dim(file.slice(-60))}`;
    });
  } finally {
    spinner.stop();
  }

  const { plan, problems } = workspace;
  if (plan.files.length === 0) {
    console.log(`Nothing to fix automatically. Run qrypsol scan ${target} to see everything that is left.`);
    if (problems.length > 0) console.log(renderProblems(problems));
    return true;
  }
  if (options.interactive) {
    const accepted = await choose(plan, options.ask ?? askTerminal);
    if (accepted === null) {
      console.log('\nStopped. Nothing was changed.');
      return true;
    }
    return applySelection(workspace, target, (fix) => accepted.has(fix));
  }
  if (options.apply) return applySelection(workspace, target, ({ tier }) => tier === 'safe' || (options.includeReview ?? false));
  const preview = previewOf(plan);
  console.log(renderPreview({ ...preview, problems: [...problems, ...preview.problems] }, target));
  return true;
}

async function applySelection(workspace: Workspace, target: string, accept: (fix: Fix) => boolean): Promise<boolean> {
  const { patches, problems, waiting, change } = await applyFixes(workspace, accept);
  if (!change) {
    console.log('No file was changed.');
  } else {
    const fixes = patches.flatMap(({ path: file, fixes: applied }) => applied.map((fix) => ({ file, fix })));
    const added = patches.find((patch) => patch.fixes.length === 0);
    console.log(
      [
        `${color.good(symbols.ok)} ${chalk.bold(`Applied ${plural(fixes.length, 'fix', 'fixes')} in ${plural(patches.length, 'file')}`)}`,
        renderFixList(fixes),
        ...(added ? [`  ${added.path}  Names of the new variables, without values`] : []),
        '',
        renderScorecard(change.before, change.after),
        renderNotes(fixes),
        '',
        `The originals are in ${change.backup}. To go back:`,
        `  qrypsol fix ${path.resolve(target) === workspace.root ? target : workspace.root} --rollback`,
      ].join('\n'),
    );
  }
  if (problems.length > 0) console.log(renderProblems(problems));
  if (waiting > 0) console.log(`\n${waiting} more ${waiting === 1 ? 'fix needs' : 'fixes need'} your review. See ${waiting === 1 ? 'it' : 'them'} with qrypsol fix ${target}, then add --include-review.`);
  return problems.length === 0;
}

const HELP = 'y = apply this fix, n = skip it, a = apply it and all others of its kind (safe, or to review), q = stop asking and apply what you accepted';

/** Asks about every fix, the safe ones first. Null when the input ended before an answer. */
async function choose(plan: FixPlan, ask: NonNullable<FixCommandOptions['ask']>): Promise<ReadonlySet<Fix> | null> {
  const all = plan.files.flatMap((file) => file.fixes.map((fix) => ({ file, fix })));
  const queue = [...all.filter(({ fix }) => fix.tier === 'safe'), ...all.filter(({ fix }) => fix.tier !== 'safe')];
  const accepted = new Set<Fix>();
  let acceptTier: Fix['tier'] | undefined;
  for (const [index, { file, fix }] of queue.entries()) {
    if (fix.tier === acceptTier) {
      accepted.add(fix);
      continue;
    }
    const label = fix.tier === 'safe' ? color.good('safe') : color.medium('review');
    console.log(`\n${chalk.bold(`[${index + 1}/${queue.length}]`)} ${renderFixList([{ file: file.path, fix }]).trim()}  ${label}`);
    console.log(renderDiff(file.path, file.content, applyEdits(file.content, fix.edits), fix.edits));
    console.log(chalk.dim(wrapText(noteOf(fix), 100)));
    for (let answer: string | undefined; answer === undefined; ) {
      const reply = await ask('Apply this fix? [y/n/a/q] ');
      if (reply === null) return null;
      answer = reply.trim().toLowerCase();
      if (answer === 'y' || answer === 'yes') accepted.add(fix);
      else if (answer === 'a') {
        accepted.add(fix);
        acceptTier = fix.tier;
      } else if (answer === 'q') return accepted;
      else if (answer !== 'n' && answer !== 'no') {
        console.log(HELP);
        answer = undefined;
      }
    }
  }
  console.log('');
  return accepted;
}

function askTerminal(question: string): Promise<string | null> {
  return new Promise((resolve) => {
    const terminal = readline.createInterface({ input: process.stdin, output: process.stdout });
    let answer: string | null = null;
    // Ctrl+C and the end of the input close it without an answer.
    terminal.once('close', () => resolve(answer));
    terminal.question(question, (reply) => {
      answer = reply;
      terminal.close();
    });
  });
}

async function undo(root: string, force: boolean): Promise<void> {
  const { stamp, restored, removed } = await rollback(root, { force });
  console.log(`${color.good(symbols.ok)} ${chalk.bold(`Restored ${plural(restored.length, 'file')} from the backup of ${stamp.slice(0, 10)} ${stamp.slice(11, 19).replace(/-/g, ':')} UTC`)}`);
  for (const file of restored) console.log(`  ${file}`);
  for (const file of removed) console.log(`  ${file} (removed, because the fix had created it)`);
}
