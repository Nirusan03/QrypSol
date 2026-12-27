import path from 'node:path';
import chalk from 'chalk';
import { checkStaged } from '../guard/check.js';
import { installHook, uninstallHook } from '../guard/hook.js';
import { renderGuard } from '../reporters/guard.js';
import { color, symbols } from '../ui/terminal.js';

export async function runGuardInstall(cwd = process.cwd()): Promise<void> {
  const { file, status } = await installHook(cwd);
  const done = { installed: 'Installed the pre-commit hook', updated: 'Updated the QrypSol section', added: 'Added the check to your existing hook' }[status];
  console.log(`${color.good(symbols.ok)} ${done} in ${file}.`);
  console.log('Each commit is now checked for critical secrets and new quantum-vulnerable cryptography. Only staged files are read.');
  console.log(`To skip the check once: ${chalk.bold('git commit --no-verify')}`);
}

export async function runGuardUninstall(cwd = process.cwd()): Promise<void> {
  const { file, status } = await uninstallHook(cwd);
  const shown = path.relative(cwd, file) || file;
  console.log(status === 'removed' ? `${color.good(symbols.ok)} Removed the QrypSol check from ${shown}.` : `There is no QrypSol check in ${shown}. Nothing was changed.`);
}

/** Called by the hook. Returns whether the commit has to stop. */
export async function runGuardCheck(cwd = process.cwd()): Promise<boolean> {
  let blocked = true;
  try {
    const result = await checkStaged(cwd);
    blocked = result.blocking.length > 0;
    console.error(renderGuard(result));
  } catch (error) {
    // An unchecked commit must not look like a checked one.
    console.error(color.critical(`QrypSol could not check the staged files, so the commit was stopped. ${(error as Error).message}`));
    console.error(`To commit without the check: ${chalk.bold('git commit --no-verify')}`);
  }
  return blocked;
}
