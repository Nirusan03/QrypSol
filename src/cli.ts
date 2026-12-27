#!/usr/bin/env node
import chalk from 'chalk';
import { Command, Option } from 'commander';
import { AGENTS } from './agents.js';
import type { ScanCommandOptions } from './commands/scan.js';
import { UserError } from './engine/errors.js';
import { VERSION } from './version.js';

// Commands are imported when they run. Startup stays short that way.

const program = new Command()
  .name('qrypsol')
  .description('Checks a codebase for leaked secrets, unsafe patterns and quantum-vulnerable cryptography. Runs on your machine.')
  .version(VERSION)
  .showHelpAfterError('Run qrypsol --help to see every option.');

program
  .command('scan')
  .description('scan a project folder or a .zip archive and write the reports')
  .argument('<target>', 'project folder or .zip file')
  .addOption(new Option('-a, --agent <name>', 'AI coding agent the fix plan is written for').choices([...AGENTS]).default('claude'))
  .option('-o, --output <dir>', 'folder to write the reports to', '.')
  .option('--open', 'open the dashboard in your browser when the scan finishes')
  .option('--ai-fix', 'add suggested patches to the top findings, using your own ANTHROPIC_API_KEY or OPENAI_API_KEY. Sends redacted snippets to that provider')
  .action(async (target: string, options: ScanCommandOptions) => {
    const { runScan } = await import('./commands/scan.js');
    await runScan(target, options);
  });

try {
  await program.parseAsync();
} catch (error) {
  const expected = error instanceof UserError;
  const { message, stack, code } = error as NodeJS.ErrnoException;
  console.error(chalk.red(expected || code ? message : (stack ?? message)));
  process.exitCode = 1;
}
