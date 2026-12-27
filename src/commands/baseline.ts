import { promises as fs } from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import ora from 'ora';
import { type Baseline, BASELINE_FILE, createBaseline, parseBaseline } from '../engine/baseline.js';
import { UserError } from '../engine/errors.js';
import { scan } from '../engine/index.js';
import { SEVERITIES } from '../engine/types.js';

async function readIfExists(file: string): Promise<string | null> {
  try {
    return await fs.readFile(file, 'utf8');
  } catch (error) {
    const { code, message } = error as NodeJS.ErrnoException;
    if (code === 'ENOENT') return null;
    throw new UserError(`Cannot read ${file}: ${code ?? message}`);
  }
}

/** A missing baseline is an error. Without it, a gate would fail for reasons that nobody can see. */
export async function loadBaseline(file: string): Promise<Baseline> {
  const text = await readIfExists(file);
  if (text === null) throw new UserError(`There is no baseline at ${file}. Create it with: qrypsol baseline create`);
  return parseBaseline(text, file);
}

export async function runBaselineCreate(target: string, { output = BASELINE_FILE }: { output?: string }): Promise<void> {
  const old = await readIfExists(output);
  // Only an earlier baseline may be replaced.
  if (old !== null) parseBaseline(old, output);

  const spinner = ora({ text: 'Scanning', discardStdin: false, isSilent: !process.stderr.isTTY }).start();
  const result = await scan(target).finally(() => spinner.stop());
  await fs.mkdir(path.dirname(path.resolve(output)), { recursive: true });
  await fs.writeFile(output, createBaseline(result));

  const { findings } = result;
  const counts = SEVERITIES.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length] as const).filter(([, count]) => count > 0);
  const summary = counts.map(([severity, count]) => `${count} ${severity.toLowerCase()}`).join(', ');
  console.log(`${chalk.green('✓')} ${old === null ? 'Recorded' : 'Updated the baseline with'} ${findings.length} ${findings.length === 1 ? 'finding' : 'findings'}${summary ? ` (${summary})` : ''} in ${output}.`);
  console.log('Commit this file. It holds hashes, rule IDs and paths, but no code. To check for new findings only, run:');
  console.log(`  ${chalk.bold(`qrypsol scan ${target} --baseline ${output} --fail-on high`)}`);

  const secrets = findings.filter(({ ruleId, severity }) => ruleId.startsWith('secret/') && severity === 'CRITICAL').length;
  if (secrets > 0) {
    console.log(chalk.yellow(`! ${secrets} critical ${secrets === 1 ? 'secret is' : 'secrets are'} in this baseline. It only hides the ${secrets === 1 ? 'finding' : 'findings'}. Replace ${secrets === 1 ? 'the key' : 'the keys'}, because anyone with the code can use ${secrets === 1 ? 'it' : 'them'}.`));
  }
}
