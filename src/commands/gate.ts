import chalk from 'chalk';
import { InvalidArgumentError } from 'commander';
import { parseSeverity } from '../engine/config.js';
import { type Finding, SEVERITIES, type Severity } from '../engine/types.js';

export function parseThreshold(value: string): Severity {
  const severity = parseSeverity(value);
  if (!severity) throw new InvalidArgumentError('Use critical, high, medium or low.');
  return severity;
}

/** Counts the findings that are as severe as the threshold, or worse. */
export const countAtOrAbove = (findings: readonly Pick<Finding, 'severity'>[], threshold: Severity): number =>
  findings.filter(({ severity }) => SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(threshold)).length;

/** Prints the result of the gate. Returns whether the command has to fail. */
export function applyGate(findings: readonly Pick<Finding, 'severity'>[], threshold: Severity | undefined): boolean {
  if (!threshold) return false;
  const count = countAtOrAbove(findings, threshold);
  const level = threshold === 'CRITICAL' ? 'critical' : `${threshold.toLowerCase()} or worse`;
  if (count === 0) {
    console.log(`\n${chalk.green('Gate passed')}: no finding is ${level}.`);
    return false;
  }
  console.log(`\n${chalk.red.bold('Gate failed')}: ${count} ${count === 1 ? 'finding is' : 'findings are'} ${level}. Exiting with code 1.`);
  return true;
}
