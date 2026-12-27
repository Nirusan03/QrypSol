import { InvalidArgumentError } from 'commander';
import { FRAMEWORK_IDS, type FrameworkId } from '../compliance/frameworks.js';

/** Accepts one framework, several with commas, or `all`. */
export function parseFrameworks(value: string): FrameworkId[] {
  const names = value.toLowerCase().split(',').map((name) => name.trim());
  if (names.includes('all')) return [...FRAMEWORK_IDS];
  if (!names.every((name): name is FrameworkId => (FRAMEWORK_IDS as readonly string[]).includes(name))) throw new InvalidArgumentError(`Use ${FRAMEWORK_IDS.join(', ')} or all.`);
  return names;
}
