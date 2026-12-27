import { extractScripts, syntaxErrors } from '../engine/ast.js';
import { scanFile } from '../engine/file.js';
import { fileKind } from '../engine/filetype.js';
import { auditDockerfile } from '../engine/iac/docker.js';
import { readBlocks } from './nginx.js';
import type { Target } from './types.js';

function countRules(path: string, content: string): Map<string, number> {
  const file = { path, content };
  const found = [...scanFile(file, undefined, { dependencies: false }).findings, ...(fileKind(path, content) === 'docker' ? auditDockerfile(file).findings : [])];
  const counts = new Map<string, number>();
  for (const { ruleId } of found) counts.set(ruleId, (counts.get(ruleId) ?? 0) + 1);
  return counts;
}

function syntaxProblem(path: string, before: string, after: string): string | null {
  const kind = fileKind(path, before);
  if (kind === 'js' || kind === 'markup') {
    const check = (content: string): ReturnType<typeof syntaxErrors> => (kind === 'markup' ? syntaxErrors(extractScripts(content), `${path}.tsx`) : syntaxErrors(content, path));
    const { parsed, errors } = check(after);
    const known = new Set(check(before).errors.map(withoutPlace));
    const fresh = errors.filter((error) => !known.has(withoutPlace(error)));
    if (!parsed || fresh.length > 0) return `the patched file would not parse: ${fresh[0] ?? errors[0] ?? 'unknown error'}`;
  }
  if (kind === 'nginx' && !readBlocks(after) && readBlocks(before)) return 'the braces of the patched file would not match';
  return null;
}
const withoutPlace = (error: string): string => error.replace(/\s*\(\d+:\d+\)$/, '');

/**
 * Checks a patched file in memory, before anything is written. Returns why it must not be used, or null.
 * `targets` are the findings that have to be gone.
 */
export function verifyPatch(path: string, before: string, after: string, targets: readonly Target[]): string | null {
  const problem = syntaxProblem(path, before, after);
  if (problem) return problem;
  const old = countRules(path, before);
  const now = countRules(path, after);
  for (const [ruleId, count] of now) if (count > (old.get(ruleId) ?? 0)) return `the patch would cause a new finding (${ruleId})`;
  const expected = new Map<string, Set<number>>();
  for (const { ruleId, line } of targets) expected.set(ruleId, (expected.get(ruleId) ?? new Set()).add(line));
  for (const [ruleId, lines] of expected) if ((now.get(ruleId) ?? 0) > (old.get(ruleId) ?? 0) - lines.size) return `${ruleId} would still be reported after the patch`;
  return null;
}
