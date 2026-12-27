import { spawnSync } from 'node:child_process';
import { UserError } from '../engine/errors.js';

export class GuardError extends UserError {}

/** Runs Git without a shell. Git sets variables such as GIT_INDEX_FILE for hooks, and they are passed on. */
export function git(cwd: string, args: readonly string[], input?: string): Buffer {
  const { error, status, stdout, stderr } = spawnSync('git', args, { cwd, input: input ?? '', maxBuffer: Infinity, windowsHide: true });
  if (error) throw new GuardError((error as NodeJS.ErrnoException).code === 'ENOENT' ? 'Git was not found. Install it, or check your PATH.' : `Could not run git: ${error.message}`);
  if (status !== 0) throw new GuardError(`git ${args[0]} failed: ${stderr.toString().trim()}`);
  return stdout;
}

export function repositoryRoot(cwd: string): string {
  try {
    return git(cwd, ['rev-parse', '--show-toplevel']).toString().replace(/\r?\n$/, '');
  } catch (error) {
    if (error instanceof GuardError && /not a git repository|must be run in a work tree/i.test(error.message)) throw new GuardError(`${cwd} is not inside a Git repository. Run this in your project, or run git init first.`);
    throw error;
  }
}

/** Sizes of blobs. Objects that are missing, for example in a partial clone, are left out. */
export function blobSizes(cwd: string, ids: readonly string[]): Map<string, number> {
  const sizes = new Map<string, number>();
  if (ids.length === 0) return sizes;
  for (const line of git(cwd, ['cat-file', '--batch-check'], `${ids.join('\n')}\n`).toString().split('\n')) {
    const [id, type, size] = line.split(' ');
    if (id && type === 'blob') sizes.set(id, Number(size));
  }
  return sizes;
}

/** Reads many blobs with one process. Every ID has to exist. */
export function readBlobs(cwd: string, ids: readonly string[]): Map<string, Buffer> {
  const blobs = new Map<string, Buffer>();
  if (ids.length === 0) return blobs;
  const output = git(cwd, ['cat-file', '--batch'], `${ids.join('\n')}\n`);
  for (let at = 0; at < output.length; ) {
    const lineEnd = output.indexOf(10, at);
    const [id = '', , size] = output.subarray(at, lineEnd).toString().split(' ');
    const end = lineEnd + 1 + Number(size);
    blobs.set(id, output.subarray(lineEnd + 1, end));
    at = end + 1;
  }
  return blobs;
}
