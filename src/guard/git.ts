import { spawnSync } from 'node:child_process';
import { UserError } from '../engine/errors.js';

export class GuardError extends UserError {}

/**
 * For commands that read old files. A partial clone would otherwise fetch them from its server, and nothing in a
 * repository may ask for a password or start a program.
 */
export const OFFLINE: NodeJS.ProcessEnv = { GIT_NO_LAZY_FETCH: '1', GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', LC_ALL: 'C' };

/** Runs Git without a shell. Git sets variables such as GIT_INDEX_FILE for hooks, and they are passed on. */
export function git(cwd: string, args: readonly string[], input?: string, env: NodeJS.ProcessEnv = {}): Buffer {
  const { error, status, stdout, stderr } = spawnSync('git', args, { cwd, input: input ?? '', env: { ...process.env, ...env }, maxBuffer: Infinity, windowsHide: true });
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
export function blobSizes(cwd: string, ids: readonly string[], env?: NodeJS.ProcessEnv): Map<string, number> {
  const sizes = new Map<string, number>();
  if (ids.length === 0) return sizes;
  for (const line of git(cwd, ['cat-file', '--batch-check'], `${ids.join('\n')}\n`, env).toString().split('\n')) {
    const [id, type, size] = line.split(' ');
    if (id && type === 'blob') sizes.set(id, Number(size));
  }
  return sizes;
}

/** Reads many blobs with one process. Every ID has to exist. */
export function readBlobs(cwd: string, ids: readonly string[], env?: NodeJS.ProcessEnv): Map<string, Buffer> {
  const blobs = new Map<string, Buffer>();
  if (ids.length === 0) return blobs;
  const output = git(cwd, ['cat-file', '--batch'], `${ids.join('\n')}\n`, env);
  for (let at = 0; at < output.length; ) {
    const lineEnd = output.indexOf(10, at);
    const [id = '', , size] = output.subarray(at, lineEnd).toString().split(' ');
    const end = lineEnd + 1 + Number(size);
    blobs.set(id, output.subarray(lineEnd + 1, end));
    at = end + 1;
  }
  return blobs;
}

/** Output of a command that is allowed to fail. */
export function tryGit(cwd: string, args: readonly string[], env?: NodeJS.ProcessEnv): string | undefined {
  try {
    return git(cwd, args, undefined, env).toString().trim();
  } catch (error) {
    if (error instanceof GuardError) return undefined;
    throw error;
  }
}

export interface TreeFile {
  path: string;
  id: string;
}

/** The regular files of a commit. Links and submodules are left out. */
export function treeFiles(root: string, commit: string, within = ''): TreeFile[] {
  const fields = git(root, ['ls-tree', '-r', '-z', '--full-tree', commit, ...(within ? ['--', `${within}/`] : [])], undefined, OFFLINE).toString().split('\0');
  return fields.flatMap((entry) => {
    const tab = entry.indexOf('\t');
    const [mode = '', type, id] = entry.slice(0, tab).split(' ');
    return type === 'blob' && mode.startsWith('100') && id ? [{ path: entry.slice(tab + 1), id }] : [];
  });
}
