import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { UserError } from '../engine/errors.js';
import { stripControl } from '../engine/text.js';

export class GuardError extends UserError {}

const NOT_FOUND = 'Git was not found. Install it, or check your PATH.';

/** Windows looks for a program in the current folder first, so a project could bring its own git.exe. */
export function findGit(platform: NodeJS.Platform = process.platform, searchPath = process.env['PATH'] ?? '', exists: (file: string) => boolean = existsSync): string {
  if (platform !== 'win32') return 'git';
  const folders = searchPath.split(';').map((folder) => folder.replace(/^"|"$/g, ''));
  const found = folders.filter((folder) => path.win32.isAbsolute(folder)).map((folder) => path.win32.join(folder, 'git.exe')).find(exists);
  if (!found) throw new GuardError(NOT_FOUND);
  return found;
}

/**
 * How Git is started. A repository can come from anyone, so its settings must not start a program, ask for a password
 * or use the network. A partial clone would fetch missing files from a server, and that can be a program too.
 */
export function gitProcess(args: readonly string[]): { file: string; args: string[]; env: NodeJS.ProcessEnv } {
  return {
    file: findGit(),
    args: ['-c', 'core.fsmonitor=false', ...args],
    // Older versions do not know GIT_NO_LAZY_FETCH. No way to a server is called "none", so they cannot reach one.
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: 'none', GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0', LC_ALL: 'C' },
  };
}

export const PARTIAL_CLONE = 'This is a partial clone: some files of old commits are still on the server, and QrypSol downloads nothing. To get them, run: git fetch --refetch --no-filter';

/** What to say when Git has failed. */
export function gitError(command: string, error: NodeJS.ErrnoException | undefined, output: string): GuardError {
  if (error) return new GuardError(error.code === 'ENOENT' ? NOT_FOUND : `Could not run git: ${error.message}`);
  return new GuardError(/promisor remote|lazy fetching disabled/.test(output) ? PARTIAL_CLONE : `git ${command} failed: ${output.trim()}`);
}

/** Runs Git without a shell. Git sets variables such as GIT_INDEX_FILE for hooks, and they are passed on. */
export function git(cwd: string, args: readonly string[], input = ''): Buffer {
  const { file, args: all, env } = gitProcess(args);
  const { error, status, stdout, stderr } = spawnSync(file, all, { cwd, input, env, maxBuffer: Infinity, windowsHide: true });
  if (error || status !== 0) throw gitError(args.find((arg, at) => !arg.startsWith('-') && args[at - 1] !== '-c') ?? '', error, error ? '' : stderr.toString());
  return stdout;
}

/**
 * Settings for commands that compare the files on the disk. A repository can name programs that change a file before
 * Git compares it (filters), and programs that run after Git has looked at the files (hooks).
 */
export function withoutPrograms(cwd: string): string[] {
  const keys = tryGit(cwd, ['config', '-z', '--name-only', '--get-regexp', '^filter\\..*\\.'])?.split('\0') ?? [];
  const filters = new Set(keys.filter(Boolean).map((key) => key.slice('filter.'.length, key.lastIndexOf('.'))));
  return [
    ...['-c', 'core.hooksPath=/dev/null'],
    ...[...filters].flatMap((name) => {
      if (name.includes('=')) throw new GuardError(`The settings of this repository have a filter called "${stripControl(name)}". It starts a program, and its name keeps QrypSol from turning it off. Remove it from .git/config first.`);
      return ['-c', `filter.${name}.clean=`, '-c', `filter.${name}.process=`, '-c', `filter.${name}.required=false`];
    }),
  ];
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

/** Output of a command that is allowed to fail. */
export function tryGit(cwd: string, args: readonly string[]): string | undefined {
  try {
    return git(cwd, args).toString().trim();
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
  const fields = git(root, ['ls-tree', '-r', '-z', '--full-tree', commit, ...(within ? ['--', `${within}/`] : [])]).toString().split('\0');
  return fields.flatMap((entry) => {
    const tab = entry.indexOf('\t');
    const [mode = '', type, id] = entry.slice(0, tab).split(' ');
    return type === 'blob' && mode.startsWith('100') && id ? [{ path: entry.slice(tab + 1), id }] : [];
  });
}
