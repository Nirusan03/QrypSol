import { constants, promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { git, GuardError, repositoryRoot } from './git.js';

const BEGIN = '# >>> qrypsol guard >>>';
const END = '# <<< qrypsol guard <<<';
const BLOCK = new RegExp(`${BEGIN}\\n[^]*?${END}\\n?`);
const SHELL = /^#!\s*(?:\S*\/)?(?:env\s+)?(?:ba|da|z|k)?sh\b/;
const BY_HAND = 'Add this line to it yourself:\n\n  npx qrypsol guard run || exit 1\n';

export interface HookCommand {
  node: string;
  cli: string;
}

const thisCommand = (): HookCommand => ({ node: process.execPath, cli: fileURLToPath(new URL('../cli.js', import.meta.url)) });

/** Quotes a path for sh. Git for Windows runs hooks with sh, which wants forward slashes. */
const quote = (text: string): string => `'${text.replaceAll('\\', '/').replaceAll("'", "'\\''")}'`;

/** Plain POSIX sh. It starts nothing but Git when no file is staged. */
export function hookBlock({ node, cli }: HookCommand): string {
  return `${BEGIN}
# Checks staged files for critical secrets and new quantum-vulnerable cryptography.
# To skip it once: git commit --no-verify. To remove it: qrypsol guard uninstall.
qrypsol_guard() {
  [ -n "$(git diff --cached --name-only --diff-filter=ACMR)" ] || return 0
  qrypsol_node=${quote(node)}
  qrypsol_cli=${quote(cli)}
  if [ -x ./node_modules/.bin/qrypsol ]; then
    ./node_modules/.bin/qrypsol guard run
  elif [ -f "$qrypsol_cli" ] && { [ -x "$qrypsol_node" ] || qrypsol_node=$(command -v node); }; then
    "$qrypsol_node" "$qrypsol_cli" guard run
  elif command -v qrypsol >/dev/null 2>&1; then
    qrypsol guard run
  else
    echo "QrypSol was not found, so the staged files were not checked and the commit was stopped." >&2
    echo "Install it with: npm install --save-dev qrypsol. To commit without the check: git commit --no-verify" >&2
    return 1
  fi
}
qrypsol_guard </dev/null || exit 1
${END}
`;
}

async function hookFile(cwd: string): Promise<{ root: string; file: string }> {
  const root = repositoryRoot(cwd);
  const absolute = (...args: string[]): string => path.resolve(root, git(root, ['rev-parse', ...args]).toString().replace(/\r?\n$/, ''));
  const hooks = absolute('--git-path', 'hooks');
  if (/[\\/]\.husky(?:[\\/]|$)/.test(hooks)) throw new GuardError(`This repository uses Husky, which manages the hooks itself. Add this line to .husky/pre-commit:\n\n  npx qrypsol guard run\n`);
  const isInside = [root, absolute('--git-common-dir')].some((folder) => !path.relative(folder, hooks).startsWith('..') && !path.isAbsolute(path.relative(folder, hooks)));
  if (!isInside) throw new GuardError(`core.hooksPath points to ${hooks}, which is outside of this repository and may be shared with others. Nothing was changed. If you want the check there, open its pre-commit hook. ${BY_HAND}`);
  return { root, file: path.join(hooks, 'pre-commit') };
}

/** The current hook, or null when there is none. Refuses files that cannot be changed safely. */
async function readHook(file: string): Promise<string | null> {
  const stat = await fs.lstat(file).catch(() => null);
  if (!stat) return null;
  if (stat.isSymbolicLink()) throw new GuardError(`${file} is a link to another file, which may belong to your project or a tool. Nothing was changed. ${BY_HAND}`);
  const text = await fs.readFile(file, 'utf8');
  if (!text.includes(BEGIN)) {
    const first = text.split('\n', 1)[0] ?? '';
    if (first.startsWith('#!') && !SHELL.test(first)) throw new GuardError(`${file} is not a shell script (${first}). Nothing was changed. Call the check from it with: npx qrypsol guard run`);
    const runs = await fs.access(file, constants.X_OK).then(
      () => true,
      () => false,
    );
    if (!runs) throw new GuardError(`${file} exists but is not executable, so Git skips it. Installing the guard would turn it on. Delete it or run chmod +x on it, then try again.`);
  }
  return text;
}

export async function installHook(cwd: string, command: HookCommand = thisCommand()): Promise<{ file: string; status: 'installed' | 'updated' | 'added' }> {
  const { root, file } = await hookFile(cwd);
  const current = await readHook(file);
  const block = hookBlock(command);
  let text = `#!/bin/sh\n${block}`;
  let status: 'installed' | 'updated' | 'added' = 'installed';
  if (current?.includes(BEGIN)) {
    if (!BLOCK.test(current)) throw new GuardError(`The QrypSol section in ${file} has no end marker. Remove it by hand, then try again.`);
    text = current.replace(BLOCK, () => block);
    status = 'updated';
  } else if (current !== null && current.trim() !== '') {
    // The guard goes first, because the existing hook can end with `exit 0` or `exec`.
    const shebang = /^#![^\n]*\n?/.exec(current)?.[0] ?? '#!/bin/sh\n';
    text = `${shebang.trimEnd()}\n${block}${current.startsWith('#!') ? current.slice(shebang.length) : current}`;
    status = 'added';
  }
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, text);
  await fs.chmod(file, 0o755);
  return { file: path.relative(root, file).startsWith('..') ? file : path.relative(root, file), status };
}

export async function uninstallHook(cwd: string): Promise<{ file: string; status: 'removed' | 'absent' }> {
  const { file } = await hookFile(cwd);
  const current = await fs.readFile(file, 'utf8').catch(() => '');
  if (!BLOCK.test(current)) return { file, status: 'absent' };
  const rest = current.replace(BLOCK, '');
  if (/^(?:#![^\n]*)?\s*$/.test(rest)) await fs.unlink(file);
  else await fs.writeFile(file, rest);
  return { file, status: 'removed' };
}
