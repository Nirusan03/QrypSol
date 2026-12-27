import { promises as fs } from 'node:fs';
import path from 'node:path';
import { UserError } from '../engine/errors.js';
import { scanFile } from '../engine/file.js';
import { fileKind } from '../engine/filetype.js';
import { auditDockerfile } from '../engine/iac/docker.js';
import { FIX_ONLY_RULES } from '../engine/rules/catalog.js';
import { scanSecrets } from '../engine/rules/secrets.js';
import { suppressionsByLine } from '../engine/suppress.js';
import { LineIndex, stripControl } from '../engine/text.js';
import type { SourceFile } from '../engine/types.js';
import { CONFIG_FILE, IGNORE_FILE } from '../engine/config.js';
import { loadTarget, MAX_FILE_BYTES } from '../engine/walker.js';
import { applyEdits, Claims } from './edits.js';
import { envExampleAddition, EnvNames } from './env.js';
import { FIXERS } from './registry.js';
import type { Edit, Fix, Fixer, Target } from './types.js';
import { verifyPatch } from './verify.js';

export const ENV_EXAMPLE = '.env.example';

export interface FilePlan {
  path: string;
  content: string;
  /** In file order. Any selection of them can be applied together. */
  fixes: Fix[];
}

export interface FixPlan {
  files: FilePlan[];
  /** Content of .env.example. Null when there is none yet, and undefined when it must not be touched. */
  envExample: string | null | undefined;
}

export interface Patch {
  path: string;
  /** Null for a new file. */
  before: string | null;
  after: string;
  edits: Edit[];
  fixes: Fix[];
}

export interface Problem {
  path: string;
  reason: string;
}

const targetKey = ({ ruleId, line }: Target): string => `${ruleId}@${line}`;

function planFile(file: SourceFile, disabledRules: ReadonlySet<string>, fixers: readonly Fixer[], names: EnvNames): Fix[] {
  const kind = fileKind(file.path, file.content);
  const { findings } = scanFile(file, disabledRules, { dependencies: false });
  // Settings and qrypsol-ignore comments have already removed findings from this list.
  const reported = new Set(findings.map(targetKey));
  if (kind === 'docker' && !disabledRules.has('iac/container-root')) for (const { ruleId, line } of auditDockerfile(file).findings) reported.add(targetKey({ ruleId, line }));
  const rules = new Set([...reported].map((entry) => entry.slice(0, entry.lastIndexOf('@'))));
  const candidates = fixers.filter(({ ruleIds }) => ruleIds.some((id) => rules.has(id) || (kind === 'nginx' && (FIX_ONLY_RULES as readonly string[]).includes(id) && !disabledRules.has(id))));
  if (candidates.length === 0) return [];

  const context = { file, kind, secrets: scanSecrets(file, kind).matches, envName: (suggestion: string, secret: string) => names.nameFor(suggestion, secret) };
  const ignored = suppressionsByLine(file.content);
  const lines = new LineIndex(file.content);
  const touchesIgnoredLine = ({ edits, line, targets }: Fix): boolean =>
    ignored.size > 0 &&
    ([line, ...targets.map((target) => target.line)].some((at) => ignored.has(at)) ||
      edits.some(({ start, end }) => {
        for (let at = lines.lineAt(start); at <= lines.lineAt(Math.max(start, end - 1)); at++) if (start !== end && ignored.has(at)) return true;
        return false;
      }));
  const claims = new Claims(file.content.length);
  return candidates
    .flatMap((fixer) => fixer.find(context))
    .filter((fix) => fix.targets.every((target) => reported.has(targetKey(target))) && !touchesIgnoredLine(fix))
    // Safe fixes come first, so that a fix that waits for a review cannot block one.
    .sort((a, b) => Number(a.tier !== 'safe') - Number(b.tier !== 'safe'))
    .filter(({ edits }) => claims.claim(edits))
    .sort((a, b) => a.line - b.line);
}

/** Works out every fix for files in memory. Nothing is read or written here. */
export function planFiles(files: readonly SourceFile[], disabledRules: ReadonlySet<string>, fixers: readonly Fixer[] = FIXERS): FixPlan {
  const names = new EnvNames();
  const plans = files.filter((file) => file.path !== ENV_EXAMPLE).map((file) => ({ ...file, fixes: planFile(file, disabledRules, fixers, names) }));
  return { files: plans.filter(({ fixes }) => fixes.length > 0), envExample: files.find((file) => file.path === ENV_EXAMPLE)?.content ?? null };
}

/** Applies the accepted fixes in memory and checks each result. A file that fails the check is left out completely. */
export function patchesFor({ files, envExample }: FixPlan, accept: (fix: Fix, file: string) => boolean): { patches: Patch[]; problems: Problem[] } {
  const patches: Patch[] = [];
  const problems: Problem[] = [];
  for (const { path: file, content, fixes: all } of files) {
    const fixes = all.filter((fix) => accept(fix, file));
    if (fixes.length === 0) continue;
    // Two fixes can share one finding, when both are on one line. It only disappears with both of them.
    const open = new Set(all.filter((fix) => !fixes.includes(fix)).flatMap(({ targets }) => targets.map(targetKey)));
    const edits = fixes.flatMap((fix) => fix.edits);
    const after = applyEdits(content, edits);
    const reason = verifyPatch(file, content, after, fixes.flatMap(({ targets }) => targets.filter((target) => !open.has(targetKey(target)))));
    if (reason) problems.push({ path: file, reason });
    else patches.push({ path: file, before: content, after, edits, fixes });
  }
  const names = patches.flatMap(({ fixes }) => fixes.flatMap(({ env }) => (env ? [env] : [])));
  const addition = envExample === undefined ? null : envExampleAddition(envExample, names);
  if (addition) {
    const end = envExample?.length ?? 0;
    patches.push({ path: ENV_EXAMPLE, before: envExample ?? null, after: (envExample ?? '') + addition, edits: [{ start: end, end, text: addition }], fixes: [] });
  }
  return { patches, problems };
}

export interface Workspace {
  root: string;
  plan: FixPlan;
  problems: Problem[];
}

/** The folder whose settings apply to a single file: the closest one with settings or a Git repository. */
async function projectRoot(file: string): Promise<string> {
  const first = path.dirname(file);
  for (let dir = first; ; dir = path.dirname(dir)) {
    for (const name of [CONFIG_FILE, IGNORE_FILE, '.git']) if (await fs.stat(path.join(dir, name)).then(() => true, () => false)) return dir;
    if (dir === path.dirname(dir)) return first;
  }
}

/** Reads a project, or one file of it, and works out every fix. */
export async function planFixes(target: string, onFile?: (path: string) => void): Promise<Workspace> {
  const absolute = path.resolve(target);
  const stat = await fs.stat(absolute).catch(() => null);
  if (!stat) throw new UserError(`Nothing found at ${target}. Check the path and try again.`);
  if (stat.isFile() && /\.zip$/i.test(absolute)) throw new UserError('qrypsol fix changes files on disk, so it cannot work on a .zip file. Unpack the archive first.');
  const root = stat.isFile() ? await projectRoot(absolute) : absolute;
  const only = stat.isFile() ? path.relative(root, absolute).split(path.sep).join('/') : undefined;
  const { files, config } = await loadTarget(root, { accept: (file) => only === undefined || file === only || file === ENV_EXAMPLE });

  const readable: SourceFile[] = [];
  for await (const file of files) {
    onFile?.(file.path);
    if (file.content.length <= MAX_FILE_BYTES && stripControl(file.path) === file.path) readable.push(file);
  }
  const plan = planFiles(readable, config.disabledRules);
  const problems: Problem[] = [];
  plan.files = (await Promise.all(plan.files.map(async (file) => ((await isUtf8(path.join(root, file.path))) ? file : (problems.push({ path: file.path, reason: 'it is not UTF-8 text, and writing it would damage it' }), null))))).filter((file) => file !== null);
  // It exists, but the settings of the project exclude it.
  if (plan.envExample === null && (await fs.lstat(path.join(root, ENV_EXAMPLE)).catch(() => null))) plan.envExample = undefined;
  return { root, plan, problems };
}

/** Whether the text can be written back without changing a byte that no fix touches. */
async function isUtf8(file: string): Promise<boolean> {
  const data = await fs.readFile(file);
  return Buffer.from(data.toString('utf8'), 'utf8').equals(data);
}
