import { promises as fs } from 'node:fs';
import path from 'node:path';
import { UserError } from '../engine/errors.js';
import { sha256 } from '../engine/hash.js';
import { decode, isIgnoredFolder } from '../engine/walker.js';
import type { Patch } from './plan.js';

export const BACKUP_DIR = '.qrypsol-backup';
const MANIFEST = 'manifest.json';
const STAMP = /^\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z(?:-\d+)?$/;
const BOM = Buffer.from([0xef, 0xbb, 0xbf]);

interface Entry {
  /** Path from the project, with `/`. */
  path: string;
  /** SHA-256 of the original bytes. Null when the fix created the file. */
  before: string | null;
  /** SHA-256 of the bytes that the fix wrote. */
  after: string;
  mode: number;
}

const digest = (data: Buffer): string => sha256(data.toString('latin1'));
const reasonOf = (error: unknown): string => (error as NodeJS.ErrnoException).code ?? (error as Error).message;

const readOrNull = (file: string): Promise<Buffer | null> =>
  fs.readFile(file).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });

/** The folder for backups. A link could send the originals, with their secrets, somewhere else. */
async function backupFolder(root: string): Promise<string> {
  const folder = path.join(root, BACKUP_DIR);
  const stat = await fs.lstat(folder).catch(() => null);
  if (stat && !stat.isDirectory()) throw new UserError(`${folder} is a link or a file. Remove it, and run the command again.`);
  return folder;
}

/** Names of all backups, the oldest first. */
async function snapshots(root: string): Promise<string[]> {
  const entries = await fs.readdir(await backupFolder(root), { withFileTypes: true }).catch(() => []);
  return entries.filter((entry) => entry.isDirectory() && STAMP.test(entry.name)).map(({ name }) => name).sort();
}

export const latestSnapshot = async (root: string): Promise<string | undefined> => (await snapshots(root)).at(-1);

interface Write {
  entry: Entry;
  file: string;
  original: Buffer | null;
  content: Buffer;
}

/** Reads each file again right before the change, so that an edit made in the meantime is not lost. */
async function prepare(root: string, { path: name, before, after }: Patch): Promise<Write> {
  const file = path.join(root, name);
  const stat = await fs.lstat(file).catch(() => null);
  const changed = new UserError(`${name} changed while QrypSol was working. Nothing was changed. Run the command again.`);
  if (before === null ? stat : !stat?.isFile()) throw changed;
  const original = await readOrNull(file);
  if (before !== null && (original === null || decode(original) !== before)) throw changed;
  // The scanner leaves out a byte order mark. The file keeps it.
  const content = original?.subarray(0, 3).equals(BOM) ? Buffer.concat([BOM, Buffer.from(after)]) : Buffer.from(after);
  return { entry: { path: name, before: original && digest(original), after: digest(content), mode: (stat?.mode ?? 0o644) & 0o777 }, file, original, content };
}

async function save(root: string, writes: readonly Write[]): Promise<string> {
  const folder = await backupFolder(root);
  // Only the user may read it, because the originals can contain secrets.
  await fs.mkdir(folder, { recursive: true, mode: 0o700 });
  await fs.writeFile(path.join(folder, '.gitignore'), '*\n');
  const base = new Date().toISOString().replace(/[:.]/g, '-');
  const taken = new Set(await snapshots(root));
  let stamp = base;
  for (let count = 2; taken.has(stamp); count++) stamp = `${base}-${count}`;
  for (const { entry, original } of writes) {
    if (!original) continue;
    const copy = path.join(folder, stamp, 'files', entry.path);
    await fs.mkdir(path.dirname(copy), { recursive: true, mode: 0o700 });
    await fs.writeFile(copy, original, { mode: 0o600 });
  }
  await fs.mkdir(path.join(folder, stamp), { recursive: true, mode: 0o700 });
  await fs.writeFile(path.join(folder, stamp, MANIFEST), `${JSON.stringify({ version: 1, files: writes.map(({ entry }) => entry) }, null, 2)}\n`, { mode: 0o600 });
  return stamp;
}

async function discard(root: string, stamp: string): Promise<void> {
  const folder = path.join(root, BACKUP_DIR);
  await fs.rm(path.join(folder, stamp), { recursive: true, force: true });
  const left = await fs.readdir(folder);
  if (left.every((name) => name === '.gitignore')) await fs.rm(folder, { recursive: true, force: true });
}

/** Writes all patches after a backup, or none of them. Returns the name of the backup. */
export async function applyPatches(root: string, patches: readonly Patch[]): Promise<string> {
  const writes: Write[] = [];
  for (const patch of patches) writes.push(await prepare(root, patch));
  const stamp = await save(root, writes);
  const started: Write[] = [];
  try {
    for (const write of writes) {
      started.push(write);
      await fs.writeFile(write.file, write.content, { flag: write.original ? 'r+' : 'wx' });
      await fs.truncate(write.file, write.content.length);
    }
  } catch (error) {
    const name = started.at(-1)?.entry.path ?? '';
    const stuck: string[] = [];
    for (const { file, original, entry } of started) {
      const current = await readOrNull(file).catch(() => null);
      // The file that failed usually still has its old content, and then there is nothing to restore.
      if (original ? current?.equals(original) : current === null) continue;
      await (original ? fs.writeFile(file, original) : fs.rm(file, { force: true })).catch(() => stuck.push(entry.path));
    }
    if (stuck.length > 0) throw new UserError(`Cannot write ${name}: ${reasonOf(error)}. These files could not be restored: ${stuck.join(', ')}. Their originals are in ${path.join(root, BACKUP_DIR, stamp, 'files')}.`);
    await discard(root, stamp);
    throw new UserError(`Cannot write ${name}: ${reasonOf(error)}. Nothing was changed.`);
  }
  return stamp;
}

const damaged = (stamp: string, why: string): UserError => new UserError(`The backup ${stamp} is damaged: ${why}. Nothing was changed.`);

/** Backups can come with a cloned repository, so nothing in them is trusted. */
async function readManifest(root: string, stamp: string): Promise<Entry[]> {
  const raw = await fs.readFile(path.join(root, BACKUP_DIR, stamp, MANIFEST), 'utf8').catch(() => null);
  if (raw === null) throw damaged(stamp, 'it has no manifest');
  let files: unknown;
  try {
    ({ files } = JSON.parse(raw) as { files?: unknown });
  } catch {
    throw damaged(stamp, 'its manifest is not valid JSON');
  }
  const isHash = (value: unknown): boolean => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
  const isEntry = (value: unknown): value is Entry => {
    const { path: name, before, after, mode } = (value ?? {}) as Partial<Entry>;
    return typeof name === 'string' && (before === null || isHash(before)) && isHash(after) && Number.isInteger(mode);
  };
  if (!Array.isArray(files) || !files.every(isEntry)) throw damaged(stamp, 'its manifest has an unknown format');
  const realRoot = await fs.realpath(root);
  for (const { path: name } of files) {
    const parts = name.split('/');
    const isPlain = name !== '' && !/[\\\0]/.test(name) && !path.isAbsolute(name) && !/^[A-Za-z]:/.test(name) && parts.every((part) => part !== '' && part !== '.' && part !== '..' && !isIgnoredFolder(part));
    if (!isPlain) throw damaged(stamp, 'it names a file outside the project');
    // The folder can be missing when it was deleted after the fix.
    const parent = await fs.realpath(path.join(root, ...parts.slice(0, -1))).catch(() => null);
    const expected = path.join(realRoot, ...parts.slice(0, -1));
    const stat = await fs.lstat(path.join(root, ...parts)).catch(() => null);
    if ((parent !== null && parent !== expected) || (stat && !stat.isFile())) throw damaged(stamp, 'it leads through a link to a place outside the project');
  }
  return files;
}

export interface RollbackResult {
  stamp: string;
  restored: string[];
  /** Files that the fix had created. */
  removed: string[];
}

/** Restores the latest backup and removes it, so that the next call goes back one step further. */
export async function rollback(root: string, { force = false }: { force?: boolean } = {}): Promise<RollbackResult> {
  const stamp = await latestSnapshot(root);
  if (!stamp) throw new UserError(`There is no backup in ${path.join(root, BACKUP_DIR)}. Pass the folder where you ran qrypsol fix --apply.`);
  const entries = await readManifest(root, stamp);
  const originals = new Map<string, Buffer>();
  const changed: string[] = [];
  for (const { path: name, before, after } of entries) {
    if (before !== null) {
      const copy = path.join(root, BACKUP_DIR, stamp, 'files', name);
      const original = (await fs.lstat(copy).catch(() => null))?.isFile() ? await fs.readFile(copy) : null;
      if (!original || digest(original) !== before) throw damaged(stamp, `the copy of ${name} is missing or was changed`);
      originals.set(name, original);
    }
    const current = await readOrNull(path.join(root, name));
    const now = current && digest(current);
    if (now !== after && now !== before) changed.push(name);
  }
  if (changed.length > 0 && !force) {
    throw new UserError(`These files were changed after the fix: ${changed.join(', ')}. Nothing was restored, because that work would be lost. Add --force to restore them anyway.`);
  }
  const result: RollbackResult = { stamp, restored: [], removed: [] };
  for (const { path: name, before, mode } of entries) {
    const file = path.join(root, name);
    if (before === null) {
      await fs.rm(file, { force: true });
      result.removed.push(name);
    } else {
      await fs.mkdir(path.dirname(file), { recursive: true });
      await fs.writeFile(file, originals.get(name) as Buffer, { mode: mode & 0o777 });
      result.restored.push(name);
    }
  }
  await discard(root, stamp);
  return result;
}
