import { promises as fs } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import AdmZip from 'adm-zip';
import { CONFIG_FILE, IGNORE_FILE, nestedConfig, parseConfig, type ProjectConfig } from './config.js';
import { manifestKind } from './deps/manifests.js';
import { UserError } from './errors.js';
import { BASELINE_FILE, OUTPUT_FILES } from './outputs.js';
import type { SourceFile } from './types.js';

export const MAX_FILE_BYTES = 2 * 1024 * 1024;
/** Lockfiles of large projects are long, but reading the package list is quick. */
const MAX_LOCKFILE_BYTES = 32 * 1024 * 1024;
/** Upper bound on decompressed archive data, as a guard against zip bombs. */
export const MAX_ARCHIVE_BYTES = 512 * 1024 * 1024;
const PAUSE_EVERY_MS = 25;

const IGNORED_DIRS = new Set([
  'node_modules',
  'bower_components',
  '.git',
  '.hg',
  '.svn',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.output',
  '.svelte-kit',
  '.turbo',
  '.terraform',
  '.cache',
  'venv',
  '.venv',
  '.tox',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '__MACOSX',
  '.qrypsol-backup',
]);

const OWN_OUTPUT = new Set<string>([...Object.values(OUTPUT_FILES), BASELINE_FILE]);

const BINARY_EXTENSIONS = new Set(
  ('png jpg jpeg gif webp avif ico bmp tiff psd pdf zip gz tgz bz2 xz 7z rar jar war class so dylib dll exe bin wasm ' +
    'woff woff2 ttf otf eot mp3 mp4 mov avi webm wav ogg flac pyc pyo o a sqlite db node')
    .split(' ')
    .map((ext) => `.${ext}`),
);

export class TargetError extends UserError {}

export interface LoadStats {
  skippedLarge: number;
  skippedBinary: number;
  /** Files and folders left out by .qrypsolrc.json or .qrypsolignore. */
  excluded: number;
}

export interface LoadedTarget {
  kind: 'directory' | 'archive' | 'file';
  stats: LoadStats;
  config: ProjectConfig;
  files: AsyncGenerator<SourceFile>;
}

/** What a path alone says about a file. Generated files are only worth reading for secrets. */
export function classifyPath(file: string): 'source' | 'generated' | 'skip' {
  const parts = file.split('/');
  const name = parts.pop() ?? '';
  if (OWN_OUTPUT.has(name) || hasBinaryExtension(name)) return 'skip';
  return parts.some((part) => IGNORED_DIRS.has(part)) ? 'generated' : 'source';
}

/** Folders with installed packages, build results and caches. */
export const isIgnoredFolder = (name: string): boolean => IGNORED_DIRS.has(name);

export const isBinary = (data: Buffer): boolean => data.subarray(0, 8192).includes(0);
const hasBinaryExtension = (name: string): boolean => BINARY_EXTENSIONS.has(path.extname(name).toLowerCase());
export const decode = (data: Buffer): string => data.toString('utf8').replace(/^\uFEFF/, '');

export const sizeLimit = (name: string): number => (manifestKind(name) === 'package-lock' ? MAX_LOCKFILE_BYTES : MAX_FILE_BYTES);

export interface LoadOptions {
  /** Also accept the path of a single file. */
  allowFile?: boolean;
  /** Skips files by path before they are read. */
  accept?: (path: string) => boolean;
  /** Skips folders by path, without counting them as excluded. */
  skipFolder?: (path: string) => boolean;
  /** Settings of the workspace that contains this project. They apply on top of its own. */
  workspace?: { config: ProjectConfig; prefix: string };
}

export async function loadTarget(target: string, { allowFile = false, accept = () => true, skipFolder = () => false, workspace }: LoadOptions = {}): Promise<LoadedTarget> {
  const stat = await fs.stat(target).catch(() => null);
  if (!stat) throw new TargetError(`Nothing found at ${target}. Check the path and try again.`);

  const stats: LoadStats = { skippedLarge: 0, skippedBinary: 0, excluded: 0 };
  if (stat.isDirectory()) {
    const own = await readConfig(target);
    const config = workspace ? nestedConfig(own, workspace.config, workspace.prefix) : own;
    return { kind: 'directory', stats, config, files: withPauses(walkDirectory(target, stats, config, accept, skipFolder)) };
  }
  if (stat.isFile() && (await isZip(target))) {
    const entries = openArchive(target);
    const root = archiveRoot(entries);
    const config = archiveConfig(entries, root);
    return { kind: 'archive', stats, config, files: withPauses(walkArchive(target, entries, root, stats, config, accept)) };
  }
  if (stat.isFile() && allowFile) return { kind: 'file', stats, config: parseConfig(null, null), files: readSingle(target, stats) };
  throw new TargetError(`${target} is not a directory or a .zip file. Pass the project folder or an archive of it.`);
}

async function* readSingle(file: string, stats: LoadStats): AsyncGenerator<SourceFile> {
  const { size } = await fs.stat(file);
  if (size > sizeLimit(path.basename(file))) {
    stats.skippedLarge++;
    return;
  }
  const data = await fs.readFile(file);
  if (isBinary(data)) stats.skippedBinary++;
  else yield { path: path.basename(file), content: decode(data) };
}

async function isZip(file: string): Promise<boolean> {
  const handle = await fs.open(file, 'r');
  try {
    const { buffer, bytesRead } = await handle.read(Buffer.alloc(4), 0, 4, 0);
    // PK\3\4 starts a normal archive, PK\5\6 an empty one.
    return bytesRead === 4 && ['504b0304', '504b0506'].includes(buffer.toString('hex'));
  } finally {
    await handle.close();
  }
}

/** Reads the settings in a project folder. A missing file means defaults, an unreadable one is an error. */
export async function readConfig(root: string): Promise<ProjectConfig> {
  const read = (name: string): Promise<string | null> =>
    fs.readFile(path.join(root, name)).then(decode, (error: NodeJS.ErrnoException) => {
      if (error.code === 'ENOENT') return null;
      throw new TargetError(`Cannot read ${path.join(root, name)}: ${error.code ?? error.message}`);
    });
  const [rcFile, ignoreFile] = await Promise.all([read(CONFIG_FILE), read(IGNORE_FILE)]);
  return parseConfig(rcFile, ignoreFile);
}

async function* walkDirectory(root: string, stats: LoadStats, { filter }: ProjectConfig, accept: (path: string) => boolean, skipFolder: (path: string) => boolean): AsyncGenerator<SourceFile> {
  const pending = [''];
  while (pending.length > 0) {
    const dir = pending.pop() as string;
    const entries = await fs.readdir(path.join(root, dir), { withFileTypes: true }).catch((error: NodeJS.ErrnoException) => {
      if (dir === '') throw new TargetError(`Cannot read ${root}: ${error.code ?? error.message}`);
      return [];
    });
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));

    for (const entry of entries) {
      const relative = dir ? `${dir}/${entry.name}` : entry.name;
      // Symlinks report neither isDirectory nor isFile here, so they are never followed out of the project.
      if (entry.isDirectory()) {
        if (isIgnoredFolder(entry.name) || skipFolder(relative)) continue;
        if (filter.ignores(relative, true)) stats.excluded++;
        else pending.push(relative);
        continue;
      }
      if (!entry.isFile() || OWN_OUTPUT.has(entry.name) || !accept(relative)) continue;
      if (filter.ignores(relative, false)) {
        stats.excluded++;
        continue;
      }
      if (hasBinaryExtension(entry.name)) {
        stats.skippedBinary++;
        continue;
      }
      const absolute = path.join(root, relative);
      const info = await fs.stat(absolute).catch(() => null);
      if (!info) continue;
      if (info.size > sizeLimit(entry.name)) {
        stats.skippedLarge++;
        continue;
      }
      const data = await fs.readFile(absolute).catch(() => null);
      if (!data) continue;
      if (isBinary(data)) {
        stats.skippedBinary++;
        continue;
      }
      yield { path: relative, content: decode(data) };
    }
  }
}

function openArchive(file: string): AdmZip.IZipEntry[] {
  try {
    return new AdmZip(file).getEntries();
  } catch (error) {
    throw new TargetError(`Cannot read ${file} as a zip archive: ${(error as Error).message}`);
  }
}

const entryPath = (entry: AdmZip.IZipEntry): string[] => entry.entryName.split(/[\\/]+/).filter((part) => part && part !== '.' && part !== '..');

/** Archives often hold one folder with the whole project in it. Settings and patterns are relative to that folder. */
function archiveRoot(entries: readonly AdmZip.IZipEntry[]): string {
  let root: string | undefined;
  for (const entry of entries) {
    const parts = entryPath(entry);
    if (entry.isDirectory || parts.length === 0 || parts[0] === '__MACOSX') continue;
    if (parts.length === 1 || (root !== undefined && root !== parts[0])) return '';
    root = parts[0];
  }
  return root === undefined ? '' : `${root}/`;
}

function archiveConfig(entries: readonly AdmZip.IZipEntry[], root: string): ProjectConfig {
  const read = (name: string): string | null => {
    const entry = entries.find((candidate) => !candidate.isDirectory && entryPath(candidate).join('/') === root + name);
    if (!entry || entry.header.size > MAX_FILE_BYTES) return null;
    try {
      return decode(entry.getData());
    } catch {
      return null;
    }
  };
  return parseConfig(read(CONFIG_FILE), read(IGNORE_FILE));
}

/** Rules run for a while without a pause. This lets other work through between files, such as a cancelled request. */
async function* withPauses(files: AsyncGenerator<SourceFile>): AsyncGenerator<SourceFile> {
  let last = performance.now();
  for await (const file of files) {
    yield file;
    if (performance.now() - last > PAUSE_EVERY_MS) {
      await new Promise((resolve) => setImmediate(resolve));
      last = performance.now();
    }
  }
}

/** Reads entries in memory. Nothing is extracted to disk, so entry names cannot write outside the project. */
async function* walkArchive(file: string, entries: readonly AdmZip.IZipEntry[], root: string, stats: LoadStats, { filter }: ProjectConfig, accept: (path: string) => boolean): AsyncGenerator<SourceFile> {
  const excluded = new Set<string>();
  let total = 0;
  for (const entry of entries) {
    if (entry.isDirectory) continue;
    const parts = entryPath(entry);
    const name = parts.at(-1);
    if (!name || parts.slice(0, -1).some((part) => IGNORED_DIRS.has(part)) || OWN_OUTPUT.has(name) || !accept(parts.join('/'))) continue;
    const ignoredBy = filter.ignoredBy(parts.join('/').slice(root.length));
    if (ignoredBy !== null) {
      stats.excluded = excluded.add(ignoredBy).size;
      continue;
    }
    if (hasBinaryExtension(name)) {
      stats.skippedBinary++;
      continue;
    }
    if (entry.header.size > sizeLimit(name)) {
      stats.skippedLarge++;
      continue;
    }
    let data: Buffer;
    try {
      data = entry.getData();
    } catch {
      // Encrypted or corrupt entries cannot be scanned.
      stats.skippedBinary++;
      continue;
    }
    if (data.length > sizeLimit(name)) {
      stats.skippedLarge++;
      continue;
    }
    total += data.length;
    if (total > MAX_ARCHIVE_BYTES) {
      throw new TargetError(`${file} expands to more than ${MAX_ARCHIVE_BYTES / 1024 / 1024} MB. Scan the extracted folder instead.`);
    }
    if (isBinary(data)) {
      stats.skippedBinary++;
      continue;
    }
    yield { path: parts.join('/'), content: decode(data) };
  }
}
