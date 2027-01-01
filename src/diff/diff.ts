import { promises as fs } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { auditDependencies } from '../engine/deps/audit.js';
import { manifestKind } from '../engine/deps/manifests.js';
import { UserError } from '../engine/errors.js';
import { finishManifest, scanFile, scoresFor } from '../engine/file.js';
import { extension, fileKind } from '../engine/filetype.js';
import type { ScanRun } from '../engine/index.js';
import { policyFor } from '../engine/policy/load.js';
import { compareFindings, normalizeCode } from '../engine/scorer.js';
import { stripControl } from '../engine/text.js';
import type { CryptoAsset, CryptoLibrary, Finding, SourceFile } from '../engine/types.js';
import { classifyPath, decode, isBinary, readConfig, readProjectFile, sizeLimit } from '../engine/walker.js';
import { blobSizes, git, readBlobs, repositoryRoot, tryGit, withoutPrograms } from '../guard/git.js';

export interface DiffBase {
  /** What the user calls it, for example `main`. */
  name: string;
  /** The commit that is compared with the working tree. Undefined before the first commit. */
  commit?: string;
}

export interface DiffRun extends ScanRun {
  base: DiffBase;
}

interface ChangedFile {
  /** Relative to the repository root. */
  path: string;
  /** Object ID at the base. Undefined for a new file. */
  previous?: string;
  secretsOnly: boolean;
}

/** Output that does not depend on the user's Git settings. */
const PLAIN = ['--no-color', '--no-ext-diff', '--no-textconv', '--no-relative', '--submodule=short', '--ignore-submodules=all', '-M'];

// A name that starts with a dash would be read as an option, and Git does not allow one anyway.
const commitOf = (root: string, name: string): string | undefined => (name.startsWith('-') ? undefined : tryGit(root, ['rev-parse', '--verify', '--quiet', `${name}^{commit}`]));

/** The default is the branch that this one will be merged into. On that branch itself it is the last commit. */
function defaultBase(root: string): DiffBase {
  const head = commitOf(root, 'HEAD');
  if (!head) return { name: 'an empty project' };
  const current = tryGit(root, ['symbolic-ref', '--quiet', '--short', 'HEAD']);
  const remote = tryGit(root, ['symbolic-ref', '--quiet', '--short', 'refs/remotes/origin/HEAD']);
  for (const name of [remote, 'origin/main', 'origin/master', 'main', 'master']) {
    if (!name || name === current || !commitOf(root, name)) continue;
    const commit = tryGit(root, ['merge-base', name, 'HEAD']);
    if (commit) return { name, commit };
  }
  return { name: 'HEAD', commit: head };
}

function resolveBase(root: string, name: string | undefined): DiffBase {
  if (name === undefined) return defaultBase(root);
  const commit = commitOf(root, name);
  if (!commit) throw new UserError(`There is no commit or branch called ${name} here. In a CI job, fetch the full history first, for example with fetch-depth: 0 in actions/checkout.`);
  const shared = tryGit(root, ['merge-base', commit, 'HEAD']);
  if (!shared) throw new UserError(`${name} and the current branch have no common history. In a shallow clone, fetch more commits first, for example with fetch-depth: 0 in actions/checkout.`);
  return { name, commit: shared };
}

const ESCAPES: Record<string, number> = { a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92 };

/** Git puts unusual names in quotes and writes their bytes as octal numbers. */
export function unquote(raw: string): string {
  // A tab follows names with a space in them, whether or not they are in quotes.
  const name = raw.replace(/\t$/, '');
  if (!name.startsWith('"')) return name;
  const bytes: number[] = [];
  for (const [, octal, escape, plain] of name.slice(1, -1).matchAll(/\\([0-7]{3})|\\(.)|([^\\]+)/g)) {
    if (octal) bytes.push(parseInt(octal, 8));
    else if (escape) bytes.push(ESCAPES[escape] ?? escape.charCodeAt(0));
    else bytes.push(...Buffer.from(plain ?? ''));
  }
  return Buffer.from(bytes).toString();
}

/** Reads a patch without context lines. Returns the numbers of the added lines for each file. */
export function parseHunks(patch: string): Map<string, Set<number>> {
  const files = new Map<string, Set<number>>();
  let added: Set<number> | undefined;
  let removedLeft = 0;
  let addedLeft = 0;
  let line = 0;
  for (let at = 0; at < patch.length; ) {
    const newline = patch.indexOf('\n', at);
    const end = newline === -1 ? patch.length : newline;
    const first = patch[at];
    // Inside a hunk only the counts decide, because removed code can look like a header.
    if (removedLeft > 0 && first === '-') removedLeft--;
    else if (addedLeft > 0 && first === '+') {
      addedLeft--;
      added?.add(line++);
    } else if (first === '+' && patch.startsWith('+++ ', at)) {
      const name = unquote(patch.slice(at + 4, end));
      added = new Set();
      if (name.startsWith('b/')) files.set(name.slice(2), added);
    } else if (first === '@') {
      const hunk = /^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(patch.slice(at, Math.min(end, at + 100)));
      if (hunk) {
        removedLeft = Number(hunk[1] ?? 1);
        line = Number(hunk[2]);
        addedLeft = Number(hunk[3] ?? 1);
      }
    }
    at = end + 1;
  }
  return files;
}

/** Tracked files that differ from the base, and files that Git does not know yet. */
function changedFiles(root: string, base: DiffBase): ChangedFile[] {
  const files: ChangedFile[] = [];
  const add = (file: string, previous?: string, untracked = false): void => {
    const kind = classifyPath(file);
    // Build output that is neither ignored nor added is not part of the change.
    if (kind === 'skip' || (untracked && kind === 'generated')) return;
    files.push({ path: file, secretsOnly: kind === 'generated', ...(previous ? { previous } : {}) });
  };
  if (base.commit) {
    const fields = git(root, [...withoutPrograms(root), 'diff', '--raw', '-z', '--no-abbrev', '--diff-filter=ACMRT', ...PLAIN, base.commit, '--']).toString().split('\0');
    for (let i = 0; i + 1 < fields.length; ) {
      const [oldMode = '', mode = '', previous = '', , status = ''] = (fields[i] as string).split(' ');
      const hasTwoPaths = /^[RC]/.test(status);
      const file = fields[i + (hasTwoPaths ? 2 : 1)] as string;
      i += hasTwoPaths ? 3 : 2;
      if (mode.startsWith('100')) add(file, oldMode.startsWith(':100') && !/^0+$/.test(previous) ? previous : undefined);
    }
  } else {
    for (const file of git(root, ['ls-files', '--cached', '-z']).toString().split('\0')) if (file) add(file);
  }
  for (const file of git(root, ['ls-files', '--others', '--exclude-standard', '-z']).toString().split('\0')) {
    // A trailing slash is another repository inside this one.
    if (file && !file.endsWith('/')) add(file, undefined, true);
  }
  return files;
}

/** Findings that the change brought in. Old code counts as old wherever it moved within the file. */
function introduced(findings: readonly Finding[], content: string, isAdded: (line: number) => boolean, before: readonly Finding[], previous: string): Finding[] {
  if (before.length === 0) return [...findings];
  const known = new Map<string, number>();
  for (const { fingerprint, severity } of before) {
    const key = `${fingerprint}\0${severity}`;
    known.set(key, (known.get(key) ?? 0) + 1);
  }
  // Fingerprints hide secrets, so the text decides whether a changed line still holds the same one.
  const oldLines = new Set(previous.split('\n').map(normalizeCode));
  const lines = content.split('\n');
  // Lines that were there before use up the known findings first, so a copy is reported where it was added.
  const ordered = [...findings].sort((a, b) => Number(isAdded(a.line)) - Number(isAdded(b.line)));
  return ordered.filter((finding) => {
    const key = `${finding.fingerprint}\0${finding.severity}`;
    const left = known.get(key) ?? 0;
    if (left === 0 || !oldLines.has(normalizeCode(lines[finding.line - 1] ?? ''))) return true;
    known.set(key, left - 1);
    return false;
  });
}

/** The lockfiles in the folder of a package.json and above it. They hold the installed versions. */
function lockfilesFor(manifest: string): string[] {
  const parts = manifest.split('/').slice(0, -1);
  return Array.from({ length: parts.length + 1 }, (_, depth) => parts.slice(0, depth).map((part) => `${part}/`).join('')).flatMap((dir) => [`${dir}package-lock.json`, `${dir}npm-shrinkwrap.json`]);
}

async function readWorkingFile(root: string, file: string): Promise<Buffer | 'large' | null> {
  const absolute = path.join(root, file);
  // Links are never followed, because they can point out of the project.
  const info = await fs.lstat(absolute).catch(() => null);
  if (!info?.isFile()) return null;
  return info.size > sizeLimit(path.basename(file)) ? 'large' : fs.readFile(absolute).catch(() => null);
}

/** Old versions of files, decoded. Versions above the size limit are left out. */
function readPrevious(root: string, files: readonly ChangedFile[]): Map<string, string> {
  const ids = [...new Set(files.flatMap(({ previous }) => previous ?? []))];
  const sizes = blobSizes(root, ids);
  const readable = files.filter(({ path: file, previous }) => previous !== undefined && (sizes.get(previous) ?? Infinity) <= sizeLimit(path.basename(file)));
  const contents = new Map<string, string>();
  // In groups, so the old versions of a large change do not have to fit into memory twice.
  for (let i = 0; i < readable.length; i += 100) {
    const group = readable.slice(i, i + 100);
    const blobs = readBlobs(root, [...new Set(group.map(({ previous }) => previous as string))]);
    for (const { path: file, previous } of group) {
      const data = blobs.get(previous as string);
      if (data && !isBinary(data)) contents.set(file, decode(data));
    }
  }
  return contents;
}

/** Scans what changed since `baseName`, committed or not, and leaves out everything that was there before. */
export async function scanDiff(cwd: string, baseName?: string, onProgress?: (files: number, file: string) => void): Promise<DiffRun> {
  const started = performance.now();
  const root = repositoryRoot(cwd);
  const { disabledRules, filter, failOn, rulesFile } = await readConfig(root);
  const policy = await policyFor({ ...(rulesFile ? { rulesFile } : {}) }, (name) => readProjectFile(root, name));
  const base = resolveBase(root, baseName);
  const addedLines = base.commit
    ? parseHunks(git(root, [...withoutPrograms(root), '-c', 'core.quotePath=false', 'diff', '-U0', '--inter-hunk-context=0', '--src-prefix=a/', '--dst-prefix=b/', '--diff-filter=MRT', ...PLAIN, base.commit, '--']).toString())
    : new Map<string, Set<number>>();

  const stats = { skippedLarge: 0, skippedBinary: 0, excluded: 0 };
  const changed = changedFiles(root, base).filter((file) => {
    if (filter.ignoredBy(file.path) === null) return true;
    stats.excluded++;
    return false;
  });
  const findings: Finding[] = [];
  const assets: CryptoAsset[] = [];
  const libraries: CryptoLibrary[] = [];
  const parseFailures: string[] = [];
  const secretsOnly: Record<string, number> = {};
  const manifests = new Map<string, { file: ChangedFile; content: string }>();
  const candidates: { file: ChangedFile; content: string; findings: Finding[] }[] = [];
  let filesScanned = 0;
  let suppressed = 0;

  // Files without line information, such as ones marked as binary in .gitattributes, count as unchanged text.
  const added = (file: ChangedFile) => (line: number): boolean => file.previous === undefined || (addedLines.get(file.path)?.has(line) ?? false);
  const source = (file: string, content: string): SourceFile => ({ path: stripControl(file), content });

  for (const file of changed) {
    const data = await readWorkingFile(root, file.path);
    if (data === null) continue;
    if (data === 'large') stats.skippedLarge++;
    else if (isBinary(data)) stats.skippedBinary++;
    if (data === 'large' || isBinary(data)) continue;
    filesScanned++;
    onProgress?.(filesScanned, file.path);
    const content = decode(data);
    if (manifestKind(file.path) && !file.secretsOnly) manifests.set(file.path, { file, content });
    const report = scanFile(source(file.path, content), disabledRules, { dependencies: false, policy });
    suppressed += report.suppressed;
    const relevant = file.secretsOnly ? report.findings.filter(({ ruleId }) => ruleId.startsWith('secret/')) : report.findings;
    if (relevant.length > 0) candidates.push({ file, content, findings: relevant });
    if (file.secretsOnly) continue;
    const isAdded = added(file);
    for (const asset of report.assets) if (isAdded(asset.line)) assets.push(asset);
    if (report.parseFailed) parseFailures.push(stripControl(file.path));
    if (fileKind(file.path, content) === 'code') {
      const ext = `.${extension(file.path)}`;
      secretsOnly[ext] = (secretsOnly[ext] ?? 0) + 1;
    }
  }

  // Only files with findings need their old version.
  const previous = readPrevious(root, [...candidates.map(({ file }) => file), ...[...manifests.values()].map(({ file }) => file)]);
  for (const { file, content, findings: current } of candidates) {
    const old = previous.get(file.path) ?? '';
    const before = old === '' ? [] : scanFile(source(file.path, old), disabledRules, { dependencies: false, policy }).findings;
    for (const finding of introduced(current, content, added(file), before, old)) findings.push(finding);
  }

  if (manifests.size > 0) {
    // An unchanged lockfile still says which versions a changed package.json installs.
    const locks = new Map<string, string>();
    for (const lock of new Set([...manifests.keys()].filter((file) => manifestKind(file) === 'package.json').flatMap(lockfilesFor))) {
      if (manifests.has(lock)) continue;
      const data = await readWorkingFile(root, lock);
      if (data instanceof Buffer) locks.set(lock, decode(data));
    }
    const audit = (versions: Iterable<readonly [string, string]>): ReturnType<typeof auditDependencies> => auditDependencies([...versions, ...locks].map(([file, content]) => source(file, content)));
    const old = new Map(audit([...manifests.keys()].flatMap((file) => (previous.has(file) ? [[file, previous.get(file) as string] as const] : []))).map((report) => [report.file.path, report]));
    const names = new Map([...manifests.values()].map((entry) => [stripControl(entry.file.path), entry]));
    for (const manifest of audit([...manifests].map(([file, { content }]) => [file, content] as const))) {
      const entry = names.get(manifest.file.path);
      if (!entry) continue;
      const report = finishManifest(manifest, disabledRules);
      const isAdded = added(entry.file);
      suppressed += report.suppressed;
      const before = old.get(manifest.file.path);
      const known = before ? finishManifest(before, disabledRules).findings : [];
      for (const finding of introduced(report.findings, entry.content, isAdded, known, previous.get(entry.file.path) ?? '')) findings.push(finding);
      for (const asset of manifest.assets) if (isAdded(asset.line)) assets.push(asset);
      for (const library of manifest.libraries) if (isAdded(library.line)) libraries.push(library);
    }
  }

  findings.sort(compareFindings);
  return {
    target: path.basename(root),
    targetKind: 'directory',
    scannedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - started),
    findings,
    assets,
    libraries,
    scores: scoresFor(findings),
    coverage: { filesScanned, ...stats, secretsOnly, parseFailures, suppressed, disabledRules: [...disabledRules].sort(), since: base.name, ...(policy ? { policy: policy.summary } : {}) },
    base,
    ...(failOn ? { failOn } : {}),
  };
}
