import { promises as fs } from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { UserError } from '../engine/errors.js';
import { fileKind } from '../engine/filetype.js';
import { sha256 } from '../engine/hash.js';
import { ruleMeta } from '../engine/rules/catalog.js';
import { redact, scanSecrets } from '../engine/rules/secrets.js';
import { severityRank } from '../engine/scorer.js';
import { readSuppressions } from '../engine/suppress.js';
import { stripControl } from '../engine/text.js';
import type { Severity } from '../engine/types.js';
import { classifyPath, decode, isBinary, MAX_FILE_BYTES, readConfig } from '../engine/walker.js';
import { DEFAULT_COMMITS } from '../commands/defaults.js';
import { blobSizes, OFFLINE, readBlobs, repositoryRoot, treeFiles, tryGit } from '../guard/git.js';
import { type AddedLines, type Commit, readLog } from './log.js';

export interface HistoryOptions {
  maxCommits?: number;
  /** A date in any form that Git reads, such as `2026-01-01` or `3 months ago`. */
  since?: string;
  allBranches?: boolean;
  onProgress?: (commits: number, file: string) => void;
}

/** One secret, however often it was committed. */
export interface HistoryFinding {
  ruleId: string;
  title: string;
  severity: Severity;
  /** What kind of key it is, when the rule covers several. */
  subject?: string;
  /** The commit that added it first, among the ones that were read. */
  commit: Commit;
  file: string;
  line: number;
  /** The line in question. The secret is masked. */
  code: string;
  /** `current` means that the newest commit still has it. */
  status: 'current' | 'deleted';
  /** Files that have it in the newest commit. */
  currentFiles: string[];
  /** How many commits added it. */
  commits: number;
}

export interface HistoryRun {
  target: string;
  durationMs: number;
  findings: HistoryFinding[];
  /** Commits that were read. */
  commits: number;
  /** All commits that the options would allow without a limit. */
  available: number;
  maxCommits: number;
  since?: string;
  allBranches: boolean;
  /** A clone without its whole history. */
  shallow: boolean;
  suppressed: number;
  excluded: number;
  skippedLarge: number;
  disabledRules: string[];
  failOn?: Severity;
}

interface Known extends Omit<HistoryFinding, 'status' | 'currentFiles'> {
  /** The secret itself. It stays inside of this file. */
  value: string;
}

/** A piece of a secret that is long enough to find it again: the longest run of letters and digits. */
const longestRun = (value: string): string => (value.match(/[A-Za-z0-9]+/g) ?? []).reduce((best, run) => (run.length > best.length ? run : best), '');
const MIN_RUN = 8;

/** Looks for the secrets in every file of the newest commit, also in files where they never were before. */
function findInHead(root: string, secrets: ReadonlyMap<string, Known>): Map<string, Set<string>> {
  const places = new Map<string, Set<string>>();
  if (secrets.size === 0) return places;
  // Comparing every file with every secret takes too long. Most secrets have a run of letters that leads to them.
  const byRun = new Map<string, { key: string; text: string }[]>();
  const rest: { key: string; text: string }[] = [];
  for (const [key, { value, ruleId }] of secrets) {
    // A private key can be indented or on one line in another file, so one line of it is enough.
    const text = ruleId === 'secret/private-key' ? longestRun(value.replace(/-----[^-]*-----/g, '').replace(/\\[nr]/g, ' ')) : value;
    const run = longestRun(text);
    if (run.length < MIN_RUN) rest.push({ key, text });
    else byRun.set(run, [...(byRun.get(run) ?? []), { key, text }]);
  }

  const files = treeFiles(root, 'HEAD');
  const note = (key: string, file: string): void => void places.set(key, (places.get(key) ?? new Set()).add(stripControl(file)));
  for (let i = 0; i < files.length; i += 200) {
    const group = files.slice(i, i + 200);
    for (const [id, data] of readSmallBlobs(root, group.map(({ id: blob }) => blob))) {
      if (isBinary(data)) continue;
      const text = decode(data);
      const names = group.filter((file) => file.id === id).map(({ path: name }) => name);
      const seen = new Set<string>();
      // In "-----BEGIN...\nMIIE", the n belongs to the line break and not to the key.
      const plain = text.includes('\\') ? text.replace(/\\[nrt]/g, '  ') : text;
      for (const [run] of plain.matchAll(/[A-Za-z0-9]{8,}/g)) {
        const candidates = byRun.get(run);
        if (!candidates || seen.has(run)) continue;
        seen.add(run);
        for (const candidate of candidates) if (text.includes(candidate.text) || plain.includes(candidate.text)) names.forEach((name) => note(candidate.key, name));
      }
      for (const { key, text: value } of rest) if (text.includes(value)) names.forEach((name) => note(key, name));
    }
  }
  return places;
}

/** Contents of files up to the size that a scan reads. */
function readSmallBlobs(root: string, ids: readonly string[]): Map<string, Buffer> {
  const sizes = blobSizes(root, [...new Set(ids)], OFFLINE);
  return readBlobs(root, [...sizes].filter(([, size]) => size <= MAX_FILE_BYTES).map(([id]) => id), OFFLINE);
}

const MAX_CODE = 160;

/** Reads what each commit added, and finds secrets that were deleted later but are still in the history. */
export async function scanHistory(target: string, { maxCommits = DEFAULT_COMMITS, since, allBranches = false, onProgress }: HistoryOptions = {}): Promise<HistoryRun> {
  const started = performance.now();
  const stat = await fs.stat(target).catch(() => null);
  if (!stat?.isDirectory()) throw new UserError(`${target} is not a folder. Pass the folder of a Git repository.`);
  const folder = await fs.realpath(target);
  const root = path.resolve(repositoryRoot(folder));
  if (tryGit(root, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']) === undefined) throw new UserError(`${target} has no commits yet, so there is no history to check.`);
  const within = path.relative(await fs.realpath(root), folder).split(path.sep).join('/');
  const { disabledRules, filter, failOn } = await readConfig(root);

  const secrets = new Map<string, Known>();
  let suppressed = 0;
  const excluded = new Set<string>();
  const check = ({ commit, file, line, text }: AddedLines): void => {
    if (classifyPath(file) === 'skip') return;
    if (filter.ignoredBy(file) !== null) {
      excluded.add(file);
      return;
    }
    const source = { path: file, content: text };
    const { findings, matches, redactions } = scanSecrets(source, fileKind(file, text));
    if (findings.length === 0) return;
    const isSuppressed = readSuppressions(text);
    let shown: string[] | undefined;
    findings.forEach((finding, index) => {
      const { ruleId, start, end } = matches[index] as (typeof matches)[number];
      if (disabledRules.has(ruleId)) return;
      if (isSuppressed(ruleId, finding.line)) {
        suppressed++;
        return;
      }
      const value = text.slice(start, end);
      const key = `${ruleId}\0${sha256(value)}`;
      const meta = ruleMeta(ruleId);
      shown ??= redact(text, redactions).split('\n');
      const code = stripControl((shown[finding.line - 1] ?? '').trim());
      const known = secrets.get(key);
      // Git starts with the newest commit, so the last one to add a secret here is the first in time.
      secrets.set(key, {
        value,
        ruleId,
        title: meta.title,
        severity: finding.severity ?? meta.severity,
        ...(finding.subject ? { subject: finding.subject } : {}),
        commit: { ...commit, author: stripControl(commit.author) },
        file: stripControl(file),
        line: line + finding.line - 1,
        code: code.length > MAX_CODE ? `${code.slice(0, MAX_CODE)}…` : code,
        commits: known === undefined ? 1 : known.commits + (known.commit.id === commit.id ? 0 : 1),
      });
    });
  };
  let commits = 0;
  let last = '';
  const { commits: read, skipped } = await readLog(root, { maxCommits, ...(since === undefined ? {} : { since }), allBranches, ...(within ? { within } : {}) }, (added) => {
    if (added.commit.id !== last) {
      last = added.commit.id;
      onProgress?.(++commits, added.file);
    }
    check(added);
  });

  const head = findInHead(root, secrets);
  const findings = [...secrets].map(([key, { value: _, ...known }]): HistoryFinding => {
    const currentFiles = [...(head.get(key) ?? [])].sort();
    return { ...known, status: currentFiles.length > 0 ? 'current' : 'deleted', currentFiles };
  });
  findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || (a.commit.date < b.commit.date ? 1 : a.commit.date > b.commit.date ? -1 : 0) || (a.file < b.file ? -1 : 1) || a.line - b.line);
  const count = tryGit(root, ['rev-list', '--count', ...(since === undefined ? [] : [`--since=${since}`]), ...(allBranches ? ['--all'] : ['HEAD']), '--', ...(within ? [`:(top,literal)${within}`] : [])]);
  // Git does not count commits without a change to read, such as merges, so fewer than the limit means all of them.
  const available = Math.max(read, Number(count ?? read));
  return {
    target: path.basename(folder),
    durationMs: Math.round(performance.now() - started),
    findings,
    commits: read < maxCommits ? available : read,
    available,
    maxCommits,
    ...(since === undefined ? {} : { since }),
    allBranches,
    shallow: tryGit(root, ['rev-parse', '--is-shallow-repository']) === 'true',
    suppressed,
    excluded: excluded.size,
    skippedLarge: new Set(skipped).size,
    disabledRules: [...disabledRules].filter((rule) => rule.startsWith('secret/')).sort(),
    ...(failOn ? { failOn } : {}),
  };
}
