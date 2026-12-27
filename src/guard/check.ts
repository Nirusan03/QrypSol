import { scanFile } from '../engine/index.js';
import { severityRank } from '../engine/scorer.js';
import type { Finding } from '../engine/types.js';
import { classifyPath, decode, isBinary, MAX_FILE_BYTES, readConfig } from '../engine/walker.js';
import { blobSizes, git, readBlobs, repositoryRoot } from './git.js';

/** Files are read in groups of this size, so a huge first commit does not have to fit into memory. */
const CHUNK_BYTES = 64 * 1024 * 1024;

interface StagedFile {
  path: string;
  /** The staged version. */
  id: string;
  /** The version in the last commit. Undefined for a new file. */
  previous?: string;
  secretsOnly: boolean;
}

export interface GuardResult {
  /** Files that were checked. */
  files: number;
  blocking: Finding[];
  /** Worth a look, but not a reason to stop a commit. */
  warnings: Finding[];
  skippedLarge: string[];
}

/** Added, copied, modified and renamed files, as `git diff --cached --name-only` lists them, but with their object IDs. */
function stagedFiles(root: string): StagedFile[] {
  const fields = git(root, ['diff', '--cached', '--raw', '-z', '--no-abbrev', '--no-ext-diff', '-M', '--diff-filter=ACMR']).toString().split('\0');
  const files: StagedFile[] = [];
  for (let i = 0; i + 1 < fields.length; ) {
    const [, mode = '', previous = '', id = '', status = ''] = (fields[i] as string).split(' ');
    const hasTwoPaths = /^[RC]/.test(status);
    const path = fields[i + (hasTwoPaths ? 2 : 1)] as string;
    i += hasTwoPaths ? 3 : 2;
    // Anything but a regular file is a symlink or a submodule.
    if (!mode.startsWith('100')) continue;
    const kind = classifyPath(path);
    if (kind !== 'skip') files.push({ path, id, secretsOnly: kind === 'generated', ...(/^0+$/.test(previous) ? {} : { previous }) });
  }
  return files;
}

const isCrypto = (finding: Finding): boolean => finding.category === 'quantum' && severityRank(finding.severity) <= severityRank('MEDIUM');
const keyOf = ({ ruleId, subject, severity }: Finding): string => `${ruleId}\0${subject ?? ''}\0${severity}`;
const lineOf = ({ snippet }: Finding): string => snippet.lines[snippet.highlight - snippet.startLine]?.trim() ?? '';

/** Findings that the previous version did not have. Moving code does not make it new. */
function newFindings(current: readonly Finding[], before: readonly Finding[], previousText: string): Finding[] {
  const budget = new Map<string, number>();
  for (const finding of before) budget.set(keyOf(finding), (budget.get(keyOf(finding)) ?? 0) + 1);
  const oldLines = new Set(previousText.split('\n').map((line) => line.trim()));
  // Lines that already existed use up the known findings first, so the report points at the added ones.
  const ordered = [...current].sort((a, b) => Number(!oldLines.has(lineOf(a))) - Number(!oldLines.has(lineOf(b))));
  return ordered.filter((finding) => {
    const left = budget.get(keyOf(finding)) ?? 0;
    budget.set(keyOf(finding), left - 1);
    return left <= 0;
  });
}

/** Checks the staged version of each file: every critical secret, and quantum-vulnerable cryptography that is new. */
export async function checkStaged(cwd: string): Promise<GuardResult> {
  const root = repositoryRoot(cwd);
  const { disabledRules, filter } = await readConfig(root);
  const result: GuardResult = { files: 0, blocking: [], warnings: [], skippedLarge: [] };
  const staged = stagedFiles(root).filter((file) => filter.ignoredBy(file.path) === null);
  const sizes = blobSizes(root, [...new Set(staged.map(({ id }) => id))]);

  const chunks: StagedFile[][] = [];
  let bytes = Infinity;
  for (const file of staged) {
    const size = sizes.get(file.id);
    if (size === undefined) continue;
    if (size > MAX_FILE_BYTES) {
      result.skippedLarge.push(file.path);
      continue;
    }
    if (bytes + size > CHUNK_BYTES) {
      chunks.push([]);
      bytes = 0;
    }
    bytes += size;
    chunks.at(-1)?.push(file);
  }

  for (const chunk of chunks) {
    const blobs = readBlobs(root, [...new Set(chunk.map(({ id }) => id))]);
    const changed: { file: StagedFile; findings: Finding[] }[] = [];
    for (const file of chunk) {
      const data = blobs.get(file.id);
      if (!data || isBinary(data)) continue;
      result.files++;
      const { findings } = scanFile({ path: file.path, content: decode(data) }, disabledRules);
      for (const finding of findings) {
        if (!finding.ruleId.startsWith('secret/')) continue;
        if (finding.severity === 'CRITICAL') result.blocking.push(finding);
        else result.warnings.push(finding);
      }
      const crypto = file.secretsOnly ? [] : findings.filter(isCrypto);
      if (crypto.length > 0) changed.push({ file, findings: crypto });
    }

    // Old versions are only needed for files that have something to compare.
    const oldSizes = blobSizes(root, [...new Set(changed.flatMap(({ file }) => file.previous ?? []))]);
    const oldBlobs = readBlobs(root, [...oldSizes].filter(([, size]) => size <= MAX_FILE_BYTES).map(([id]) => id));
    for (const { file, findings } of changed) {
      const content = decode(oldBlobs.get(file.previous ?? '') ?? Buffer.alloc(0));
      const before = content === '' ? [] : scanFile({ path: file.path, content }, disabledRules).findings.filter(isCrypto);
      for (const finding of newFindings(findings, before, content)) result.blocking.push(finding);
    }
  }
  result.blocking.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  return result;
}
