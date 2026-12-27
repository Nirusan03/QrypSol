import { randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { SEVERITIES, type ScanResult } from '../../../../src/engine/types.js';
import type { Counts, HistoryEntry, Scores, Target } from '../shared/api.js';

export const MAX_ENTRIES = 300;
const FORMAT = 1;

/** Picks what the history keeps. Findings and snippets stay out, even though their secrets are redacted. */
export function summarize(result: ScanResult, { path: folder, name, kind }: Target): HistoryEntry {
  return {
    id: randomUUID(),
    target: { path: folder, name, kind },
    scannedAt: result.scannedAt,
    scores: copyScores(result.scores),
    counts: Object.fromEntries(SEVERITIES.map((severity) => [severity, result.findings.filter((finding) => finding.severity === severity).length])) as Counts,
    files: result.coverage.filesScanned,
  };
}

const copyScores = ({ security, quantum }: Scores): Scores => ({ security: { score: security.score, grade: security.grade }, quantum: { score: quantum.score, grade: quantum.grade } });

const isText = (value: unknown): value is string => typeof value === 'string' && value.length < 10_000;
const isCount = (value: unknown): value is number => typeof value === 'number' && Number.isFinite(value) && value >= 0;
const isScore = (value: unknown): boolean => isCount((value as { score?: unknown } | undefined)?.score) && isText((value as { grade?: unknown }).grade);

/** The file can be edited or damaged, so only known fields with the right types come back. */
function readEntry(value: unknown): HistoryEntry[] {
  const { id, target, scannedAt, scores, counts, files } = (value ?? {}) as Partial<HistoryEntry>;
  if (!isText(id) || !isText(scannedAt) || Number.isNaN(Date.parse(scannedAt)) || !isCount(files)) return [];
  if (!isText(target?.path) || !isText(target.name) || !['folder', 'zip'].includes(target.kind)) return [];
  if (!isScore(scores?.security) || !isScore(scores?.quantum) || !SEVERITIES.every((severity) => isCount(counts?.[severity]))) return [];
  return [
    {
      id,
      target: { path: target.path, name: target.name, kind: target.kind },
      scannedAt,
      scores: copyScores(scores as Scores),
      counts: Object.fromEntries(SEVERITIES.map((severity) => [severity, (counts as Counts)[severity]])) as Counts,
      files,
    },
  ];
}

/** Scan summaries in one JSON file, newest first. */
export class HistoryStore {
  private entries: Promise<HistoryEntry[]> | undefined;
  private saved: Promise<unknown> = Promise.resolve();

  constructor(private readonly file: string) {}

  list(): Promise<HistoryEntry[]> {
    this.entries ??= this.load();
    return this.entries;
  }

  add(entry: HistoryEntry): Promise<HistoryEntry[]> {
    return this.change((entries) => [entry, ...entries].slice(0, MAX_ENTRIES));
  }

  remove(id: string): Promise<HistoryEntry[]> {
    return this.change((entries) => entries.filter((entry) => entry.id !== id));
  }

  clear(): Promise<HistoryEntry[]> {
    return this.change(() => []);
  }

  private async load(): Promise<HistoryEntry[]> {
    const text = await fs.readFile(this.file, 'utf8').catch(() => null);
    if (text === null) return [];
    try {
      const { entries } = JSON.parse(text) as { entries: unknown[] };
      return entries.flatMap(readEntry);
    } catch {
      await fs.rename(this.file, this.file.replace(/(\.\w+)?$/, '.damaged$1')).catch(() => undefined);
      return [];
    }
  }

  /** One change at a time. The file is replaced as a whole, so a crash cannot leave half of it. */
  private change(edit: (entries: HistoryEntry[]) => HistoryEntry[]): Promise<HistoryEntry[]> {
    const next = this.saved.catch(() => undefined).then(async () => {
      const entries = edit(await this.list());
      this.entries = Promise.resolve(entries);
      const draft = `${this.file}.tmp`;
      await fs.mkdir(path.dirname(this.file), { recursive: true });
      await fs.writeFile(draft, JSON.stringify({ version: FORMAT, entries }), { mode: 0o600 });
      await fs.rename(draft, this.file);
      return entries;
    });
    this.saved = next;
    return next;
  }
}
