import { randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { Project } from '../../../../src/engine/project.js';
import { normalizeCode, severityRank } from '../../../../src/engine/scorer.js';
import type { Finding } from '../../../../src/engine/types.js';
import { classifyPath, decode, isBinary, sizeLimit, TargetError } from '../../../../src/engine/walker.js';
import type { Target, WatchAlert, WatchState } from '../shared/api.js';
import { watchTree } from './tree.js';

/** Editors write a file in several steps, and Git writes many files at once. */
const COLLECT_MS = 300;
const MAX_ALERTS = 50;
const SETTINGS = /^\.qrypsol(?:rc\.json|ignore|-baseline\.json)$/;

/** Worth an interruption: a critical secret, or cryptography that is weak or has an end date. */
const isUrgent = ({ ruleId, category, severity }: Finding): boolean => (ruleId.startsWith('secret/') ? severity === 'CRITICAL' : category === 'quantum' && severityRank(severity) <= severityRank('MEDIUM'));

/** The same code in another file. */
const contentOf = ({ ruleId, subject, snippet }: Finding): string => [ruleId, subject, normalizeCode(snippet.lines[snippet.highlight - snippet.startLine] ?? '')].join('\0');

/** Findings that were not there before. Code that moved, inside a file or to another one, is not new. */
export function newFindings(before: readonly Finding[], after: readonly Finding[]): Finding[] {
  const known = new Map<string, number>();
  for (const { fingerprint } of before) known.set(fingerprint, (known.get(fingerprint) ?? 0) + 1);
  const added = after.filter(({ fingerprint }) => {
    const left = known.get(fingerprint) ?? 0;
    known.set(fingerprint, left - 1);
    return left <= 0;
  });
  const moved = new Map<string, number>();
  for (const finding of before) {
    const left = known.get(finding.fingerprint) ?? 0;
    if (left <= 0) continue;
    known.set(finding.fingerprint, left - 1);
    moved.set(contentOf(finding), (moved.get(contentOf(finding)) ?? 0) + 1);
  }
  return added.filter((finding) => {
    const left = moved.get(contentOf(finding)) ?? 0;
    moved.set(contentOf(finding), left - 1);
    return left <= 0;
  });
}

export function describeAlerts(project: string, alerts: readonly WatchAlert[]): { title: string; body: string } {
  const [first] = alerts;
  if (first && alerts.length === 1) {
    const folder = path.posix.dirname(first.file);
    return {
      title: `${first.severity === 'CRITICAL' ? 'Critical' : 'New'} problem in ${path.posix.basename(first.file)}`,
      body: `${first.title} on line ${first.line}, in ${folder === '.' ? project : `${project}/${folder}`}`,
    };
  }
  const files = [...new Set(alerts.map(({ file }) => file))];
  return { title: `${alerts.length} new problems in ${project}`, body: files.length > 3 ? `${files.slice(0, 3).join(', ')} and ${files.length - 3} more` : files.join(', ') };
}

export interface WatchEvents {
  onState: (state: WatchState) => void;
  onAlerts: (alerts: WatchAlert[]) => void;
}

/** Checks the files of one folder as they are saved. */
export class FolderWatch {
  private current: WatchState = { status: 'off' };
  private end: () => void = () => undefined;

  constructor(private readonly events: WatchEvents) {}

  get state(): WatchState {
    return this.current;
  }

  private set(state: WatchState): void {
    this.current = state;
    this.events.onState(state);
  }

  async start(target: Target): Promise<void> {
    this.stop();
    const project = new Project(target.path);
    const changes = new Set<string>();
    let timer: NodeJS.Timeout | undefined;
    let isOpen = true;
    let close = (): void => undefined;
    const end = (message?: string): void => {
      if (!isOpen) return;
      isOpen = false;
      clearTimeout(timer);
      close();
      this.set(message === undefined ? { status: 'off' } : { status: 'off', message });
    };
    this.end = end;
    this.set({ status: 'starting', target });

    // Changes during the first scan wait for it.
    let ready: Promise<unknown> = Promise.resolve();
    const collect = (name: string): void => {
      changes.add(name);
      timer ??= setTimeout(() => {
        ready = ready.then(async () => {
          timer = undefined;
          const names = [...changes];
          changes.clear();
          if (isOpen) await this.check(project, names, end, () => isOpen);
        });
      }, COLLECT_MS);
    };

    try {
      const stat = await fs.stat(target.path).catch(() => null);
      if (!stat?.isDirectory()) throw new TargetError(`${target.path} is not a folder.`);
      close = await watchTree(target.path, { skip: (name) => classifyPath(name) !== 'source', onChange: collect, onError: (error) => end(explain(error)) });
      if (!isOpen) return close();
      const first = project.scan();
      ready = first.catch(() => undefined);
      await first;
    } catch (error) {
      end();
      throw (error as NodeJS.ErrnoException).code === 'ENOSPC' ? new TargetError(explain(error as NodeJS.ErrnoException)) : error;
    }
    if (isOpen) this.set({ status: 'on', target, since: new Date().toISOString(), checked: 0, alerts: [] });
  }

  stop(): void {
    this.end();
  }

  private async check(project: Project, names: readonly string[], end: (message: string) => void, isOpen: () => boolean): Promise<void> {
    if (!(await fs.stat(project.root).catch(() => null))) return end('The watched folder was moved or deleted.');
    const before = [...project.visible().values()].flat();
    let checked = 0;
    let problem: string | undefined;
    for (const name of names) {
      for await (const { file, content } of readChanged(project, name)) {
        if (!isOpen()) return;
        try {
          await project.saved(file, content);
          checked++;
        } catch (error) {
          problem = (error as Error).message;
        }
      }
    }
    if (!isOpen() || this.current.status !== 'on') return;
    // New settings change what is shown. That is not news.
    const isNews = !names.some((name) => SETTINGS.test(name));
    const found = isNews ? newFindings(before, [...project.visible().values()].flat()).filter(isUrgent) : [];
    const at = new Date().toISOString();
    const alerts = found.map(({ file, line, title, subject, severity }): WatchAlert => ({ id: randomUUID(), at, file, line, title: subject && !title.includes(subject) ? `${title} (${subject})` : title, severity }));
    const { error: _, ...state } = this.current;
    this.set({ ...state, checked: state.checked + checked, alerts: [...alerts, ...state.alerts].slice(0, MAX_ALERTS), ...(problem ? { error: problem } : {}) });
    if (alerts.length > 0) this.events.onAlerts(alerts);
  }
}

const explain = (error: NodeJS.ErrnoException): string =>
  error.code === 'ENOSPC' ? 'This folder has more subfolders than the system may watch. Raise fs.inotify.max_user_watches, or pick a smaller folder.' : `The folder cannot be watched any more: ${error.message}`;

/** The text of a changed file, or of all files in a folder that was moved in. Forgets what is gone. */
async function* readChanged(project: Project, name: string): AsyncGenerator<{ file: string; content: string }> {
  const file = path.join(project.root, name);
  const stat = await fs.lstat(file).catch(() => null);
  if (!stat) return project.remove(name);
  if (classifyPath(name) !== 'source') return;
  if (stat.isDirectory()) {
    for (const entry of await fs.readdir(file).catch(() => [])) yield* readChanged(project, `${name}/${entry}`);
    return;
  }
  if (!stat.isFile() || stat.size > sizeLimit(path.basename(name))) return;
  const data = await fs.readFile(file).catch(() => null);
  if (data && !isBinary(data)) yield { file: name, content: decode(data) };
}
