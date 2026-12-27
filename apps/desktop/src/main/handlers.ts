import { promises as fs } from 'node:fs';
import path from 'node:path';
import { auditProject } from '../../../../src/engine/deps/index.js';
import { UserError } from '../../../../src/engine/errors.js';
import { harden } from '../../../../src/engine/iac/index.js';
import { scan } from '../../../../src/engine/index.js';
import { OUTPUT_FILES } from '../../../../src/engine/outputs.js';
import { probe } from '../../../../src/engine/probe.js';
import type { Finding, ScanResult } from '../../../../src/engine/types.js';
import { buildCbom } from '../../../../src/reporters/cbom.js';
import { buildHtml } from '../../../../src/reporters/html.js';
import { buildPlan, findingPrompt } from '../../../../src/reporters/markdown.js';
import { buildSarif } from '../../../../src/reporters/sarif.js';
import { type Channel, type ExportFormat, EXPORTS, type HistoryEntry, type Job, JOBS, LINKS, type Outcome, type Progress, type QrypsolApi, type SavedSettings, type Settings, type Target, type Theme, THEMES } from '../shared/api.js';
import { type HistoryStore, summarize } from './history.js';
import { writeSample } from './sample.js';
import type { SettingsStore } from './settings.js';
import { depsView, hardenView, probeView, scanView } from './views.js';
import type { FolderWatch } from './watcher.js';

/** What the handlers need from Electron. */
export interface Host {
  pickFolder(): Promise<string | null>;
  pickZip(): Promise<string | null>;
  pickSavePath(suggested: string): Promise<string | null>;
  copy(text: string): void;
  open(url: string): Promise<void>;
  /** Colours of the window and of the system dialogs. */
  useTheme(theme: Theme): void;
  version: string;
  /** Folder for the example project. */
  samples: string;
  onProgress(progress: Progress): void;
}

export type Handlers = Record<Channel, (...args: unknown[]) => Promise<unknown>>;

type Methods = { [Name in Exclude<Channel, 'useDropped'>]: QrypsolApi[Name] } & { useDropped(path: string): Promise<Outcome<Target>> };

const PROGRESS_MS = 80;
const PROBE_TIMEOUT_MS = 10_000;

const REPORTS: Record<ExportFormat, { name: string; build: (result: ScanResult) => string }> = {
  plan: { name: OUTPUT_FILES.claude, build: (result) => buildPlan(result, 'claude') },
  cbom: { name: OUTPUT_FILES.cbom, build: (result) => `${JSON.stringify(buildCbom(result), null, 2)}\n` },
  sarif: { name: OUTPUT_FILES.sarif, build: (result) => `${JSON.stringify(buildSarif(result), null, 2)}\n` },
  html: { name: OUTPUT_FILES.html, build: (result) => buildHtml(result, buildPlan(result, 'claude')) },
};

const isText = (value: unknown, limit = 4096): boolean => typeof value === 'string' && value.length > 0 && value.length <= limit;
const isOneOf = (list: readonly string[]) => (value: unknown): boolean => typeof value === 'string' && list.includes(value);
const isPath = (value: unknown): boolean => isText(value, 32_768);

/** The interface shows text from scanned projects. If it were ever taken over, it could still only make these calls. */
const ARGUMENTS: Record<Channel, readonly ((value: unknown) => boolean)[]> = {
  chooseFolder: [],
  chooseZip: [],
  useDropped: [isPath],
  openSample: [],
  scan: [isPath],
  harden: [isPath],
  auditDependencies: [isPath],
  probe: [(value) => isText(value, 2048)],
  cancel: [isOneOf(JOBS)],
  copyPlan: [isOneOf(['claude', 'cursor'])],
  copyPrompt: [isOneOf(JOBS), (value) => isText(value, 64)],
  exportReport: [isOneOf(EXPORTS)],
  listHistory: [],
  removeHistory: [(value) => isText(value, 64)],
  clearHistory: [],
  startWatch: [isPath],
  stopWatch: [],
  getWatch: [],
  getSettings: [],
  setTheme: [isOneOf(THEMES)],
  setGuideDone: [(value) => typeof value === 'boolean'],
  openLink: [isOneOf(Object.keys(LINKS))],
};

class Cancelled extends Error {}

export interface Services {
  host: Host;
  history: HistoryStore;
  watch: FolderWatch;
  settings: SettingsStore;
}

export function createHandlers({ host, history, watch, settings }: Services): Handlers {
  /** Folders and archives that the user opened. Nothing else is read. */
  const opened = new Map<string, Target>();
  const running = new Map<Job, () => void>();
  let lastScan: { target: Target; result: ScanResult } | undefined;
  const findings = new Map<Job, readonly Finding[]>();

  async function open(file: string): Promise<Target> {
    const stat = await fs.stat(file).catch(() => null);
    if (!stat) throw new UserError(`Nothing found at ${file}.`);
    if (!stat.isDirectory() && !/\.zip$/i.test(file)) throw new UserError('Drop a folder or a .zip archive.');
    const target: Target = { path: file, name: path.basename(file) || file, kind: stat.isDirectory() ? 'folder' : 'zip' };
    opened.set(file, target);
    return target;
  }
  function targetAt(file: string): Target {
    const target = opened.get(file);
    if (!target) throw new Error('This path was not opened by the user.');
    return target;
  }
  const pick = async (choose: () => Promise<string | null>): Promise<Target | null> => {
    const file = await choose();
    return file === null ? null : open(file);
  };
  function remember(entries: HistoryEntry[]): HistoryEntry[] {
    for (const { target } of entries) if (!opened.has(target.path)) opened.set(target.path, target);
    return entries;
  }

  async function attempt<T>(work: () => Promise<T>): Promise<Outcome<T>> {
    try {
      return { status: 'done', value: await work() };
    } catch (error) {
      if (error instanceof Cancelled) return { status: 'cancelled' };
      return { status: 'failed', message: error instanceof UserError ? error.message : `This did not work: ${(error as Error).message}` };
    }
  }

  /** One run of each kind at a time. A new one replaces the old one. */
  async function run<T>(job: Job, work: (onProgress: (files: number, file: string) => void) => Promise<T>): Promise<Outcome<T>> {
    running.get(job)?.();
    findings.delete(job);
    let isCancelled = false;
    let stop: () => void = () => undefined;
    const cancelled = new Promise<never>((_, reject) => {
      stop = () => {
        isCancelled = true;
        reject(new Cancelled());
      };
    });
    cancelled.catch(() => undefined);
    running.set(job, stop);
    let last: Progress | undefined;
    let sentAt = 0;
    const onProgress = (files: number, file: string): void => {
      // The engine stops when this throws.
      if (isCancelled) throw new Cancelled();
      last = { job, files, file };
      if (Date.now() - sentAt < PROGRESS_MS) return;
      sentAt = Date.now();
      host.onProgress(last);
    };
    const outcome = await attempt(() => Promise.race([work(onProgress), cancelled]));
    if (running.get(job) === stop) running.delete(job);
    if (outcome.status === 'done' && last) host.onProgress(last);
    return outcome;
  }

  const withVersion = (saved: SavedSettings): Settings => ({ ...saved, version: host.version });

  const methods: Methods = {
    chooseFolder: () => pick(host.pickFolder),
    chooseZip: () => pick(host.pickZip),
    useDropped: (file) => attempt(() => open(file)),
    openSample: () =>
      attempt(async () => {
        const target: Target = { ...(await open(await writeSample(host.samples))), isSample: true };
        opened.set(target.path, target);
        return target;
      }),

    async scan(file) {
      const target = targetAt(file);
      lastScan = undefined;
      const outcome = await run('scan', (onProgress) => scan(file, { onProgress }));
      if (outcome.status !== 'done') return outcome;
      const result = outcome.value;
      lastScan = { target, result };
      findings.set('scan', result.findings);
      // A full disk must not hide the result.
      if (!target.isSample) await history.add(summarize(result, target)).catch(() => undefined);
      return { status: 'done', value: scanView(target, result) };
    },
    async harden(file) {
      const target = targetAt(file);
      const outcome = await run('harden', (onProgress) => harden(file, onProgress));
      if (outcome.status !== 'done') return outcome;
      findings.set('harden', outcome.value.findings);
      return { status: 'done', value: hardenView(target, outcome.value) };
    },
    async auditDependencies(file) {
      const target = targetAt(file);
      const outcome = await run('deps', (onProgress) => auditProject(file, onProgress));
      if (outcome.status !== 'done') return outcome;
      findings.set('deps', outcome.value.findings);
      return { status: 'done', value: depsView(target, outcome.value) };
    },
    async probe(url) {
      const outcome = await run('probe', () => probe(url.trim(), PROBE_TIMEOUT_MS));
      return outcome.status === 'done' ? { status: 'done', value: probeView(outcome.value) } : outcome;
    },
    async cancel(job) {
      running.get(job)?.();
    },

    async copyPlan(agent) {
      if (!lastScan) return false;
      host.copy(buildPlan(lastScan.result, agent));
      return true;
    },
    async copyPrompt(job, id) {
      const finding = findings.get(job)?.find((candidate) => candidate.id === id);
      if (finding) host.copy(findingPrompt(finding));
      return finding !== undefined;
    },
    exportReport: (format) =>
      attempt(async () => {
        if (!lastScan) throw new UserError('Scan a project first.');
        const { target, result } = lastScan;
        const { name, build } = REPORTS[format];
        const file = await host.pickSavePath(path.join(target.kind === 'folder' ? target.path : path.dirname(target.path), name));
        if (file === null) return null;
        await fs.writeFile(file, build(result)).catch((error: NodeJS.ErrnoException) => {
          throw new UserError(`${path.basename(file)} could not be saved: ${error.code ?? error.message}`);
        });
        return file;
      }),

    listHistory: async () => remember(await history.list()),
    removeHistory: (id) => history.remove(id),
    clearHistory: () => history.clear(),

    startWatch: async (file) => {
      const target = targetAt(file);
      return attempt(async () => {
        if (target.kind !== 'folder') throw new UserError('Only folders can be watched. An archive does not change.');
        await watch.start(target);
        return watch.state;
      });
    },
    async stopWatch() {
      watch.stop();
      return watch.state;
    },
    getWatch: async () => watch.state,

    getSettings: async () => withVersion(await settings.get()),
    async setTheme(theme) {
      host.useTheme(theme);
      return withVersion(await settings.change({ theme }));
    },
    setGuideDone: async (guideDone) => withVersion(await settings.change({ guideDone })),
    openLink: (name) => host.open(LINKS[name]),
  };

  return Object.fromEntries(
    (Object.keys(ARGUMENTS) as Channel[]).map((channel) => [
      channel,
      async (...args: unknown[]) => {
        const checks = ARGUMENTS[channel];
        if (!checks.every((isValid, index) => isValid(args[index]))) throw new Error(`Invalid argument for ${channel}`);
        return (methods[channel] as (...values: unknown[]) => Promise<unknown>)(...args.slice(0, checks.length));
      },
    ]),
  ) as Handlers;
}
