// Everything that crosses the border between the main process and the interface.
import type { Finding, ProbeCheck, Scores, Severity } from './engine-types.js';

export type { Finding, ProbeCheck, Scores, Severity };

export interface Target {
  path: string;
  name: string;
  kind: 'folder' | 'zip';
  /** The example project of the guide. It stays out of the history. */
  isSample?: true;
}

export const JOBS = ['scan', 'harden', 'deps', 'probe'] as const;
export type Job = (typeof JOBS)[number];

export type Outcome<T> = { status: 'done'; value: T } | { status: 'failed'; message: string } | { status: 'cancelled' };

export interface Progress {
  job: Job;
  files: number;
  file: string;
}

export interface Algorithm {
  name: string;
  status: 'vulnerable' | 'weak' | 'quantum-safe';
  /** What it is used for, in words. */
  usages: string[];
  /** Protocols such as TLS 1.2 are not covered by the NIST dates for algorithms. */
  hasDeadline: boolean;
  places: { file: string; line: number }[];
}

export interface Library {
  label: string;
  status: string;
  isFine: boolean;
  /** How many known vulnerabilities the version has. */
  vulnerabilities: number;
  places: { file: string; line: number }[];
}

export interface ScanView {
  target: Target;
  scannedAt: string;
  durationMs: number;
  files: number;
  findings: Finding[];
  scores: Scores;
  algorithms: Algorithm[];
  libraries: Library[];
  /** What the scores do not cover. */
  notes: string[];
}

export interface HardenView {
  target: Target;
  durationMs: number;
  /** How many files of each format were checked. */
  formats: Record<string, number>;
  findings: Finding[];
  notes: string[];
}

export interface DepsView {
  target: Target;
  durationMs: number;
  manifests: string[];
  findings: Finding[];
  libraries: Library[];
  advisoriesDate: string;
  notes: string[];
}

export interface ProbeView {
  url: string;
  status: number;
  redirect: string | null;
  protocol: string;
  cipher: string;
  group: string | null;
  certificate: string | null;
  checks: ProbeCheck[];
}

export type Counts = Record<Severity, number>;

/** One scan in the history. Holds no findings, no code and no secrets. */
export interface HistoryEntry {
  id: string;
  target: Target;
  scannedAt: string;
  scores: Scores;
  counts: Counts;
  files: number;
}

export interface WatchAlert {
  id: string;
  at: string;
  file: string;
  line: number;
  title: string;
  severity: Severity;
}

export type WatchState = { status: 'off'; message?: string } | { status: 'starting'; target: Target } | { status: 'on'; target: Target; since: string; checked: number; alerts: WatchAlert[]; error?: string };

export const THEMES = ['system', 'light', 'dark'] as const;
export type Theme = (typeof THEMES)[number];

export interface SavedSettings {
  theme: Theme;
  /** The guide for the first start was finished or skipped. */
  guideDone: boolean;
}
export interface Settings extends SavedSettings {
  /** Of the app. */
  version: string;
}

/** What the menu of the app asks the interface to do. */
export const COMMANDS = ['open-folder', 'open-zip', 'scan-again', 'settings', 'guide', 'learn'] as const;
export type Command = (typeof COMMANDS)[number];

export const EXPORTS = ['plan', 'cbom', 'sarif', 'html'] as const;
export type ExportFormat = (typeof EXPORTS)[number];

export const LINKS = {
  repository: 'https://github.com/Nirusan03/QrypSol',
  nist: 'https://csrc.nist.gov/pubs/ir/8547/final',
  website: 'https://nirusan03.github.io/QrypSol/',
  problems: 'https://github.com/Nirusan03/QrypSol/issues',
} as const;
export type LinkName = keyof typeof LINKS;

/** `window.qrypsol` in the interface. */
export interface QrypsolApi {
  chooseFolder(): Promise<Target | null>;
  chooseZip(): Promise<Target | null>;
  /** Accepts a dropped folder or archive. The path is read outside of the page. */
  useDropped(file: File): Promise<Outcome<Target>>;
  /** Writes the example project of the guide, and opens it. */
  openSample(): Promise<Outcome<Target>>;
  scan(path: string): Promise<Outcome<ScanView>>;
  harden(path: string): Promise<Outcome<HardenView>>;
  auditDependencies(path: string): Promise<Outcome<DepsView>>;
  probe(url: string): Promise<Outcome<ProbeView>>;
  cancel(job: Job): Promise<void>;
  /** Copies the plan for every finding of the last scan. */
  copyPlan(agent: 'claude' | 'cursor'): Promise<boolean>;
  /** Copies the prompt for one finding of the last run of this job. */
  copyPrompt(job: Job, findingId: string): Promise<boolean>;
  /** Asks where to save a report of the last scan. Returns the path, or null when the user cancels. */
  exportReport(format: ExportFormat): Promise<Outcome<string | null>>;
  listHistory(): Promise<HistoryEntry[]>;
  removeHistory(id: string): Promise<HistoryEntry[]>;
  clearHistory(): Promise<HistoryEntry[]>;
  startWatch(path: string): Promise<Outcome<WatchState>>;
  stopWatch(): Promise<WatchState>;
  getWatch(): Promise<WatchState>;
  getSettings(): Promise<Settings>;
  setTheme(theme: Theme): Promise<Settings>;
  setGuideDone(isDone: boolean): Promise<Settings>;
  openLink(name: LinkName): Promise<void>;
  onCommand(listener: (command: Command) => void): () => void;
  onProgress(listener: (progress: Progress) => void): () => void;
  onWatch(listener: (state: WatchState) => void): () => void;
}

/** Channel names. Only these exist. */
export const CHANNELS = [
  'chooseFolder',
  'chooseZip',
  'useDropped',
  'openSample',
  'scan',
  'harden',
  'auditDependencies',
  'probe',
  'cancel',
  'copyPlan',
  'copyPrompt',
  'exportReport',
  'listHistory',
  'removeHistory',
  'clearHistory',
  'startWatch',
  'stopWatch',
  'getWatch',
  'getSettings',
  'setTheme',
  'setGuideDone',
  'openLink',
] as const satisfies readonly (keyof QrypsolApi)[];
export type Channel = (typeof CHANNELS)[number];

export const PROGRESS = 'qrypsol:progress';
export const WATCH = 'qrypsol:watch';
export const COMMAND = 'qrypsol:command';
export const channelName = (channel: Channel): string => `qrypsol:${channel}`;
