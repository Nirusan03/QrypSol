// @vitest-environment happy-dom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../src/renderer/App.js';
import { Logo } from '../src/renderer/Logo.js';
import { LOGO_PATHS } from '../../../src/ui/theme.js';
import { groupBy, matches, NO_FILTER, seconds, since, when } from '../src/renderer/format.js';
import type { Command, Finding, HardenView, HistoryEntry, Outcome, Progress, QrypsolApi, ScanView, Target, WatchState } from '../src/shared/api.js';

const PROJECT: Target = { path: '/work/shop', name: 'shop', kind: 'folder' };
const finding = (id: string, extra: Partial<Finding> = {}): Finding =>
  ({
    id,
    fingerprint: `print-${id}`,
    ruleId: 'pqc/md5',
    title: 'MD5 hash',
    severity: 'HIGH',
    category: 'security',
    file: `src/${id}.js`,
    line: 2,
    cwe: 'CWE-328',
    why: 'MD5 is broken.',
    fix: ['Use SHA-256.'],
    snippet: { startLine: 1, highlight: 2, lines: ['one', 'two'] },
    ...extra,
  }) as Finding;
const RESULT: ScanView = {
  target: PROJECT,
  scannedAt: '2026-12-27T10:00:00.000Z',
  durationMs: 5,
  files: 3,
  findings: [finding('a'), finding('b', { severity: 'CRITICAL', title: 'Stripe live key in source', category: 'security' }), finding('c', { severity: 'LOW', category: 'quantum' })],
  scores: { security: { score: 90, grade: 'A' }, quantum: { score: 40, grade: 'F' } },
  algorithms: [{ name: 'RSA', status: 'vulnerable', usages: ['Signatures', 'Key generation'], hasDeadline: true, places: [{ file: 'a.js', line: 1 }] }],
  libraries: [],
  notes: ['1 file is larger than 1 MB and was skipped.'],
};
const entry = (id: string, score: number): HistoryEntry => ({ id, target: PROJECT, scannedAt: '2026-12-27T10:00:00.000Z', files: 3, scores: { security: { score, grade: 'A' }, quantum: { score: 40, grade: 'F' } }, counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 1 } }) as HistoryEntry;

let root: Root;
let api: { [Name in keyof QrypsolApi]: ReturnType<typeof vi.fn> };
let listeners: ((value: Progress) => void)[];
const progress = (value: Progress): void => listeners.forEach((listener) => listener(value));
let watch: (value: WatchState) => void;
let command: (value: Command) => void;

beforeEach(async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  listeners = [];
  const later = <T,>(value: T) => vi.fn(async () => value);
  api = {
    chooseFolder: later(PROJECT),
    chooseZip: later(null),
    useDropped: later({ status: 'failed', message: 'Drop a folder or a .zip archive.' }),
    openSample: later({ status: 'done', value: { ...PROJECT, name: 'example-bookshop', isSample: true } }),
    getSettings: later({ theme: 'system', guideDone: true, version: '4.0.0' }),
    setTheme: later({ theme: 'dark', guideDone: true, version: '4.0.0' }),
    setGuideDone: later({ theme: 'system', guideDone: true, version: '4.0.0' }),
    onCommand: vi.fn((listener) => ((command = listener), () => undefined)),
    scan: later({ status: 'done', value: RESULT }),
    harden: later({ status: 'done', value: { target: PROJECT, durationMs: 1, formats: { Dockerfile: 1 }, findings: [finding('a'), finding('b')], notes: [] } satisfies HardenView }),
    auditDependencies: later({ status: 'done', value: { target: PROJECT, durationMs: 1, manifests: [], findings: [], libraries: [], advisoriesDate: '2026-12-27', notes: [] } }),
    probe: later({ status: 'failed', message: 'Could not probe a.example: the connection was refused.' }),
    cancel: later(undefined),
    copyPlan: later(true),
    copyPrompt: later(true),
    exportReport: later({ status: 'done', value: '/work/shop/qrypsol.sarif' }),
    listHistory: later([]),
    removeHistory: later([]),
    clearHistory: later([]),
    startWatch: later({ status: 'done', value: { status: 'off' } }),
    stopWatch: later({ status: 'off' }),
    getWatch: later({ status: 'off' }),
    openLink: later(undefined),
    onProgress: vi.fn((listener) => (listeners.push(listener), () => undefined)),
    onWatch: vi.fn((listener) => ((watch = listener), () => undefined)),
  };
  Object.defineProperty(window, 'qrypsol', { value: api, configurable: true });
  document.body.innerHTML = '<div id="root"></div>';
  root = createRoot(document.getElementById('root') as HTMLElement);
});
afterEach(async () => {
  await act(async () => root.unmount());
  vi.unstubAllGlobals();
});

const start = (): Promise<void> => act(async () => root.render(<App />));
const text = (): string => document.body.textContent ?? '';
const button = (label: string | RegExp): HTMLButtonElement => {
  const found = [...document.querySelectorAll('button')].find((item) => {
    const name = item.getAttribute('aria-label') ?? item.textContent?.trim() ?? '';
    return typeof label === 'string' ? name === label : label.test(name);
  });
  if (!found) throw new Error(`No button ${label}: ${text()}`);
  return found;
};
const click = (label: string | RegExp): Promise<void> => act(async () => button(label).click());
/** A result that the test hands over when it wants to. */
function pending<T>(): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve: (value: T) => void = () => undefined;
  return { promise: new Promise<T>((done) => (resolve = done)), resolve };
}

/** The names in the side bar come with a number. */
const open = (name: string): Promise<void> => click(new RegExp(`^${name}`));

describe('scan', () => {
  it('shows progress, then the overview, and starts the other checks', async () => {
    const scan = pending<Outcome<ScanView>>();
    api.scan.mockReturnValueOnce(scan.promise);
    await start();
    await click('Open folder');
    expect(api.scan).toHaveBeenCalledWith('/work/shop');
    await act(async () => progress({ job: 'harden', files: 99, file: 'other.js' }));
    await act(async () => progress({ job: 'scan', files: 2, file: 'src/a.js' }));
    expect(text()).toContain('2 files readsrc/a.js');
    expect(api.harden).not.toHaveBeenCalled();
    await act(async () => scan.resolve({ status: 'done', value: RESULT }));
    expect(document.querySelector('[aria-label="Security hygiene: grade A, 90 out of 100"]')).not.toBeNull();
    for (const part of ['3 files in under 0.01 s', '1 algorithm has an end date', '1 file is larger than 1 MB', '1 problem can be used against you today']) expect(text()).toContain(part);
    expect(api.harden).toHaveBeenCalledWith('/work/shop');
    expect(api.auditDependencies).toHaveBeenCalledWith('/work/shop');
  });

  it('goes back to the start when it is cancelled or fails', async () => {
    const scan = pending<Outcome<ScanView>>();
    api.scan.mockReturnValueOnce(scan.promise);
    await start();
    await click('Open folder');
    await click('Cancel');
    expect(api.cancel).toHaveBeenCalledWith('scan');
    await act(async () => scan.resolve({ status: 'cancelled' }));
    expect(text()).toContain('Drop a project folder here');
    api.scan.mockResolvedValueOnce({ status: 'failed', message: 'shop.zip is not a valid archive.' });
    await click('Open folder');
    expect(document.querySelector('[role="alert"]')?.textContent).toBe('shop.zip is not a valid archive.');
  });

  it('leads from the overview to the finding, explains it and copies its prompt', async () => {
    await start();
    await click('Open folder');
    await click(/^Show how to fix it: /);
    expect(document.querySelector('[aria-label="Code around line 2"]')?.textContent).toBe('1one2two');
    for (const part of ['In plain words', 'What can happen', 'How to fix it', 'Before', 'After']) expect(text()).toContain(part);
    expect(document.querySelectorAll('[role="option"]')).toHaveLength(3);
    await click('Critical 1');
    expect(document.querySelectorAll('[role="option"]')).toHaveLength(1);
    expect(text()).toContain('1 of 3');
    await click('Copy fix prompt');
    expect(api.copyPrompt).toHaveBeenCalledWith('scan', 'b');
    expect(button('Copied')).toBeTruthy();
  });

  it('says where a report went, or why not', async () => {
    await start();
    await click('Open folder');
    await click(/^SARIF/);
    expect(text()).toContain('Saved /work/shop/qrypsol.sarif');
    api.exportReport.mockResolvedValueOnce({ status: 'failed', message: 'a.json could not be saved: EACCES' });
    await click(/^CBOM/);
    expect(text()).toContain('a.json could not be saved: EACCES');
  });

  it('refuses other files that are dropped', async () => {
    await start();
    const event = new Event('drop', { bubbles: true, cancelable: true });
    Object.assign(event, { dataTransfer: { types: ['Files'], files: [new File(['x'], 'a.txt')] } });
    await act(async () => void document.querySelector('main')?.dispatchEvent(event));
    expect(document.querySelector('[role="alert"]')?.textContent).toBe('Drop a folder or a .zip archive.');
    expect(api.scan).not.toHaveBeenCalled();
  });
});

describe('the first start', () => {
  beforeEach(() => api.getSettings.mockResolvedValue({ theme: 'system', guideDone: false, version: '4.0.0' }));

  it('leads through the example, and does not come back', async () => {
    await start();
    expect(text()).toContain('Welcome to QrypSol');
    await click('Show me with an example');
    expect(api.openSample).toHaveBeenCalledOnce();
    for (let step = 1; step <= 7; step++) {
      expect(text()).toContain(`Step ${step} of 7`);
      expect(document.querySelectorAll('.spot'), String(step)).toHaveLength(1);
      await click(step === 7 ? 'Finish' : 'Next');
    }
    expect(api.setGuideDone).toHaveBeenCalledWith(true);
    expect(document.querySelector('[role="dialog"]')).toBeNull();
  });

  it('can be skipped, and the colours can be chosen', async () => {
    api.setTheme.mockResolvedValue({ theme: 'dark', guideDone: false, version: '4.0.0' });
    await start();
    await act(async () => [...document.querySelectorAll<HTMLButtonElement>('[role="radio"]')].at(-1)?.click());
    expect(api.setTheme).toHaveBeenCalledWith('dark');
    await click('Skip the introduction');
    expect(text()).toContain('Drop a project folder here');
  });
});

describe('the other views', () => {
  it('show their results and keep the ticks', async () => {
    await start();
    await click('Open folder');
    await open('Cryptography');
    expect(text()).toContain('Signatures, key generation');
    await open('Infrastructure');
    await act(async () => document.querySelector<HTMLInputElement>('input[type="checkbox"]')?.click());
    await open('Packages');
    expect(text()).toContain('No package.json, requirements.txt');
    await open('Infrastructure');
    expect(text()).toContain('1 of 2 fixes ticked off');
  });

  it('say what to do without a project', async () => {
    await start();
    await open('Findings');
    expect(text()).toContain('No project open');
    await open('Server check');
    expect(button('Check server').disabled).toBe(true);
    await open('Learn');
    expect(text()).toContain('Where to start with a long list');
  });

  it('follow the menu of the app', async () => {
    await start();
    await act(async () => command('settings'));
    expect(text()).toContain('QrypSol 4.0.0');
    await act(async () => command('open-folder'));
    expect(api.scan).toHaveBeenCalledWith('/work/shop');
  });

  it('draw the same logo as the report and the website', async () => {
    await act(async () => root.render(<Logo className="" />));
    const numbers = (html: string): string[] => (html.match(/(?:cx|cy|r|d|stroke-width)="[^"]+"/g) ?? []).sort();
    expect(numbers(document.querySelector('svg')?.innerHTML ?? '')).toEqual(numbers(LOGO_PATHS));
  });
});

describe('history and watch', () => {
  it('asks before it deletes everything', async () => {
    api.listHistory.mockResolvedValue([entry('2', 90), entry('1', 75)]);
    await start();
    await open('History');
    expect(text()).toContain('+15');
    await click('Clear history');
    await click('Keep them');
    expect(api.clearHistory).not.toHaveBeenCalled();
    await click('Clear history');
    await click('Delete all 2');
    expect(api.clearHistory).toHaveBeenCalledOnce();
    expect(text()).toContain('Your scans will appear here');
  });

  it('follows the watch', async () => {
    api.listHistory.mockResolvedValue([entry('1', 75)]);
    await start();
    await open('Watch folder');
    await click('Watch shop');
    expect(api.startWatch).toHaveBeenCalledWith('/work/shop');
    await act(async () => watch({ status: 'on', target: PROJECT, since: new Date().toISOString(), checked: 2, alerts: [{ id: '1', at: new Date().toISOString(), file: 'a.js', line: 4, title: 'MD5 hash', severity: 'HIGH' }] } as WatchState));
    expect(text()).toMatch(/2 saved files checked since today, \d\d:\d\d/);
    expect(text()).toContain('a.js:4');
    expect(text()).toContain('1 new');
    await act(async () => document.querySelector<HTMLButtonElement>('[role="switch"]')?.click());
    expect(api.stopWatch).toHaveBeenCalledOnce();
  });
});

describe('format', () => {
  it('writes times and durations', () => {
    const now = new Date(2026, 0, 2, 9, 0);
    expect(when(new Date(2026, 0, 2, 0, 5).toISOString(), now)).toBe('Today, 00:05');
    expect(when(new Date(2026, 0, 1, 23, 59).toISOString(), now)).toBe('Yesterday, 23:59');
    expect(when(new Date(2025, 11, 27, 8, 0).toISOString(), now)).toMatch(/2025, 08:00$/);
    expect(since(new Date(2026, 0, 2, 0, 5).toISOString(), now)).toBe('since today, 00:05');
    expect([seconds(3), seconds(48), seconds(2340)]).toEqual(['under 0.01 s', '0.05 s', '2.3 s']);
  });

  it('searches for every word', () => {
    expect(matches(finding('a'), { ...NO_FILTER, text: ' MD5  src/a ' })).toBe(true);
    expect(matches(finding('a'), { ...NO_FILTER, text: 'md5 python' })).toBe(false);
    expect(matches(finding('a'), { ...NO_FILTER, area: 'quantum' })).toBe(false);
  });

  it('groups in order', () => {
    expect(groupBy(['b1', 'a1', 'b2'], ([letter]) => letter ?? '')).toEqual([
      ['b', ['b1', 'b2']],
      ['a', ['a1']],
    ]);
  });
});
