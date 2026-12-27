import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { startTlsServer } from '../../../tests/tls-server.js';
import { createHandlers, type Handlers, type Host } from '../src/main/handlers.js';
import { HistoryStore } from '../src/main/history.js';
import { SettingsStore } from '../src/main/settings.js';
import { FolderWatch } from '../src/main/watcher.js';
import { CHANNELS, type DepsView, type HardenView, type HistoryEntry, type Outcome, type ProbeView, type Progress, type ScanView, type Target } from '../src/shared/api.js';
import { KEY, MD5, TempDir } from './helpers.js';

let dir: TempDir;
let data: TempDir;
let handlers: Handlers;
let watch: FolderWatch;
let host: Host & { folder: string | null; zip: string | null; save: string | null; clipboard: string; asked: string[]; opened: string[]; progress: Progress[]; themes: string[] };

beforeEach(() => {
  dir = new TempDir();
  data = new TempDir();
  host = {
    folder: dir.path,
    zip: null,
    save: null,
    clipboard: '',
    asked: [],
    opened: [],
    progress: [],
    themes: [],
    version: '4.0.0',
    samples: data.path,
    useTheme: (theme) => void host.themes.push(theme),
    pickFolder: async () => host.folder,
    pickZip: async () => host.zip,
    pickSavePath: async (suggested) => {
      host.asked.push(suggested);
      return host.save;
    },
    copy: (text) => void (host.clipboard = text),
    open: async (url) => void host.opened.push(url),
    onProgress: (progress) => void host.progress.push(progress),
  };
  watch = new FolderWatch({ onState: () => undefined, onAlerts: () => undefined });
  handlers = createHandlers({ host, watch, history: new HistoryStore(data.file('history.json')), settings: new SettingsStore(data.file('settings.json')) });
});
afterEach(() => {
  watch.stop();
  dir.remove();
  data.remove();
});

const call = <T>(channel: keyof Handlers, ...args: unknown[]): Promise<T> => handlers[channel](...args) as Promise<T>;
const value = <T>(outcome: Outcome<T>): T => {
  if (outcome.status !== 'done') throw new Error(JSON.stringify(outcome));
  return outcome.value;
};
const scanFolder = async (): Promise<ScanView> => {
  await call('chooseFolder');
  return value(await call<Outcome<ScanView>>('scan', dir.path));
};

describe('handlers', () => {
  it('exist for every channel, and for nothing else', () => {
    expect(Object.keys(handlers).sort()).toEqual([...CHANNELS].sort());
  });

  it('only touch paths that the user picked, dropped or scanned before', async () => {
    dir.write({ 'a.js': MD5 });
    for (const channel of ['scan', 'harden', 'auditDependencies', 'startWatch'] as const) await expect(call(channel, dir.path), channel).rejects.toThrow('not opened by the user');
    expect(await call('chooseFolder')).toEqual({ path: dir.path, name: path.basename(dir.path), kind: 'folder' });
    expect((await call<Outcome<ScanView>>('scan', dir.path)).status).toBe('done');
    await expect(call('scan', path.dirname(dir.path))).rejects.toThrow('not opened by the user');
    // After a restart, the history names paths that the user has opened before.
    const later = createHandlers({ host, watch, history: new HistoryStore(data.file('history.json')), settings: new SettingsStore(data.file('settings.json')) });
    const [entry] = (await later.listHistory()) as HistoryEntry[];
    expect(await later.scan(entry?.target.path)).toMatchObject({ status: 'done' });
  });

  it.each([
    ['scan', []],
    ['scan', [{ path: '/' }]],
    ['probe', [42]],
    ['probe', ['x'.repeat(5000)]],
    ['cancel', ['everything']],
    ['copyPlan', ['generic']],
    ['copyPrompt', ['scan', 7]],
    ['exportReport', ['exe']],
    ['setTheme', ['pink']],
    ['setGuideDone', ['yes']],
    ['openLink', ['https://evil.example']],
    ['openLink', ['toString']],
    ['removeHistory', [null]],
    ['useDropped', ['']],
  ] as const)('%s refuses %j', async (channel, args) => {
    await expect(call(channel, ...args)).rejects.toThrow('Invalid argument');
  });

  it('returns null when a dialog is cancelled', async () => {
    host.folder = null;
    expect(await call('chooseFolder')).toBeNull();
    expect(await call('chooseZip')).toBeNull();
  });
});

describe('scan', () => {
  it('returns grades, redacted findings, algorithms and progress', async () => {
    dir.write({ 'a.js': `const key = '${KEY}';\n${MD5}`, 'b.py': 'rsa.generate_private_key(public_exponent=65537, key_size=2048)\n', 'package.json': '{"dependencies":{\n"node-rsa":"1.1.1",\n"jose":"6.1.0"}}' });
    const view = await scanFolder();
    expect(view).toMatchObject({ target: { path: dir.path, kind: 'folder' }, files: 3, scores: { security: { grade: expect.any(String) } } });
    expect(view.findings.map(({ ruleId }) => ruleId)).toEqual(expect.arrayContaining(['secret/stripe-live-key', 'pqc/md5', 'pqc/rsa-keygen', 'deps/quantum-vulnerable']));
    expect(view.algorithms.find(({ name }) => name === 'RSA-2048')).toMatchObject({ status: 'vulnerable', hasDeadline: true, usages: ['Key generation'], places: [{ file: 'b.py', line: 1 }] });
    expect(view.libraries.map(({ label, isFine }) => [label, isFine])).toEqual(expect.arrayContaining([['node-rsa 1.1.1', false], ['jose 6.1.0', true]]));
    expect(JSON.stringify([view, host.progress])).not.toContain(KEY);
    expect(host.progress.at(-1)).toMatchObject({ job: 'scan', files: 3 });
  });

  it('reads archives', async () => {
    const zip = path.join(import.meta.dirname, 'fixtures/app.zip');
    expect(value(await call<Outcome<Target>>('useDropped', zip))).toEqual({ path: zip, name: 'app.zip', kind: 'zip' });
    const view = value(await call<Outcome<ScanView>>('scan', zip));
    expect(view.findings.map(({ ruleId, file }) => `${ruleId} ${file}`)).toEqual(['pqc/md5 app/a.js']);
  });

  it('writes a summary to the history, without anything it found', async () => {
    dir.write({ 'a.js': `const key = '${KEY}';\n` });
    await scanFolder();
    expect(await call('listHistory')).toMatchObject([{ target: { path: dir.path }, counts: { CRITICAL: 1 } }]);
    const saved = readFileSync(data.file('history.json'), 'utf8');
    for (const leak of [KEY, 'REDACTED', 'const key', 'a.js']) expect(saved).not.toContain(leak);
  });

  it('explains what went wrong', async () => {
    expect(await call('useDropped', dir.file('nope'))).toEqual({ status: 'failed', message: expect.stringContaining('Nothing found') });
    dir.write({ 'note.txt': 'x', '.qrypsolrc.json': '{' });
    expect(await call('useDropped', dir.file('note.txt'))).toEqual({ status: 'failed', message: expect.stringContaining('folder or a .zip') });
    await call('chooseFolder');
    expect(await call('scan', dir.path)).toEqual({ status: 'failed', message: expect.stringContaining('.qrypsolrc.json') });
    expect(await call('listHistory')).toEqual([]);
  });

  it('can be cancelled, and leaves no trace then', async () => {
    dir.write(Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`f${i}.js`, MD5.repeat(20)])));
    await call('chooseFolder');
    const running = call<Outcome<ScanView>>('scan', dir.path);
    await new Promise((resolve) => setTimeout(resolve, 30));
    await call('cancel', 'scan');
    expect(await running).toEqual({ status: 'cancelled' });
    expect(await call('listHistory')).toEqual([]);
    expect(await call('copyPlan', 'claude')).toBe(false);
    // The engine notices at the next file. A new scan is not affected.
    expect((await call<Outcome<ScanView>>('scan', dir.path)).status).toBe('done');
  });

  it('gives way to a newer scan', async () => {
    dir.write(Object.fromEntries(Array.from({ length: 200 }, (_, i) => [`f${i}.js`, MD5])));
    await call('chooseFolder');
    const [first, second] = await Promise.all([call<Outcome<ScanView>>('scan', dir.path), call<Outcome<ScanView>>('scan', dir.path)]);
    expect([first.status, second.status]).toEqual(['cancelled', 'done']);
  });
});

describe('prompts and reports', () => {
  it('copies the whole plan or one prompt, redacted', async () => {
    dir.write({ 'a.js': `const key = '${KEY}';\n${MD5}` });
    expect(await call('copyPlan', 'claude')).toBe(false);
    const view = await scanFolder();
    expect(await call('copyPlan', 'claude')).toBe(true);
    expect(host.clipboard).toContain('You are Claude Code');
    expect(await call('copyPlan', 'cursor')).toBe(true);
    expect(host.clipboard).toContain('You are the Cursor agent');
    expect(host.clipboard).not.toContain(KEY);
    expect(await call('copyPrompt', 'scan', view.findings[1]?.id)).toBe(true);
    expect(host.clipboard).toMatch(/^Fix this HIGH security finding in `a\.js` at line 3/);
    expect(await call('copyPrompt', 'scan', 'nope')).toBe(false);
    expect(await call('copyPrompt', 'harden', view.findings[1]?.id)).toBe(false);
  });

  it.each([
    ['plan', 'CLAUDE_SECURITY_FIX.md', /^# QrypSol security fix plan/],
    ['cbom', 'qrypsol-cbom.json', /"specVersion": "1\.6"/],
    ['sarif', 'qrypsol.sarif', /"version": "2\.1\.0"/],
    ['html', 'qrypsol-report.html', /^<!doctype html>/i],
  ] as const)('saves %s where the user wants it', async (format, name, content) => {
    dir.write({ 'a.js': `const key = '${KEY}';\n${MD5}` });
    await scanFolder();
    host.save = data.file(`out-${name}`);
    expect(value(await call<Outcome<string | null>>('exportReport', format))).toBe(host.save);
    expect(host.asked).toEqual([path.join(dir.path, name)]);
    const text = readFileSync(host.save, 'utf8');
    expect(text).toMatch(content);
    expect(text).not.toContain(KEY);
  });

  it('writes nothing when the dialog is cancelled, and reports a path that cannot be written', async () => {
    dir.write({ 'a.js': MD5 });
    expect(await call('exportReport', 'plan')).toMatchObject({ status: 'failed' });
    await scanFolder();
    expect(value(await call<Outcome<string | null>>('exportReport', 'plan'))).toBeNull();
    expect(existsSync(dir.file('CLAUDE_SECURITY_FIX.md'))).toBe(false);
    host.save = dir.file('missing/folder/plan.md');
    expect(await call('exportReport', 'plan')).toEqual({ status: 'failed', message: expect.stringContaining('could not be saved') });
  });
});

describe('the other checks', () => {
  it('audits infrastructure files', async () => {
    dir.write({ Dockerfile: 'FROM node:24\nUSER root\n', 'main.tf': 'resource "aws_db_instance" "a" {\n  publicly_accessible = true\n}\n' });
    await call('chooseFolder');
    const view = value(await call<Outcome<HardenView>>('harden', dir.path));
    expect(view.formats).toEqual({ Dockerfile: 1, Terraform: 1 });
    expect(view.findings.length).toBeGreaterThan(1);
    expect(await call('copyPrompt', 'harden', view.findings[0]?.id)).toBe(true);
  });

  it('audits dependencies', async () => {
    dir.write({ 'requirements.txt': 'pycrypto==2.6.1\n', 'go.mod': 'module a\n\ngo 1.24\n' });
    await call('chooseFolder');
    const view = value(await call<Outcome<DepsView>>('auditDependencies', dir.path));
    expect([...view.manifests].sort()).toEqual(['go.mod', 'requirements.txt']);
    expect(view.libraries).toMatchObject([{ label: 'pycrypto 2.6.1', status: 'No longer maintained', isFine: false }]);
    expect(view.advisoriesDate).toMatch(/^\d{4}-\d\d-\d\d$/);
  });

  it('probes a server, and keeps its cookies out of the interface', async () => {
    const server = await startTlsServer();
    try {
      const view = value(await call<Outcome<ProbeView>>('probe', server.url));
      expect(view).toMatchObject({ status: 200, protocol: 'TLSv1.3', certificate: 'ECDSA P-256' });
      expect(view.checks.map(({ name }) => name)).toEqual(expect.arrayContaining(['TLS version', 'Cipher suite', 'Certificate key', 'Content-Security-Policy']));
      expect(Object.keys(view).sort()).toEqual(['certificate', 'checks', 'cipher', 'group', 'protocol', 'redirect', 'status', 'url']);
    } finally {
      server.close();
    }
    expect(await call('probe', 'http://localhost')).toEqual({ status: 'failed', message: expect.stringContaining('https://') });
  });

  it('opens only known links', async () => {
    await call('openLink', 'nist');
    expect(host.opened).toEqual(['https://csrc.nist.gov/pubs/ir/8547/final']);
  });
});

describe('guide and settings', () => {
  it('remember the colours and the finished guide, also after a restart', async () => {
    expect(await call('getSettings')).toEqual({ theme: 'system', guideDone: false, version: '4.0.0' });
    await call('setTheme', 'dark');
    expect(host.themes).toEqual(['dark']);
    expect(await call('setGuideDone', true)).toEqual({ theme: 'dark', guideDone: true, version: '4.0.0' });
    expect(await new SettingsStore(data.file('settings.json')).get()).toEqual({ theme: 'dark', guideDone: true });
  });

  it('scan an example with each kind of problem, and keep it out of the history', async () => {
    const target = value(await call<Outcome<Target>>('openSample'));
    expect(target).toMatchObject({ kind: 'folder', isSample: true });
    const view = value(await call<Outcome<ScanView>>('scan', target.path));
    expect(new Set(view.findings.map(({ severity }) => severity))).toEqual(new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']));
    expect(value(await call<Outcome<HardenView>>('harden', target.path)).findings.length).toBeGreaterThan(1);
    expect(await call('listHistory')).toEqual([]);
  });
});

describe('watch', () => {
  it('starts and stops', async () => {
    dir.write({ 'a.js': '1' });
    await call('chooseFolder');
    expect(value(await call<Outcome<unknown>>('startWatch', dir.path))).toMatchObject({ status: 'on', target: { path: dir.path } });
    expect(await call('getWatch')).toMatchObject({ status: 'on' });
    expect(await call('stopWatch')).toEqual({ status: 'off' });
  });

  it('does not accept archives', async () => {
    const zip = path.join(import.meta.dirname, 'fixtures/app.zip');
    await call('useDropped', zip);
    expect(await call('startWatch', zip)).toMatchObject({ status: 'failed' });
  });
});
