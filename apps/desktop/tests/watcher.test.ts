import { rmSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { Target, WatchAlert, WatchState } from '../src/shared/api.js';
import { describeAlerts, FolderWatch } from '../src/main/watcher.js';
import { KEY, MD5, TempDir, until } from './helpers.js';

let dir: TempDir;
let watch: FolderWatch;
let states: WatchState[];
let notified: WatchAlert[][];
beforeEach(() => {
  dir = new TempDir();
  states = [];
  notified = [];
  watch = new FolderWatch({ onState: (state) => states.push(state), onAlerts: (alerts) => notified.push(alerts) });
});
afterEach(() => {
  watch.stop();
  dir.remove();
});
const target = (): Target => ({ path: dir.path, name: 'app', kind: 'folder' });
const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 900));

describe('FolderWatch', () => {
  it('reports a new critical secret and a new weak crypto call', async () => {
    dir.write({ 'a.js': '1;\n' });
    await watch.start(target());
    expect(states.map(({ status }) => status)).toEqual(['starting', 'on']);
    dir.write({ 'a.js': `const key = '${KEY}';\n` });
    await until('the first alert', () => notified.length > 0);
    expect(notified[0]).toMatchObject([{ file: 'a.js', line: 1, severity: 'CRITICAL' }]);
    dir.write({ 'b.js': MD5 });
    await until('the second alert', () => notified.length > 1);
    expect(notified[1]).toMatchObject([{ file: 'b.js', line: 2, title: 'MD5 hash', severity: 'HIGH' }]);
    expect(watch.state).toMatchObject({ status: 'on', alerts: [{ file: 'b.js' }, { file: 'a.js' }] });
    expect(JSON.stringify([states, notified])).not.toContain(KEY);
  });

  it('is quiet about old problems, moved lines and less urgent findings', async () => {
    dir.write({ 'a.js': MD5 });
    await watch.start(target());
    dir.write({ 'a.js': `// moved\n${MD5}`, 'b.js': 'eval(input);\n', 'node_modules/x/index.js': MD5 });
    await until('the check', () => watch.state.status === 'on' && watch.state.checked >= 2);
    await settle();
    expect(notified).toEqual([]);
  });

  it('reports a problem again when it comes back', async () => {
    await watch.start(target());
    dir.write({ 'a.js': MD5 });
    await until('the alert', () => notified.length === 1);
    dir.write({ 'a.js': '1;\n' });
    await until('the fix', () => watch.state.status === 'on' && watch.state.checked >= 2);
    dir.write({ 'a.js': MD5 });
    await until('the second alert', () => notified.length === 2);
  });

  it('puts alerts from one moment into one message', async () => {
    await watch.start(target());
    dir.write({ 'a.js': MD5, 'b.js': MD5, 'c/d.js': MD5 });
    await until('three alerts', () => notified.flat().length === 3);
    expect(notified.length).toBeLessThan(3);
  });

  it('stops, and says so when the folder disappears', async () => {
    await watch.start(target());
    watch.stop();
    expect(watch.state).toEqual({ status: 'off' });
    dir.write({ 'a.js': MD5 });
    await settle();
    expect(notified).toEqual([]);
    await watch.start(target());
    rmSync(dir.path, { recursive: true });
    await until('the end', () => watch.state.status === 'off');
  });

  it('refuses a folder that is not there', async () => {
    await expect(watch.start({ path: dir.file('nope'), name: 'nope', kind: 'folder' })).rejects.toThrow(/Nothing found|not a folder/);
    expect(watch.state).toEqual({ status: 'off' });
  });
});

describe('describeAlerts', () => {
  const alert = (file: string, severity: WatchAlert['severity'] = 'HIGH'): WatchAlert => ({ id: file, at: '', file, line: 3, title: 'MD5 hash (MD5)', severity });
  it('names one problem, and counts several', () => {
    expect(describeAlerts('app', [alert('src/a.js', 'CRITICAL')])).toEqual({ title: 'Critical problem in a.js', body: 'MD5 hash (MD5) on line 3, in app/src' });
    expect(describeAlerts('app', [alert('a.js')])).toEqual({ title: 'New problem in a.js', body: 'MD5 hash (MD5) on line 3, in app' });
    expect(describeAlerts('app', [alert('a.js'), alert('b.js'), alert('b.js')])).toEqual({ title: '3 new problems in app', body: 'a.js, b.js' });
    expect(describeAlerts('app', ['a', 'b', 'c', 'd', 'e'].map((name) => alert(name))).body).toBe('a, b, c and 2 more');
  });
});
