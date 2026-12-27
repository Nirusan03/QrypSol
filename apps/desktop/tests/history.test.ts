import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { scan } from '../../../src/engine/index.js';
import { HistoryStore, MAX_ENTRIES, summarize } from '../src/main/history.js';
import type { HistoryEntry, Target } from '../src/shared/api.js';
import { KEY, MD5, TempDir } from './helpers.js';

let dir: TempDir;
beforeEach(() => (dir = new TempDir()));
afterEach(() => dir.remove());

const target = (path = '/work/app'): Target => ({ path, name: 'app', kind: 'folder' });
const entry = (id: string, path?: string): HistoryEntry => ({
  id,
  target: target(path),
  scannedAt: '2026-12-27T10:00:00.000Z',
  scores: { security: { score: 90, grade: 'A-' }, quantum: { score: 60, grade: 'D-' } },
  counts: { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 },
  files: 4,
});

describe('summarize', () => {
  it('keeps grades and counts, and nothing that was found', async () => {
    dir.write({ 'a.js': `const key = '${KEY}';\n${MD5}` });
    const summary = summarize(await scan(dir.path), target(dir.path));
    expect(summary).toMatchObject({ target: { path: dir.path }, counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0 }, files: 1 });
    expect(Object.keys(summary).sort()).toEqual(['counts', 'files', 'id', 'scannedAt', 'scores', 'target']);
    const text = JSON.stringify(summary);
    for (const leak of [KEY, 'sk_live', 'a.js', 'createHash', 'REDACTED']) expect(text).not.toContain(leak);
  });
});

describe('HistoryStore', () => {
  it('survives a restart, newest first', async () => {
    const store = new HistoryStore(dir.file('history.json'));
    expect(await store.list()).toEqual([]);
    await store.add(entry('1'));
    await store.add(entry('2'));
    expect((await new HistoryStore(dir.file('history.json')).list()).map(({ id }) => id)).toEqual(['2', '1']);
  });

  it('keeps every entry when several are added at once', async () => {
    const store = new HistoryStore(dir.file('history.json'));
    await Promise.all(Array.from({ length: 20 }, (_, i) => store.add(entry(String(i)))));
    expect(await new HistoryStore(dir.file('history.json')).list()).toHaveLength(20);
    expect(readdirSync(dir.path)).toEqual(['history.json']);
  });

  it('drops the oldest entries above the limit', async () => {
    writeFileSync(dir.file('history.json'), JSON.stringify({ version: 1, entries: Array.from({ length: MAX_ENTRIES }, (_, i) => entry(`old-${i}`)) }));
    const store = new HistoryStore(dir.file('history.json'));
    await store.add(entry('new'));
    const list = await store.list();
    expect(list).toHaveLength(MAX_ENTRIES);
    expect(list[0]?.id).toBe('new');
    expect(list.at(-1)?.id).toBe(`old-${MAX_ENTRIES - 2}`);
  });

  it('removes one entry, or all of them', async () => {
    const store = new HistoryStore(dir.file('history.json'));
    await store.add(entry('1'));
    await store.add(entry('2'));
    expect((await store.remove('2')).map(({ id }) => id)).toEqual(['1']);
    expect(await store.clear()).toEqual([]);
    expect(readFileSync(dir.file('history.json'), 'utf8')).not.toContain('/work/app');
  });

  it('starts again when the file is damaged, and keeps a copy of it', async () => {
    writeFileSync(dir.file('history.json'), '{"version":1,"entries":[{');
    const store = new HistoryStore(dir.file('history.json'));
    expect(await store.list()).toEqual([]);
    expect(existsSync(dir.file('history.damaged.json'))).toBe(true);
    await store.add(entry('1'));
    expect(await new HistoryStore(dir.file('history.json')).list()).toHaveLength(1);
  });

  it('ignores entries that it cannot read, and fields it does not know', async () => {
    writeFileSync(dir.file('history.json'), JSON.stringify({ version: 1, entries: [{ ...entry('1'), snippet: KEY }, { id: 2 }, null, 'x', { ...entry('3'), scores: {} }] }));
    expect(await new HistoryStore(dir.file('history.json')).list()).toEqual([entry('1')]);
  });
});
