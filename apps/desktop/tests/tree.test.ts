import { mkdirSync, renameSync, rmSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { watchTree } from '../src/main/tree.js';
import { TempDir, until } from './helpers.js';

let dir: TempDir;
let stop: () => void = () => undefined;
beforeEach(() => (dir = new TempDir()));
afterEach(() => {
  stop();
  dir.remove();
});

// The system watches folders with everything in them on macOS and Windows, but not on Linux.
describe.each([
  ['one watcher for the whole tree', true],
  ['one watcher per folder', false],
])('watchTree with %s', (_, native) => {
  const start = async (): Promise<Set<string>> => {
    const seen = new Set<string>();
    stop = await watchTree(dir.path, { native, skip: (name) => name.split('/').includes('node_modules'), onChange: (file) => seen.add(file), onError: () => undefined });
    // The system can still report what happened just before.
    await new Promise((resolve) => setTimeout(resolve, 200));
    seen.clear();
    return seen;
  };

  it('reports changed and new files, with forward slashes', async () => {
    dir.write({ 'src/deep/a.js': '1', 'b.js': '1' });
    const seen = await start();
    dir.write({ 'src/deep/a.js': '2', 'c.js': '1' });
    await until('both files', () => seen.has('src/deep/a.js') && seen.has('c.js'));
  });

  it('follows folders that appear later', async () => {
    const seen = await start();
    dir.write({ 'new/inner/a.js': '1' });
    await until('the first file', () => seen.has('new/inner/a.js'));
    seen.clear();
    dir.write({ 'new/inner/b.js': '1' });
    await until('the second file', () => seen.has('new/inner/b.js'));
  });

  it('reports files in a folder that was moved in, and removed ones', async () => {
    const outside = new TempDir();
    outside.write({ 'lib/a.js': '1' });
    dir.write({ 'old.js': '1' });
    const seen = await start();
    renameSync(outside.file('lib'), dir.file('lib'));
    rmSync(dir.file('old.js'));
    await until('the moved file', () => (seen.has('lib/a.js') || seen.has('lib')) && seen.has('old.js'));
    outside.remove();
  });

  it('skips what it is told to skip', async () => {
    mkdirSync(dir.file('node_modules/x'), { recursive: true });
    const seen = await start();
    dir.write({ 'node_modules/x/a.js': '1', 'z.js': '1' });
    await until('the other file', () => seen.has('z.js'));
    expect([...seen].filter((name) => name.includes('node_modules'))).toEqual([]);
  });

  it('is quiet after it was stopped', async () => {
    const seen = await start();
    stop();
    dir.write({ 'a.js': '1' });
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(seen.size).toBe(0);
  });
});
