import { execFile } from 'node:child_process';
import { existsSync, promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import AdmZip from 'adm-zip';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runScan } from '../src/commands/scan.js';
import { scan } from '../src/engine/index.js';
import { MAX_FILE_BYTES } from '../src/engine/walker.js';
import { FIXTURE } from './helpers.js';

const openMock = vi.hoisted(() => vi.fn(async () => ({ once: () => undefined })));
vi.mock('open', () => ({ default: openMock }));

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-test-'));
  openMock.mockClear();
});
afterEach(async () => {
  vi.restoreAllMocks();
  await fs.rm(dir, { recursive: true, force: true });
});

const write = async (name: string, content: string | Buffer): Promise<void> => {
  const file = path.join(dir, name);
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, content);
};
const WEAK = "require('crypto').createHash('md5');";

describe('vulnerable fixture', () => {
  it('finds every planted problem and none of the decoys', async () => {
    const { findings } = await scan(FIXTURE);
    const actual = findings.map((finding) => `${finding.file}:${finding.line} ${finding.ruleId}`).sort();
    expect(actual).toMatchSnapshot();
  });

  it('covers every severity and fails both grades', async () => {
    const { findings, scores } = await scan(FIXTURE);
    expect(new Set(findings.map((finding) => finding.severity))).toEqual(new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']));
    expect(scores.security.grade).toBe('F');
    expect(scores.quantum.grade).toBe('F');
  });
});

describe('directories', () => {
  it('skips dependencies, build output, binaries, large files and its own reports', async () => {
    await write('src/a.js', WEAK);
    for (const ignored of ['node_modules/x', '.git', 'dist', 'build', '.next', 'venv', '__pycache__', 'packages/a/node_modules/y']) await write(`${ignored}/b.js`, WEAK);
    await write('image.png', Buffer.from(WEAK));
    await write('data.bin.js', Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from(WEAK)]));
    await write('large.js', WEAK + ' '.repeat(MAX_FILE_BYTES));
    await write('CLAUDE_SECURITY_FIX.md', '-----BEGIN RSA PRIVATE KEY-----');
    await write('qrypsol-report.html', `<script>${WEAK}</script>`);

    const { findings, coverage } = await scan(dir);
    expect(findings.map((finding) => finding.file)).toEqual(['src/a.js']);
    expect(coverage).toMatchObject({ filesScanned: 1, skippedLarge: 1, skippedBinary: 2 });
  });

  it('scans a target that is itself named build', async () => {
    await write('build/a.js', WEAK);
    expect((await scan(path.join(dir, 'build'))).findings).toHaveLength(1);
  });

  it('does not follow symlinks out of the project', async () => {
    await write('outside/a.js', WEAK);
    await write('project/b.js', '');
    await fs.symlink(path.join(dir, 'outside'), path.join(dir, 'project', 'link'), 'dir');
    await fs.symlink(path.join(dir, 'outside', 'a.js'), path.join(dir, 'project', 'c.js'), 'file');
    expect((await scan(path.join(dir, 'project'))).findings).toEqual([]);
  });

  it('counts languages it cannot analyse for cryptography', async () => {
    await write('a.cs', 'class A {}');
    await write('b.cs', 'class B {}');
    expect((await scan(dir)).coverage.secretsOnly).toEqual({ '.cs': 2 });
  });

  it('explains a missing or unsupported target', async () => {
    await write('notes.txt', 'hello');
    await expect(scan(path.join(dir, 'missing'))).rejects.toThrow('Nothing found at');
    await expect(scan(path.join(dir, 'notes.txt'))).rejects.toThrow('not a directory or a .zip file');
  });
});

describe('zip archives', () => {
  it('gives the same findings as the folder', async () => {
    const zip = new AdmZip();
    zip.addLocalFolder(FIXTURE);
    const file = path.join(dir, 'project.zip');
    zip.writeZip(file);
    const [fromZip, fromFolder] = await Promise.all([scan(file), scan(FIXTURE)]);
    expect(fromZip.targetKind).toBe('archive');
    expect(fromZip.findings).toEqual(fromFolder.findings);
    expect(fromZip.scores).toEqual(fromFolder.scores);
  });

  it('applies the same skip rules and neutralises unsafe entry names', async () => {
    const zip = new AdmZip();
    zip.addFile('app/a.js', Buffer.from(WEAK));
    zip.addFile('app/node_modules/x/b.js', Buffer.from(WEAK));
    zip.addFile('app/large.js', Buffer.from(WEAK + ' '.repeat(MAX_FILE_BYTES)));
    zip.addFile('evil.js', Buffer.from(WEAK));
    (zip.getEntry('evil.js') as AdmZip.IZipEntry).entryName = '../../evil.js';
    const file = path.join(dir, 'p.zip');
    await fs.writeFile(file, zip.toBuffer());
    const { findings, coverage } = await scan(file);
    expect(findings.map((finding) => finding.file)).toEqual(['app/a.js', 'evil.js']);
    expect(coverage.skippedLarge).toBe(1);
    expect(await fs.readdir(dir)).toEqual(['p.zip']);
  });

  it('reports a damaged archive', async () => {
    await write('bad.zip', Buffer.from('504b0304deadbeef', 'hex'));
    await expect(scan(path.join(dir, 'bad.zip'))).rejects.toThrow('Cannot read');
  });
});

describe('scan command', () => {
  const quiet = (): string[] => {
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((text: string) => void lines.push(text));
    return lines;
  };

  it('writes the plan, the CBOM and the dashboard', async () => {
    quiet();
    const output = path.join(dir, 'reports/today');
    await runScan(FIXTURE, { agent: 'cursor', output });
    expect((await fs.readdir(output)).sort()).toEqual(['.cursorrules-security', 'qrypsol-cbom.json', 'qrypsol-report.html']);
    expect(JSON.parse(await fs.readFile(path.join(output, 'qrypsol-cbom.json'), 'utf8'))).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.6' });
    expect(openMock).not.toHaveBeenCalled();
  });

  it('opens the dashboard only with --open, and survives a missing browser', async () => {
    const lines = quiet();
    await runScan(FIXTURE, { agent: 'claude', output: dir, open: true });
    expect(openMock).toHaveBeenCalledExactlyOnceWith(path.join(dir, 'qrypsol-report.html'));
    openMock.mockRejectedValueOnce(new Error('no browser'));
    await runScan(FIXTURE, { agent: 'claude', output: dir, open: true });
    expect(lines.join('\n')).toContain('Could not open a browser');
  });
});

describe('built CLI', () => {
  const cli = path.resolve('dist/cli.js');
  const run = (...args: string[]): Promise<{ stdout: string; stderr: string }> => promisify(execFile)(process.execPath, [cli, ...args], { cwd: dir });
  const built = existsSync(cli);

  it.runIf(built)('scans, prints a summary and exits with 0', async () => {
    const { stdout } = await run('scan', FIXTURE);
    expect(stdout).toContain('Quantum readiness');
    expect((await fs.readdir(dir)).sort()).toEqual(['CLAUDE_SECURITY_FIX.md', 'qrypsol-cbom.json', 'qrypsol-report.html']);
  });

  it.runIf(built)('exits with 1 and no stack trace on bad input', async () => {
    await expect(run('scan', './missing')).rejects.toMatchObject({ code: 1, stderr: expect.not.stringContaining('    at ') });
    await expect(run('scan', '.', '--agent', 'other')).rejects.toMatchObject({ code: 1, stderr: expect.stringContaining('Allowed choices are claude, cursor, generic') });
    await expect(run('probe', 'http://localhost')).rejects.toMatchObject({ code: 1, stderr: expect.stringContaining('needs an https:// URL') });
  });
});
