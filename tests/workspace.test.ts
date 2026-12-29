import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Validation } from '@cyclonedx/cyclonedx-library';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runScanWorkspace } from '../src/commands/scan-workspace.js';
import { scan } from '../src/engine/index.js';
import { buildWorkspaceCbom } from '../src/workspace/cbom.js';
import { detectProjects } from '../src/workspace/detect.js';
import { scanWorkspace } from '../src/workspace/scan.js';
import { fake, FIXTURE } from './helpers.js';

let root: string;
let output: string[];
beforeEach(async () => {
  root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-ws-')));
  output = [];
  vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
});
afterEach(async () => {
  vi.restoreAllMocks();
  await fs.rm(root, { recursive: true, force: true });
});

async function write(files: Record<string, string>): Promise<void> {
  for (const [name, content] of Object.entries(files)) {
    await fs.mkdir(path.join(root, path.dirname(name)), { recursive: true });
    await fs.writeFile(path.join(root, name), content);
  }
}
const git = (dir: string): void => void execFileSync('git', ['init', '-q', path.join(root, dir)]);
const detect = async (): Promise<string[]> => (await detectProjects(root)).map((project) => project.path);
const text = (): string => output.join('\n').replace(/\u001b\[[\d;]*m/g, '');

const CLEAN = "import { createHash } from 'node:crypto';\nexport const id = (text) => createHash('sha256').update(text).digest('hex');\n";
const WEAK = "import { createHash } from 'node:crypto';\nexport const id = (text) => createHash('md5').update(text).digest('hex');\n";
const ECDH = "import { createECDH } from 'node:crypto';\nexport const ecdh = createECDH('secp384r1');\n";
const token = fake('ghp_', 'R7kT2mWq9ZxV4bNc8YdP1sLf6HgJ3aUe5QoK');

describe('finding projects', () => {
  it('knows the usual folders', async () => {
    await write({ 'packages/ui/a.js': CLEAN, 'packages/@acme/core/a.js': CLEAN, 'apps/web/a.js': CLEAN, 'services/billing/main.go': 'package main\n', 'docs/a.md': '# Docs\n', 'packages/README.md': '# Packages\n' });
    expect(await detect()).toEqual(['apps/web', 'packages/@acme/core', 'packages/ui', 'services/billing']);
  });

  it('reads the workspaces of npm, Yarn and pnpm', async () => {
    await write({ 'package.json': '{"workspaces":{"packages":["tools/*","!tools/old","site"]}}', 'tools/cli/package.json': '{}', 'tools/old/package.json': '{}', 'tools/notes/readme.md': '# x\n', 'site/package.json': '{}', 'other/site/package.json': '{}' });
    expect(await detect()).toEqual(['site', 'tools/cli']);
    await write({ 'package.json': '{}', 'pnpm-workspace.yaml': "packages:\n  - 'plugins/**'\n  - other/site\n", 'plugins/a/b/package.json': '{}', 'plugins/c/package.json': '{}' });
    expect(await detect()).toEqual(['other/site', 'plugins/a/b', 'plugins/c']);
  });

  it('finds nested Git repositories, and submodules', async () => {
    await write({ 'team/shop/a.js': CLEAN, 'team/api/a.js': CLEAN, 'infra/.git': 'gitdir: ../.git/modules/infra\n', 'infra/main.tf': '' });
    git('team/shop');
    git('team/api');
    git('.');
    expect(await detect()).toEqual(['infra', 'team/api', 'team/shop']);
  });

  it('keeps a project whole, and skips folders that are never scanned', async () => {
    await write({ 'packages/a/a.js': CLEAN, 'packages/a/vendor/lib/a.js': CLEAN, 'node_modules/x/package.json': '{}', 'node_modules/x/packages/y/a.js': CLEAN, 'packages/dist/a.js': CLEAN, 'packages/.cache/a.js': CLEAN });
    git('packages/a/vendor/lib');
    git('node_modules/x');
    expect(await detect()).toEqual(['packages/a']);
  });

  it('respects the settings of the workspace', async () => {
    await write({ 'packages/a/a.js': CLEAN, 'packages/legacy/a.js': WEAK, '.qrypsolignore': 'packages/legacy\n' });
    expect(await detect()).toEqual(['packages/a']);
  });

  it('does not follow symlinks out of the workspace', async () => {
    const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-outside-'));
    await write({ 'packages/a/a.js': CLEAN });
    await fs.symlink(outside, path.join(root, 'packages/link'));
    expect(await detect()).toEqual(['packages/a']);
    await fs.rm(outside, { recursive: true });
  });

  it('is not confused by a broken package.json', async () => {
    await write({ 'package.json': '{ nope', 'packages/a/a.js': CLEAN });
    expect(await detect()).toEqual(['packages/a']);
  });
});

describe('scanning a workspace', () => {
  const sample = (): Promise<void> => write({ 'packages/clean/a.js': CLEAN, 'packages/weak/src/a.js': WEAK, 'services/leaky/config.js': `export const token = '${token}';\n${WEAK}`, 'apps/chat/a.js': ECDH, 'docker/seed.js': WEAK });

  it('scores each project on its own, the same way as a normal scan', async () => {
    await sample();
    const run = await scanWorkspace(root);
    for (const { path: name, result } of run.projects.filter((project) => project.kind !== 'shared')) {
      const alone = await scan(path.join(root, name));
      expect(result.scores, name).toEqual(alone.scores);
      expect(result.findings, name).toEqual(alone.findings);
    }
  });

  it('ranks the best project first', async () => {
    await sample();
    const { projects } = await scanWorkspace(root);
    expect(projects[0]?.path).toBe('packages/clean');
    expect(projects.at(-1)?.path).toBe('services/leaky');
    const total = projects.map(({ result }) => result.scores.security.score + result.scores.quantum.score);
    expect(total).toEqual([...total].sort((a, b) => b - a));
    expect(projects.map(({ rank }) => rank)).toEqual([1, 2, 3, 4, 5]);
  });

  it('also checks the files that belong to no project', async () => {
    await sample();
    const { projects } = await scanWorkspace(root);
    const shared = projects.find(({ kind }) => kind === 'shared');
    expect(shared?.result.findings.map(({ file }) => file)).toEqual(['docker/seed.js']);
    expect(shared?.result.coverage.filesScanned).toBe(1);
  });

  it('applies the settings of the workspace and those of the project', async () => {
    await write({
      'packages/a/a.js': `${WEAK}eval(name);\n`,
      'packages/a/skip.js': WEAK,
      'packages/a/old/a.js': WEAK,
      'packages/b/a.js': `${WEAK}eval(name);\n`,
      '.qrypsolrc.json': '{"disabledRuleIds":["web/eval"],"exclude":["packages/a/old","skip.js"]}',
      'packages/a/.qrypsolrc.json': '{"disabledRuleIds":["pqc/md5"]}',
    });
    const { projects } = await scanWorkspace(root);
    const rules = (name: string): string[] | undefined => projects.find((project) => project.path === name)?.result.findings.map(({ ruleId }) => ruleId);
    expect(rules('packages/a')).toEqual([]);
    expect(rules('packages/b')).toEqual(['pqc/md5']);
  });

  it('gives no grade to a project without files', async () => {
    await write({ 'packages/a/a.js': CLEAN, 'packages/images/logo.png': 'x' });
    const run = await scanWorkspace(root);
    expect(run.projects.map((project) => project.path)).toEqual(['packages/a']);
    expect(run.empty).toEqual(['packages/images']);
  });

  it('explains what it looks for when there are no projects', async () => {
    await write({ 'src/a.js': CLEAN });
    await expect(scanWorkspace(root)).rejects.toThrow(/packages, apps, services[\s\S]*qrypsol scan/);
    await expect(scanWorkspace(path.join(root, 'src/a.js'))).rejects.toThrow(/folder/);
    await expect(scanWorkspace(path.join(root, 'missing'))).rejects.toThrow(/Nothing found/);
  });
});

describe('workspace CBOM', () => {
  it('has every algorithm once, with all places, and says which project uses it', async () => {
    await write({ 'packages/a/a.js': WEAK, 'packages/b/a.js': WEAK + ECDH.replace('import', '\nimport'), 'services/c/package.json': '{"dependencies":{"elliptic":"6.5.4"}}' });
    const cbom = buildWorkspaceCbom(await scanWorkspace(root)) as {
      metadata: { component: { name: string; 'bom-ref': string } };
      components: { type: string; name: string; 'bom-ref': string; evidence?: { occurrences: { location: string }[] }; properties: { name: string; value: string }[] }[];
      dependencies: { ref: string; dependsOn?: string[] }[];
    };
    const validator = new Validation.JsonStrictValidator('1.6' as ConstructorParameters<typeof Validation.JsonStrictValidator>[0]);
    expect(await validator.validate(JSON.stringify(cbom))).toBeNull();
    const md5 = cbom.components.filter(({ name }) => name === 'MD5');
    expect(md5).toHaveLength(1);
    expect(md5[0]?.evidence?.occurrences.map(({ location }) => location)).toEqual(['packages/a/a.js', 'packages/b/a.js']);
    const projects = cbom.components.filter(({ type }) => type === 'application');
    expect(projects.map(({ name }) => name).sort()).toEqual(['packages/a', 'packages/b', 'services/c']);
    expect(projects[0]?.properties.map(({ name }) => name)).toEqual(expect.arrayContaining(['qrypsol:quantumReadinessGrade', 'qrypsol:securityHygieneGrade']));
    const uses = (name: string): string[] => cbom.dependencies.find(({ ref }) => ref === projects.find((project) => project.name === name)?.['bom-ref'])?.dependsOn ?? [];
    expect(uses('packages/a')).toEqual([md5[0]?.['bom-ref']]);
    expect(uses('packages/b')).toHaveLength(2);
    expect(uses('services/c').some((ref) => ref.startsWith('pkg:npm/elliptic'))).toBe(true);
    expect(cbom.dependencies.find(({ ref }) => ref === cbom.metadata.component['bom-ref'])?.dependsOn).toHaveLength(3);
  });
});

describe('qrypsol scan-workspace', () => {
  it('prints the leaderboard and writes a dashboard and a CBOM', async () => {
    await fs.cp(FIXTURE, path.join(root, 'services/vulnerable'), { recursive: true });
    await write({ 'packages/clean/a.js': CLEAN });
    const out = path.join(root, 'out');
    const { failed } = await runScanWorkspace(root, { output: out });
    expect(failed).toBe(false);
    expect(text()).toMatch(/1\s*│\s*packages\/clean\s*│\s*A\+ \(100\)\s*│\s*A\+ \(100\)/);
    expect(text()).toMatch(/2\s*│\s*services\/vulnerable\s*│\s*F \(0\)/);
    expect((await fs.readdir(out)).sort()).toEqual(['qrypsol-workspace-cbom.json', 'qrypsol-workspace.html']);
    const html = await fs.readFile(path.join(out, 'qrypsol-workspace.html'), 'utf8');
    expect(html.indexOf('packages/clean')).toBeLessThan(html.indexOf('services/vulnerable'));
    expect(html).toContain("default-src 'none'");
    const files = html + (await fs.readFile(path.join(out, 'qrypsol-workspace-cbom.json'), 'utf8'));
    const everything = files + text();
    for (const secret of ['Zk3vQ9xLm2Rt7Yb4', '9aB3cD7eF1gH5jK2', 'Q7R2T9W4X6Y1Z8B3', 'f4K9z1Qw8Xr3Tn6V', 'a8Kd02mZqL4xVt7R', 'QwxpsJ005CzJrCER']) expect(everything).not.toContain(secret);
    // The terminal names the folder that was asked for. On Windows, the temporary folder is inside the home folder.
    expect(files).not.toContain(os.homedir());
    expect(text().replaceAll(out, '')).not.toContain(os.homedir());
    // Its own reports are never part of the next scan.
    await runScanWorkspace(root, { output: root });
    const again = await scanWorkspace(root);
    expect(again.projects.map((project) => project.path)).toEqual(['packages/clean', 'services/vulnerable']);
  });

  it('fails when one project reaches the threshold, and names it', async () => {
    await write({ 'packages/clean/a.js': CLEAN, 'packages/weak/a.js': WEAK });
    expect((await runScanWorkspace(root, { output: root, failOn: 'CRITICAL' })).failed).toBe(false);
    expect((await runScanWorkspace(root, { output: root, failOn: 'HIGH' })).failed).toBe(true);
    expect(text()).toMatch(/Gate failed: 1 of 2 projects.*packages\/weak/);
  });

  it('uses the threshold in the settings of a project', async () => {
    await write({ 'packages/a/a.js': WEAK, 'packages/b/a.js': WEAK, 'packages/b/.qrypsolrc.json': '{"failOn":"high"}' });
    expect((await runScanWorkspace(root, { output: root })).failed).toBe(true);
    expect(text()).toMatch(/Gate failed: 1 of 2 projects.*packages\/b/);
  });

  // Windows does not allow < and > in names.
  it.skipIf(process.platform === 'win32')('cannot be tricked by the names of folders', async () => {
    const name = '<img src=x onerror=alert(1)>';
    await write({ [`packages/${name}/a.js`]: WEAK });
    await runScanWorkspace(root, { output: root });
    expect(await fs.readFile(path.join(root, 'qrypsol-workspace.html'), 'utf8')).not.toContain('<img');
  });
});
