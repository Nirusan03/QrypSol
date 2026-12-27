import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createBaseline } from '../src/engine/baseline.js';
import { scan } from '../src/engine/index.js';
import { checkText, Project } from '../src/engine/project.js';

const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n";

let dir: string;
beforeEach(() => (dir = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-project-'))));
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const write = (files: Record<string, string>): void => {
  for (const [name, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    writeFileSync(path.join(dir, name), text);
  }
};

describe('Project', () => {
  it('keeps dependency findings in step with the lockfile', async () => {
    write({ 'package.json': '{\n"dependencies": {\n"jws": ">=3.0.0"\n}}', 'package-lock.json': '{"packages":{"node_modules/jws":{"version":"3.2.2"}}}' });
    const project = new Project(dir);
    await project.scan();
    expect(project.all().map(({ ruleId, file }) => `${ruleId} ${file}`)).toEqual(['deps/vulnerable-version package.json']);
    const fixed = '{"packages":{"node_modules/jws":{"version":"4.0.1"}}}';
    write({ 'package-lock.json': fixed });
    await project.saved('package-lock.json', fixed);
    expect(project.all()).toEqual([]);
  });

  it('forgets deleted folders', async () => {
    write({ 'src/a.js': MD5, 'src2/a.js': MD5 });
    const project = new Project(dir);
    await project.scan();
    project.remove('src');
    expect(project.all().map(({ file }) => file)).toEqual(['src2/a.js']);
  });

  it('has grades only after a full scan', async () => {
    write({ 'a.js': MD5 });
    const project = new Project(dir);
    await project.update('a.js', MD5);
    expect(project.all()).toHaveLength(1);
    expect(project.scores).toBeUndefined();
    await project.scan();
    expect(project.scores?.quantum.grade).toBe('C+');
  });

  it('follows the ignore file, and hides what the baseline knows', async () => {
    write({ 'vendor/a.js': MD5, 'b.js': MD5, '.qrypsolignore': 'vendor/\n' });
    const project = new Project(dir);
    await project.scan();
    expect(await project.check('vendor/a.js', MD5)).toEqual([]);
    const [known] = project.all();
    const baseline = createBaseline(await scan(dir));
    write({ '.qrypsol-baseline.json': baseline });
    await project.saved('.qrypsol-baseline.json', baseline);
    expect(project.all()).toEqual([known]);
    expect(project.visible().size).toBe(0);
  });

  it('checks no lockfiles, folders of packages or huge texts', () => {
    expect(checkText('node_modules/a/index.js', MD5)).toEqual([]);
    expect(checkText('a.js', MD5 + ' '.repeat(3_000_000))).toEqual([]);
    expect(checkText('a.js', MD5)).toHaveLength(1);
  });
});
